BeforeAll {
    Import-Module ImportExcel -MinimumVersion 7.8.10
    foreach ($file in (Get-ChildItem (Join-Path $PSScriptRoot '../Private') -Filter '*.ps1')) { . $file.FullName }
    . (Join-Path $PSScriptRoot 'Offline.ps1')
}
Describe 'Transport and evidence integrity' {
    BeforeEach {
        $handler=[CspTestHandler]::new()
        $session=New-TestSession (Join-Path $TestDrive ([guid]::NewGuid().ToString())) $handler
    }
    AfterEach { $session.Client.Dispose() }
    It 'checks audience, tenant, secure strings, opaque tokens and expiration' {
        { Test-AccessToken (New-OfflineToken Graph) Partner } | Should -Throw '*audience*'
        (Test-AccessToken (New-OfflineToken -Lifetime -10) Graph).Expired | Should -BeTrue
        (Test-AccessToken (ConvertTo-SecureString 'opaque-token' -AsPlainText -Force) Graph).Mode | Should -Be 'Unknown'
        { Assert-TenantConsistency @([guid]::NewGuid(),[guid]::NewGuid()) } | Should -Throw '*mismatch*'
        $session.Auth.Graph.Expired=$true
        (Invoke-EvidenceJob $session (New-SourceJob Roles)).Status | Should -Be 'Expired'
        $handler.Seen.Count | Should -Be 0
    }
    It 'pages across an empty Graph page without persisting next links or bearer data' {
        $handler.Add('/v1.0/groups',200,'{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/groups?$skiptoken=Canary"}')
        $handler.Add('/v1.0/groups',200,'{"value":[{"id":"id1","authorization":"sensitive","description":"Bearer other-value","note":"offline-graph-value"}]}')
        $stats=Invoke-EvidenceJob $session (New-SourceJob AdminLookup)
        $stats.Status | Should -Be Complete
        $stats.Pages | Should -Be 2
        (Read-EvidenceRows $stats).id | Should -Be id1
        ([IO.File]::ReadAllText($stats.RawFile)) | Should -Not -Match 'Canary|offline-graph-value|other-value|sensitive'
    }
    It 'handles both Partner Center continuation formats and uses GET exclusively' {
        $handler.Add('/v1/auditrecords',200,'{"items":[{"id":"1"}],"links":{"next":{"uri":"/auditrecords?seek=Next","method":"GET","headers":[{"key":"MS-ContinuationToken","value":"First"}]}}}')
        $handler.Add('/v1/auditrecords',200,'{"items":[{"id":"2"}],"continuationToken":"Next"}')
        $handler.Add('/v1/auditrecords',200,'{"items":[{"id":"3"}]}')
        $stats=Invoke-EvidenceJob $session (New-SourceJob PartnerAudit)
        $stats.Status | Should -Be Complete
        $stats.Count | Should -Be 3
        @($handler.Seen.ToArray() | Where-Object { $_ -match '^GET .* continuation$' }).Count | Should -Be 2
        ([IO.File]::ReadAllText($stats.RawFile)) | Should -Not -Match 'continuationToken|MS-ContinuationToken'
    }
    It 'prevents unsafe pagination to a different host, route, port, userinfo, or insecure scheme' {
        foreach ($url in 'http://graph.microsoft.com/v1.0/groups','https://graph.microsoft.com.example.invalid/v1.0/groups',
            'https://graph.microsoft.com:8443/v1.0/groups','https://x@graph.microsoft.com/v1.0/groups','/v1.0/servicePrincipals') {
            { Resolve-PageUri Graph $url '/v1.0/groups' } | Should -Throw
        }
        { Get-NextPage @{links=@{next=@{method='POST';uri='/v1/customers'}}} (New-SourceJob Customers) } | Should -Throw
        $handler.Add('/v1.0/groups',200,'{"value":[{"id":"retained"}],"@odata.nextLink":"https://invalid.example/v1.0/groups"}')
        $stats=Invoke-EvidenceJob $session (New-SourceJob AdminLookup)
        $stats.Status | Should -Be 'Invalid continuation'
        $stats.Count | Should -Be 1
        $handler.Seen.Count | Should -Be 1
    }
    It 'detects continuation cycles and rejects redirects' {
        $handler.Add('/v1.0/groups',200,'{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/groups"}')
        (Invoke-EvidenceJob $session (New-SourceJob AdminLookup)).Status | Should -Be 'Pagination cycle'
        $handler.Add('/v1/customers',302,'')
        (Invoke-EvidenceJob $session (New-SourceJob Customers)).Status | Should -Be 'Redirect rejected'
    }
    It 'backs off on 429 and transient server errors, keeping recovered failures visible' {
        Mock Set-ServiceDelay { }
        foreach ($code in 429,500,502,503,504) {
            $handler.Add('/v1/customers',$code,'Bearer error-content')
            $handler.Add('/v1/customers',200,'{"items":[]}')
            $stats=Invoke-EvidenceJob $session (New-SourceJob Customers)
            $stats.Status | Should -Be Complete
            $stats.Failed | Should -Be 1
        }
        Should -Invoke Set-ServiceDelay -Times 5 -Exactly
    }
    It 'isolates a 401 to one resource and a 403 to one request' {
        $handler.Add('/v1.0/groups',401,'Bearer error-content')
        (Invoke-EvidenceJob $session (New-SourceJob AdminLookup)).Status | Should -Be 'Authentication failed'
        (Invoke-EvidenceJob $session (New-SourceJob Relationships)).Attempts | Should -Be 0
        $handler.Add('/v1/customers',403,'Bearer error-content')
        (Invoke-EvidenceJob $session (New-SourceJob Customers)).Status | Should -Be 'Permission denied'
        $handler.Add('/v1/auditrecords',200,'{"items":[]}')
        (Invoke-EvidenceJob $session (New-SourceJob PartnerAudit)).Status | Should -Be Complete
    }
    It 'does not use a tampered checkpoint and preserves already sanitized raw evidence' {
        $handler.Add('/v1/customers',200,'{"items":[{"id":"1","customizedData":[{"key":"ClientSecret","value":"canary1"}],"resourceOldValue":"{\"password\":\"canary2\"}"}]}')
        $job=New-SourceJob Customers
        $stats=Invoke-EvidenceJob $session $job
        ([IO.File]::ReadAllText($stats.RawFile)) | Should -Not -Match 'canary'
        $session.Resume=$true
        [IO.File]::AppendAllText($stats.File,'tamper')
        $again=Invoke-EvidenceJob $session $job
        $again.Status | Should -Be 'Checkpoint integrity failure'
        @(Read-EvidenceRows $again).Count | Should -Be 0
    }
    It 'declines Graph audit collection with insufficient claims, independently of partner reads' {
        $ctx=New-TestContext $TestDrive
        $session.Auth.Graph=Test-AccessToken (New-OfflineToken) Graph
        $ctx.Session=$session
        Get-EntraDirectoryAuditLogs $ctx
        Get-EntraSignInLogs $ctx
        $ctx.Sources.Directory[0].Status | Should -Match 'permission'
        $ctx.Sources.SignIns[0].Status | Should -Match 'permission'
        $ctx.Sources.Preview[0].Status | Should -Match 'disabled'
        $handler.Seen.Count | Should -Be 0
    }
    It 'handles user-supplied collection switches and explicit beta filters without network access' {
        $ctx=New-TestContext $TestDrive
        $ctx.Session=$session; $ctx.Options.IncludePreviewSignIns=$true
        $ctx.AsOf=$ctx.Period.End.AddDays(1)
        $script:queries=[Collections.Generic.List[string]]::new()
        Mock Invoke-SourceJobs {
            foreach ($job in $Jobs) { $script:queries.Add([uri]::UnescapeDataString($job.Uri)) }
        }
        Get-EntraSignInLogs $ctx
        ($script:queries -join ' ') | Should -Match 'signInEventTypes/any.*managedIdentity'
        ($script:queries -join ' ') | Should -Match 'nonInteractiveUser'
        ($script:queries -join ' ') | Should -Match 'servicePrincipal'
    }
}
Describe 'Subscription evidence in the default view' {
    It 'disambiguates identical customer names across sheets while preserving original values' {
        $ctx=New-TestContext $TestDrive
        foreach ($code in '11111111','22222222') {
            $id="$code-0000-0000-0000-000000000001"
            $null=Get-CustomerModel $ctx $id $id
            $null=Get-CustomerModel $ctx $id 'Shared customer'
            (Get-CustomerModel $ctx $id $id).Name | Should -Be 'Shared customer'
            Add-PartnerEvent $ctx @{id=$code;customerId=$id;customerName='Shared customer';operationType='update_subscription'
                operationDate='2026-12-10T12:05:00Z';operationStatus='succeeded'} PartnerAudit
        }
        Resolve-Investigation $ctx; Complete-ReportData $ctx
        $p=Open-ExcelPackage -Path (Export-SecurityAssessmentReport $ctx)
        try {
            $s=$p.Workbook.Worksheets['08_SubscriptionChanges']
            $s.Cells['A5'].Value | Should -Be 'Shared customer  [11111111]'
            $s.Cells['A6'].Value | Should -Be 'Shared customer  [22222222]'
            (Get-ReportTestCell $s 'Source customer').Value | Should -Be 'Shared customer'
            $p.Workbook.Worksheets['01_ExecutiveSummary'].Cells['A11'].Text | Should -Be $s.Cells['A5'].Text
            $p.Workbook.Worksheets['02_CustomerRisk'].Cells['A6'].Text | Should -Be $s.Cells['A6'].Text
        } finally { $p.Dispose() }
    }
    It 'displays the actual audit user and IP on every event line and distinguishes system and missing attribution' {
        $ctx=New-TestContext $TestDrive
        $audit=@{operationDate='2026-12-10T12:05:00Z';customerId='c';customerName='Customer';operationStatus='succeeded'}
        Add-PartnerEvent $ctx ($audit+@{id='order';operationType='create_order';resourceType='order'
            userPrincipalName='case@example.invalid';customizedData=@(@{key='X-IPAddress';value='2001:db8::3'})
            resourceNewValue=@{lineItems=@(@{subscriptionId='s1'},@{subscriptionId='s2'})}}) PartnerAudit
        Add-PartnerEvent $ctx ($audit+@{id='renew';operationType='subscription_renewed';userPrincipalName='System'}) PartnerAudit
        Add-PartnerEvent $ctx ($audit+@{id='edit';operationType='update_subscription'
            customizedData=@(@{key='UserObjectId';value='u1'},@{key='ClientIpAddress';value='192.0.2.10'})}) PartnerAudit
        Add-PartnerEvent $ctx ($audit+@{id='missing';operationType='update_subscription'}) PartnerAudit
        Resolve-Investigation $ctx; Complete-ReportData $ctx
        $p=Open-ExcelPackage -Path (Export-SecurityAssessmentReport $ctx)
        try {
            $s=$p.Workbook.Worksheets['08_SubscriptionChanges']
            $s.Dimension.Rows | Should -Be 9
            $s.Cells['D4'].Text | Should -Be 'User'
            $s.Cells['E4'].Text | Should -Be 'Direct IP'
            foreach ($col in 4,5) {
                $s.Column($col).Hidden | Should -BeFalse
                $s.Column($col).OutlineLevel | Should -Be 0
            }
            foreach ($r in 5,6) {
                $s.Cells[$r,4].Value | Should -Be 'case@example.invalid'
                $s.Cells[$r,5].Value | Should -Be '2001:db8::3'
                (Get-ReportTestCell $s 'IP source field' $r).Value | Should -Be 'customizedData.X-IPAddress'
            }
            $s.Cells['D7'].Text | Should -Be 'System'
            $s.Cells['E7'].Text | Should -Be 'Not recorded'
            $s.Cells['D8'].Text | Should -Be 'User ID u1'
            $s.Cells['E8'].Text | Should -Be '192.0.2.10'
            $s.Cells['D9'].Text | Should -Be 'Not recorded'
            $s.Cells['E9'].Text | Should -Be 'Not recorded'
        } finally { $p.Dispose() }
    }
}
Describe 'Workbook overflow' {
    It 'keeps paged tables, literal text and every part of long fields in one movable workbook' {
        $ctx=New-TestContext $TestDrive; $ctx.TestPageRows=2; $ctx.TestLongPageRows=24
        # The surrogate pair straddles the normal 840-character split.
        $large='='+('X'*838)+[char]::ConvertFromUtf32(0x1F600)+('Y'*35000)
        $control="before$([char]1)after"
        foreach ($v in '=BAD()','https://example.invalid/',$large,'+1','@external',$control) {
            Add-ReportRow $ctx 9 ([ordered]@{CustomerTenantId='c';TimeUtc=$ctx.Period.Start;Detail=$v})
        }
        Resolve-Investigation $ctx; Complete-ReportData $ctx
        $report=Export-SecurityAssessmentReport $ctx
        @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.xlsx').Count | Should -Be 1
        Test-Path -LiteralPath (Join-Path $TestDrive 'long-fields.jsonl') | Should -BeFalse
        $copy=Join-Path $TestDrive 'Standalone'
        $null=New-Item -ItemType Directory -Path $copy
        $portable=Join-Path $copy 'Review.xlsx'
        Copy-Item -LiteralPath $report -Destination $portable
        $p=Open-ExcelPackage -Path $portable
        try {
            $s=$p.Workbook.Worksheets['09_PartnerCenterAudit']
            (Get-ReportTestCell $s 'Detail').Formula | Should -BeNullOrEmpty
            (Get-ReportTestCell $s 'Detail').Value | Should -Be '=BAD()'
            (Get-ReportTestCell $s 'Detail' 6).Hyperlink | Should -BeNullOrEmpty
            (Get-ReportTestCell $s 'UTC time').Text | Should -Match '2026-12-09 22:00:00'
            (Get-ReportTestCell $s 'Local time').Text | Should -Match '2026-12-10 00:00:00'
            $s.Cells['B3'].Hyperlink.ReferenceAddress | Should -Be "'09_PartnerCenterAudit_002'!A1"
            $next=$p.Workbook.Worksheets['09_PartnerCenterAudit_002']
            $next.Cells['B3'].Hyperlink.ReferenceAddress | Should -Be "'09_PartnerCenterAudit'!A1"
            $next.Cells['C3'].Hyperlink.ReferenceAddress | Should -Be "'09_PartnerCenterAudit_003'!A1"
            $original=Get-ReportTestCell $next 'Detail'
            $original.Hyperlink.ReferenceAddress | Should -Be "'20_LongFields'!A5"
            $last=$p.Workbook.Worksheets['09_PartnerCenterAudit_003']
            (Get-ReportTestCell $last 'Detail' 5).Value | Should -Be '@external'
            (Get-ReportTestCell $last 'Detail' 6).Hyperlink.ReferenceAddress | Should -BeLike "'20_LongFields_002'!A*"
            $parts=@{}
            foreach ($name in '20_LongFields','20_LongFields_002') {
                $detail=$p.Workbook.Worksheets[$name]
                for ($row=5;$row -le $detail.Dimension.Rows;$row++) {
                    $ref=[int](Get-ReportTestCell $detail 'Reference' $row).Value
                    $chunk=Get-ReportTestCell $detail 'Text in part order' $row
                    $chunk.Formula | Should -BeNullOrEmpty
                    $parts[$ref]+=[string]$chunk.Value
                }
            }
            $parts[1] | Should -BeExactly $large
            [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[2])) | Should -BeExactly $control
            $p.Workbook.Worksheets['01_ExecutiveSummary'].Cells['I88'].Hyperlink.ReferenceAddress | Should -Be "'20_LongFields'!A1"
            $p.Workbook.Worksheets['20_LongFields'].Cells['A5'].Hyperlink.ReferenceAddress |
                Should -Be "'09_PartnerCenterAudit_002'!$($original.Address)"
            $method=$p.Workbook.Worksheets['18_Methodology']
            $entry=@(5..$method.Dimension.Rows | Where-Object { $method.Cells[$_,1].Text -eq '09_PartnerCenterAudit' })[0]
            $method.Cells[$entry,2].Text | Should -Match '6 rows total across 3 worksheets'
            $method.Cells[$entry,1].Hyperlink.ReferenceAddress | Should -Be "'09_PartnerCenterAudit'!A1"
        } finally { $p.Dispose() }
    }

    It 'routes dashboard and customer links to the right customer across worksheet boundaries' {
        $ctx=New-TestContext $TestDrive; $ctx.TestPageRows=2
        foreach ($id in 'a','b','c','d','e') {
            $c=Get-CustomerModel $ctx $id "Synthetic $id"
            $c.Relationships=1
            Add-ReportRow $ctx 3 ([ordered]@{Customer=$c.Name;CustomerTenantId=$id;RelationshipId="rel-$id";Status='active'})
            Add-PartnerEvent $ctx @{id="event-$id";customerId=$id;operationType='update_subscription'
                resourceType='subscription';operationStatus='succeeded';operationDate='2026-12-10T12:05:00Z'} PartnerAudit
        }
        Resolve-Investigation $ctx; Complete-ReportData $ctx
        $p=Open-ExcelPackage -Path (Export-SecurityAssessmentReport $ctx)
        try {
            $s=$p.Workbook.Worksheets
            $s['01_ExecutiveSummary'].Cells['A15'].Hyperlink.ReferenceAddress | Should -Be "'02_CustomerRisk_003'!A5"
            $review=$s['02_CustomerRisk_003']
            $review.Cells['A5'].Text | Should -Be 'Synthetic e'
            (Get-ReportTestCell $review 'GDAP').Hyperlink.ReferenceAddress | Should -Be "'03_GDAPRelationships_003'!A5"
            $address=(Get-ReportTestCell $review 'Timeline').Hyperlink.ReferenceAddress
            $address | Should -Match "^'(?<tab>14_CustomerTimeline(_[0-9]+)?)'!A(?<row>[0-9]+)$"
            if ($address -match "^'(.+)'!A([0-9]+)$") {
                (Get-ReportTestCell $s[$Matches[1]] 'Customer tenant ID' ([int]$Matches[2])).Text | Should -Be 'e'
            }
        } finally { $p.Dispose() }
    }
}
