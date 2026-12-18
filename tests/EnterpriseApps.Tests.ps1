BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1')
    Import-Module ImportExcel -MinimumVersion 7.8.10
}
Describe 'Enterprise application additions and current access' {
    InModuleScope CspSecurityAssessment {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Offline.ps1')
            $sp='11111111-1234-1234-1234-111111111111'
            $client='22222222-1234-1234-1234-222222222222'
            $homeTenant='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $api='33333333-1234-1234-1234-333333333333'
            $role='44444444-1234-1234-1234-444444444444'
            $creator='99999999-1234-1234-1234-999999999999'
            $when=[datetime]::UtcNow.Date.AddDays(-2).AddHours(12).ToString('o')
            function New-Addition($Id='event-1',$Timestamp=$when,$Result='success') {
                @{
                    activityDisplayName='Add service principal';activityDateTime=$Timestamp;id=$Id;result=$Result
                    initiatedBy=@{user=@{userPrincipalName='admin@example.invalid';ipAddress='192.0.2.15'};app=@{displayName='Provisioner';appId=$creator}}
                    targetResources=@(@{id=$sp;type='ServicePrincipal';displayName='=Sample';modifiedProperties=@(
                        @{displayName='AppPrincipalId';newValue=('["'+$client+'"]')}
                        @{displayName='AccountEnabled';newValue='[true]'}
                    )})
                    additionalDetails=@(@{key='AppId';value=$client},@{key='AppOwnerOrganizationId';value=$homeTenant},
                        @{key='ServicePrincipalProvisioningType';value='Consent'})
                }
            }
            function New-AppTestHandler {
                $handler=New-TestHandler
                $audit=New-Addition
                $handler.Add('/v1.0/auditLogs/directoryAudits',200,(ConvertTo-CompactJson @{value=@($audit,$audit)}))
                $handler.Add('/v1.0/auditLogs/signIns',200,'{"value":[]}')
                $handler.Add('/v1.0/applications',200,(ConvertTo-CompactJson @{value=@(@{id='reg1';appId=$client;createdDateTime=$when;displayName='Sample'})}))
                $handler.Add('/v1.0/servicePrincipals',200,'{"value":[]}')
                $base="/v1.0/servicePrincipals/$sp"
                $handler.Add($base,200,(ConvertTo-CompactJson @{
                    id=$sp;appId=$client;displayName='Renamed';servicePrincipalType='Application';accountEnabled=$false
                    appOwnerOrganizationId=$homeTenant;verifiedPublisher=@{displayName='Vendor'};appRoleAssignmentRequired=$true
                }))
                $handler.Add("$base/owners",200,(ConvertTo-CompactJson @{value=@(@{id='owner1';displayName='Dev Team'});'@odata.nextLink'="https://graph.microsoft.com$base/owners?page=2"}))
                $handler.Add("$base/owners",200,'{"value":[{"id":"owner1","displayName":"Dev Team"},{"id":"owner2"}]}')
                $handler.Add("$base/appRoleAssignments",200,(ConvertTo-CompactJson @{value=@(@{id='assignment';principalId=$sp;appRoleId=$role;resourceId=$api;createdDateTime=$when})}))
                $handler.Add("$base/oauth2PermissionGrants",200,(ConvertTo-CompactJson @{value=@(@{id='grant';clientId=$sp;consentType='AllPrincipals';scope='User.Read Mail.Read';resourceId=$api})}))
                $handler.Add("/v1.0/servicePrincipals/$api",200,(ConvertTo-CompactJson @{id=$api;displayName='Resource API';appRoles=@(@{id=$role;value='Directory.Read.All'})}))
                return $handler
            }
        }
        It 'links creation, current owners, application permissions and delegated grants in <Mode>' -ForEach @(
            @{Mode='GraphOnly'},@{Mode='CSP'}
        ) {
            $opt=New-TestOptions $TestDrive
            $opt.StartDate=$opt.EndDate
            $opt.GraphOnly=$Mode -eq 'GraphOnly'
            if ($opt.GraphOnly) { $opt.Remove('AdminAgentsGroupId') }
            Enable-OfflineCli @{Graph='opaque-graph'}
            $script:enterpriseHandler=New-AppTestHandler
            Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:enterpriseHandler) }
            $result=Start-CspSecurityAssessment $opt
            $result.EnterpriseAppReviewRows | Should -Be 1
            $result.EnterpriseAppsAdded | Should -Be 1
            $result.EnterpriseAppAccessRows | Should -Be 5
            $calls=$script:enterpriseHandler.Seen.ToArray()
            @($calls | Where-Object { $_ -like "*/servicePrincipals/$api" }).Count | Should -Be 1
            @($calls | Where-Object { $_ -notlike 'GET *' }).Count | Should -Be 0
            $package=Open-ExcelPackage -Path $result.Report
            try {
                $s=$package.Workbook.Worksheets
                $sheet=$s['28_NewEnterpriseApps']
                $access=$s['29_EnterpriseAppAccess']
                $dash=$s['01_ExecutiveSummary']
                $dash.Cells['I7'].Text | Should -Match '1 added'
                $dash.Cells['I7'].Hyperlink.ReferenceAddress | Should -Be "'28_NewEnterpriseApps'!A1"
                (Get-ReportTestCell $sheet 'Enterprise application').Formula | Should -BeNullOrEmpty
                (Get-ReportTestCell $sheet 'Enterprise application').Text | Should -Be '=Sample'
                (Get-ReportTestCell $sheet 'User').Text | Should -Be 'admin@example.invalid'
                (Get-ReportTestCell $sheet 'Direct IP').Text | Should -Be '192.0.2.15'
                (Get-ReportTestCell $sheet 'Calling app').Text | Should -Be 'Provisioner'
                (Get-ReportTestCell $sheet 'Target client ID').Text | Should -Be $client
                (Get-ReportTestCell $sheet 'Service principal ID').Text | Should -Be $sp
                (Get-ReportTestCell $sheet 'Home tenant').Text | Should -Be 'This tenant'
                (Get-ReportTestCell $sheet 'Verified publisher').Text | Should -Be 'Vendor'
                (Get-ReportTestCell $sheet 'Enabled at creation').Value | Should -BeTrue
                (Get-ReportTestCell $sheet 'Enabled now').Value | Should -BeFalse
                (Get-ReportTestCell $sheet 'Owners now').Value | Should -Be 2
                (Get-ReportTestCell $sheet 'Current access').Hyperlink.ReferenceAddress | Should -Be "'29_EnterpriseAppAccess'!A5"
                (Get-ReportTestCell $sheet 'Source audit').Hyperlink.ReferenceAddress | Should -Be "'11_DirectoryAudit'!A5"
                (Get-ReportTestCell $sheet 'Registration').Hyperlink.ReferenceAddress | Should -Be "'19_NewAppRegistrations'!A5"
                (Get-ReportTestCell $access 'Owner or scope' 5).Text | Should -Be 'Dev Team'
                (Get-ReportTestCell $access 'Permission or scope' 7).Text | Should -Be 'Directory.Read.All'
                (Get-ReportTestCell $access 'Permission or scope' 8).Text | Should -Be 'Mail.Read'
                (Get-ReportTestCell $access 'Permission or scope' 9).Text | Should -Be 'User.Read'
                (Get-ReportTestCell $access 'Record ID' 8).Text | Should -Be (Get-ReportTestCell $access 'Record ID' 9).Text
                (Get-ReportTestCell $sheet 'Delegated grants now').Value | Should -Be 1
                (Get-ReportTestCell $sheet 'Delegated scopes now').Value | Should -Be 2
                (Get-ReportTestCell $access 'Owner or scope' 8).Text | Should -Be 'All users'
                (Get-ReportTestCell $access 'Addition' 8).Hyperlink.ReferenceAddress | Should -Be "'28_NewEnterpriseApps'!A5"
            } finally { $package.Dispose() }
        }
        It 'keeps evidence with incomplete type, failed attempts, ambiguous targets and managed identities separate' {
            $c=New-TestContext $TestDrive
            $stamp='2026-12-11T12:00:00Z'
            $created=New-Addition 'a' $stamp
            $created.initiatedBy.Remove('user')
            $identity=New-Addition 'b' $stamp
            $identity.additionalDetails+=@{key='ServicePrincipalType';value='ManagedIdentity'}
            $ambiguous=New-Addition 'c' $stamp
            $ambiguous.targetResources+=@{id=$api;type='ServicePrincipal'}
            $conflict=New-Addition 'd' $stamp
            $conflict.additionalDetails+=@{key='AppId';value=$creator}
            $other=New-Addition 'f' $stamp
            $other.activityDisplayName='Add service principal credentials'
            foreach ($r in @($created,$identity,$ambiguous,$conflict,(New-Addition 'e' $stamp 'failure'),$other,(New-Addition 'outside' '2026-12-15T12:00:00Z'))) {
                Add-EntraEvent $c $r Directory
            }
            Import-EnterpriseApps $c -FromCollectedData
            $c.Enterprise.Added | Should -Be 0
            $c.Tables[28].Count | Should -Be 5
            $rows=$c.Tables[28].Rows
            ($rows.Addition -join ',') | Should -Be 'Type unconfirmed,Other service principal,Target unconfirmed,Identifier conflict,Attempt'
            $rows[0].User | Should -BeNullOrEmpty
            $rows[0].DirectIP | Should -BeNullOrEmpty
            $rows[0].CreatorApp | Should -Be 'Provisioner'
            $rows[0].ClientId | Should -Be $client
            $rows[0].OwnersNow | Should -BeNullOrEmpty
        }
        It 'never reports a denied owner or grant read as an empty successful list' {
            $c=New-TestContext $TestDrive
            $c.Options.ThrottleLimit=1
            $h=[CspTestHandler]::new()
            $c.Session=New-TestSession $TestDrive $h
            $base="/v1.0/servicePrincipals/$sp"
            $h.Add($base,200,(ConvertTo-CompactJson @{id=$sp;appId=$client;servicePrincipalType='Application'}))
            $h.Add("$base/owners",403,'{}')
            $h.Add("$base/appRoleAssignments",200,'{"value":[]}')
            $h.Add("$base/oauth2PermissionGrants",403,'{}')
            try {
                Add-EntraEvent $c (New-Addition a '2026-12-11T12:00:00Z') Directory
                Add-EntraEvent $c (New-Addition b '2026-12-11T12:01:00Z') Directory
                Import-EnterpriseApps $c
                $c.Enterprise.Added | Should -Be 1
                $c.Tables[28].Rows[0].RolesNow | Should -Be 0
                $c.Tables[28].Rows[0].OwnersNow | Should -Be 'Unavailable'
                $c.Tables[28].Rows[0].GrantsNow | Should -Be 'Unavailable'
                $c.Tables[28].Rows[1].Addition | Should -Be 'Repeated addition record'
                $h.Seen.Count | Should -Be 4
            } finally { $c.Session.Client.Dispose() }
        }
        It 'rejects cross-object response data and unapproved Graph paths' {
            $h=[CspTestHandler]::new()
            $session=New-TestSession $TestDrive $h
            $base="/v1.0/servicePrincipals/$sp"
            $h.Add("$base/oauth2PermissionGrants",200,(ConvertTo-CompactJson @{value=@(@{id='grant';clientId=$creator;scope='canary'})}))
            $h.Add($base,200,(ConvertTo-CompactJson @{id=$creator}))
            try {
                foreach ($type in 'EnterpriseProfile','EnterpriseDelegated') {
                    $read=Invoke-EvidenceJob $session (New-SourceJob $type $sp)
                    $read.Status | Should -Be 'Service principal ID mismatch'
                    $read.Count | Should -Be 0
                }
                {Resolve-PageUri Graph "$base/owners" "$base/appRoleAssignments"} | Should -Throw
                {Resolve-PageUri Graph "$base/addPassword"} | Should -Throw
                {Resolve-PageUri Graph '/v1.0/servicePrincipals/no-id/owners'} | Should -Throw
            } finally { $session.Client.Dispose() }
        }
    }
}
