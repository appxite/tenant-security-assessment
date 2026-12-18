BeforeAll {
    Import-Module ImportExcel -MinimumVersion 7.8.10
    foreach ($file in (Get-ChildItem (Join-Path $PSScriptRoot '../Private') -Filter '*.ps1')) { . $file.FullName }
    . (Join-Path $PSScriptRoot 'Offline.ps1')
}
Describe 'New app registration evidence' {
    BeforeEach {
        $case=Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $ctx=New-TestContext $case
        $ctx.AsOf=$ctx.Period.End.AddDays(1)
        $ctx.Partner.Tenant='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        $handler=[CspTestHandler]::new()
        $ctx.Session=New-TestSession $case $handler
        $ctx.Log=[IO.TextWriter]::Null
    }
    AfterEach { $ctx.Session.Client.Dispose() }

    It 'pages the read-only app catalog, respects Riga boundaries and links audit evidence by target object ID only' {
        $handler.Add('/v1.0/applications',200,'{"value":[
            {"id":"obj1","appId":"client1","displayName":"=literal","createdDateTime":"2026-12-09T22:00:00Z"},
            {"id":"before","createdDateTime":"2026-12-09T21:59:59Z"},
            {"id":"atEnd","createdDateTime":"2026-12-14T22:00:00Z"}],
            "@odata.nextLink":"https://graph.microsoft.com/v1.0/applications?$skiptoken=another"}')
        $handler.Add('/v1.0/applications',200,'{"value":[
            {"id":"obj1","appId":"client1","createdDateTime":"2026-12-09T22:00:00Z"},
            {"id":"obj2","displayName":"New app","createdDateTime":"2026-12-10T00:00:00Z"},
            {"id":"blueprint","@odata.type":"#microsoft.graph.agentIdentityBlueprint","createdDateTime":"2026-12-11T00:00:00Z"}]}')
        $audit=@{id='dir1';activityDateTime='2026-12-09T22:00:02Z';activityDisplayName='Add application';result='success'
            targetResources=@(@{id='obj1';type='Application'});initiatedBy=@{user=@{userPrincipalName='creator@example.invalid';ipAddress='192.0.2.3'}}}
        Add-EntraEvent $ctx $audit Directory
        Add-EntraEvent $ctx $audit Directory
        Import-RegistrationEvidence $ctx
        $ctx.Stats[0].Status | Should -Be 'Complete'
        $ctx.Stats[0].Pages | Should -Be 2
        @($handler.Seen.ToArray() | Where-Object { $_ -ne 'GET graph.microsoft.com/v1.0/applications' }).Count | Should -Be 0
        $ctx.Tables[19].Count | Should -Be 2
        $a=$ctx.Tables[19].Rows[0]
        $a.Source | Should -Be 'Entra audit + inventory'
        $a.AppName | Should -Be '=literal'
        $a.ClientId | Should -Be 'client1'
        $a.User | Should -Be 'creator@example.invalid'
        $a.DirectIP | Should -Be '192.0.2.3'
        $a.RegisteredUtc | Should -Be $ctx.Period.Start
        $ctx.Tables[19].Rows[1].Source | Should -Be 'Entra inventory'
        Resolve-Investigation $ctx; Complete-ReportData $ctx
        $p=Open-ExcelPackage -Path (Export-SecurityAssessmentReport $ctx)
        try {
            $s=$p.Workbook.Worksheets['19_NewAppRegistrations']
            $s.Cells['A5'].Value | Should -Be '=literal'
            $s.Cells['A5'].Formula | Should -BeNullOrEmpty
            $s.Cells['B5'].Text | Should -Be '2026-12-10 00:00:02'
            (Get-ReportTestCell $s 'User' 6).Value | Should -Be 'Not recorded'
            $p.Workbook.Worksheets['01_ExecutiveSummary'].Cells['M7'].Hyperlink.ReferenceAddress | Should -Match '19_NewAppRegistrations'
        } finally { $p.Dispose() }
    }

    It 'distinguishes registration events from credential changes, consent and service principals when inventory was never collected' {
        $when='2026-12-10T12:00:00Z'
        foreach ($op in 'register_application','unregister_application','add_application_credential','remove_application_credential') {
            Add-PartnerEvent $ctx @{id=$op;operationDate=$when;operationType=$op;operationStatus='succeeded'
                applicationId='caller';resourceNewValue=@{displayName='Partner app';applicationId='dddddddd-dddd-dddd-dddd-dddddddddddd'}} PartnerAudit
        }
        foreach ($op in 'Add application','Add service principal','Add owner to application','Update application') {
            Add-EntraEvent $ctx @{id=$op;activityDateTime=$when;activityDisplayName=$op;result='failure'
                targetResources=@(@{id='obj';type='Application';displayName='Failed attempt'})} Directory
        }
        Import-RegistrationEvidence $ctx -FromCollectedData
        $ctx.Tables[19].Count | Should -Be 2
        $pc=$ctx.Tables[19].Rows | Where-Object Source -eq 'Partner Center'
        $pc.ClientId | Should -Be 'dddddddd-dddd-dddd-dddd-dddddddddddd'
        $pc.CreatorAppId | Should -Be 'caller'
        ($ctx.Tables[19].Rows | Where-Object Source -eq 'Entra audit').Result | Should -Be 'Failed'
        $ctx.Tables[7].Count | Should -Be 0
        (Get-RegistrationCoverage $ctx) | Should -Match 'inventory not collected'
        $handler.Seen.Count | Should -Be 0
    }

    It 'preserves successful creation evidence when the inventory read is denied' {
        $handler.Add('/v1.0/applications',403,'{}')
        Add-EntraEvent $ctx @{id='one';activityDateTime='2026-12-10T12:00:00Z';activityDisplayName='Add application';result='success'
            targetResources=@(@{id='obj';type='Application';displayName='Historical app'})} Directory
        Import-RegistrationEvidence $ctx
        $ctx.Tables[19].Rows[0].AppName | Should -Be 'Historical app'
        $ctx.Tables[19].Rows[0].Source | Should -Be 'Entra audit'
        (Get-RegistrationCoverage $ctx) | Should -Match 'inventory unavailable'
    }
}
