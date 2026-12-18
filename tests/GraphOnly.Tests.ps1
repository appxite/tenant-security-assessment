BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1')
    Import-Module ImportExcel -MinimumVersion 7.8.10
}
Describe 'Standalone Graph tenant' {
    InModuleScope CspSecurityAssessment {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Offline.ps1')
            function New-GraphTestOptions($Folder) {
                $opt=New-TestOptions $Folder
                $opt.GraphOnly=$true
                $opt.Remove('AdminAgentsGroupId')
                $opt.StartDate=$opt.EndDate
                return $opt
            }
            function New-GraphTestHandler {
                $h=[CspTestHandler]::new()
                $h.Add('/v1.0/organization',200,'{"value":[{"id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","displayName":"Non CSP","verifiedDomains":[{"isDefault":true,"name":"ordinary.invalid"}]}]}')
                $when=[datetime]::UtcNow.Date.AddDays(-2).AddHours(12).ToString('o')
                $audit='{"value":[{"id":"audit-1","activityDateTime":"TIME","activityDisplayName":"Add application","result":"success","initiatedBy":{"user":{"userPrincipalName":"actor@example.invalid","ipAddress":"192.0.2.1"},"app":{"appId":"dddddddd-dddd-dddd-dddd-dddddddddddd"}},"targetResources":[{"id":"app-1","type":"Application","displayName":"Registered app"}]}]}'
                $sign='{"value":[{"id":"sign-1","createdDateTime":"TIME","userPrincipalName":"actor@example.invalid","appId":"dddddddd-dddd-dddd-dddd-dddddddddddd","ipAddress":"192.0.2.2","status":{"errorCode":50000}}]}'
                $h.Add('/v1.0/auditLogs/directoryAudits',200,$audit.Replace('TIME',$when))
                $h.Add('/v1.0/auditLogs/signIns',200,$sign.Replace('TIME',$when))
                $h.Add('/v1.0/applications',200,'{"value":[{"id":"app-1","appId":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","displayName":"Registered app","createdDateTime":"TIME"}]}'.Replace('TIME',$when))
                $h.Add('/v1.0/servicePrincipals',200,'{"value":[{"id":"sp-1","appId":"dddddddd-dddd-dddd-dddd-dddddddddddd","displayName":"Calling app"}]}')
                return $h
            }
        }
        BeforeEach {
            $script:graphHandler=New-GraphTestHandler
            Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:graphHandler) }
            Enable-OfflineCli @{Graph='graph-only-canary'}
        }
        AfterEach { Should -Invoke Invoke-AssessmentCli -Times 0 -ParameterFilter { $Service -eq 'Partner' } }
        It 'exports a single linked tenant workbook from Graph with no CSP collectors or fake customers' {
            $opt=New-GraphTestOptions $TestDrive
            $result=Start-CspSecurityAssessment $opt
            $result.Partial | Should -BeFalse
            $result.Mode | Should -Be 'GraphOnly'
            $result.Customers | Should -BeNullOrEmpty
            $result.DirectoryAudits | Should -Be 1
            $result.SignIns | Should -Be 1
            $result.AppRegistrationRows | Should -Be 1
            $result.Report | Should -Match 'Graph-Non_CSP-.*-COMPLETE.xlsx'
            Should -Invoke Invoke-AssessmentCliSignIn -Times 1 -Exactly
            $script:OfflineCli.SignIns | Should -Be @('')
            $calls=$script:graphHandler.Seen.ToArray()
            @($calls | Where-Object { $_ -notmatch '^GET graph\.microsoft\.com/v1\.0/(organization|auditLogs/(signIns|directoryAudits)|applications|servicePrincipals)$' }).Count | Should -Be 0
            $calls.Count | Should -BeGreaterOrEqual 5
            $manifest=Get-Content -LiteralPath $result.Manifest -Raw |ConvertFrom-Json
            $manifest.Mode | Should -Be 'GraphOnly'
            $manifest.TenantId | Should -Be 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $p=Open-ExcelPackage -Path $result.Report
            try {
                $s=$p.Workbook.Worksheets
                $s.Count | Should -Be 18
                $s['02_CustomerRisk'] | Should -BeNullOrEmpty
                $summary=$s['01_ExecutiveSummary']
                $summary.Cells['A1'].Text | Should -Match 'Tenant security assessment.*Non CSP'
                $summary.Cells['A3'].Text | Should -Match '5 of 5 sources complete'
                $summary.Cells['A6'].Value | Should -Be 1
                $summary.Cells['E6'].Value | Should -Be 1
                $summary.Cells['I6'].Value | Should -Be 1
                $summary.Cells['M6'].Value | Should -Be 100
                $summary.Drawings.Count | Should -Be 4
                $s['12_IPAnalysis'].Dimension.Rows | Should -Be 6
                $apps=$s['13_ApplicationAnalysis']
                $apps.Dimension.Rows | Should -Be 6
                foreach ($row in 5,6) {
                    (Get-ReportTestCell $apps 'Name' $row).Text | Should -Be 'Calling app'
                    if ((Get-ReportTestCell $apps 'Source' $row).Text -eq 'Directory') {
                        (Get-ReportTestCell $apps 'Direct IPs' $row).Text | Should -Be '192.0.2.1'
                        (Get-ReportTestCell $apps 'Authentication IPs' $row).Text | Should -BeNullOrEmpty
                    } else {
                        (Get-ReportTestCell $apps 'Authentication IPs' $row).Text | Should -Be '192.0.2.2'
                        (Get-ReportTestCell $apps 'Direct IPs' $row).Text | Should -BeNullOrEmpty
                    }
                }
                $reg=$s['19_NewAppRegistrations']
                (Get-ReportTestCell $reg 'Source').Text | Should -Be 'Entra audit + inventory'
                (Get-ReportTestCell $reg 'User').Text | Should -Be 'actor@example.invalid'
                (Get-ReportTestCell $reg 'Tenant ID').Text | Should -Be $result.TenantId
                $reg.Cells['B2'].Text | Should -Not -Match 'Partner'
                foreach ($sheet in $s) {
                    foreach ($cell in $sheet.Cells) {
                        if (!$cell.Hyperlink) { continue }
                        $cell.Hyperlink.ReferenceAddress | Should -Match "^'[^']+'![A-Z]+[0-9]+$"
                        $name=$cell.Hyperlink.ReferenceAddress.Split("'")[1]
                        $s[$name].Name | Should -Be $name
                    }
                }
            } finally { $p.Dispose() }
        }
        It 'requests only Graph, signs in again on resume and prevents mixed-scope checkpoints' {
            $opt=New-GraphTestOptions $TestDrive
            $result=Start-CspSecurityAssessment $opt
            Should -Invoke Invoke-AssessmentCli -Times 1 -Exactly -ParameterFilter { $Service -eq 'Graph' }
            Should -Invoke Invoke-AssessmentCli -Times 0 -ParameterFilter { $Service -eq 'Partner' }
            $script:graphHandler=New-GraphTestHandler
            $again=New-GraphTestOptions $TestDrive
            $again.ResumeFrom=$result.RunDirectory
            $again.Remove('ExpectedPartnerTenantId') # The checkpoint supplies the tenant.
            $resumed=Start-CspSecurityAssessment $again
            $resumed.SignIns | Should -Be 1
            $script:graphHandler.Seen.Count | Should -Be 1
            Should -Invoke Invoke-AssessmentCliSignIn -Times 2 -Exactly
            $attempt=New-GraphTestOptions $TestDrive
            $attempt.ResumeFrom=$result.RunDirectory; $attempt.GraphOnly=$false
            { Start-CspSecurityAssessment $attempt } | Should -Throw '*Incompatible checkpoint*'
            Should -Invoke Invoke-AssessmentCliSignIn -Times 2 -Exactly
        }
        It 'shows source gaps and unavailable metrics with no fabricated evidence when log permissions are missing' {
            $opt=New-GraphTestOptions $TestDrive
            $script:OfflineCli.Tokens.Remove('Graph') # A readable token without audit log permission.
            $result=Start-CspSecurityAssessment $opt
            $result.Partial | Should -BeTrue
            $script:graphHandler.Seen.Count | Should -Be 1
            $result.EssentialGaps.Count | Should -Be 3
            $p=Open-ExcelPackage -Path $result.Report
            try {
                $summary=$p.Workbook.Worksheets['01_ExecutiveSummary']
                $summary.Cells['A6'].Text | Should -Be 'Unavailable'
                $summary.Cells['I6'].Text | Should -Be 'Unavailable'
                $summary.Cells['M6'].Value | Should -Be 25
            } finally { $p.Dispose() }
        }
        It 'preserves new registrations when logs are explicitly excluded' {
            $opt=New-GraphTestOptions $TestDrive
            $opt.SkipEntraLogs=$true
            $result=Start-CspSecurityAssessment $opt
            $script:graphHandler.Seen.Count | Should -Be 2
            $result.Partial | Should -BeFalse
            $result.AppRegistrationRows | Should -Be 1
            $p=Open-ExcelPackage -Path $result.Report
            try {
                $p.Workbook.Worksheets['01_ExecutiveSummary'].Cells['A6'].Text | Should -Be 'Excluded'
                (Get-ReportTestCell $p.Workbook.Worksheets['19_NewAppRegistrations'] 'Source').Text | Should -Be 'Entra inventory'
            } finally { $p.Dispose() }
        }
        It 'honors a pinned directory and fails closed before evidence reads on a mismatch' {
            $opt=New-GraphTestOptions $TestDrive
            $opt.ExpectedPartnerTenantId=[guid]'dddddddd-dddd-dddd-dddd-dddddddddddd'
            { Start-CspSecurityAssessment $opt } | Should -Throw '*tenant mismatch*'
            $script:graphHandler.Seen.Count | Should -Be 1
        }
        It 'forbids CSP jobs at the worker boundary and never requires a second token' {
            $session=New-TestSession $TestDrive $script:graphHandler
            $session.GraphOnly=$true
            try {
                { Invoke-EvidenceJob $session (New-SourceJob Customers) } | Should -Throw '*Graph-only*'
                { Invoke-EvidenceJob $session (New-SourceJob Relationships) } | Should -Throw '*Graph-only*'
                { New-AssessmentAuth @{GraphOnly=$true} } | Should -Throw '*-TenantId*'
                Should -Invoke Get-AssessmentCliPath -Times 0
                $auth=New-AssessmentAuth @{GraphOnly=$true;ExpectedPartnerTenantId=[guid]'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'}
                $auth.Graph.Provider | Should -Be 'Azure CLI'
                $auth.Partner | Should -BeNullOrEmpty
                $script:graphHandler.Seen.Count | Should -Be 0
            } finally { $session.Client.Dispose() }
        }
    }
}
