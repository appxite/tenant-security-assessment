BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1')
    Import-Module ImportExcel -MinimumVersion 7.8.10
}
Describe 'Offline portable assessment' {
    InModuleScope CspSecurityAssessment {
        BeforeAll { . (Join-Path $PSScriptRoot 'Offline.ps1') }
        BeforeEach { Enable-OfflineCli }
        It 'runs parallel collectors without tenant access, generates the workbook and verifies checkpoint resume' {
            $script:handler=New-TestHandler
            Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:handler) }
            $opt=New-TestOptions $TestDrive
            $result=Start-CspSecurityAssessment -Options $opt
            $result.Customers | Should -Be 2
            $result.Partial | Should -BeTrue
            $result.FailedRequests | Should -Be 1
            $calls=@($script:handler.Seen.ToArray())
            $calls[0] | Should -Match '/partnerRequests$'
            $calls -join ' ' | Should -Not -Match '/auditLogs/'
            @($calls | Where-Object { $_ -notmatch '^GET (graph.microsoft.com|api.partnercenter.microsoft.com)/' }).Count | Should -Be 0
            $book=Open-ExcelPackage -Path $result.Report
            try {
                $book.Workbook.Worksheets.Count | Should -Be 28
                $book.Workbook.Worksheets['01_ExecutiveSummary'].Drawings.Count | Should -Be 7
                $s=$book.Workbook.Worksheets['02_CustomerRisk']
                $s.Cells['A5'].Value | Should -Be '=2+2'
                $s.Cells['A5'].Formula | Should -BeNullOrEmpty
                (Get-ReportTestCell $s 'Operational Priority').Text | Should -Be 'MEDIUM'
                (Get-ReportTestCell $s 'Risk Score').Value | Should -Be 40
                (Get-ReportTestCell $s 'Evidence Confidence').Text | Should -Be 'Partial'
                (Get-ReportTestCell $s 'Forensic Classification').Text | Should -Be 'UNKNOWN'
                (Get-ReportTestCell $s 'Forensic Score').Value | Should -BeNullOrEmpty
                foreach ($heading in 'Operational Priority','Risk Score','Evidence Confidence','Forensic Classification','Forensic Score') {
                    $s.Column((Get-ReportTestCell $s $heading).Start.Column).Hidden | Should -BeFalse
                }
                (Get-ReportTestCell $s 'Urgent review').Value | Should -BeTrue
                (Get-ReportTestCell $s 'AdminAgents assigned').Value | Should -BeFalse
                (Get-ReportTestCell $s 'Current user candidate').Value | Should -BeTrue
                (Get-ReportTestCell $s 'GDAP').Hyperlink.ReferenceAddress | Should -Match '03_GDAPRelationships'
                (Get-ReportTestCell $s 'Timeline').Hyperlink.ReferenceAddress | Should -Match '14_CustomerTimeline'
                $s.Row(5).Height | Should -Be 20
                $detail=(Get-ReportTestCell $s 'Customer tenant ID').Start.Column
                $s.Column($detail).Hidden | Should -BeTrue
                $s.Column($detail).OutlineLevel | Should -Be 1
                $summary=$book.Workbook.Worksheets['01_ExecutiveSummary']
                $summary.Cells['E11'].Text | Should -Be 'MEDIUM'
                $summary.Cells['I11'].Value | Should -Be 40
                $summary.Cells['I22'].Value | Should -Be 1
                $summary.Cells['M22'].Value | Should -Be 2
                $summary.Cells['A11'].Formula | Should -BeNullOrEmpty
                $summary.Cells['A11'].Value | Should -Be '=2+2'
                $summary.Cells['A11'].Hyperlink.ReferenceAddress | Should -Match '02_CustomerRisk.+A5'
                $summary.Cells['K12'].Hyperlink.ReferenceAddress | Should -Match '08_SubscriptionChanges'
                $book.Workbook.Worksheets['04_GDAPAssignments'].Cells['A5'].Value | Should -Be '=2+2'
                $book.Workbook.Worksheets['06_PrivilegedMembers'].Dimension.Rows | Should -Be 10
                (Get-ReportTestCell $book.Workbook.Worksheets['07_ApplicationConsents'] 'Result').Value | Should -Be 'Attempted'
                $changes=$book.Workbook.Worksheets['08_SubscriptionChanges']
                (Get-ReportTestCell $changes 'Qty change').Value | Should -Be 3
                (Get-ReportTestCell $changes 'User').Value | Should -Be 'user@example.invalid'
                (Get-ReportTestCell $changes 'Direct IP').Value | Should -Be 'Not recorded'
                $book.Workbook.Worksheets['09_PartnerCenterAudit'].Dimension.Rows | Should -Be 7
                $book.Workbook.Worksheets['10_EntraSignIns'].Dimension.Rows | Should -BeLessOrEqual 5
            } finally { $book.Dispose() }
            $manifest=Get-Content -LiteralPath $result.Manifest -Raw | ConvertFrom-Json
            $manifest.Files.Count | Should -BeGreaterThan 10
            foreach ($file in $manifest.Files) {
                (Get-FileHash -LiteralPath (Join-Path $result.RunDirectory $file.RelativeToRun)).Hash | Should -Be $file.SHA256
            }
            $strings=Get-ChildItem -LiteralPath $result.RunDirectory -Recurse -File | Where-Object Extension -in '.json','.jsonl','.done' | Get-Content
            ($strings -join '') | Should -Not -Match 'secret-canary|sensitive-error-canary|notSigned'
            $script:handler=New-TestHandler
            $opt=New-TestOptions $TestDrive
            $opt.ResumeFrom=$result.RunDirectory
            $again=Start-CspSecurityAssessment -Options $opt
            $again.Customers | Should -Be 2
            ($script:handler.Seen.ToArray() -join ' ') | Should -Not -Match '/auditrecords|/customers|/accessAssignments'
            $again.Report | Should -Not -Be $result.Report
            $again.RunDirectory | Should -Be $result.RunDirectory
            # Every run signs in again and removes its private CLI profile.
            Should -Invoke Invoke-AssessmentCliSignIn -Times 2 -Exactly
            Test-Path -LiteralPath $script:OfflineCli.Profile | Should -BeFalse
        }

        It 'handles a different partner profile and inventory and refuses a cross-partner resume before any request' {
            $other='dddddddd-dddd-dddd-dddd-dddddddddddd'
            $script:handler=[CspTestHandler]::new()
            $script:handler.Add('/v1/partnerRequests',200,'{"items":[]}')
            $script:handler.Add('/v1/profiles/organization',200,'{"companyName":"Second Partner","tenantId":"TENANT","domain":"other.invalid"}'.Replace('TENANT',$other))
            $script:handler.Add('/v1/profiles/mpn',200,'{"mpnId":"999"}')
            $script:handler.Add('/v1.0/organization',200,'{"value":[{"id":"TENANT"}]}'.Replace('TENANT',$other))
            $script:handler.Add('/v1/customers',200,'{"items":[{"id":"eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee","companyProfile":{"companyName":"Other customer"}}]}')
            $script:handler.Add('/v1/auditrecords',200,'{"items":[]}')
            $script:handler.Add('/v1.0/tenantRelationships/delegatedAdminRelationships',200,'{"value":[]}')
            Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:handler) }
            $opt=New-TestOptions $TestDrive
            $opt.ExpectedPartnerTenantId=[guid]$other
            $opt.Remove('AdminAgentsGroupId')
            $result=Start-CspSecurityAssessment -Options $opt
            $result.Customers | Should -Be 1
            $result.Report | Should -Match 'CSP-Second_Partner-'
            (Get-Content -LiteralPath $result.Manifest -Raw | ConvertFrom-Json).PartnerTenant | Should -Be $other
            $p=Open-ExcelPackage -Path $result.Report
            try {
                $p.Workbook.Worksheets['01_ExecutiveSummary'].Cells['A1'].Text | Should -Match 'Second Partner'
                $p.Workbook.Worksheets['02_CustomerRisk'].Cells['A5'].Value | Should -Be 'Other customer'
                $p.Workbook.Worksheets['08_SubscriptionChanges'].Cells['D4'].Text | Should -Be 'User'
                $p.Workbook.Worksheets['08_SubscriptionChanges'].Cells['E4'].Text | Should -Be 'Direct IP'
            } finally { $p.Dispose() }
            $script:handler=[CspTestHandler]::new()
            $attempt=New-TestOptions $TestDrive
            $attempt.Remove('AdminAgentsGroupId')
            $attempt.ResumeFrom=$result.RunDirectory
            { Start-CspSecurityAssessment -Options $attempt } | Should -Throw '*tenant mismatch*'
            $script:handler.Seen.Count | Should -Be 0
            Should -Invoke Invoke-AssessmentCliSignIn -Times 1 -Exactly
        }
    }
}
