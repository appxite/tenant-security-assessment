BeforeAll {
    Import-Module ImportExcel -MinimumVersion 7.8.10
    foreach ($file in (Get-ChildItem (Join-Path $PSScriptRoot '../Private') -Filter '*.ps1')) { . $file.FullName }
    . (Join-Path $PSScriptRoot 'Offline.ps1')
}
Describe '10,000-customer offline performance check' -Tag 'Scale' {
    It 'assesses and exports 10,000 synthetic inventory rows and reconciles the complete workbook' {
        $ctx=New-TestContext $TestDrive
        for ($i=0; $i -lt 10000; $i++) {
            $id='00000000-0000-0000-0000-{0:D12}' -f $i
            $c=Get-CustomerModel $ctx $id "Synthetic $i" "example-$i.invalid"
            if (($i%10) -eq 0) {
                $c.Relationships=1; $c.Privileged=1; $c.Windows.Add(@{Start=$ctx.Period.Start; End=$ctx.Period.End})
            }
            if (($i%50) -eq 0) {
                Add-PartnerEvent $ctx @{id="event-$i"; customerId=$id; operationType='update_subscription'
                    resourceType='subscription';operationStatus='succeeded';operationDate='2026-12-10T12:05:00Z'} PartnerAudit
            }
        }
        Resolve-Investigation $ctx
        $ctx.Tables[2].Count | Should -Be 10000
        Complete-ReportData $ctx
        $path=Export-SecurityAssessmentReport $ctx
        $book=Open-ExcelPackage -Path $path
        try {
            $book.Workbook.Worksheets['02_CustomerRisk'].Dimension.Rows | Should -Be 10004
            $review=$book.Workbook.Worksheets['02_CustomerRisk']
            (Get-ReportTestCell $review 'Forensic Classification' 10004).Text | Should -Be 'UNKNOWN'
            (Get-ReportTestCell $review 'Operational Priority' 5).Text | Should -Be 'LOW'
            (Get-ReportTestCell $review 'Operational Priority' 10004).Text | Should -Be 'INFORMATIONAL'
            (Get-ReportTestCell $review 'Risk Score' 10004).Value | Should -Be 0
            (Get-ReportTestCell $review 'Forensic Score' 10004).Value | Should -BeNullOrEmpty
            $book.Workbook.Worksheets['01_ExecutiveSummary'].Cells['A6'].Value | Should -Be 10000
            $book.Workbook.Worksheets['08_SubscriptionChanges'].Dimension.Rows | Should -Be 204
        } finally { $book.Dispose() }
    }
}
