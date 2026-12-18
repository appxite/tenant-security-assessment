# Runs one offline CSP assessment with the module of an extracted package and writes what it
# observed to a JSON file. Package.Tests.ps1 starts it in a process of its own, because only a
# new process is free of the module and the spreadsheet library of the source tree.
# Nothing signs in and nothing reaches the network: the Azure CLI boundary and the HTTP client
# are replaced inside the loaded module, as Enable-OfflineCli does for the other tests.
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$ResultPath
)

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Offline.ps1')
$module=Import-Module (Join-Path $Package 'app/CspSecurityAssessment.psd1') -Force -PassThru
$state=@{
    Handler=New-TestHandler; Tenant=''; SignIns=0
    Tokens=@{Graph=New-OfflineToken Graph; Partner=New-OfflineToken Partner}
    Profile=Join-Path $Output "CspSecurityAssessment/cli-$([guid]::NewGuid().ToString('N'))"
}
& $module {
    param($State)
    $script:PackageRun=$State
    function script:Get-AssessmentCliPath { 'never-use-a-real-cli' }
    function script:New-AssessmentCliProfile {
        $null=[IO.Directory]::CreateDirectory($script:PackageRun.Profile)
        @{Path=$script:PackageRun.Profile}
    }
    function script:Invoke-AssessmentCliSignIn($Cli,$Scope) {
        $script:PackageRun.Tenant=[string]$Cli.Tenant
        $script:PackageRun.SignIns++
    }
    function script:Invoke-AssessmentCli($Path,$Service,$Tenant) {
        if ($Service -eq 'Account') {
            return [pscustomobject]@{user=@{type='user'};environmentName='AzureCloud';tenantId=$script:PackageRun.Tenant}
        }
        [pscustomobject]@{
            tenant=[string]$Tenant; tokenType='Bearer'; accessToken=$script:PackageRun.Tokens[[string]$Service]
            expires_on=[datetimeoffset]::UtcNow.AddHours(1).ToUnixTimeSeconds()
        }
    }
    function script:New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:PackageRun.Handler,$false) }
} $state

$options=New-TestOptions $Output
$options.RiskConfigPath=Join-Path $Package 'app/config/risk.json'
$result=Start-CspSecurityAssessment -Options $options

# The engine loads the Excel module for itself. The library type is visible to the whole process.
$book=[OfficeOpenXml.ExcelPackage]::new([IO.FileInfo]$result.Report)
try { $sheets=$book.Workbook.Worksheets.Count; $first=$book.Workbook.Worksheets[1].Name } finally { $book.Dispose() }
[ordered]@{
    Report=$result.Report; Partial=$result.Partial; Customers=$result.Customers; Sheets=$sheets; FirstSheet=$first
    ExcelModule=(Get-Module -Name ImportExcel -All | Select-Object -First 1).ModuleBase
    Library=[OfficeOpenXml.ExcelPackage].Assembly.Location
    SignIns=$state.SignIns; ProfileLeft=[IO.Directory]::Exists($state.Profile)
    Hosts=@($state.Handler.Seen.ToArray() | ForEach-Object { (($_ -split ' ')[1] -split '/')[0] } | Sort-Object -Unique)
} | ConvertTo-Json | Set-Content -LiteralPath $ResultPath -Encoding utf8
