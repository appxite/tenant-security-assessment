#requires -Version 7.0

<#
.SYNOPSIS
Guided start of the tenant security assessment. Start-Assessment.cmd runs this file.
.DESCRIPTION
Checks that the package is complete and unchanged, checks this computer, asks what to assess and runs it.
The sign-in is interactive only. To run without questions use Invoke-CspSecurityAssessment.ps1.
Exit code 0 means that a report was written, 1 that none was written, 3 that the package is incomplete or changed
and 4 that PowerShell is restricted on this computer. Start-Assessment.cmd returns 2 when PowerShell 7 is missing.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    # Application control limits PowerShell here. Nothing below would work, and the errors would
    # not say why. Up to this point the file uses only what the restricted mode allows.
    Write-Host ''
    Write-Host 'PowerShell is restricted on this computer (Constrained Language Mode).' -ForegroundColor Red
    Write-Host '  The assessment cannot run here. Use a computer without that restriction,'
    Write-Host '  or ask your IT administrator to allow this package.'
    exit 4
}
$app = $PSScriptRoot
$root = Split-Path -Parent $app
# In the distributed package this file lives in app\ and the launcher one level up.
$packaged = (Split-Path -Leaf $app) -eq 'app' -and [IO.File]::Exists((Join-Path $root 'Start-Assessment.cmd'))

function Test-PackageFiles([string]$Root) {
    # Finds an incomplete extraction, a damaged download or an edited file. It cannot show where the
    # package came from. For that, compare the zip with the SHA-256 that its publisher gave you.
    $list = Join-Path $Root 'checksums.sha256'
    if (![IO.File]::Exists($list)) { return 'The file checksums.sha256 is missing.' }
    $listed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in [IO.File]::ReadAllLines($list)) {
        if (!$line.Trim()) { continue }
        if ($line -notmatch '^([0-9a-fA-F]{64})  (.+)$') { return 'The file checksums.sha256 is damaged.' }
        $hash = $Matches[1]
        $relative = $Matches[2]
        if ($relative -match '(^|[\\/])\.\.([\\/]|$)' -or [IO.Path]::IsPathRooted($relative)) { return 'The file checksums.sha256 is damaged.' }
        $path = Join-Path $Root $relative
        if (![IO.File]::Exists($path)) { return "A file is missing: $relative" }
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) { return "A file was changed or is damaged: $relative" }
        $null = $listed.Add($relative.Replace('\', '/'))
    }
    if ($listed.Count -lt 20) { return 'The file checksums.sha256 is damaged.' }
    # A newer package extracted over an older one leaves scripts behind that would still be loaded.
    # Files that PowerShell cannot load, such as desktop.ini, are of no concern.
    foreach ($file in [IO.Directory]::EnumerateFiles((Join-Path $Root 'app'), '*', [IO.SearchOption]::AllDirectories)) {
        if ([IO.Path]::GetExtension($file) -notin '.ps1', '.psm1', '.psd1', '.ps1xml', '.dll', '.exe') { continue }
        $relative = [IO.Path]::GetRelativePath($Root, $file).Replace('\', '/')
        if (!$listed.Contains($relative)) { return "A file does not belong to this package: $relative. Extract the zip into a new, empty folder." }
    }
    return ''
}

try {
    if ($packaged) {
        $problem = Test-PackageFiles $root
        if ($problem) {
            Write-Host ''
            Write-Host 'This copy of the package is incomplete or was changed.' -ForegroundColor Red
            Write-Host "  $problem"
            Write-Host '  Extract the whole zip again (right-click the zip, Extract All), or get the package again.'
            exit 3
        }
    }
    Import-Module (Join-Path $app 'CspSecurityAssessment.psd1') -Force -Verbose:$false
    $result = Start-CspAssessmentWizard
    if ($result) { exit 0 }
    exit 1
} catch {
    Write-Host ''
    Write-Host 'The assessment could not continue.' -ForegroundColor Red
    Write-Host "  $($_.Exception.Message)"
    exit 1
}
