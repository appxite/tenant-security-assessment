#requires -Version 7.0

<#
.SYNOPSIS
Builds the partner package of the tenant security assessment: one zip file and its SHA-256.
.DESCRIPTION
Copies the launcher, the module, the guides, the licence texts and the run-time files of ImportExcel
into a clean folder, optionally signs the PowerShell files, writes checksums.sha256 and creates
TenantSecurityAssessment-<version>.zip. The version comes from CspSecurityAssessment.psd1.
Tests and build files are never included. The finished zip is extracted again, compared with its
checksum list and loaded once before the script reports success. Nothing is installed or downloaded.
Run the tests before you build a release. See docs/DEVELOPMENT.md.
.PARAMETER OutputPath
Folder for the zip and its .sha256 file. Default: dist next to the source folder.
.PARAMETER ImportExcelPath
Folder of the ImportExcel version to include. Default: the copy installed on this computer.
.PARAMETER CertificateThumbprint
Thumbprint of a code-signing certificate in the personal store of the current user or of the computer.
When given, every PowerShell file in the package is signed. Start-Assessment.cmd and EPPlus.dll are not.
.PARAMETER TimestampServer
Time-stamp URL of the certificate authority. Required with CertificateThumbprint, so that the
signatures stay valid after the certificate expires.
.EXAMPLE
./build/Build-Package.ps1
.EXAMPLE
./build/Build-Package.ps1 -CertificateThumbprint $thumbprint -TimestampServer $timeStampUrl
.OUTPUTS
An object with Package, Sha256, Version, Files and Signed.
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$ImportExcelPath,
    [string]$CertificateThumbprint,
    [string]$TimestampServer
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

# The one third-party module in the package. The digest covers exactly the files that are
# included. Review a new version before you change these two values.
$excelPin = @{ Version = '7.8.10'; Digest = 'e665d5e27ffa7e2f67e7ab7633cd66fcf758b78265c8eef3b87c3c25d7afdbd8' }

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-SortedNames([Collections.IDictionary]$Files) {
    # Ordinal order, so that the result is the same on every computer.
    $names = [string[]]@($Files.Keys)
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $names
}

function Get-SetDigest([Collections.IDictionary]$Files) {
    # One value for a set of files: the SHA-256 of its sorted "hash  path" lines.
    $text = (Get-SortedNames $Files | ForEach-Object { "$(Get-Sha256 $Files[$_])  $_" }) -join "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-ExcelFiles([string]$Root) {
    # What ImportExcel.psm1 loads, and its licence. Examples, help, FAQ and sample scripts stay out.
    $map = [ordered]@{}
    foreach ($name in 'ImportExcel.psd1', 'ImportExcel.psm1', 'EPPlus.dll', 'LICENSE.txt', 'Plot.ps1', 'en/Strings.psd1') {
        $map[$name] = Join-Path $Root $name
    }
    foreach ($folder in 'Private', 'Public', 'Charting', 'InferData', 'Pivot') {
        $path = Join-Path $Root $folder
        if (![IO.Directory]::Exists($path)) { throw "ImportExcel is incomplete. Missing folder: $path" }
        foreach ($file in Get-ChildItem -LiteralPath $path -Filter *.ps1 -File) { $map["$folder/$($file.Name)"] = $file.FullName }
    }
    foreach ($path in $map.Values) {
        if (![IO.File]::Exists($path)) { throw "ImportExcel is incomplete. Missing file: $path" }
    }
    $map
}

function Write-PartnerText([string]$Path, [string]$Text) {
    # Text that a partner opens in Notepad: Windows line ends, and a byte order mark only where needed.
    $Text = $Text.Replace("`r`n", "`n").Replace("`n", "`r`n")
    [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($Text -match '[^\x00-\x7F]'))
}

function Test-ChecksumList([string]$Root) {
    # The same comparison that Start-Assessment.ps1 makes on the partner's computer.
    $listed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $Root 'checksums.sha256'))) {
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw 'The checksum list of the package is malformed.' }
        if ((Get-Sha256 (Join-Path $Root $Matches[2])) -ne $Matches[1]) { throw "Checksum mismatch in the package: $($Matches[2])" }
        $null = $listed.Add($Matches[2])
    }
    foreach ($file in Get-ChildItem -LiteralPath $Root -Recurse -File -Force) {
        $relative = [IO.Path]::GetRelativePath($Root, $file.FullName).Replace('\', '/')
        if ($relative -ne 'checksums.sha256' -and !$listed.Contains($relative)) { throw "The package holds a file that is not in its checksum list: $relative" }
    }
    $listed.Count
}

$source = Split-Path -Parent $PSScriptRoot
if (!$OutputPath) { $OutputPath = Join-Path (Split-Path -Parent $source) 'dist' }
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ($CertificateThumbprint -and !$TimestampServer) {
    throw 'Give -TimestampServer together with -CertificateThumbprint. Without a time stamp the signatures expire with the certificate.'
}
if ($TimestampServer -and !$CertificateThumbprint) { throw 'Give -CertificateThumbprint together with -TimestampServer.' }

$manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $source 'CspSecurityAssessment.psd1')
$version = [version]$manifest.ModuleVersion
$null = Test-ModuleManifest -Path (Join-Path $source 'CspSecurityAssessment.psd1') -ErrorAction Stop -WarningAction SilentlyContinue -Verbose:$false
$name = "TenantSecurityAssessment-$version"
Write-Information "Building $name" -InformationAction Continue

# 1. The third-party module, compared with the reviewed copy.
if ($ImportExcelPath) { $excelRoot = (Resolve-Path -LiteralPath $ImportExcelPath).ProviderPath }
else {
    $installed = Get-Module -ListAvailable -Name ImportExcel -Verbose:$false |
        Where-Object { $_.Version -eq [version]$excelPin.Version } | Select-Object -First 1
    if (!$installed) {
        throw "ImportExcel $($excelPin.Version) is not installed. Run Install-Module -Name ImportExcel -RequiredVersion $($excelPin.Version) -Scope CurrentUser, or give -ImportExcelPath."
    }
    $excelRoot = $installed.ModuleBase
}
if ((Import-PowerShellDataFile -LiteralPath (Join-Path $excelRoot 'ImportExcel.psd1')).ModuleVersion -ne $excelPin.Version) {
    throw "The folder $excelRoot does not hold ImportExcel $($excelPin.Version)."
}
$excelFiles = Get-ExcelFiles $excelRoot
$excelDigest = Get-SetDigest $excelFiles
if ($excelDigest -ne $excelPin.Digest) {
    throw "The files of ImportExcel $($excelPin.Version) in $excelRoot differ from the reviewed copy. Found digest $excelDigest. Reinstall the module, or review the files and update the digest in this script."
}
$library = [Diagnostics.FileVersionInfo]::GetVersionInfo($excelFiles['EPPlus.dll']).FileVersion

# 2. What goes into the package: package path, then source file. Nothing else is copied.
$plan = [ordered]@{ 'Start-Assessment.cmd' = Join-Path $source 'Start-Assessment.cmd' }
$partnerText = 'README.txt', 'THIRD-PARTY-NOTICES.txt'
foreach ($file in $partnerText) { $plan[$file] = Join-Path $source $file }
foreach ($file in 'REFERENCE.md', 'METHODOLOGY.md', 'API.md') { $plan["docs/$file"] = Join-Path $source "docs/$file" }
foreach ($file in 'LGPL-2.1.txt', 'LGPL-3.0.txt', 'GPL-3.0.txt') { $plan["licenses/$file"] = Join-Path $source "licenses/$file" }
foreach ($file in 'Start-Assessment.ps1', 'Invoke-CspSecurityAssessment.ps1', 'CspSecurityAssessment.psd1', 'CspSecurityAssessment.psm1') {
    $plan["app/$file"] = Join-Path $source $file
}
foreach ($file in Get-ChildItem -LiteralPath (Join-Path $source 'Private') -Filter *.ps1 -File) { $plan["app/Private/$($file.Name)"] = $file.FullName }
foreach ($file in Get-ChildItem -LiteralPath (Join-Path $source 'config') -Filter *.json -File) { $plan["app/config/$($file.Name)"] = $file.FullName }
foreach ($file in $excelFiles.Keys) { $plan["app/Modules/ImportExcel/$file"] = $excelFiles[$file] }

# 3. The source must be sound before anything is copied.
foreach ($entry in $plan.GetEnumerator()) {
    if (![IO.File]::Exists($entry.Value)) { throw "A source file is missing: $($entry.Value)" }
    if ($entry.Key -match '^app/(?!Modules/).*\.(ps1|psm1|psd1)$') {
        $problems = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($entry.Value, [ref]$null, [ref]$problems)
        if ($problems) { throw "PowerShell cannot read $($entry.Value): $($problems[0].Message)" }
    }
}
$launcher = [IO.File]::ReadAllBytes($plan['Start-Assessment.cmd'])
if (@($launcher | Where-Object { $_ -gt 127 }).Count) { throw 'Start-Assessment.cmd must contain ASCII characters only.' }
$launcherText = [Text.Encoding]::ASCII.GetString($launcher)
if ($launcherText -notmatch "`r`n" -or $launcherText -match "(?<!`r)`n") { throw 'Start-Assessment.cmd must use Windows line ends (CRLF).' }

$work = Join-Path ([IO.Path]::GetTempPath()) "tsa-build-$([guid]::NewGuid().ToString('N'))"
$stage = Join-Path $work 'package'
$signer = $null
try {
    # 4. A clean copy.
    foreach ($entry in $plan.GetEnumerator()) {
        $target = Join-Path $stage $entry.Key
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $target))
        if ($entry.Key -in $partnerText) { Write-PartnerText $target ([IO.File]::ReadAllText($entry.Value)) }
        else { [IO.File]::Copy($entry.Value, $target) }
    }

    # 5. Signatures, where a certificate was given.
    if ($CertificateThumbprint) {
        $wanted = $CertificateThumbprint -replace '[^0-9a-fA-F]', ''
        $signer = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $wanted -and $_.HasPrivateKey } | Select-Object -First 1
        if (!$signer) { throw 'No code-signing certificate with that thumbprint and a private key was found in the personal certificate stores.' }
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $stage 'app') -Recurse -File | Where-Object Extension -in '.ps1', '.psm1', '.psd1') {
            $signature = Set-AuthenticodeSignature -LiteralPath $file.FullName -Certificate $signer -TimestampServer $TimestampServer -HashAlgorithm SHA256
            if ($signature.Status -ne 'Valid') { throw "The signature of $($file.Name) is not valid on this computer: $($signature.StatusMessage)" }
        }
        Write-Information "  signed by $($signer.Subject)" -InformationAction Continue
    }

    $built = [datetime]::UtcNow
    $signedText = if ($signer) { "yes, by $($signer.Subject)" } else { 'no' }
    Write-PartnerText (Join-Path $stage 'VERSION.txt') (@(
            "Tenant Security Assessment $version"
            "Built $($built.ToString('yyyy-MM-dd HH:mm')) UTC"
            "Includes ImportExcel $($excelPin.Version) with EPPlus $library"
            "PowerShell files signed: $signedText"
            ''
        ) -join "`n")

    # 6. Nothing in the package may name the computer or the folder it was built in.
    $private = @([Environment]::GetFolderPath('UserProfile'), (Split-Path -Parent $source) | Where-Object { $_ })
    $private += @($private | ForEach-Object { $_.Replace('\', '/') })
    foreach ($file in Get-ChildItem -LiteralPath $stage -Recurse -File | Where-Object Extension -ne '.dll') {
        $text = [IO.File]::ReadAllText($file.FullName)
        foreach ($path in $private) {
            if ($text.IndexOf($path, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "A file for the package names a folder of this computer: $([IO.Path]::GetRelativePath($stage, $file.FullName))"
            }
        }
    }

    # 7. The checksum list, in the format of sha256sum, and the zip without a top folder.
    $files = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $stage -Recurse -File) {
        $files[[IO.Path]::GetRelativePath($stage, $file.FullName).Replace('\', '/')] = $file.FullName
    }
    $names = @(Get-SortedNames $files)
    [IO.File]::WriteAllText((Join-Path $stage 'checksums.sha256'), (($names | ForEach-Object { "$(Get-Sha256 $files[$_])  $_" }) -join "`n") + "`n")
    $files['checksums.sha256'] = Join-Path $stage 'checksums.sha256'
    $names = @(Get-SortedNames $files)

    $draft = Join-Path $work "$name.zip"
    $stream = [IO.File]::Open($draft, 'CreateNew')
    try {
        $zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($item in $names) {
                $entry = $zip.CreateEntry($item, [IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = [datetimeoffset]$built
                $from = [IO.File]::OpenRead($files[$item])
                try {
                    $to = $entry.Open()
                    try { $from.CopyTo($to) } finally { $to.Dispose() }
                } finally { $from.Dispose() }
            }
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }

    # 8. Check the zip itself, the way a partner receives it.
    $check = Join-Path $work 'check'
    [IO.Compression.ZipFile]::ExtractToDirectory($draft, $check)
    $count = Test-ChecksumList $check
    if ($count -ne $names.Count - 1) { throw 'The zip does not hold the files that were prepared for it.' }
    $probe = Join-Path $work 'probe.ps1'
    [IO.File]::WriteAllText($probe, @'
param([string]$Root)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $Root 'app/CspSecurityAssessment.psd1') -Force
$row = Test-CspAssessmentSetup | Where-Object Name -eq 'Excel report module'
if (!$row.Ok -or $row.Detail -notmatch 'bundled') { throw "The Excel module of the package was not found: $($row.Detail)" }
Import-Module (Join-Path $Root 'app/Modules/ImportExcel/ImportExcel.psd1') -Force
$book = [OfficeOpenXml.ExcelPackage]::new()
try {
    $book.Workbook.Worksheets.Add('Check').Cells['A1'].Value = 'ok'
    if ($book.GetAsByteArray().Length -lt 1000) { throw 'The spreadsheet library wrote no workbook.' }
} finally { $book.Dispose() }
$loaded = [IO.Path]::GetFullPath([OfficeOpenXml.ExcelPackage].Assembly.Location)
if (!$loaded.StartsWith([IO.Path]::GetFullPath($Root), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The spreadsheet library was loaded from outside the package.'
}
'PACKAGE-LOADS'
'@)
    $shell = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
    $reply = & $shell -NoLogo -NoProfile -ExecutionPolicy Bypass -File $probe -Root $check 2>&1
    if ($LASTEXITCODE -ne 0 -or @($reply)[-1] -ne 'PACKAGE-LOADS') {
        throw "The package does not load in a new PowerShell session: $(@($reply | ForEach-Object { "$_" }) -join ' ')"
    }

    # 9. Publish the zip and its checksum.
    $null = [IO.Directory]::CreateDirectory($OutputPath)
    $package = Join-Path $OutputPath "$name.zip"
    [IO.File]::Move($draft, $package, $true)
    $hash = Get-Sha256 $package
    [IO.File]::WriteAllText("$package.sha256", "$hash  $name.zip`n")
    Write-Information "  $($names.Count) files, $([math]::Round((Get-Item -LiteralPath $package).Length / 1MB, 2)) MB" -InformationAction Continue
    Write-Information "  $package" -InformationAction Continue
    Write-Information "  SHA-256 $hash" -InformationAction Continue
    [pscustomobject]@{
        Package = $package; Sha256 = $hash; Version = [string]$version; Files = $names.Count; Signed = [bool]$signer
    }
} finally {
    # Only the folder that this run created under the temporary folder.
    if ((Split-Path -Leaf $work) -match '^tsa-build-[0-9a-f]{32}$' -and [IO.Directory]::Exists($work)) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
