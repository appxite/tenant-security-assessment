# Builds the partner package and checks the zip itself: what is in it, its integrity, the launcher
# as a partner starts it, and one offline assessment with the module and the spreadsheet library
# of the extracted copy. Nothing signs in.
Describe 'Partner package' -Tag Package {
    BeforeAll {
        $script:source=Split-Path -Parent $PSScriptRoot
        $script:builder=Join-Path $source 'build/Build-Package.ps1'
        $script:dist=Join-Path $TestDrive 'dist'
        $script:build=& $builder -OutputPath $dist 6>$null
        # As a partner gets it: extracted into a folder with a space in its name, and with every
        # file marked as downloaded from the internet.
        $script:package=Join-Path $TestDrive 'Tenant Assessment'
        [IO.Compression.ZipFile]::ExtractToDirectory($build.Package,$package)
        if ($IsWindows) {
            foreach ($file in Get-ChildItem -LiteralPath $package -Recurse -File) {
                Set-Content -LiteralPath $file.FullName -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
            }
        }
        $script:shell=Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
        # The setup check only looks for Azure CLI. This one is never run.
        $script:tools=Join-Path $TestDrive 'tools'
        $null=New-Item -ItemType Directory -Path $tools
        [IO.File]::WriteAllText((Join-Path $tools 'az.cmd'),"@echo off`r`nexit /b 1`r`n")
        $script:searchPath=$env:PATH
        $env:PATH="$tools$([IO.Path]::PathSeparator)$env:PATH"

        function Invoke-Launcher([string]$Root,[string[]]$Answers) {
            # cmd.exe reads the answers as if they were typed. The last one is for its closing pause.
            $command="`"$(Join-Path $Root 'Start-Assessment.cmd')`""
            $text=@($Answers)+'' | & (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') /d /c $command 2>&1
            @{Code=$LASTEXITCODE; Text=(@($text | ForEach-Object { "$_" }) -join "`n")}
        }
    }
    AfterAll { $env:PATH=$script:searchPath }

    It 'is one zip named after the version, with its SHA-256 next to it' {
        $manifest=Import-PowerShellDataFile -LiteralPath (Join-Path $source 'CspSecurityAssessment.psd1')
        $build.Version | Should -Be $manifest.ModuleVersion
        Split-Path -Leaf $build.Package | Should -Be "TenantSecurityAssessment-$($manifest.ModuleVersion).zip"
        $build.Signed | Should -BeFalse
        $hash=(Get-FileHash -LiteralPath $build.Package -Algorithm SHA256).Hash.ToLowerInvariant()
        $build.Sha256 | Should -BeExactly $hash
        [IO.File]::ReadAllText("$($build.Package).sha256") | Should -BeExactly "$hash  $(Split-Path -Leaf $build.Package)`n"
        @(Get-ChildItem -LiteralPath $dist).Count | Should -Be 2
    }

    It 'holds the launcher, the guides and the tool, and nothing that is for development' {
        $zip=[IO.Compression.ZipFile]::OpenRead($build.Package)
        try { $names=@($zip.Entries | ForEach-Object FullName) } finally { $zip.Dispose() }
        $names.Count | Should -Be $build.Files
        foreach ($expected in 'Start-Assessment.cmd','README.txt','THIRD-PARTY-NOTICES.txt','VERSION.txt','checksums.sha256',
            'docs/REFERENCE.md','docs/METHODOLOGY.md','docs/API.md','licenses/LGPL-2.1.txt','licenses/LGPL-3.0.txt','licenses/GPL-3.0.txt',
            'app/Start-Assessment.ps1','app/Invoke-CspSecurityAssessment.ps1','app/CspSecurityAssessment.psd1','app/CspSecurityAssessment.psm1',
            'app/config/risk.json','app/config/roles.json','app/Modules/ImportExcel/ImportExcel.psd1','app/Modules/ImportExcel/ImportExcel.psm1',
            'app/Modules/ImportExcel/EPPlus.dll','app/Modules/ImportExcel/LICENSE.txt') {
            $names | Should -Contain $expected
        }
        # No folder around everything, forward slashes, and no path that leaves the folder.
        @($names | Where-Object { $_ -match '\\|^/|:|(^|/)\.\.(/|$)' }).Count | Should -Be 0
        @($names | Where-Object { $_ -notmatch '^(app|docs|licenses)/.|^[^/]+$' }).Count | Should -Be 0
        $unwanted='(?i)(^|/)tests?/|\.Tests\.ps1$|Offline\.ps1$|PackageRun|(^|/)build/|Build-Package|PSGetModuleInfo|Examples|Testimonials|FAQ|\.gitignore|README\.md$|\.xlsx$|\.zip$'
        @($names | Where-Object { $_ -match $unwanted }).Count | Should -Be 0
        # Every script of the module, and no other.
        $private=@(Get-ChildItem -LiteralPath (Join-Path $source 'Private') -Filter *.ps1 | ForEach-Object { "app/Private/$($_.Name)" })
        @($names | Where-Object { $_ -like 'app/Private/*' } | Sort-Object) | Should -Be @($private | Sort-Object)
        # The spreadsheet library and the launcher are the only files that Windows runs by itself.
        @($names | Where-Object { $_ -match '\.(exe|dll|com|bat|cmd|vbs|js|msi|lnk|scr)$' } | Sort-Object) |
            Should -Be @('app/Modules/ImportExcel/EPPlus.dll','Start-Assessment.cmd')
    }

    It 'lists the SHA-256 of every file' {
        $listed=@{}
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $package 'checksums.sha256'))) {
            $line | Should -MatchExactly '^[0-9a-f]{64}  \S.*$'
            $hash,$name=$line -split '  ',2
            $listed[$name]=$hash
        }
        $files=@(Get-ChildItem -LiteralPath $package -Recurse -File |
            ForEach-Object { [IO.Path]::GetRelativePath($package,$_.FullName).Replace('\','/') } | Where-Object { $_ -ne 'checksums.sha256' })
        @($listed.Keys | Sort-Object) | Should -Be @($files | Sort-Object)
        foreach ($name in $files) { (Get-FileHash -LiteralPath (Join-Path $package $name) -Algorithm SHA256).Hash | Should -Be $listed[$name] }
    }

    It 'gives the partner text that Notepad shows correctly and that names real files' {
        foreach ($name in 'README.txt','THIRD-PARTY-NOTICES.txt','VERSION.txt') {
            $text=[IO.File]::ReadAllText((Join-Path $package $name))
            $text | Should -Match "`r`n"
            $text | Should -Not -Match "(?<!`r)`n"
        }
        $version=[IO.File]::ReadAllText((Join-Path $package 'VERSION.txt'))
        $version | Should -Match "^Tenant Security Assessment $([regex]::Escape($build.Version))\r\nBuilt \d{4}-\d\d-\d\d \d\d:\d\d UTC\r\n"
        $version | Should -Match 'Includes ImportExcel 7\.8\.10 with EPPlus 4\.5\.3\.2\r\nPowerShell files signed: no\r\n$'
        $notices=[IO.File]::ReadAllText((Join-Path $package 'THIRD-PARTY-NOTICES.txt'))
        foreach ($fact in 'ImportExcel 7.8.10','Apache License, Version 2.0','EPPlus 4.5.3.2','GNU Lesser General Public License','Jan Källman') {
            $notices | Should -Match ([regex]::Escape($fact))
        }
        $readme=[IO.File]::ReadAllText((Join-Path $package 'README.txt'))
        $readme | Should -Not -Match '[^\x00-\x7F]'
        # Every file and folder that the two texts name is in the package.
        $named=@([regex]::Matches("$notices $readme",'(?:app|licenses|docs)\\[\w.\\-]*\w') | ForEach-Object Value | Sort-Object -Unique)
        $named.Count | Should -BeGreaterThan 6
        foreach ($path in $named+'Start-Assessment.cmd','VERSION.txt') { Test-Path -LiteralPath (Join-Path $package $path) | Should -BeTrue -Because $path }
        # The licence texts are the unchanged originals.
        foreach ($name in 'LGPL-2.1.txt','LGPL-3.0.txt','GPL-3.0.txt') {
            (Get-FileHash -LiteralPath (Join-Path $package "licenses/$name")).Hash | Should -Be (Get-FileHash -LiteralPath (Join-Path $source "licenses/$name")).Hash
            [IO.File]::ReadAllText((Join-Path $package "licenses/$name")) | Should -Match 'GNU (LESSER )?GENERAL PUBLIC LICENSE'
        }
    }

    It 'starts from the extracted folder with its own Excel module and stops before the sign-in when asked' -Skip:(!$IsWindows) {
        $run=Invoke-Launcher $package @('1','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','',(Join-Path $TestDrive 'reports'),'Q')
        $run.Code | Should -Be 1 -Because $run.Text
        $run.Text | Should -Match 'OK\s+Azure CLI \(.*tools\\az\.cmd\)'
        $run.Text | Should -Match 'OK\s+Excel report module \(ImportExcel 7\.8\.10, bundled\)'
        $run.Text | Should -Match 'Ready to start'
        $run.Text | Should -Match 'Nothing was started\.'
        $run.Text | Should -Not -Match 'Sign in to Microsoft'
    }

    It 'does not start when <Name>' -Skip:(!$IsWindows) -ForEach @(
        @{Name='a file was changed'; Expect='A file was changed or is damaged: app/Private/Common.ps1'
            Change={ param($Root) Add-Content -LiteralPath (Join-Path $Root 'app/Private/Common.ps1') -Value '# changed' }}
        @{Name='a file is missing'; Expect='A file is missing: app/config/roles.json'
            Change={ param($Root) Remove-Item -LiteralPath (Join-Path $Root 'app/config/roles.json') }}
        @{Name='a file was added to the tool'; Expect='A file does not belong to this package: app/Modules/ImportExcel/Public/Extra.ps1'
            Change={ param($Root) Set-Content -LiteralPath (Join-Path $Root 'app/Modules/ImportExcel/Public/Extra.ps1') -Value "'extra'" }}
        @{Name='the checksum list is missing'; Expect='The file checksums.sha256 is missing.'
            Change={ param($Root) Remove-Item -LiteralPath (Join-Path $Root 'checksums.sha256') }}
        @{Name='the checksum list was cut short'; Expect='The file checksums.sha256 is damaged.'
            Change={ param($Root) $list=Join-Path $Root 'checksums.sha256'; Set-Content -LiteralPath $list -Value (Get-Content -LiteralPath $list -TotalCount 5) }}
    ) {
        $copy=Join-Path $TestDrive "copy-$([guid]::NewGuid().ToString('N'))"
        Copy-Item -LiteralPath $package -Destination $copy -Recurse
        & $Change $copy
        $run=Invoke-Launcher $copy @()
        $run.Code | Should -Be 3 -Because $run.Text
        $run.Text | Should -Match 'This copy of the package is incomplete or was changed\.'
        $run.Text | Should -Match ([regex]::Escape($Expect))
        $run.Text | Should -Not -Match 'Checking this computer'
    }

    It 'starts when Windows added a file of its own to a folder' -Skip:(!$IsWindows) {
        $copy=Join-Path $TestDrive 'with desktop.ini'
        Copy-Item -LiteralPath $package -Destination $copy -Recurse
        Set-Content -LiteralPath (Join-Path $copy 'app/desktop.ini') -Value '[.ShellClassInfo]'
        Set-Content -LiteralPath (Join-Path $copy 'My notes.txt') -Value 'not part of the package'
        $run=Invoke-Launcher $copy @('1','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','',(Join-Path $TestDrive 'reports'),'Q')
        $run.Code | Should -Be 1 -Because $run.Text
        $run.Text | Should -Match 'Nothing was started\.'
    }

    It 'says how to extract the zip when the launcher was started without the rest' -Skip:(!$IsWindows) {
        $alone=Join-Path $TestDrive 'Temp1 package.zip'
        $null=New-Item -ItemType Directory -Path $alone
        Copy-Item -LiteralPath (Join-Path $package 'Start-Assessment.cmd') -Destination $alone
        $run=Invoke-Launcher $alone @()
        $run.Code | Should -Be 3
        $run.Text | Should -Match 'extract the whole zip first'
    }

    It 'says what to install when PowerShell 7 is missing' -Skip:(!$IsWindows) {
        $empty=Join-Path $TestDrive 'empty'
        $null=New-Item -ItemType Directory -Path $empty
        $wrapper=Join-Path $TestDrive 'without-pwsh.cmd'
        [IO.File]::WriteAllText($wrapper,(@(
            '@echo off','set "PATH=%SystemRoot%\System32"',"set `"ProgramW6432=$empty`"","set `"ProgramFiles=$empty`"","set `"LOCALAPPDATA=$empty`""
            "call `"$package\Start-Assessment.cmd`"",'exit /b %ERRORLEVEL%','') -join "`r`n"))
        $text='' | & (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') /d /c "`"$wrapper`"" 2>&1
        $LASTEXITCODE | Should -Be 2
        "$text" | Should -Match 'PowerShell 7 is required and was not found'
        "$text" | Should -Match 'winget install --id Microsoft\.PowerShell'
    }

    It 'writes a report with the module and the spreadsheet library of the package' {
        $out=Join-Path $TestDrive 'packaged run'
        $null=New-Item -ItemType Directory -Path $out
        $answer=Join-Path $TestDrive 'packaged-run.json'
        $text=& $shell -NoLogo -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'PackageRun.ps1') -Package $package -Output $out -ResultPath $answer 2>&1
        $LASTEXITCODE | Should -Be 0 -Because (@($text | ForEach-Object { "$_" }) -join "`n")
        $run=Get-Content -LiteralPath $answer -Raw | ConvertFrom-Json
        Test-Path -LiteralPath $run.Report | Should -BeTrue
        $run.Report | Should -Match '[\\/]CSP-[^\\/]+-PARTIAL\.xlsx$'
        $run.Sheets | Should -Be 28
        $run.FirstSheet | Should -Be '01_ExecutiveSummary'
        $run.Customers | Should -Be 2
        # Not the copies that are installed on this computer.
        $bundled=[IO.Path]::GetFullPath((Join-Path $package 'app/Modules/ImportExcel'))
        [IO.Path]::GetFullPath($run.ExcelModule) | Should -Be $bundled
        [IO.Path]::GetFullPath($run.Library) | Should -Be (Join-Path $bundled 'EPPlus.dll')
        $run.SignIns | Should -Be 1
        $run.ProfileLeft | Should -BeFalse
        @($run.Hosts) | Should -Be @('api.partnercenter.microsoft.com','graph.microsoft.com')
    }

    It 'refuses an Excel module that differs from the reviewed copy' {
        $installed=Get-Module -ListAvailable -Name ImportExcel | Where-Object Version -eq ([version]'7.8.10') | Select-Object -First 1
        $copy=Join-Path $TestDrive 'ImportExcel'
        Copy-Item -LiteralPath $installed.ModuleBase -Destination $copy -Recurse
        $script=Get-ChildItem -LiteralPath (Join-Path $copy 'Public') -Filter *.ps1 | Select-Object -First 1
        Add-Content -LiteralPath $script.FullName -Value '# changed'
        $other=Join-Path $TestDrive 'changed module'
        { & $builder -OutputPath $other -ImportExcelPath $copy 6>$null } | Should -Throw '*differ from the reviewed copy*'
        Test-Path -LiteralPath $other | Should -BeFalse
    }

    It 'publishes nothing when the signing certificate is not there' {
        $other=Join-Path $TestDrive 'unsigned'
        { & $builder -OutputPath $other -CertificateThumbprint ('0'*40) 6>$null } | Should -Throw '*-TimestampServer*'
        { & $builder -OutputPath $other -TimestampServer 'http://localhost/never-called' 6>$null } | Should -Throw '*-CertificateThumbprint*'
        { & $builder -OutputPath $other -CertificateThumbprint ('0'*40) -TimestampServer 'http://localhost/never-called' 6>$null } |
            Should -Throw '*No code-signing certificate*'
        Test-Path -LiteralPath $other | Should -BeFalse
        @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Directory -Filter 'tsa-build-*').Count | Should -Be 0
    }
}
