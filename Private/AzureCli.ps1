# Loaded by the coordinator and by every transport runspace. The only credential
# source is an interactive Azure CLI user sign-in that this tool starts itself in
# a private CLI profile. No token, CLI output or command history is written here.
function Get-AssessmentCliPath {
    $cmd=Get-Command -Name az -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { !$IsWindows -or $_.Extension -in '.cmd','.exe','.bat' } | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    if ($IsWindows) {
        # A new installation is missing from PATH in consoles that were already open.
        foreach ($root in $env:ProgramFiles,${env:ProgramFiles(x86)}) {
            if (!$root) { continue }
            $path=Join-Path $root 'Microsoft SDKs\Azure\CLI2\wbin\az.cmd'
            if ([IO.File]::Exists($path)) { return $path }
        }
    }
    throw 'Azure CLI was not found. Install it from https://learn.microsoft.com/cli/azure/install-azure-cli and start the assessment again.'
}

function Get-AssessmentCliRoot {
    Join-Path ([Environment]::GetFolderPath('LocalApplicationData','DoNotVerify')) 'CspSecurityAssessment'
}

function Test-AssessmentCliFolder([string]$Path) {
    # The only shape of folder that this tool creates and deletes.
    $Path -match '[\\/]CspSecurityAssessment[\\/]cli-[0-9a-f]{32}$'
}

function Remove-AssessmentCliFolder([string]$Path) {
    # Recursive delete. Accept nothing except a profile folder created below.
    if (!(Test-AssessmentCliFolder $Path)) { return }
    for ($i=0; $i -lt 5 -and [IO.Directory]::Exists($Path); $i++) {
        try { [IO.Directory]::Delete($Path,$true) } catch { Start-Sleep -Milliseconds 200 }
    }
}

function Get-AssessmentCliLeftovers([string]$Root) {
    # A running assessment holds its lock. Every other profile path was left by an
    # interrupted run and can still hold its sign-in cache.
    if (!$Root) { $Root=Get-AssessmentCliRoot }
    if (![IO.Directory]::Exists($Root)) { return }
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in [IO.Directory]::GetFileSystemEntries($Root,'cli-*')) {
        $name=[IO.Path]::GetFileName($entry) -replace '\.lock$',''
        if ($name -match '^cli-[0-9a-f]{32}$') { $null=$names.Add($name) }
    }
    foreach ($name in $names) {
        $path=Join-Path $Root $name
        if ([IO.File]::Exists("$path.lock")) {
            try { [IO.File]::Open("$path.lock",'Open','ReadWrite','None').Dispose() } catch { continue }
        }
        $path
    }
}

function Remove-AssessmentCliRoot([string]$Root) {
    # Leave no empty folder behind. A folder with anything in it stays.
    if ((Split-Path -Leaf $Root) -ne 'CspSecurityAssessment') { return }
    try { [IO.Directory]::Delete($Root) } catch { }
}

function Clear-AssessmentCliProfiles([string]$Root) {
    # Returns the number of leftover sign-in folders that were removed.
    if (!$Root) { $Root=Get-AssessmentCliRoot }
    $removed=0
    foreach ($path in @(Get-AssessmentCliLeftovers $Root)) {
        $found=[IO.Directory]::Exists($path)
        Remove-AssessmentCliFolder $path
        try { [IO.File]::Delete("$path.lock") } catch { }
        if ($found -and ![IO.Directory]::Exists($path)) { $removed++ }
    }
    Remove-AssessmentCliRoot $Root
    return $removed
}

function New-AssessmentCliProfile([string]$Root) {
    # Azure CLI keeps its sign-in cache here, apart from any session the user already
    # has and outside every run directory. The folder lives only as long as the run.
    if (!$Root) { $Root=Get-AssessmentCliRoot }
    $null=Clear-AssessmentCliProfiles $Root
    for ($try=0; ; $try++) {
        $null=[IO.Directory]::CreateDirectory($Root)
        if (!$IsWindows) {
            & chmod 700 $Root
            if ($LASTEXITCODE) { throw 'Cannot protect the private Azure CLI profile folder.' }
        }
        $path=Join-Path $Root ('cli-'+[guid]::NewGuid().ToString('N'))
        try {
            # The lock exists before the folder and outlives it, so a live profile is never swept.
            $lock=[IO.File]::Open("$path.lock",'CreateNew','ReadWrite','None')
            break
        } catch [IO.DirectoryNotFoundException] {
            # Another run removed the empty parent folder at this very moment.
            if ($try -ge 2) { throw 'Cannot create the private Azure CLI profile folder.' }
        }
    }
    $null=[IO.Directory]::CreateDirectory($path)
    @{Path=$path; Lock=$lock}
}

function Remove-AssessmentCliProfile($Cli) {
    # Deleting the cache ends the session. The broker and any other Azure CLI
    # session of the same account stay as they were.
    if (!$Cli -or !$Cli.Profile) { return }
    $path=[string]$Cli.Profile
    Remove-AssessmentCliFolder $path
    if ($Cli.Lock) {
        $Cli.Lock.Dispose()
        try { [IO.File]::Delete("$path.lock") } catch { }
    }
    $Cli.Profile=$null; $Cli.Lock=$null
    if (!(Test-AssessmentCliFolder $path)) { return }
    if ([IO.Directory]::Exists($path)) {
        Write-Warning "The temporary sign-in folder could not be removed. Delete it, or start the assessment once more to clear it: $path"
    } else { Remove-AssessmentCliRoot (Split-Path -Parent $path) }
}

function Stop-AssessmentCliProcess($Process) {
    # End the CLI and its Python interpreter. A browser that the CLI opened is the
    # user's own program and keeps running.
    try {
        if ($Process.HasExited) { return }
        if (!$IsWindows) { $Process.Kill($true); return }
        $family=@(Get-Process -Name python,pythonw,python3 -ErrorAction Ignore |
            Where-Object { $_.Parent -and $_.Parent.Id -eq $Process.Id })
        $Process.Kill()
        foreach ($member in $family) { try { $member.Kill() } catch { } }
    } catch { }
}

function New-AssessmentCliProcess([string]$Path,[string[]]$Arguments,[string]$ConfigDir,[switch]$ShareConsole,[switch]$Browser) {
    if (!$ConfigDir) { throw 'Azure CLI requires the private sign-in profile.' }
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.UseShellExecute=$false
    # The sign-in window uses the console as its parent. Token requests stay hidden.
    $start.CreateNoWindow=!$ShareConsole
    $start.RedirectStandardInput=$true
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    $start.Environment['AZURE_CONFIG_DIR']=$ConfigDir
    $start.Environment['AZURE_CORE_LOGIN_EXPERIENCE_V2']='false'
    $start.Environment['AZURE_LOGGING_ENABLE_LOG_FILE']='no'
    $start.Environment['AZURE_CORE_COLLECT_TELEMETRY']='no'
    $start.Environment['AZURE_EXTENSION_USE_DYNAMIC_INSTALL']='no'
    $start.Environment['PYTHONIOENCODING']='utf-8'
    # The Windows account broker and the browser keep separate sessions. One run uses one of them throughout.
    if ($Browser) { $start.Environment['AZURE_CORE_ENABLE_BROKER_ON_WINDOWS']='false' }
    $start.StandardOutputEncoding=[Text.Encoding]::UTF8
    $start.StandardErrorEncoding=[Text.Encoding]::UTF8
    if ($IsWindows -and $Path -match '\.(cmd|bat)$') {
        # The Windows MSI installs az.cmd, often in a directory with spaces.
        if ($Path -match '["%\r\n]') { throw 'Unsupported Azure CLI installation path.' }
        $start.FileName=Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
        $start.Arguments='/d /v:off /s /c ""'+$Path+'" '+($Arguments -join ' ')+'"'
    } else {
        $start.FileName=$Path
        foreach ($arg in $Arguments) { $start.ArgumentList.Add($arg) }
    }
    $process=[Diagnostics.Process]::new()
    $process.StartInfo=$start
    return $process
}

function Get-AssessmentCliResource([ValidateSet('Graph','Partner')]$Service) {
    if ($Service -eq 'Graph') { 'https://graph.microsoft.com' } else { 'https://api.partnercenter.microsoft.com' }
}

function Invoke-AssessmentCli([string]$Path,[ValidateSet('Account','Graph','Partner')]$Service,[guid]$Tenant,[string]$ConfigDir,[bool]$Browser) {
    # Never accept arbitrary CLI arguments. Only a canonical GUID varies.
    if ($Service -eq 'Account') {
        $arguments=@('account','show')
        $hint='The Microsoft sign-in was not kept. Start the assessment again and complete the sign-in window.'
    } else {
        if ($Tenant -eq [guid]::Empty) { throw 'Azure CLI requires a tenant ID.' }
        $arguments=@('account','get-access-token','--tenant',$Tenant.ToString('D'),'--resource',(Get-AssessmentCliResource $Service))
        $hint=if ($Service -eq 'Partner') {
            'Azure CLI could not obtain the Partner Center token. Sign in with an account that has Partner Center access and MFA, or assess the tenant alone with -GraphOnly.'
        } else { 'Azure CLI could not obtain the Microsoft Graph token. Sign in with an account from the tenant being assessed.' }
    }
    $arguments+=@('--only-show-errors','--output','json')
    $process=New-AssessmentCliProcess $Path $arguments $ConfigDir -Browser:$Browser
    $code=''; $interaction=$false
    try {
        $null=$process.Start()
        $process.StandardInput.Close()
        $stdout=$process.StandardOutput.ReadToEndAsync()
        $stderr=$process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(90000)) { throw 'Timeout' }
        $errText=$stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            if ($errText -match '\bAADSTS[0-9]{4,10}\b') { $code=" ($($Matches[0]))" }
            # MFA or Conditional Access can demand a new prompt for one API only.
            $interaction=$Service -ne 'Account' -and
                $errText -match 'Interactive authentication is needed|AADSTS(50076|50078|50079|50158|50173|70043|700082)\b'
            throw 'CLI failure'
        }
        $data=Read-JsonText ($stdout.GetAwaiter().GetResult())
        if ($data -isnot [pscustomobject]) { throw 'Unexpected CLI result' }
        return $data
    } catch {
        # Never pass through parser errors, CLI stderr or command output.
        if ($interaction) {
            throw [Management.Automation.ErrorRecord]::new([Exception]::new("$hint$code"),'CliInteractionRequired','AuthenticationError',$null)
        }
        throw "$hint$code"
    } finally {
        # Also reached when the run is stopped. Leave no CLI behind that could write to the profile.
        Stop-AssessmentCliProcess $process
        $process.Dispose()
    }
}

function Get-AssessmentSignInError([string]$Failure,[string]$Code,[string]$Tenant) {
    if ($Failure -eq 'Device') {
        return 'This computer could not open a sign-in window, and device-code sign-in is not permitted. Run the assessment on a workstation with a web browser.'
    }
    if ($Failure -eq 'Timeout') { return 'The Microsoft sign-in was not completed in time. Start the assessment again.' }
    if ($Failure -eq 'Cancelled') { return 'The Microsoft sign-in was cancelled.' }
    $hint=switch -Regex ($Code) {
        '^AADSTS(50020|50034|90072)$' { "That account does not belong to tenant $Tenant. Use an account from the tenant being assessed."; break }
        '^AADSTS(90002|900023)$' { "Tenant $Tenant was not found. Check the tenant ID."; break }
        '^AADSTS(53000|53001|53003|530003)$' { 'A Conditional Access policy blocked the sign-in. Use a device and network that your organization allows.'; break }
        '^AADSTS(50105|7000112)$' { 'Azure CLI sign-in is restricted in this tenant. Ask an administrator to allow the Microsoft Azure CLI application for your account.'; break }
        default { 'Check the account and try again.' }
    }
    $suffix=if ($Code) { " ($Code)" } else { '' }
    "The Microsoft sign-in did not complete$suffix. $hint"
}

function Invoke-AssessmentCliSignIn($Cli,[ValidateSet('','Graph','Partner')][string]$Scope='',[int]$TimeoutSeconds=600) {
    # Fixed arguments. No user name, secret, certificate, managed identity or device
    # code option is ever passed, so the CLI can only prompt a person.
    $arguments=@('login','--tenant',([guid]$Cli.Tenant).ToString('D'),'--allow-no-subscriptions')
    $lead='Sign in to Microsoft.'
    if ($Scope) {
        $arguments+=@('--scope',"$(Get-AssessmentCliResource $Scope)/.default")
        $lead=if ($Scope -eq 'Partner') { 'Partner Center asks for one more sign-in.' } else { 'Microsoft Graph asks for one more sign-in.' }
    }
    $arguments+=@('--output','none')
    $where=if ($Cli.Browser) { 'Your web browser opens now.' } else { 'A sign-in window or browser tab opens now.' }
    Write-Information "$lead $where Choose an account from tenant $($Cli.Tenant) and complete MFA if asked." -InformationAction Continue
    # A person at the keyboard can give up a window that never appeared.
    $keys=$false
    try { $keys=![Console]::IsInputRedirected } catch { }
    $wait="Waiting up to $([int]($TimeoutSeconds/60)) minutes. If nothing appears, look behind this window."
    if ($keys) { $wait+=' Press Esc to cancel.' }
    Write-Information $wait -InformationAction Continue
    $process=New-AssessmentCliProcess $Cli.Path $arguments $Cli.Profile -ShareConsole -Browser:([bool]$Cli.Browser)
    $failure=''; $code=''
    try {
        $null=$process.Start()
        $process.StandardInput.Close()
        $null=$process.StandardOutput.ReadToEndAsync()
        $text=[Text.StringBuilder]::new()
        $deadline=[datetime]::UtcNow.AddSeconds($TimeoutSeconds); $grace=$null
        $pending=$process.StandardError.ReadLineAsync()
        while ($true) {
            if ($keys) {
                # Other keys are dropped so that they cannot answer a later question.
                try {
                    while ([Console]::KeyAvailable) {
                        if ([Console]::ReadKey($true).Key -eq [ConsoleKey]::Escape) { $failure='Cancelled' }
                    }
                } catch { $keys=$false }
                if ($failure) { break }
            }
            if ($pending.Wait(250)) {
                $line=$pending.GetAwaiter().GetResult()
                if ($null -eq $line) { break }
                # The CLI falls back to a device code when it cannot open a window.
                if ($line -match '(?i)devicelogin|microsoft\.com/device|enter the code') { $failure='Device'; break }
                $null=$text.AppendLine($line)
                $pending=$process.StandardError.ReadLineAsync()
            } elseif ($process.HasExited) {
                # A browser started by the CLI can keep the pipe open after it exits.
                $grace=$grace ?? [datetime]::UtcNow.AddSeconds(3)
                if ([datetime]::UtcNow -gt $grace) { break }
            } elseif ([datetime]::UtcNow -gt $deadline) { $failure='Timeout'; break }
        }
        if (!$failure -and !$process.WaitForExit(5000)) { $failure='Timeout' }
        if (!$failure -and $process.ExitCode -ne 0) {
            $failure='Failed'
            if ($text.ToString() -match '\bAADSTS[0-9]{4,10}\b') { $code=$Matches[0] }
        }
    } catch { if (!$failure) { $failure='Failed' } }
    finally {
        Stop-AssessmentCliProcess $process
        $process.Dispose()
    }
    # Never pass through CLI output. Only a recognized error code is reported.
    if ($failure) { throw (Get-AssessmentSignInError $failure $code $Cli.Tenant) }
}

function Get-AzureCliCredential($Cli,[ValidateSet('Graph','Partner')]$Service) {
    $reply=Invoke-AssessmentCli $Cli.Path $Service $Cli.Tenant $Cli.Profile ([bool]$Cli.Browser)
    try {
        if ($reply.tokenType -ne 'Bearer') { throw 'Token type' }
        $cred=Test-AccessToken $reply.accessToken $Service
        # The CLI returns a UTC epoch with 2.54+. A readable token may set
        # an earlier expiry. Legacy expiresOn is local wall time.
        $expires=$cred.Expires
        if ($reply.expires_on) {
            $utc=[datetimeoffset]::FromUnixTimeSeconds([long]$reply.expires_on).UtcDateTime
            if (!$expires -or $expires -gt $utc) { $expires=$utc }
        } elseif (!$expires -and $reply.expiresOn) {
            $expires=[datetimeoffset]::Parse([string]$reply.expiresOn,[cultureinfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::AssumeLocal).UtcDateTime
        }
        if (!$expires -or $expires -le [datetime]::UtcNow) { throw 'Expired or missing lifetime' }
        $tid=([guid]$reply.tenant).ToString()
        if ($tid -eq [guid]::Empty.ToString()) { throw 'Missing tenant' }
    } catch {
        if ($_.Exception.Message -in "$Service token audience mismatch.","$Service token is not yet valid.") { throw $_.Exception.Message }
        throw "Azure CLI returned an invalid or expired $Service credential. Check the tenant sign-in and CLI version."
    }
    $cred.Tenant=Assert-TenantConsistency @($Cli.Tenant,$tid,$cred.Tenant)
    if ($cred.Principal) {
        if ($Cli.Principal -and $Cli.Principal -ne $cred.Principal) { throw 'Azure CLI account changed. Collection stopped.' }
        $Cli.Principal=$cred.Principal
    }
    $cred.Provider='Azure CLI'
    $cred.Expires=$expires
    $cred.RefreshAt=$expires.AddMinutes(-4)
    if ($cred.RefreshAt -le [datetime]::UtcNow) {
        # A cached token can be returned again. Avoid one CLI call per page.
        $cred.RefreshAt=[datetime]::UtcNow.AddSeconds(30)
    }
    $Cli.Secrets[$cred.Value]=$true
    return $cred
}

function New-AssessmentAuth($Options,$PreviousTenant) {
    # Bearer values from the caller are never used. Refuse them instead of ignoring them.
    foreach ($name in 'GraphAccessToken','PartnerCenterAccessToken') {
        if ($Options.ContainsKey($name)) {
            $Options.Remove($name)
            throw 'Access tokens are not accepted. The assessment signs in interactively through Azure CLI.'
        }
    }
    $tenant=Assert-TenantConsistency @($Options.ExpectedPartnerTenantId,$PreviousTenant)
    if (!$tenant) { throw 'Specify -TenantId with the tenant to assess.' }
    $services=if ($Options.GraphOnly) { @('Graph') } else { @('Graph','Partner') }
    $auth=[hashtable]::Synchronized(@{})
    $cli=@{
        Path=Get-AssessmentCliPath; Tenant=$tenant; Gate=[object]::new(); Browser=[bool]$Options.BrowserSignIn
        Secrets=[Collections.Concurrent.ConcurrentDictionary[string,bool]]::new([StringComparer]::Ordinal)
    }
    $private=New-AssessmentCliProfile
    $cli.Profile=$private.Path; $cli.Lock=$private.Lock
    try {
        Invoke-AssessmentCliSignIn $cli
        $account=Invoke-AssessmentCli $cli.Path Account ([guid]::Empty) $cli.Profile $cli.Browser
        $cloud=$account.environmentName ?? $account.cloudName
        if ($cloud -ne 'AzureCloud' -or $account.user.type -ne 'user') {
            throw 'Sign in with a user account in the commercial Microsoft cloud.'
        }
        $null=Assert-TenantConsistency @($tenant,$account.tenantId)
        foreach ($service in $services) {
            try { $auth[$service]=Get-AzureCliCredential $cli $service }
            catch {
                if ($_.FullyQualifiedErrorId -ne 'CliInteractionRequired') { throw }
                # Ask once more for this API. A second refusal is reported as it is.
                Invoke-AssessmentCliSignIn $cli $service
                $auth[$service]=Get-AzureCliCredential $cli $service
            }
        }
        if ($account.user.name) { Write-Information "Signed in as $($account.user.name)." -InformationAction Continue }
    } catch {
        Remove-AssessmentCliProfile $cli
        throw
    }
    $auth.Cli=$cli
    return $auth
}

# The in-process worker pool shares the auth hashtable. Replace a credential
# as a unit and re-check the snapshot after acquiring the renewal lock.
function Update-AzureCliCredential($Session,$Service,$Previous,[switch]$Unauthorized) {
    $cli=$Session.Auth.Cli
    [Threading.Monitor]::Enter($cli.Gate)
    try {
        if ($cli.Fatal -or $Session.Rejected[$Service]) { return }
        $current=$Session.Auth[$Service]
        if (![object]::ReferenceEquals($Previous,$current)) { return $current }
        try {
            $next=Get-AzureCliCredential $cli $Service
        } catch {
            if ($_.Exception.Message -in 'Partner tenant mismatch. Collection stopped.','Azure CLI account changed. Collection stopped.') {
                $cli.Fatal=$_.Exception.Message
            }
            $Session.Rejected[$Service]='Azure CLI renewal failed'
            return
        }
        if ($Unauthorized -and $current.Value -ceq $next.Value) {
            $Session.Rejected[$Service]='Authentication failed'
            return
        }
        $Session.Auth[$Service]=$next
        return $next
    } finally { [Threading.Monitor]::Exit($cli.Gate) }
}
