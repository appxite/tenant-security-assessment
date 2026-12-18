# Guided start for a person at the keyboard. It checks the computer, asks what to
# assess and calls the same entry point as Invoke-CspSecurityAssessment.ps1.
# Keep these three values in step with the parameter defaults of that script.
$script:WizardDefaults=@{CorrelationToleranceMinutes=5; ThrottleLimit=4; MaxRetryCount=6}
# Personal Microsoft accounts, and the Microsoft tenant that holds outlook.com and similar domains.
$script:PersonalTenants='9188040d-6c67-4c5b-b112-36a304b66dad','f8cdef31-a31e-4b4a-93e4-5f571e91255a'

function Test-CspAssessmentSetup {
    [CmdletBinding()]
    param()
    # One row per requirement, so that every gap shows before anybody signs in.
    $version=$PSVersionTable.PSVersion
    $bits=if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }
    [pscustomobject]@{
        Name='PowerShell'; Ok=($version.Major -ge 7 -and [Environment]::Is64BitProcess); Detail="$version, $bits"
        Fix='Install 64-bit PowerShell 7 (winget install --id Microsoft.PowerShell, or https://aka.ms/powershell) and start again.'
    }
    $cli=''
    try { $cli=Get-AssessmentCliPath } catch { }
    [pscustomobject]@{
        Name='Azure CLI'; Ok=[bool]$cli; Detail=if ($cli) { $cli } else { 'not found' }
        Fix='Install Azure CLI (winget install --id Microsoft.AzureCLI, or https://learn.microsoft.com/cli/azure/install-azure-cli) and start again.'
    }
    $report=Find-ReportModule
    [pscustomobject]@{
        Name='Excel report module'; Ok=[bool]$report
        Detail=if ($report) { "ImportExcel $($report.Version), $($report.Source)" } else { 'not found' }
        Fix='Use the complete package, or run Install-Module ImportExcel -Scope CurrentUser, and start again.'
    }
}

function Get-AssessmentTenantMetadata([string]$Domain) {
    # Public sign-in metadata of Microsoft Entra. No credential is sent, and the
    # domain is the only thing that leaves the computer.
    $handler=[Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect=$false
    $handler.UseCookies=$false
    $client=[Net.Http.HttpClient]::new($handler,$true)
    $client.Timeout=[timespan]::FromSeconds(20)
    try {
        $response=$client.GetAsync("https://login.microsoftonline.com/$Domain/v2.0/.well-known/openid-configuration").GetAwaiter().GetResult()
        try { @{Status=[int]$response.StatusCode; Body=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()} }
        finally { $response.Dispose() }
    } finally { $client.Dispose() }
}

function Resolve-AssessmentTenant([string]$Text) {
    # Accepts a tenant GUID, a domain of the tenant or an e-mail address. The
    # mailbox name is dropped here. Messages are written for the person who typed.
    $value=([string]$Text).Trim().Trim('"',"'",'<','>',' ')
    if (!$value) { throw 'Type a tenant ID, a domain or an e-mail address.' }
    $guid=[guid]::Empty
    if ([guid]::TryParse($value,[ref]$guid)) {
        if ($guid -eq [guid]::Empty) { throw 'That tenant ID is empty. Type the ID of your tenant.' }
        if ($guid.ToString() -in $script:PersonalTenants) { throw 'That is the tenant of personal Microsoft accounts. Type the ID of your organization.' }
        return @{Id=$guid.ToString(); Domain=''}
    }
    $domain=($value -split '@')[-1].Trim().TrimEnd('.').ToLowerInvariant()
    try { $domain=[Globalization.IdnMapping]::new().GetAscii($domain) } catch { $domain='' }
    # The value becomes part of a URL. Accept nothing but a plain host name.
    if ($domain -notmatch '^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])$' -or $domain -match '\.[0-9]+$') {
        throw 'That is not a tenant ID, a domain or an e-mail address. Example: contoso.com'
    }
    try { $reply=Get-AssessmentTenantMetadata $domain }
    catch { throw "Could not look up $domain. Check the network connection, or type the tenant ID instead." }
    if ($reply.Status -in 400,404) { throw "No Microsoft Entra tenant uses the domain $domain. Check the spelling, or type the tenant ID." }
    $id=''
    if ($reply.Status -eq 200) {
        try {
            $issuer=[string](Read-JsonText $reply.Body).issuer
            if ($issuer -match '^https://login\.microsoftonline\.com/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/v2\.0$') { $id=$Matches[1].ToLowerInvariant() }
        } catch { }
    }
    if (!$id) { throw "Could not look up $domain in the commercial Microsoft cloud. Type the tenant ID instead." }
    if ($id -in $script:PersonalTenants) { throw "$domain belongs to personal Microsoft accounts. Type a domain of your organization, or the tenant ID." }
    @{Id=$id; Domain=$domain}
}

function Clear-WizardKeys {
    # Keys pressed while something else was running must not answer the next question.
    try { if (![Console]::IsInputRedirected) { while ([Console]::KeyAvailable) { $null=[Console]::ReadKey($true) } } } catch { }
}

function Read-WizardAnswer([string]$Prompt,[string]$Default='') {
    Clear-WizardKeys
    $answer=Read-Host $(if ($Default) { "$Prompt [$Default]" } else { $Prompt })
    # The input ended. Asking again would never stop.
    if ($null -eq $answer) { throw 'No answer was given.' }
    $answer=([string]$answer).Trim()
    if ($answer) { $answer } else { $Default }
}

function Read-WizardChoice([string]$Prompt,[string[]]$Allowed,[string]$Default='') {
    for ($try=0; $try -lt 5; $try++) {
        $answer=Read-WizardAnswer $Prompt $Default
        $choice=$Allowed | Where-Object { $_ -eq $answer } | Select-Object -First 1
        if ($choice) { return $choice }
        Write-Host "  Type one of: $($Allowed -join ', ')." -ForegroundColor Yellow
    }
    throw 'No valid answer was given.'
}

function Read-WizardYesNo([string]$Prompt,[bool]$Default) {
    (Read-WizardChoice "$Prompt (Y or N)" 'Y','N' $(if ($Default) { 'Y' } else { 'N' })) -eq 'Y'
}

function Read-WizardDate([string]$Prompt,[string]$Default='') {
    for ($try=0; $try -lt 5; $try++) {
        $answer=Read-WizardAnswer $Prompt $Default
        $date=[datetime]::MinValue
        if ([datetime]::TryParseExact($answer,'yyyy-MM-dd',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date)) { return $date }
        Write-Host '  Type the date as year-month-day, for example 2026-12-01.' -ForegroundColor Yellow
    }
    throw 'No valid date was given.'
}

function Read-WizardPeriod([bool]$GraphOnly,[datetime]$Today) {
    # Returns inclusive first and last day. Entra keeps 7 or 30 days, Partner Center 90.
    $spans=if ($GraphOnly) { 7,30 } else { 7,30,90 }
    $number=0
    foreach ($days in $spans) { $number++; Write-Host "  $number  Last $days days" }
    $custom=[string]($number+1)
    Write-Host "  $custom  Other dates"
    $pick=Read-WizardChoice 'Type the number' (1..($number+1) | ForEach-Object { [string]$_ }) '2'
    if ($pick -ne $custom) {
        return @{Start=$Today.AddDays(1-$spans[[int]$pick-1]); End=$Today}
    }
    for ($try=0; $try -lt 5; $try++) {
        $start=Read-WizardDate 'First day (year-month-day)'
        $end=Read-WizardDate 'Last day (year-month-day)' $Today.ToString('yyyy-MM-dd')
        if ($end -gt $Today) { Write-Host '  The last day cannot be in the future.' -ForegroundColor Yellow; continue }
        if ($end -lt $start) { Write-Host '  The last day must not be before the first day.' -ForegroundColor Yellow; continue }
        return @{Start=$start; End=$end}
    }
    throw 'No valid period was given.'
}

function Read-WizardFolder([string]$Default) {
    for ($try=0; $try -lt 5; $try++) {
        $answer=(Read-WizardAnswer 'Folder' $Default).Trim('"')
        try {
            $folder=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($answer)
            $null=[IO.Directory]::CreateDirectory($folder)
            $probe=Join-Path $folder ".write-test-$([guid]::NewGuid().ToString('N'))"
            [IO.File]::WriteAllText($probe,'')
            [IO.File]::Delete($probe)
            return $folder
        } catch { Write-Host '  That folder cannot be used. Choose a folder you can write to.' -ForegroundColor Yellow }
    }
    throw 'No usable folder was given.'
}

function Get-WizardOptionText($Settings) {
    $chosen=@(
        if ($Settings.Preview) { 'preview sign-ins' }
        if ($Settings.Inactive -and !$Settings.GraphOnly) { 'inactive GDAP relationships' }
        if ($Settings.Raw) { 'raw API responses' }
        if ($Settings.Browser) { 'browser sign-in' }
    )
    if ($chosen.Count) { $chosen -join ', ' } else { 'standard' }
}

function Edit-WizardOptions($Settings) {
    Write-Host ''
    Write-Host 'Options. Press Enter to keep the value in brackets.'
    $Settings.Preview=Read-WizardYesNo 'Include non-interactive and service principal sign-ins (Microsoft Graph beta, preview)' $Settings.Preview
    if (!$Settings.GraphOnly) {
        $Settings.Inactive=Read-WizardYesNo 'Include inactive GDAP relationships with uncertain overlap' $Settings.Inactive
    }
    $Settings.Raw=Read-WizardYesNo 'Keep the sanitized raw API responses next to the report' $Settings.Raw
    if ($IsWindows) {
        $Settings.Browser=Read-WizardYesNo 'Sign in through the web browser instead of the Windows account window' $Settings.Browser
    }
}

function New-WizardOptions($Settings,[string]$Resume) {
    # A fresh table for every attempt. The same answers give the same checkpoint
    # scope as the script, so a run can be resumed from either.
    @{
        GraphOnly=[bool]$Settings.GraphOnly; ExpectedPartnerTenantId=[guid]$Settings.Tenant
        StartDate=$Settings.Start; EndDate=$Settings.End; OutputPath=$Settings.Output; TimeZone=$Settings.Zone
        IncludeInactiveRelationships=([bool]$Settings.Inactive -and !$Settings.GraphOnly); IncludeRawData=[bool]$Settings.Raw
        IncludePreviewSignIns=[bool]$Settings.Preview; SkipEntraLogs=$false; BrowserSignIn=[bool]$Settings.Browser
        CorrelationToleranceMinutes=$script:WizardDefaults.CorrelationToleranceMinutes
        ThrottleLimit=$script:WizardDefaults.ThrottleLimit; MaxRetryCount=$script:WizardDefaults.MaxRetryCount
        AdminAgentsGroupId=$null; ResumeFrom=$Resume
        RiskConfigPath=Join-Path $PSScriptRoot '../config/risk.json'
    }
}

function Start-CspAssessmentWizard {
    [CmdletBinding()]
    param()
    $ErrorActionPreference='Stop'
    Write-Host ''
    Write-Host "Tenant Security Assessment $script:ToolVersion" -ForegroundColor Cyan
    Write-Host 'Reads sign-in, audit and partner records with your own Microsoft sign-in and writes one Excel report.'
    Write-Host 'It only reads. Nothing is changed in the tenant, and the report stays on this computer.'
    Write-Host ''
    Write-Host 'Checking this computer'
    $ready=$true
    foreach ($check in Test-CspAssessmentSetup) {
        if ($check.Ok) {
            Write-Host '  OK       ' -ForegroundColor Green -NoNewline
            Write-Host "$($check.Name) ($($check.Detail))"
        } else {
            $ready=$false
            Write-Host '  MISSING  ' -ForegroundColor Red -NoNewline
            Write-Host $check.Name
            Write-Host "           $($check.Fix)"
        }
    }
    if (!$ready) {
        Write-Host ''
        Write-Host 'Nothing was started. Install what is missing and start again.'
        return
    }
    $left=0
    try { $left=Clear-AssessmentCliProfiles } catch { }
    if ($left) { Write-Host '  OK       Removed the sign-in that an interrupted run left behind.' }

    $settings=@{GraphOnly=$true; Inactive=$false; Preview=$false; Raw=$false; Browser=$false; Zone=[TimeZoneInfo]::Local.Id}
    Write-Host ''
    Write-Host 'Step 1 of 4. What do you want to assess?' -ForegroundColor Cyan
    Write-Host '  1  The Microsoft Entra tenant of my organization'
    Write-Host '  2  My CSP partner tenant, with Partner Center, GDAP and a review of each customer'
    Write-Host '     (needs an account with Partner Center access)'
    $settings.GraphOnly=(Read-WizardChoice 'Type 1 or 2' '1','2') -eq '1'

    Write-Host ''
    Write-Host 'Step 2 of 4. Which tenant?' -ForegroundColor Cyan
    Write-Host '  Type the tenant ID, a domain of the tenant or your work e-mail address.'
    Write-Host '  Only the domain is used, to look up the tenant ID at Microsoft.'
    $tenant=$null
    for ($try=0; !$tenant; $try++) {
        if ($try -ge 5) { throw 'No valid tenant was given.' }
        $answer=Read-WizardAnswer 'Tenant'
        try { $tenant=Resolve-AssessmentTenant $answer }
        catch { Write-Host "  $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    $settings.Tenant=$tenant.Id
    $tenantLabel=if ($tenant.Domain) { "$($tenant.Domain) ($($tenant.Id))" } else { $tenant.Id }
    if ($tenant.Domain) { Write-Host "  Found tenant $($tenant.Id)." }

    Write-Host ''
    Write-Host 'Step 3 of 4. Which period?' -ForegroundColor Cyan
    if ($settings.GraphOnly) { Write-Host '  Entra keeps sign-in and audit logs for 7 or 30 days, depending on the license.' }
    else { Write-Host '  Entra keeps sign-in and audit logs for 7 or 30 days, depending on the license. Partner Center keeps 90 days.' }
    $period=Read-WizardPeriod $settings.GraphOnly ([datetime]::Today)
    $settings.Start=$period.Start.ToString('yyyy-MM-dd')
    $settings.End=$period.End.ToString('yyyy-MM-dd')

    Write-Host ''
    Write-Host 'Step 4 of 4. Where to save the report?' -ForegroundColor Cyan
    Write-Host '  The report names users, addresses and activity. Use a private folder that is not shared or synchronized.'
    $settings.Output=Read-WizardFolder (Join-Path $HOME 'TenantAssessments')
    foreach ($synced in $env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer) {
        if ($synced -and $settings.Output.StartsWith($synced,[StringComparison]::OrdinalIgnoreCase)) {
            Write-Host '  Note: OneDrive synchronizes this folder. The report will be uploaded with it.' -ForegroundColor Yellow
            break
        }
    }

    while ($true) {
        Write-Host ''
        Write-Host 'Ready to start' -ForegroundColor Cyan
        Write-Host "  Assess    $(if ($settings.GraphOnly) { 'One Microsoft Entra tenant' } else { 'CSP partner tenant with Partner Center and GDAP' })"
        Write-Host "  Tenant    $tenantLabel"
        Write-Host "  Period    $($settings.Start) to $($settings.End), time zone $($settings.Zone)"
        Write-Host "  Save to   $($settings.Output)"
        Write-Host "  Options   $(Get-WizardOptionText $settings)"
        Write-Host ''
        $go=Read-WizardChoice 'Type S to sign in and start, O to change options, Q to quit' 'S','O','Q' 'S'
        if ($go -eq 'Q') { Write-Host 'Nothing was started.'; return }
        if ($go -eq 'S') { break }
        Edit-WizardOptions $settings
    }

    $resume=''
    $result=$null
    while (!$result) {
        Write-Host ''
        if ($resume) { Write-Host 'Continuing the interrupted run.' } else { Write-Host 'Starting.' }
        try { $result=Start-CspSecurityAssessment -Options (New-WizardOptions $settings $resume) }
        catch {
            $message=$_.Exception.Message
            # A stopped run names its folder once it has a checkpoint. Any other error carries
            # its own text as the target, so the error ID decides.
            if ($_.FullyQualifiedErrorId -eq 'AssessmentStopped' -and $_.TargetObject) { $resume=[string]$_.TargetObject }
            Write-Host ''
            Write-Host 'The assessment did not finish.' -ForegroundColor Red
            Write-Host "  $message"
            if ($resume) { Write-Host "  What was collected so far is kept in $resume" }
            Write-Host ''
            $allowed=[Collections.Generic.List[string]]::new()
            $allowed.Add('R')
            Write-Host "  R  $(if ($resume) { 'Sign in again and continue from where it stopped' } else { 'Try again' })"
            if ($IsWindows -and !$settings.Browser) {
                $allowed.Add('B')
                Write-Host '  B  Try again and sign in through the web browser'
            }
            if (!$settings.GraphOnly -and !$resume -and $message -match 'Partner Center') {
                $allowed.Add('T')
                Write-Host '  T  Assess the tenant alone, without Partner Center'
            }
            $allowed.Add('Q')
            Write-Host '  Q  Quit'
            $next=Read-WizardChoice 'Type a letter' $allowed.ToArray()
            if ($next -eq 'Q') { return }
            if ($next -eq 'B') { $settings.Browser=$true }
            if ($next -eq 'T') { $settings.GraphOnly=$true }
        }
    }

    Write-Host ''
    Write-Host 'Finished.' -ForegroundColor Green
    Write-Host "  Report    $($result.Report)"
    if ($result.Partial) {
        Write-Host '  Coverage  PARTIAL. Some sources were not available to this account, license or period.' -ForegroundColor Yellow
        Write-Host '            Sheets 16_EvidenceCoverage and 17_CollectionErrors in the report list them.'
        Write-Host '            Sign-in logs need Microsoft Entra ID P1 or P2.'
        if ($result.Mode -eq 'CSP') {
            Write-Host '            A partner report is always PARTIAL: Microsoft offers no way to read the full consent history of customers.'
        }
    } else { Write-Host '  Coverage  COMPLETE for the sources this tool reads.' }
    $content=@("$($result.SignIns) sign-ins","$($result.DirectoryAudits) directory audit events")
    if ($result.Mode -eq 'CSP') { $content=@("$($result.Customers) customers")+$content }
    Write-Host "  Content   $($content -join ', ')"
    Write-Host "  Run data  $($result.RunDirectory)"
    $stuck=@(Get-AssessmentCliLeftovers | Where-Object { [IO.Directory]::Exists($_) })
    if ($stuck.Count) {
        Write-Host "  Sign-in   The sign-in cache could not be deleted. Delete this folder by hand: $($stuck -join ', ')" -ForegroundColor Yellow
    } else { Write-Host '  Sign-in   The sign-in cache of this run was deleted from this computer.' }
    Write-Host ''
    Write-Host 'The report and the run data contain personal data. Share them with authorized reviewers only.'
    if ($IsWindows) {
        $open=$false
        try { $open=Read-WizardYesNo 'Open the report now' $true } catch { }
        if ($open) {
            try { Invoke-Item -LiteralPath $result.Report }
            catch { Write-Host '  The report could not be opened from here. Open the file above in Excel.' -ForegroundColor Yellow }
        }
    }
    return $result
}
