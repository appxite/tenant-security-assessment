# Shared by the coordinator and isolated GET workers. Never log request objects or exception bodies.
Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'
$script:JsonOptions = @{Depth=100}
if ($PSVersionTable.PSVersion -ge [version]'7.5') { $script:JsonOptions.DateKind = 'String' }

function Read-JsonText([string]$Text, [switch]$Map) {
    if (!$Text) { return }
    # PowerShell before 7.5 implicitly converts ISO timestamps to local DateTime.
    if (!$script:JsonOptions.DateKind -and $Map) {
        $Text = $Text -creplace '(")(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[.0-9+Z:-]*")','$1__utcLiteral__$2'
    }
    ConvertFrom-Json -InputObject $Text -AsHashtable:$Map @script:JsonOptions -NoEnumerate
}

function ConvertTo-CompactJson($Value) {
    ConvertTo-Json -InputObject $Value -Depth 100 -Compress -WarningAction Stop
}

function Get-TextHash([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-','') }
    finally { $sha.Dispose() }
}

function Write-AtomicText([string]$Path,[string]$Text) {
    $temp = $Path + '.part'
    [IO.File]::WriteAllText($temp,$Text,[Text.UTF8Encoding]::new($false))
    [IO.File]::Move($temp,$Path,$true)
}

function ConvertTo-UtcInstant($Value) {
    if ($null -eq $Value -or $Value -eq '') { return }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value,'Utc') }
        return $Value.ToUniversalTime()
    }
    $dto = [DateTimeOffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$Value,[cultureinfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal,[ref]$dto)) { return $dto.UtcDateTime }
}

function Get-AssessmentPeriod([string]$Start,[string]$End,[string]$Zone) {
    try { $tz = [TimeZoneInfo]::FindSystemTimeZoneById($Zone) }
    catch {
        if ($Zone -ne 'Europe/Riga') { throw 'Unknown time zone.' }
        $tz = [TimeZoneInfo]::FindSystemTimeZoneById('FLE Standard Time')
    }
    $from = [datetime]::ParseExact($Start,'yyyy-MM-dd',[cultureinfo]::InvariantCulture)
    $until = [datetime]::ParseExact($End,'yyyy-MM-dd',[cultureinfo]::InvariantCulture).AddDays(1)
    if ($until -le $from) { throw 'EndDate must be on or after StartDate.' }
    [pscustomobject]@{
        Start=[TimeZoneInfo]::ConvertTimeToUtc($from,$tz); End=[TimeZoneInfo]::ConvertTimeToUtc($until,$tz)
        Zone=$tz; Label="$Start through $End ($Zone)"
    }
}

function Test-AccessToken($Token,[ValidateSet('Graph','Partner')]$Service) {
    if ($Token -is [securestring]) { $Token = [Net.NetworkCredential]::new('', $Token).Password }
    if ($Token -isnot [string]) { throw "Invalid $Service credential type." }
    $token = ($token.Trim() -replace '^Bearer\s+', '')
    if (!$token -or $token -match '\s') { throw "Invalid $Service bearer format." }
    $claims = $null
    if ($token -cmatch '^[a-zA-Z0-9_-]+\.([a-zA-Z0-9_-]+)\.[a-zA-Z0-9_-]*$') {
        try {
            $b64 = $Matches[1].Replace('-','+').Replace('_','/')
            $b64 += '=' * ((4 - $b64.Length % 4) % 4)
            $claims = Read-JsonText ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)))
        } catch { $claims = $null } # Resource-owned opaque format. Authorization remains server-side.
    }
    $aud=''; $mode='Unknown'; $expired=$false; $tenant=''; $expiry=$null
    if ($claims) {
        $aud = ([string]$claims.aud).TrimEnd('/')
        if ($aud) {
            $wrong = if ($Service -eq 'Graph') {
                $aud -notin 'https://graph.microsoft.com','00000003-0000-0000-c000-000000000000'
            } else {
                $aud -notin 'https://api.partnercenter.microsoft.com','fa3d9a0c-3fb0-42cc-9193-47c7ecd2edbd'
            }
            if ($wrong) { throw "$Service token audience mismatch." }
        }
        if ($claims.tid) {
            if (!($claims.tid -as [guid])) { throw "Malformed $Service tenant identifier." }
            $tenant=([guid]$claims.tid).ToString()
        }
        if ($claims.exp) { $expiry=[datetimeoffset]::FromUnixTimeSeconds([long]$claims.exp).UtcDateTime }
        $expired=($expiry -and $expiry -le [datetime]::UtcNow)
        if ($claims.nbf -and [long]$claims.nbf -gt [datetimeoffset]::UtcNow.ToUnixTimeSeconds()+300) {
            throw "$Service token is not yet valid."
        }
        if ($claims.scp) { $mode='App+User' }
        elseif ($claims.idtyp -eq 'app' -or $claims.roles) { $mode='App-only' }
    }
    @{
        Value=$token; Tenant=$tenant; Expires=$expiry; Expired=$expired; Mode=$mode
        Permissions=@(($claims.scp -split ' ') + @($claims.roles) | Where-Object { $_ })
        MfaHint=if ($claims.amr -contains 'mfa') { 'Present' } else { 'Unverified' }
        AudienceKnown=[bool]$aud; Provider=''
        Principal=if ($claims.oid -as [guid]) { ([guid]$claims.oid).ToString() }
    }
}

function Protect-EvidenceValue($Value,$Secrets,[int]$Depth=0) {
    if ($null -eq $Value) { return $null }
    if ($Depth -ge 90) { return '[REDACTED: depth limit]' }
    $sensitive = '(?i)(authorization|password|passwd|secret|privatekey|token|assertion|credentialvalue|cookie|signature|api[-_]?key|accesskey|connectionstring|keymaterial|clientkey|^headers$|^keycredentials$|^keydescription$|^credential(s)?$|^@odata.nextlink$|^links$)'
    if ($Value -is [Collections.IDictionary]) {
        $clean = [ordered]@{}
        $pair = $false
        foreach ($key in $Value.psbase.Keys) {
            if ($key -in 'key','name','displayName' -and [string]$Value[$key] -match $sensitive) { $pair=$true }
            if ($key -eq 'displayName' -and [string]$Value[$key] -match 'KeyDescription|KeyCredentials|PasswordCredentials') { $pair=$true }
        }
        foreach ($key in $Value.psbase.Keys) {
            if ($key -match $sensitive -or ($pair -and $key -in 'value','oldValue','newValue')) { continue }
            if ($key -match '^(key|value)$' -and [string]$Value[$key] -match '^(?:Bearer\s|eyJ[\w-]{8,}\.)') { continue }
            $safeKey = [string]$key
            foreach ($secret in $Secrets) { if ($secret) { $safeKey=$safeKey.Replace($secret,'[redacted]') } }
            if ($clean.Contains($safeKey)) { throw 'Ambiguous JSON keys.' }
            $clean[$safeKey] = Protect-EvidenceValue $Value[$key] $Secrets ($Depth+1)
        }
        return $clean
    }
    if ($Value -is [array]) {
        $items = foreach ($item in $Value) { Protect-EvidenceValue $item $Secrets ($Depth+1) }
        return ,@($items)
    }
    if ($Value -isnot [string]) { return $Value }
    $v=$Value -creplace '^__utcLiteral__(?=\d{4}-)',''
    foreach ($secret in $Secrets) { if ($secret) { $v=$v.Replace($secret,'[redacted]') } }
    if ($v -match '^\s*[\{\[]') {
        try {
            $inner = Read-JsonText $v -Map
            return ConvertTo-CompactJson (Protect-EvidenceValue $inner $Secrets ($Depth+1))
        } catch { return '[REDACTED: unparseable embedded JSON]' }
    }
    if ($v -match '(?i)\bBearer\s+\S+|eyJ[\w-]{8,}\.[\w-]+\.[\w-]+|-----BEGIN .*PRIVATE KEY|(?:password|secret|access[_-]?token|assertion|sig|api[_-]?key|authorization|sharedaccesskey)\s*["'']?\s*[:=]') {
        return '[REDACTED]'
    }
    return $v
}

function Assert-TenantConsistency($Values) {
    $ids = @($Values | Where-Object { $_ -and $_ -ne [guid]::Empty.ToString() } | Sort-Object -Unique)
    if ($ids.Count -gt 1) { throw 'Partner tenant mismatch. Collection stopped.' }
    if ($ids.Count) {
        if (!($ids[0] -as [guid])) { throw 'Invalid partner tenant identifier.' }
        return ([guid]$ids[0]).ToString()
    }
    return ''
}

function Add-ToIndex($Index,[string]$Key,$Item) {
    if (!$Key) { return }
    if (!$Index.ContainsKey($Key)) { $Index[$Key]=[Collections.Generic.List[object]]::new() }
    $Index[$Key].Add($Item)
}

function Get-UniqueText($Values) {
    (@($Values | Where-Object { $null -ne $_ -and $_ -ne '' } | Sort-Object -Unique) -join ', ')
}
