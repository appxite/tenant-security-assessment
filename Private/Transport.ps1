. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/CredentialMetadata.ps1"
. "$PSScriptRoot/AzureCli.ps1"

function New-AssessmentHttpClient {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $client = [Net.Http.HttpClient]::new($handler,$true)
    $client.Timeout = [timespan]::FromSeconds(100)
    return $client
}

function Resolve-PageUri([string]$Service,[string]$Location,[string]$Initial) {
    $base = if ($Service -eq 'Graph') { 'https://graph.microsoft.com/' } else { 'https://api.partnercenter.microsoft.com/v1/' }
    if ($Location -match '[\x00-\x20\\#]' -or !$Location) { throw 'Invalid page URI.' }
    if ($Service -eq 'Partner' -and $Location -match '^/(customers|auditrecords)(\?|$)') { $Location='/v1'+$Location }
    $uri = [uri]::new([uri]$base,$Location)
    if ($uri.Scheme -ne 'https' -or $uri.Host -ne ([uri]$base).Host -or !$uri.IsDefaultPort -or $uri.UserInfo) {
        throw 'Untrusted page origin.'
    }
    # Keep continuations on the same collection, including its scope and API version.
    if ($Initial) {
        $origin = [uri]::new([uri]$base,$Initial)
        if ($uri.AbsolutePath.TrimEnd('/') -ne $origin.AbsolutePath.TrimEnd('/')) { throw 'Unexpected next collection.' }
    }
    $allowed = if ($Service -eq 'Partner') {
        '^/v1/(customers|auditrecords|partnerRequests|profiles/(organization|mpn))/?$'
    } else {
        '^/(v1\.0/(organization|tenantRelationships/delegatedAdminRelationships(/[a-z0-9-]+/(accessAssignments|requests|operations))?|roleManagement/directory/roleDefinitions|groups(/[a-f0-9-]+(/(members|transitiveMembers))?)?|servicePrincipals(/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}(/(owners|appRoleAssignments|oauth2PermissionGrants))?)?|applications|auditLogs/(signIns|directoryAudits))|beta/auditLogs/signIns)/?$'
    }
    if ($uri.AbsolutePath -notmatch $allowed) { throw 'Unsupported read endpoint.' }
    return $uri.AbsoluteUri
}

function Get-NextPage($Body,$Job) {
    if ($Job.Service -eq 'Graph') {
        $next = $Body['@odata.nextLink']
        if ($next) { return @{Uri=Resolve-PageUri Graph $next $Job.Uri; Continuation=''} }
        return
    }
    $link=$Body.links.next
    $token=$Body.continuationToken
    foreach ($header in $link.headers) {
        if ($header.key -eq 'MS-ContinuationToken' -and $header.value) { $token=$header.value }
    }
    if ($link.method -and $link.method -ne 'GET') { throw 'Unsafe continuation method.' }
    $next=$link.uri
    if (!$next -and $token) {
        $next = switch ($Job.Source) {
            Customers {'/v1/customers?seekOperation=Next'}
            PartnerAudit {'/v1/auditrecords?seek=Next'}
            default { throw 'Unknown continuation contract.' }
        }
    }
    if ($next) {
        if ($token -match '[\r\n]') { throw 'Invalid continuation.' }
        return @{Uri=Resolve-PageUri Partner $next $Job.Uri; Continuation=[string]$token}
    }
    if ($link) { throw 'Malformed next link.' }
}

function Set-ServiceDelay($Session,$Service,[double]$Seconds) {
    $until = [datetime]::UtcNow.AddSeconds($Seconds)
    [Threading.Monitor]::Enter($Session.Pause.SyncRoot)
    try { if ($Session.Pause[$Service] -lt $until) { $Session.Pause[$Service]=$until } }
    finally { [Threading.Monitor]::Exit($Session.Pause.SyncRoot) }
}

function Invoke-ReadPage($Session,$Job,$Page,$Stats) {
    $service=$Job.Service
    $retriedAuth=$false
    $requestId=[guid]::NewGuid().ToString()
    for ($attempt=0; $attempt -le $Session.Retries; $attempt++) {
        $auth=$Session.Auth[$service]
        while ($Session.Pause[$service] -gt [datetime]::UtcNow) {
            $delay=($Session.Pause[$service]-[datetime]::UtcNow).TotalMilliseconds
            if ($delay -gt 0) { Start-Sleep -Milliseconds ([math]::Min(1000,[math]::Ceiling($delay))) }
            if ($Session.Auth.Cli.Fatal) { $Stats.Status='Collection stopped'; return }
            if ($auth.Provider -ne 'Azure CLI' -and $auth.Expires -and $Session.Pause[$service] -ge $auth.Expires) { $Stats.Status='Token renewal required'; return }
        }
        if ($Session.Auth.Cli.Fatal) { $Stats.Status='Collection stopped'; return }
        if ($Session.Rejected[$service]) { $Stats.Status=$Session.Rejected[$service]; return }
        $uri = Resolve-PageUri $service $Page.Uri $Job.Uri
        if ($auth.Provider -eq 'Azure CLI' -and ($auth.RefreshAt -le [datetime]::UtcNow -or $auth.Expires -le [datetime]::UtcNow)) {
            $auth=Update-AzureCliCredential $Session $service $auth
            if (!$auth) { $Stats.Status='Azure CLI renewal failed'; return }
        }
        if ($auth.Expired -or ($auth.Expires -and $auth.Expires -le [datetime]::UtcNow)) { $Stats.Status='Expired'; return }
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$uri)
        $response=$null; $retry=$null; $code=0; $Stats.Attempts++
        try {
            $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$auth.Value)
            $request.Headers.Add('Accept','application/json')
            if ($service -eq 'Partner') {
                $request.Headers.Add('MS-RequestId',$requestId)
                $request.Headers.Add('MS-CorrelationId',[guid]::NewGuid().ToString())
                if ($Page.Continuation) { $request.Headers.Add('MS-ContinuationToken',$Page.Continuation) }
            } elseif ($Job.Source -in 'Operations','Requests') {
                $request.Headers.Add('Prefer','include-unknown-enum-members')
            }
            $response=$Session.Client.SendAsync($request).GetAwaiter().GetResult()
            $code=[int]$response.StatusCode
            if ($code -eq 200) { return $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
            if ($code -eq 403 -and $Job.Source -in 'SignIns','Preview') {
                # Report only a recognized license error. Never persist Graph
                # error messages, raw payloads, headers or authentication data.
                try {
                    $detail=Read-JsonText ($response.Content.ReadAsStringAsync().GetAwaiter().GetResult()) -Map
                    if ($detail.error.code -eq 'Authentication_RequestFromNonPremiumTenantOrB2CTenant') {
                        $Stats.Failed++; $Stats.Http=403; $Stats.Status='Sign-in license unavailable (P1/P2 or B2C restriction)'
                        return
                    }
                } catch { } # Fall through to the generic permission status.
            }
            $after=$response.Headers.RetryAfter
            if ($null -ne $after.Delta) { $retry=$after.Delta.TotalSeconds }
            elseif ($after.Date) { $retry=($after.Date.UtcDateTime-[datetime]::UtcNow).TotalSeconds }
        } catch { $code=0 } # Never forward an HTTP exception, URL, or server error body.
        finally { if ($response) { $response.Dispose() }; $request.Dispose() }
        $Stats.Failed++; $Stats.Http=$code
        # A cached, denied credential must never cause a retry loop. Allow one
        # replay with a different token, independent of the transient budget.
        if ($code -eq 401 -and !$retriedAuth -and $auth.Provider -eq 'Azure CLI') {
            $replacement=Update-AzureCliCredential $Session $service $auth -Unauthorized
            if (!$replacement) { $Stats.Status=$Session.Rejected[$service] ?? 'Authentication failed'; return }
            $retriedAuth=$true
            $attempt--
            continue
        }
        $Stats.Status = switch ($code) {
            0 { 'Transport failure' }
            401 { $Session.Rejected[$service]='Authentication failed'; 'Authentication failed' }
            403 { 'Permission denied' }
            429 { 'Throttled' }
            {$_ -ge 300 -and $_ -lt 400} { 'Redirect rejected' }
            default { "HTTP $code" }
        }
        if ($code -notin 0,429,500,502,503,504 -or $attempt -eq $Session.Retries) { return }
        $backoff = [math]::Min(120,[math]::Pow(2,$attempt)) + (Get-Random -Maximum 1000)/1000.0
        Set-ServiceDelay $Session $service ([math]::Max([double]$retry,$backoff))
    }
}

function Invoke-GraphRequest($Session,$Job,$Page,$Stats) {
    if ($Job.Service -ne 'Graph') { throw 'Wrong resource.' }
    Invoke-ReadPage $Session $Job $Page $Stats
}

function Invoke-PartnerCenterRequest($Session,$Job,$Page,$Stats) {
    if ($Job.Service -ne 'Partner') { throw 'Wrong resource.' }
    Invoke-ReadPage $Session $Job $Page $Stats
}

function Invoke-EvidenceJob($Session,$Job) {
    if ($Session.GraphOnly -and ($Job.Service -ne 'Graph' -or
        $Job.Source -notin 'Organization','Directory','SignIns','Preview','Applications','AppRegistrations',
            'EnterpriseProfile','EnterpriseOwners','EnterpriseRoles','EnterpriseDelegated','EnterpriseResource')) {
        throw 'Evidence source outside Graph-only scope.'
    }
    $key=Get-TextHash "$($Job.Source)|$($Job.Scope)|$($Job.Uri)"
    $prefix=$key.Substring(0,2)
    $folder=Join-Path $Session.Run "checkpoint/$prefix"
    $null=[IO.Directory]::CreateDirectory($folder)
    $data=Join-Path $folder "$key.jsonl"
    $marker=Join-Path $folder "$key.done"
    $raw=Join-Path $Session.Run "raw/$($Session.Attempt)/$prefix/$key.jsonl"
    $stats=@{Source=$Job.Source; Scope=$Job.Scope; Status='Pending'; Count=0; Failed=0; Attempts=0; Http=$null
        Pages=0; File=$data; RawFile=$null; From=$Job.From; Until=$Job.Until; Key=$key; Hash=''; RawHash=''
        Collected=[datetime]::UtcNow.ToString('o'); Cached=$false; First=$null; Last=$null; MissingTimes=0 }
    $writer=$rawWriter=$null
    try {
        if ($Session.Resume -and !$Job.Fresh -and [IO.File]::Exists($marker)) {
            $saved=Read-JsonText ([IO.File]::ReadAllText($marker))
            if ($Session.Raw -and $saved.RawAttempt -match '^[a-zA-Z0-9-]+$') {
                $raw=Join-Path $Session.Run "raw/$($saved.RawAttempt)/$prefix/$key.jsonl"
            }
            if ($saved.Key -eq $key -and $saved.Status -eq 'Complete' -and [IO.File]::Exists($data) -and
                (Get-FileHash -LiteralPath $data -Algorithm SHA256).Hash -eq $saved.Hash -and
                (!$Session.Raw -or ([IO.File]::Exists($raw) -and (Get-FileHash -LiteralPath $raw -Algorithm SHA256).Hash -eq $saved.RawHash))) {
                $saved.File=$data
                if ($Session.Raw) { $saved.RawFile=$raw }
                $saved.Cached=$true
                return $saved
            }
            $stats.Status='Checkpoint integrity failure'
            return [pscustomobject]$stats
        }
        $writer=[IO.StreamWriter]::new("$data.part",$false,[Text.UTF8Encoding]::new($false))
        if ($Session.Raw) {
            $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($raw))
            $rawWriter=[IO.StreamWriter]::new("$raw.part",$false,[Text.UTF8Encoding]::new($false))
        }
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $page=@{Uri=Resolve-PageUri $Job.Service $Job.Uri ''; Continuation=''}
        $secrets=@($Session.Auth.Graph.Value,$Session.Auth.Partner.Value)
        while ($page) {
            if (!$seen.Add((Get-TextHash "$($page.Uri)|$($page.Continuation)"))) { $stats.Status='Pagination cycle'; break }
            $result=if ($Job.Service -eq 'Graph') { Invoke-GraphRequest $Session $Job $page $stats }
                    else { Invoke-PartnerCenterRequest $Session $Job $page $stats }
            if (!$result) { if ($stats.Status -eq 'Pending') { $stats.Status='Missing response body' }; break }
            $stats.Status='Invalid response schema'
            try {
                $body=Read-JsonText $result -Map
                if ($body -isnot [Collections.IDictionary] -or $body.error) { break }
                $single = $Job.Source -in 'Profile','Mpn','Group','AdminById','EnterpriseProfile','EnterpriseResource'
                $prop = if ($Job.Service -eq 'Graph') { 'value' } else { 'items' }
                if (!$single -and $body[$prop] -isnot [array]) { break }
                if ($single -and !$body.psbase.Count) { break }
                # Bind each enterprise app response to the requested Graph object before writing any rows.
                if ($Job.Source -in 'EnterpriseProfile','EnterpriseResource' -and ($body.id -as [guid]) -ne ($Job.Scope -as [guid])) {
                    $stats.Status='Service principal ID mismatch'; break
                }
                if ($Job.Source -in 'EnterpriseRoles','EnterpriseDelegated') {
                    $field=if ($Job.Source -eq 'EnterpriseRoles') { 'principalId' } else { 'clientId' }
                    $mismatch=$false
                    foreach ($entry in $body.value) {
                        if (($entry[$field] -as [guid]) -ne ($Job.Scope -as [guid])) { $mismatch=$true; break }
                    }
                    if ($mismatch) { $stats.Status='Service principal ID mismatch'; break }
                }
                # A page may have retried with a new token. Scrub every CLI
                # credential used during this run, including retired values.
                $redact=if ($Session.Auth.Cli) { $secrets+@($Session.Auth.Cli.Secrets.Keys) } else { $secrets }
                if ($Job.Source -eq 'Directory') { Protect-DirectoryCredentials $body.value }
                $safe=Protect-EvidenceValue $body $redact
                if ($single) { $items=@($safe) } else { $items=$safe[$prop] }
                $stamp=[datetime]::UtcNow.ToString('o')
                $writer.WriteLine((ConvertTo-CompactJson $items))
                if ($rawWriter) { $rawWriter.WriteLine((ConvertTo-CompactJson @{CollectedUtc=$stamp; Page=($stats.Pages+1); Response=$safe})) }
                $stats.Count+=$items.Count; $stats.Pages++
                if ($Job.TimeField) {
                    foreach ($entry in $items) {
                        $when=ConvertTo-UtcInstant $entry[$Job.TimeField]
                        if (!$when) { $stats.MissingTimes++; continue }
                        if (!$stats.First -or $when -lt $stats.First) { $stats.First=$when }
                        if (!$stats.Last -or $when -gt $stats.Last) { $stats.Last=$when }
                    }
                }
                $stats.Status='Invalid continuation'
                $page=Get-NextPage $body $Job
                $stats.Status=if ($page) { 'Pending' } else { 'Complete' }
            } catch { break }
        }
        $writer.Dispose()
        [IO.File]::Move("$data.part",$data,$true)
        $stats.Hash=(Get-FileHash -LiteralPath $data -Algorithm SHA256).Hash
        if ($rawWriter) {
            $rawWriter.Dispose()
            [IO.File]::Move("$raw.part",$raw,$true)
            $stats.RawFile=$raw; $stats.RawAttempt=$Session.Attempt
            $stats.RawHash=(Get-FileHash -LiteralPath $raw -Algorithm SHA256).Hash
        }
        if ($stats.Status -eq 'Complete') { Write-AtomicText $marker (ConvertTo-CompactJson $stats) }
    } catch { $stats.Status='Local storage or worker error'; $stats.File=$null }
    finally {
        if ($writer) { $writer.Dispose() }
        if ($rawWriter) { $rawWriter.Dispose() }
    }
    return [pscustomobject]$stats
}

function Read-EvidenceRows($Stats) {
    foreach ($record in $Stats) {
        if (!$record.File -or !$record.Hash) { continue }
        foreach ($line in [IO.File]::ReadLines($record.File)) {
            foreach ($item in (Read-JsonText $line)) { $item }
        }
    }
}
