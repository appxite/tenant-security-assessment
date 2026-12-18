function Get-ActorKey($Event) {
    if ($Event.UserId) { return "user:$($Event.UserId)" }
    if ($Event.User) { return "upn:$($Event.User)" }
    if ($Event.Principal) { return "sp:$($Event.Principal)" }
    if ($Event.App -as [guid]) { return "app:$($Event.App)" }
    return ''
}

function Test-SameActor($Left,$Right) {
    if ($Left.UserId -and $Right.UserId) { return $Left.UserId -eq $Right.UserId }
    if ($Left.User -and $Right.User) { return $Left.User -eq $Right.User }
    if ($Left.UserId -or $Right.UserId -or $Left.User -or $Right.User) { return $false }
    if ($Left.Principal -and $Right.Principal) { return $Left.Principal -eq $Right.Principal }
    return (($Left.App -as [guid]) -and $Left.App -eq $Right.App)
}

function Resolve-AuditCorrelation($Event,$Candidates,[int]$ToleranceMinutes=5) {
    $rank=0; $best=$null; $why=''; $tied=$false; $seconds=$null
    foreach ($other in $Candidates) {
        if (!$other -or !$other.Time -or !$Event.Time -or $Event.Key -eq $other.Key) { continue }
        if ($Event.Tenant -and $other.Tenant -and $Event.Tenant -ne $other.Tenant) { continue }
        if ($other.Source -eq 'PartnerRequests') {
            if ($Event.Kind -eq 'Subscription' -and $other.Kind -ne 'Subscription request') { continue }
            if ($Event.Kind -like 'Consent*' -and $other.Kind -ne 'Consent') { continue }
            if ($Event.Request -and $other.Request -and $Event.Request -ne $other.Request) { continue }
        }
        $diff=[math]::Abs(($Event.Time-$other.Time).TotalSeconds)
        if ($diff -gt 60*$ToleranceMinutes) { continue }
        $request=$Event.Request -and $Event.Request -eq $other.Request
        $corr=$Event.Correlation -and $Event.Correlation -eq $other.Correlation
        $user=($Event.UserId -and $Event.UserId -eq $other.UserId) -or ($Event.User -and $Event.User -eq $other.User)
        $app=($Event.App -as [guid]) -and $Event.App -eq $other.App
        $sp=$Event.Principal -and $Event.Principal -eq $other.Principal
        $ip=$Event.IP -and $Event.IP -eq $other.IP
        $tenant=$Event.Tenant -and $Event.Tenant -eq $other.Tenant
        if ($other.Source -eq 'PartnerRequests' -and !$request -and !$corr -and $other.Kind -eq 'Other') { continue }
        if (($Event.UserId -and $other.UserId -and $Event.UserId -ne $other.UserId) -or
            ($Event.User -and $other.User -and $Event.User -ne $other.User -and !($Event.UserId -and $Event.UserId -eq $other.UserId)) -or
            ($Event.App -as [guid] -and $other.App -as [guid] -and !$app)) { continue }
        $level=if ($request -or $corr) { 4 }
            elseif (($user -and ($app -or $sp)) -or ($sp -and $ip)) { 3 }
            elseif ($user -or $sp -or ($app -and ($tenant -or $ip))) { 2 }
            elseif ($ip -or $app) { 1 } else { 0 }
        if (!$level -or $level -lt $rank) { continue }
        if ($level -eq $rank) { $tied=$true; continue }
        $tied=$false; $best=$other; $rank=$level; $seconds=$diff
        $why=@(if ($request) {'request ID'}; if ($corr) {'correlation ID'}; if ($user) {'user'}
            if ($app) {'app'}; if ($sp) {'principal'}; if ($ip) {'IP'}; if ($tenant) {'customer'}) -join ', '
    }
    if ($tied) { $best=$null; $rank=0; $why='Ambiguous candidates'; $seconds=$null }
    [pscustomobject]@{Match=$best; Confidence=@('Uncorrelated','Low','Medium','High','Exact')[$rank]; Reasons=$why; Seconds=$seconds}
}

function Get-MatchKeys($Event) {
    if ($Event.Request) { "r:$($Event.Request)" }
    if ($Event.Correlation) { "c:$($Event.Correlation)" }
    if ($Event.UserId) { "u:$($Event.UserId)" }
    if ($Event.User) { "n:$($Event.User)" }
    if ($Event.Principal) { "p:$($Event.Principal)" }
    if ($Event.IP) { "i:$($Event.IP)" }
    if ($Event.App -as [guid]) { "a:$($Event.App)" }
}

function Find-Correlation($Context,$Event,$Index) {
    $minutes=$Context.Options.CorrelationToleranceMinutes
    $bucket=[long][math]::Floor($Event.Time.Ticks/([timespan]::TicksPerMinute*$minutes))
    $pool=@{}
    foreach ($key in (Get-MatchKeys $Event)) {
        foreach ($offset in -1,0,1) {
            foreach ($candidate in $Index["$($bucket+$offset)|$key"]) { $pool[$candidate.Key]=$candidate }
        }
        # Prefer specific actor/ID candidates over scanning common app/IP buckets.
        if ($pool.Count -and $key -match '^[unp]:') { break }
    }
    Resolve-AuditCorrelation $Event $pool.Values $minutes
}

function Add-Aggregate($Index,$Key,$Event,[string]$Source,[string]$Attribution) {
    if (!$Key) { return }
    $id="$Key|$Source|$Attribution"
    if (!$Index[$id]) {
        $Index[$id]=@{Id=$Key; Source=$Source; Attribution=$Attribution; Customers=@{}; Apps=@{}; Users=@{}; IPs=@{}; Principals=@{}
            Count=0; Successful=0; Failed=0; Consents=0; Changes=0; First=$Event.Time; Last=$Event.Time; Name=''}
    }
    $a=$Index[$id]; $a.Count++
    if ($Event.Result -eq 'Succeeded') { $a.Successful++ }
    if ($Event.Result -eq 'Failed') { $a.Failed++ }
    if ($Event.Kind -eq 'Consent') { $a.Consents++ }
    if ($Event.Change) { $a.Changes++ }
    if ($Event.Tenant) { $a.Customers[$Event.Tenant]=$true }
    if ($Event.App) { $a.Apps[$Event.App]=$true }
    if ($Event.AppName) { $a.Name=$Event.AppName }
    if ($Event.Principal) { $a.Principals[$Event.Principal]=$true }
    if ($Event.IP) { $a.IPs[$Event.IP]=$true }
    $actor=Get-ActorKey $Event
    if ($actor) { $a.Users[$actor]=$true }
    if ($Event.Time -lt $a.First) { $a.First=$Event.Time }
    if ($Event.Time -gt $a.Last) { $a.Last=$Event.Time }
}

function Connect-Activities($Context) {
    $indices=@{PartnerRequests=@{}; SignIns=@{}; Directory=@{}}
    $minutes=$Context.Options.CorrelationToleranceMinutes
    foreach ($e in $Context.Events) {
        if (!$e.Time) { continue }
        if ($e.App -and $Context.Apps[$e.App] -and !$e.AppName) { $e.AppName=$Context.Apps[$e.App].displayName }
        $source=if ($e.Source -eq 'Preview') { 'SignIns' } else { $e.Source }
        if (!$indices[$source]) { continue }
        $bucket=[long][math]::Floor($e.Time.Ticks/([timespan]::TicksPerMinute*$minutes))
        foreach ($key in (Get-MatchKeys $e)) { Add-ToIndex $indices[$source] "$bucket|$key" $e }
    }
    $linked=@{}
    foreach ($e in $Context.Events) {
        if (!$e.Time -or $e.Source -notin 'PartnerAudit','PartnerRequests') { continue }
        if ($e.Source -eq 'PartnerRequests' -and $e.Kind -eq 'Other') { continue }
        foreach ($source in 'PartnerRequests','SignIns','Directory') {
            if ($source -eq $e.Source) { continue }
            $hit=Find-Correlation $Context $e $indices[$source]
            $m=$hit.Match
            $strong=$hit.Confidence -in 'Exact','High'
            if ($m -and $strong) {
                if ($source -eq 'PartnerRequests') {
                    if ($hit.Confidence -eq 'Exact') {
                        if (!$e.Tenant -and $m.Tenant) { $e.Tenant=$m.Tenant }
                        if (!$m.Tenant -and $e.Tenant) { $m.Tenant=$e.Tenant }
                        if (!$e.UserId) { $e.UserId=$m.UserId }
                        if (!$e.Request) { $e.Request=$m.Request }
                        if ($m.Kind -eq 'Consent' -and $e.Kind -in 'Other','Consent candidate' -and
                            $e.Operation -notin 'register_application','unregister_application','add_application_credential','remove_application_credential') {
                            $e.Kind='Consent'; $e.Action=$m.Action; $e.Evidence='Explicit API request joined by operation identifier'
                            if (!$e.TargetApp) { $e.TargetApp=$m.TargetApp }
                        }
                        $linked[$m.Key]=$true
                    }
                    $e.RequestIP=$m.IP
                }
                if ($source -eq 'SignIns' -and $m.Result -eq 'Succeeded') { $e.AuthIP=$m.IP }
                if ($e.Tenant) { Add-ToIndex $Context.Links $e.Key $m }
            }
            if ($m -or $hit.Reasons -or $source -eq 'PartnerRequests') {
                Add-ReportRow $Context 15 ([ordered]@{
                    CustomerTenantId=$e.Tenant; TimeUtc=$e.Time; SourceId=$e.Key; MatchedSource=$source; MatchedId=$m.Key
                    Confidence=$hit.Confidence; Basis=$hit.Reasons; DifferenceSeconds=$hit.Seconds; OperationIP=$e.IP
                    RequestIP=$e.RequestIP; InferredAuthIP=$e.AuthIP; MatchedResult=$m.Result
                })
            }
        }
    }
    foreach ($e in $Context.Events) {
        if ($e.Kind -like 'Consent*') {
            Add-ReportRow $Context 7 ([ordered]@{
                CustomerTenantId=$e.Tenant; Customer=$e.CustomerName; TimeUtc=$e.Time; Source=$e.Source; Operation=$e.Operation
                Classification=$e.Kind; Action=$e.Action; Result=$e.Result; Evidence=$e.Evidence; ExistingGrant='Unavailable'
                TargetApp=$e.TargetApp; TargetName=$e.TargetName; TargetPrincipal=$e.TargetPrincipal; ResourceApps=$e.Resources
                Scopes=$e.Scopes; AppRoles=$e.AppRoles; User=$e.User; UserObjectId=$e.UserId; ExecutingApp=$e.App
                AppIdentity=if (!$e.App -or !$e.TargetApp) {'Unknown'} elseif ($e.App -eq $e.TargetApp) {'Match'} else {'Mismatch'}
                DirectIP=$e.IP; MatchedRequestIP=$e.RequestIP; InferredAuthIP=$e.AuthIP; CorrelationId=$e.Correlation
                RequestId=$e.Request; RecordId=$e.Id; EvidenceId=$e.Key; LinkedToAudit=[bool]$linked[$e.Key]
            })
        }
        if (!$e.Time -or $e.Source -in 'SignIns','Directory','Preview') { continue }
        if ($e.Source -eq 'PartnerRequests' -and ($linked[$e.Key] -or $e.Kind -eq 'Other')) { continue }
        if ($e.Tenant) {
            $c=Get-CustomerModel $Context $e.Tenant $e.CustomerName
            $c.Events.Add($e)
        }
        if ($e.Source -notin 'PartnerAudit','PartnerRequests') { continue }
        $day=[TimeZoneInfo]::ConvertTimeFromUtc($e.Time,$Context.Period.Zone).ToString('yyyy-MM-dd')
        if (!$Context.Daily[$day]) { $Context.Daily[$day]=@{Total=0;Changes=0;Consents=0} }
        $Context.Daily[$day].Total++
        if ($e.Change) { $Context.Daily[$day].Changes++ }
        if ($e.Kind -eq 'Consent') { $Context.Daily[$day].Consents++ }
        if ($e.IP) { Add-Aggregate $Context.IPActivity $e.IP $e $e.Source 'Direct' }
        if ($e.RequestIP -and $e.RequestIP -ne $e.IP) { Add-Aggregate $Context.IPActivity $e.RequestIP $e 'PartnerRequests' 'Correlated request' }
        if ($e.AuthIP) { Add-Aggregate $Context.IPActivity $e.AuthIP $e 'SignIns' 'Inferred authentication' }
        if ($e.App) { Add-Aggregate $Context.AppActivity $e.App $e '' 'Executing' }
        if ($e.TargetApp) { Add-Aggregate $Context.AppActivity $e.TargetApp $e '' 'Target' }
        $key=Get-ActorKey $e
        if ($key -and $e.Tenant) {
            if (!$Context.Actors[$key]) { $Context.Actors[$key]=@{} }
            $Context.Actors[$key][$e.Tenant]=$true
        }
    }
}

function Write-ActivityAnalysis($Context) {
    foreach ($a in ($Context.IPActivity.Values | Sort-Object Count -Descending)) {
        Add-ReportRow $Context 12 ([ordered]@{
            IP=$a.Id; Source=$a.Source; Attribution=$a.Attribution; CustomerCount=$a.Customers.Count; Operations=$a.Count
            Successful=$a.Successful; Failed=$a.Failed; ConsentEvents=$a.Consents; SubscriptionChanges=$a.Changes
            Users=($a.Users.Keys -join ', '); Applications=($a.Apps.Keys -join ', '); FirstUtc=$a.First; LastUtc=$a.Last
            CustomerIds=($a.Customers.Keys -join ', ')
        })
        if ($a.Customers.Count -gt 1) {
            foreach ($id in $a.Customers.Keys) { $Context.Customers[$id].Indicators["Shared IP ($($a.Attribution))"]=$true }
        }
    }
    foreach ($a in ($Context.AppActivity.Values | Sort-Object Count -Descending)) {
        $flag=if ($a.Customers.Count -gt 1) { 'Multiple customers, review business use' }
        Add-ReportRow $Context 13 ([ordered]@{
            ApplicationIdOrLabel=$a.Id; Role=$a.Attribution; Name=if ($a.Attribution -eq 'Executing') {$a.Name} else {$Context.Apps[$a.Id].displayName}
            ObservedPrincipalIds=if ($a.Attribution -eq 'Executing') { $a.Principals.Keys -join ', ' }
            PartnerDirectoryPrincipal=$Context.Apps[$a.Id].id; CustomerCount=$a.Customers.Count; Operations=$a.Count
            DirectIPs=($a.IPs.Keys -join ', '); Users=($a.Users.Keys -join ', '); ConsentEvents=$a.Consents; SubscriptionChanges=$a.Changes
            FirstUtc=$a.First; LastUtc=$a.Last; Indicators=$flag; CustomerIds=($a.Customers.Keys -join ', ')
        })
        if ($flag) { foreach ($id in $a.Customers.Keys) { $Context.Customers[$id].Indicators["Shared $($a.Attribution) application"]=$true } }
    }
    foreach ($set in $Context.Actors.Values) {
        if ($set.Count -gt 1) { foreach ($id in $set.Keys) { $Context.Customers[$id].Indicators['Shared executing identity']=$true } }
    }
}
