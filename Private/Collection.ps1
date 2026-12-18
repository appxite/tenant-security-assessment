# Source metadata drives both the request builder and the Evidence Coverage sheet.
$script:Sources=@{
    Profile=@('Partner','/v1/profiles/organization','App+User','Current organization')
    Mpn=@('Partner','/v1/profiles/mpn','App+User','Current Partner ID')
    PartnerRequests=@('Partner','/v1/partnerRequests','App+User','Most recent 10,000 App+User requests only. No guaranteed outcome or customer.','requestDateTime')
    Customers=@('Partner','/v1/customers','App or App+User','Current reseller inventory')
    PartnerAudit=@('Partner','/v1/auditrecords','App or App+User','90 days, up to 30 days per query. No guaranteed consent or IP coverage.','operationDate')
    Organization=@('Graph','/v1.0/organization','Organization.Read.All or supported subset','Current partner directory')
    Relationships=@('Graph','/v1.0/tenantRelationships/delegatedAdminRelationships','DelegatedAdminRelationship.Read.All','Expired/terminated relationships cleaned after one year.')
    Assignments=@('Graph','/v1.0/tenantRelationships/delegatedAdminRelationships/{id}/accessAssignments','DelegatedAdminRelationship.Read.All','Current assignments, not a change feed')
    Operations=@('Graph','/v1.0/tenantRelationships/delegatedAdminRelationships/{id}/operations','DelegatedAdminRelationship.Read.All','Available long-running operations only','createdDateTime')
    Requests=@('Graph','/v1.0/tenantRelationships/delegatedAdminRelationships/{id}/requests','DelegatedAdminRelationship.Read.All','A request alone does not establish completion.','createdDateTime')
    Roles=@('Graph','/v1.0/roleManagement/directory/roleDefinitions','RoleManagement.Read.Directory','Partner role catalog, customer custom role details can be unavailable.')
    AdminLookup=@('Graph','/v1.0/groups','GroupMember.Read.All or Group.Read.All','Name match requires independent validation.')
    AdminById=@('Graph','/v1.0/groups/{id}','GroupMember.Read.All or Group.Read.All','Operator-supplied group identifier')
    Group=@('Graph','/v1.0/groups/{id}','GroupMember.Read.All or Group.Read.All','Expanded members supplement service principal discovery, may be incomplete.')
    Direct=@('Graph','/v1.0/groups/{id}/members','GroupMember.ReadBasic.All or GroupMember.Read.All','Current snapshot. v1.0 may omit service principals. Hidden membership requires Member.Read.Hidden.')
    Transitive=@('Graph','/v1.0/groups/{id}/transitiveMembers','GroupMember.ReadBasic.All or GroupMember.Read.All','Includes direct members. Nesting does not prove authorization.')
    EnterpriseProfile=@('Graph','/v1.0/servicePrincipals/{id}','Application.Read.All','Service principal snapshot at collection. Availability and current settings can change after the audit.')
    EnterpriseOwners=@('Graph','/v1.0/servicePrincipals/{id}/owners','Application.Read.All','Current service principal owners. Limited permissions can restrict owner details.')
    EnterpriseRoles=@('Graph','/v1.0/servicePrincipals/{id}/appRoleAssignments','Application.Read.All','Current app roles granted to this client. Recent changes can take time to replicate.')
    EnterpriseDelegated=@('Graph','/v1.0/servicePrincipals/{id}/oauth2PermissionGrants','Directory.Read.All','Current delegated grants for this client. A grant does not establish use or original actor.')
    EnterpriseResource=@('Graph','/v1.0/servicePrincipals/{id}','Application.Read.All','Current API resource and application role names. Unresolved IDs are retained.')
    Applications=@('Graph','/v1.0/servicePrincipals','Application.Read.All','Partner service principal identities only')
    AppRegistrations=@('Graph','/v1.0/applications','Application.Read.All or supported alternative','Current partner application objects only. Deleted applications may be absent. Filtered locally by creation time.','createdDateTime')
    Directory=@('Graph','/v1.0/auditLogs/directoryAudits','AuditLog.Read.All or Directory.Read.All','Partner only, generally 7 or 30 days by license','activityDateTime')
    SignIns=@('Graph','/v1.0/auditLogs/signIns','AuditLog.Read.All','Partner only, P1/P2. Interactive and supported federated events.','createdDateTime')
    Preview=@('Graph','/beta/auditLogs/signIns','AuditLog.Read.All','Experimental beta. Extra event types, partner only.','createdDateTime')
    ConsentInventory=@('Partner','No documented Partner Center GET','Separate customer Graph access','Customer consent inventory cannot be obtained with partner tokens.')
    ConsentHistory=@('Partner','No exhaustive partner consent audit feed','Customer audit logs and API traces','Attempts, failed requests and grants may be absent from partner evidence.')
}

function New-SourceJob([string]$Source,[string]$Scope='',[string]$Query='',$From=$null,$Until=$null,[switch]$Fresh) {
    $spec=$script:Sources[$Source]
    if (!$spec) { throw 'Unknown source.' }
    $path=$spec[1].Replace('{id}',[uri]::EscapeDataString($Scope))
    if ($Query) { $path+='?'+$Query }
    @{Source=$Source; Service=$spec[0]; Uri=$path; TimeField=$spec[4]; Scope=$Scope; From=$From; Until=$Until; Fresh=$Fresh.IsPresent}
}

function Add-CollectionStatus($Context,$Record) {
    $Context.Stats.Add($Record)
    Add-ToIndex $Context.Sources $Record.Source $Record
    $Context.Log.WriteLine((ConvertTo-CompactJson ([ordered]@{
        At=[datetime]::UtcNow.ToString('o'); Source=$Record.Source; Partition=$Record.Key; Result=$Record.Status
        Records=$Record.Count; Pages=$Record.Pages; Attempts=$Record.Attempts; Failed=$Record.Failed; Http=$Record.Http; Cached=$Record.Cached
    })))
    if ($Record.Status -ne 'Complete') { $Context.Partial=$true }
}

function Set-EvidenceGap($Context,[string]$Source,[string]$Reason,[string]$Scope='',$From=$null,$Until=$null) {
    Add-CollectionStatus $Context ([pscustomobject]@{
        Source=$Source; Scope=$Scope; Status=$Reason; Count=0; Pages=0; Failed=0; Attempts=0; From=$From; Until=$Until
        Collected=[datetime]::UtcNow.ToString('o'); Cached=$false
    })
}

function Invoke-SourceJobs($Context,$Jobs,[string]$Activity) {
    $queue=@($Jobs)
    if (!$queue.Count -or !$queue[0]) { return }
    $session=$Context.Session
    if ($queue.Count -eq 1 -or $Context.Options.ThrottleLimit -eq 1) {
        foreach ($job in $queue) {
            $result=Invoke-EvidenceJob $session $job
            if ($session.Auth.Cli.Fatal) { throw $session.Auth.Cli.Fatal }
            Add-CollectionStatus $Context $result
        }
        return
    }
    # Reuse a worker pool and never queue more live pipelines than the configured bound.
    $workers=[Collections.Generic.List[object]]::new()
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $sent=0; $finished=0; $last=-1
    try {
        while ($finished -lt $queue.Count) {
            if ($session.Auth.Cli.Fatal) { throw $session.Auth.Cli.Fatal }
            while ($sent -lt $queue.Count -and $workers.Count -lt $Context.Options.ThrottleLimit) {
                $job=$queue[$sent++]
                $ps=[powershell]::Create()
                $ps.RunspacePool=$Context.Pool
                $null=$ps.AddScript({
                    param($Path,$Session,$Job)
                    if (!$global:CspTransportLoaded) { . $Path; $global:CspTransportLoaded=$true }
                    Invoke-EvidenceJob $Session $Job
                }.ToString(),$false).AddArgument((Join-Path $PSScriptRoot 'Transport.ps1')).AddArgument($session).AddArgument($job)
                $workers.Add(@{Pipeline=$ps; Handle=$ps.BeginInvoke(); Job=$job})
            }
            $completed=$false
            for ($i=$workers.Count-1; $i -ge 0; $i--) {
                $w=$workers[$i]
                if (!$w.Handle.IsCompleted) { continue }
                try {
                    $result=$w.Pipeline.EndInvoke($w.Handle)
                    if ($result.Count -ne 1 -or $w.Pipeline.HadErrors) { throw 'Worker failed.' }
                    Add-CollectionStatus $Context $result[0]
                } catch { Set-EvidenceGap $Context $w.Job.Source 'Worker failure' $w.Job.Scope $w.Job.From $w.Job.Until }
                finally { $w.Pipeline.Dispose(); $workers.RemoveAt($i) }
                if ($session.Auth.Cli.Fatal) { throw $session.Auth.Cli.Fatal }
                $completed=$true; $finished++
            }
            if ($watch.Elapsed.TotalSeconds -ge $last+1) {
                $last=$watch.Elapsed.TotalSeconds
                $eta=if ($finished) { [int]($last*($queue.Count-$finished)/$finished) } else { -1 }
                Write-Progress -Activity $Activity -Status "$finished / $($queue.Count)" -PercentComplete (100*$finished/$queue.Count) -SecondsRemaining $eta
            }
            if (!$completed) { Start-Sleep -Milliseconds 12 }
        }
    } finally {
        foreach ($w in $workers) { $w.Pipeline.Dispose() }
        Write-Progress -Activity $Activity -Completed
    }
}

function Get-SourceData($Context,[string]$Source) {
    Read-EvidenceRows $Context.Sources[$Source]
}

function Get-PartnerProfile($Context) {
    $session=$Context.Session
    $opt=$Context.Options
    $known=@($session.Auth.Graph.Tenant,$session.Auth.Partner.Tenant,$opt.ExpectedPartnerTenantId,$Context.PreviousTenant)
    if ($session.Auth.Partner.Mode -eq 'App-only') {
        foreach ($name in 'PartnerRequests','Profile','Mpn') { Set-EvidenceGap $Context $name 'App+User required' }
    } else {
        # Capture the rolling log before bulk activity can displace earlier entries.
        Invoke-SourceJobs $Context (New-SourceJob PartnerRequests -From $Context.Period.Start -Until $Context.Period.End) 'Partner API requests'
        foreach ($row in (Get-SourceData $Context PartnerRequests)) {
            if ($row.tenantId -and $row.tenantId -notin $known) { $known+=$row.tenantId }
        }
        Invoke-SourceJobs $Context @((New-SourceJob Profile -Fresh),(New-SourceJob Mpn -Fresh)) 'Partner identity'
    }
    Invoke-SourceJobs $Context (New-SourceJob Organization -Query '$select=id,displayName,verifiedDomains,countryLetterCode' -Fresh) 'Graph tenant'
    $org=Get-SourceData $Context Organization | Select-Object -First 1
    $profile=Get-SourceData $Context Profile | Select-Object -First 1
    $mpn=Get-SourceData $Context Mpn | Select-Object -First 1
    $tenant=Assert-TenantConsistency ($known+@($org.id,$profile.tenantId))
    if ($session.Resume -and (!$Context.PreviousTenant -or !($org.id -or $session.Auth.Graph.Tenant) -or
        !($profile.tenantId -or $session.Auth.Partner.Tenant))) { throw 'Cannot establish both token tenants for resume.' }
    $name=$profile.companyName ?? $org.displayName ?? 'Unidentified partner'
    $domain=$profile.domain ?? ($org.verifiedDomains | Where-Object isDefault | Select-Object -First 1).name
    $Context.Partner=[pscustomobject]@{
        Name=$name; Tenant=$tenant; Mpn=$mpn.mpnId; Domain=$domain; Country=($profile.address.country ?? $org.countryLetterCode)
        Location='Unavailable'; Classification='Unavailable'
        Verification=if (($org.id -or $session.Auth.Graph.Tenant) -and ($profile.tenantId -or $session.Auth.Partner.Tenant)) {
            'Consistent available tenant identifiers'
        } else { 'Incomplete tenant identity evidence' }
    }
}

function Get-PartnerCustomers($Context) {
    Invoke-SourceJobs $Context (New-SourceJob Customers -Query 'size=500') 'Reseller customers'
}

function Get-GdapRelationships($Context) {
    Invoke-SourceJobs $Context (New-SourceJob Relationships) 'GDAP relationships'
}

function Get-GdapAccessAssignments($Context,$Relationships) {
    $jobs = foreach ($r in $Relationships) {
        if ($r.id -notmatch '^[a-zA-Z0-9-]+$') { Set-EvidenceGap $Context Assignments 'Invalid relationship identifier'; continue }
        foreach ($source in 'Assignments','Requests','Operations') { New-SourceJob $source $r.id }
    }
    if ($jobs) { Invoke-SourceJobs $Context $jobs 'GDAP assignments and history' }
}

function Get-DirectoryRoleDefinitions($Context,[switch]$FromCollectedData) {
    if (!$FromCollectedData) { Invoke-SourceJobs $Context (New-SourceJob Roles) 'Directory role definitions' }
    foreach ($role in (Get-SourceData $Context Roles)) {
        if ($role.id) { $Context.RoleNames[$role.id]=$role.displayName }
    }
}

function Get-AdminAgentsGroup($Context,[switch]$FromCollectedData) {
    $id=$Context.Options.AdminAgentsGroupId
    $select='$select=id,securityEnabled,displayName'
    $pinned=($id -and $id -ne [guid]::Empty)
    $source=if ($pinned) { 'AdminById' } else { 'AdminLookup' }
    if (!$pinned) {
        $filter="(displayName eq 'AdminAgents' or displayName eq 'Admin Agents') and securityEnabled eq true"
        $select+='&$filter='+[uri]::EscapeDataString($filter)
    }
    if (!$FromCollectedData) { Invoke-SourceJobs $Context (New-SourceJob $source ([string]$id) $select) 'AdminAgents' }
    $found=@(Get-SourceData $Context $source | Where-Object {
        $_.securityEnabled -and ($_.id -as [guid]) -and
        (($pinned -and $_.id -eq $id) -or (!$pinned -and $_.displayName -in 'AdminAgents','Admin Agents'))
    })
    $complete=($Context.Sources[$source][0].Status -eq 'Complete')
    $resolution=if (!$complete -or $found.Count -ne 1) { 'Unresolved or ambiguous' }
                elseif ($pinned) { 'Operator-supplied ID validated as security group' }
                else { 'Unique display name only. Verify object ID independently.' }
    $Context.Admin=@{Id=''; Name=''; Resolution=$resolution; Verified=($complete -and $pinned -and $found.Count -eq 1)}
    if ($complete -and $found.Count -eq 1) {
        $Context.Admin.Id=$found[0].id; $Context.Admin.Name=$found[0].displayName
    } else { Set-EvidenceGap $Context $source $resolution }
}

function Get-PrivilegedGroupMembers($Context,$Ids) {
    $jobs=foreach ($id in $Ids) {
        if (!($id -as [guid])) { Set-EvidenceGap $Context Group 'Invalid group identifier'; continue }
        New-SourceJob Group $id '$select=id,displayName,securityEnabled&$expand=members($select=id,displayName)'
        New-SourceJob Direct $id
        New-SourceJob Transitive $id
    }
    if ($jobs) { Invoke-SourceJobs $Context $jobs 'Privileged security groups' }
}

function Get-PartnerCenterAuditRecords($Context) {
    $period=$Context.Period
    $now=$Context.AsOf
    $oldest=$now.Date.AddDays(-90)
    $day=$period.Start.Date
    if ($day -lt $oldest) {
        Set-EvidenceGap $Context PartnerAudit 'Outside 90-day retention' '' $period.Start $(if ($oldest -lt $period.End) { $oldest } else { $period.End })
        $day=$oldest
    }
    if ($period.End -gt $now) { Set-EvidenceGap $Context PartnerAudit 'Period extends beyond collection' '' $now $period.End }
    $jobs=while ($day -lt $period.End -and $day -le $now.Date) {
        $next=$day.AddDays(30)
        if ($next -gt $period.End) { $next=$period.End.Date; if ($period.End.TimeOfDay.Ticks) { $next=$next.AddDays(1) } }
        if ($next -gt $now.Date.AddDays(1)) { $next=$now.Date.AddDays(1) }
        $from=$day.ToString('yyyy-MM-dd'); $end=$next.AddDays(-1).ToString('yyyy-MM-dd')
        New-SourceJob PartnerAudit "$from..$end" "startDate=$from&endDate=$end" $day $next
        $day=$next
    }
    if ($jobs) { Invoke-SourceJobs $Context $jobs 'Partner Center audit windows' }
}

function Get-EntraLogSource($Context,[string]$Source,[string]$EventType='') {
    $period=$Context.Period
    $auth=$Context.Session.Auth.Graph
    $permitted=($auth.Permissions -contains 'AuditLog.Read.All' -or ($Source -eq 'Directory' -and $auth.Permissions -contains 'Directory.Read.All'))
    $reason=if ($Context.Options.SkipEntraLogs) { 'Skipped by operator' }
        elseif ($Source -eq 'Preview' -and !$Context.Options.IncludePreviewSignIns) { 'Preview disabled' }
        elseif ($auth.Permissions.Count -and !$permitted) { 'Read permission absent from token' }
    if ($reason) { Set-EvidenceGap $Context $Source $reason $EventType $period.Start $period.End; return }
    $start=$period.Start; $until=$period.End
    $oldest=$Context.AsOf.AddDays(-30)
    if ($start -lt $oldest) {
        Set-EvidenceGap $Context $Source 'Outside native log retention' $EventType $start $(if ($oldest -lt $until) { $oldest } else { $until })
        $start=$oldest
    }
    if ($Context.Options.GraphOnly -and $start -ge $Context.AsOf) {
        Set-EvidenceGap $Context $Source 'Period starts after collection' $EventType $start $until
        return
    }
    if ($until -gt $Context.AsOf) { $until=$Context.AsOf }
    $field=$script:Sources[$Source][4]
    # Probe the first real window before scheduling more. A denial must not fan out.
    $jobs=while ($start -lt $until) {
        $next=$start.AddDays(1)
        if ($next -gt $until) { $next=$until }
        $filter="$field ge $($start.ToString('o')) and $field le $($next.ToString('o'))"
        if ($EventType) { $filter+=" and signInEventTypes/any(t: t eq '$EventType')" }
        New-SourceJob $Source "$EventType $($start.ToString('yyyy-MM-dd'))" ('$filter='+[uri]::EscapeDataString($filter)) $start $next
        $start=$next
    }
    if (!$jobs) { return }
    $jobs=@($jobs)
    Invoke-SourceJobs $Context $jobs[0] "Entra $Source"
    if ($jobs.Count -gt 1) {
        if ($Context.Stats[-1].Status -in 'Sign-in license unavailable (P1/P2 or B2C restriction)','Permission denied','Expired','Authentication failed','Azure CLI renewal failed') {
            Set-EvidenceGap $Context $Source 'Remaining windows unavailable' $EventType $jobs[1].From $until
        } else { Invoke-SourceJobs $Context $jobs[1..($jobs.Count-1)] "Entra $Source" }
    }
}

function Get-EntraSignInLogs($Context) {
    Get-EntraLogSource $Context SignIns
    if ($Context.Options.IncludePreviewSignIns) {
        foreach ($type in 'nonInteractiveUser','servicePrincipal','managedIdentity') { Get-EntraLogSource $Context Preview $type }
    } elseif (!$Context.Options.GraphOnly) { Get-EntraLogSource $Context Preview }
}

function Get-EntraDirectoryAuditLogs($Context) { Get-EntraLogSource $Context Directory }

function Get-CustomerApplicationConsents($Context) {
    # Microsoft documents POST and DELETE here, neither can be used to inspect current grants.
    Set-EvidenceGap $Context ConsentInventory 'Unsupported with two partner tokens'
    Set-EvidenceGap $Context ConsentHistory 'Exhaustive consent history unavailable' '' $Context.Period.Start $Context.Period.End
}
