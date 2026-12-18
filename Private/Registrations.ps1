# App object creation, partner-program registration and consent are separate operations.
# Capture the target explicitly. The event's applicationId can belong to the caller.
function Add-RegistrationEvent($Context,$Event,$Record,$NewState) {
    $entra=$Event.Source -eq 'Directory'
    $name=$objectId=$clientId=$null
    if ($entra) {
        $targets=@($Record.targetResources | Where-Object { $_.type -eq 'Application' })
        if ($targets.Count -eq 1) {
            $name=$targets[0].displayName
            $objectId=$targets[0].id
            $ids=@(foreach ($p in $targets[0].modifiedProperties) {
                if ($p.displayName -in 'AppId','Application.AppId') {
                    $v=([string]$p.newValue).Trim().Trim('"')
                    if ($v -as [guid]) { $v }
                }
            })
            if ($ids.Count -eq 1) { $clientId=$ids[0] }
        }
    } else {
        $name=$NewState.displayName ?? $NewState.applicationName
        $candidate=$NewState.appId ?? $NewState.applicationId
        if ($candidate -as [guid]) { $clientId=$candidate }
    }
    $Context.RegistrationEvents.Add([ordered]@{
        AppName=$name; TimeUtc=$Event.Time; Source=if ($entra) { 'Entra audit' } else { 'Partner Center' }
        Result=$Event.Result; User=$Event.User; DirectIP=$Event.IP; ClientId=$clientId; AppObjectId=$objectId
        SignInAudience=$null; RegisteredUtc=$null; CreatorApp=$Event.AppName; CreatorAppId=$Event.App
        UserObjectId=$Event.UserId; PartnerTenantId=$Context.Partner.Tenant; CustomerTenantId=$Event.Tenant
        Operation=$Event.Operation; OriginalStatus=if ($entra) { $Record.result } else { $Record.operationStatus }
        CorrelationId=$Event.Correlation; EvidenceId=$Event.Key; InventoryEvidenceId=$null
    })
}

function Get-RegistrationCoverage($Context) {
    $titles=[ordered]@{AppRegistrations='App inventory'; Directory='Entra audit'; PartnerAudit='Partner audit'}
    if ($Context.Options.GraphOnly) {
        $titles.Remove('PartnerAudit')
        if ($Context.Options.SkipEntraLogs) { $titles.Remove('Directory') }
    }
    $parts=foreach ($source in $titles.Keys) {
        $stats=$Context.Sources[$source]
        $outcome=if (!$stats) { 'not collected' }
            elseif ($stats | Where-Object { $_.Status -eq 'Complete' -or $_.Count } | Select-Object -First 1) {
                if ($stats | Where-Object { $_.Status -ne 'Complete' -or $_.MissingTimes } | Select-Object -First 1) { 'partial' }
                else { 'read' }
            } elseif ($stats[0].Status -eq 'Not in original acquisition') { 'not collected' }
            else { 'unavailable' }
        "$($titles[$source]) $outcome"
    }
    return $parts -join '    /    '
}

function Import-RegistrationEvidence($Context,[switch]$FromCollectedData) {
    $period=$Context.Period
    $permissions=$Context.Session.Auth.Graph.Permissions
    $canRead=$permissions | Where-Object { $_ -in 'Application.Read.All','Directory.Read.All','Application.ReadWrite.All',
        'Application.ReadWrite.OwnedBy','Directory.ReadWrite.All' } | Select-Object -First 1
    if (!$FromCollectedData) {
        if ($permissions.Count -and !$canRead) {
            Set-EvidenceGap $Context AppRegistrations 'Read permission absent from token'
        } else {
            $job=New-SourceJob AppRegistrations -Query '$select=id,appId,displayName,createdDateTime,signInAudience&$top=999'
            Invoke-SourceJobs $Context $job 'Tenant app registrations'
        }
    } elseif (!$Context.Sources.AppRegistrations) {
        Set-EvidenceGap $Context AppRegistrations 'Not in original acquisition'
    }
    $inventory=@{}
    foreach ($app in (Get-SourceData $Context AppRegistrations)) {
        if ($app.'@odata.type' -and $app.'@odata.type' -ne '#microsoft.graph.application') { continue }
        $time=ConvertTo-UtcInstant $app.createdDateTime
        if (!$time -or $time -lt $period.Start -or $time -ge $period.End -or $time -gt $Context.AsOf) { continue }
        $key=Get-EvidenceKey AppRegistrations $app
        if ($inventory.ContainsKey($key)) { continue }
        $inventory[$key]=[ordered]@{
            AppName=$app.displayName; TimeUtc=$time; Source='Entra inventory'; Result='Registered'
            User=$null; DirectIP=$null; ClientId=$app.appId; AppObjectId=$app.id
            SignInAudience=$app.signInAudience; RegisteredUtc=$time; CreatorApp=$null; CreatorAppId=$null
            UserObjectId=$null; PartnerTenantId=$Context.Partner.Tenant; CustomerTenantId=$null
            Operation='createdDateTime'; OriginalStatus=$null; CorrelationId=$null
            EvidenceId=$key; InventoryEvidenceId=$key
        }
    }
    # Keep every audit record, including failed attempts. Only collapse a snapshot
    # into a successful event when the application object ID matches unambiguously.
    $joined=@{}
    foreach ($event in $Context.RegistrationEvents) {
        if ($event.Source -ne 'Entra audit' -or $event.Result -ne 'Succeeded' -or !$event.AppObjectId) { continue }
        $key="AppRegistrations|$($event.AppObjectId)"
        $snapshot=$inventory[$key]
        if (!$snapshot -or ($event.ClientId -and $snapshot.ClientId -and $event.ClientId -ne $snapshot.ClientId)) { continue }
        if (!$event.AppName) { $event.AppName=$snapshot.AppName }
        if (!$event.ClientId) { $event.ClientId=$snapshot.ClientId }
        $event.Source='Entra audit + inventory'
        $event.RegisteredUtc=$snapshot.RegisteredUtc
        $event.SignInAudience=$snapshot.SignInAudience
        $event.InventoryEvidenceId=$snapshot.EvidenceId
        $joined[$key]=$true
    }
    foreach ($key in $inventory.Keys) {
        if (!$joined[$key]) { $Context.RegistrationEvents.Add($inventory[$key]) }
    }
    foreach ($row in ($Context.RegistrationEvents | Sort-Object { $_.TimeUtc },{ $_.EvidenceId })) {
        if (!$row.AppName) { $row.AppName='Not recorded' }
        Add-ReportRow $Context 19 $row
    }
    $Context.RegistrationEvents.Clear()
}
