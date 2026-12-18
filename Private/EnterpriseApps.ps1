# A service principal represents the tenant-local instance of an application.
# Inventory and grant timestamps cannot establish the date it was added.
$script:EnterpriseSelect=@{
    EnterpriseProfile='$select=id,appId,displayName,accountEnabled,appRoleAssignmentRequired,appOwnerOrganizationId,servicePrincipalType,verifiedPublisher,preferredSingleSignOnMode,signInAudience'
    EnterpriseOwners='$select=id,displayName'
    EnterpriseRoles='$select=id,principalId,resourceId,resourceDisplayName,appRoleId,createdDateTime'
    EnterpriseDelegated='$select=id,clientId,resourceId,consentType,principalId,scope'
    EnterpriseResource='$select=id,appId,displayName,appRoles'
}

function Get-EnterpriseGuid($Value) {
    $id=$Value -as [guid]
    if ($id -and $id -ne [guid]::Empty) { $id.ToString() }
}

function Get-EnterpriseProperty($Value) {
    if ($Value -is [string] -and $Value -match '^\s*[\["]') {
        try { $Value=Read-JsonText $Value } catch { return }
    }
    if ($Value -is [array]) {
        if ($Value.Count -ne 1) { return }
        $Value=$Value[0]
    }
    if ($Value -is [string] -or $Value -is [bool]) { return $Value }
}

function Add-EnterpriseAppEvent($Context,$Event,$Record) {
    $targets=@($Record.targetResources | Where-Object { $_.type -match '^Service ?Principal$' })
    $target=if ($targets.Count -eq 1) { $targets[0] }
    $ids=@{}; $ownerTenant=@{}; $provision=$enabled=$type=$null
    foreach ($p in $target.modifiedProperties) {
        if ($p.displayName -notin 'AppPrincipalId','AppId','ServicePrincipal.AppId','ServicePrincipalType','AccountEnabled','AppOwnerOrganizationId') { continue }
        $value=Get-EnterpriseProperty $p.newValue
        switch ($p.displayName) {
            'AccountEnabled' { $enabled=$value }
            'ServicePrincipalType' { $type=$value }
            'AppOwnerOrganizationId' { $id=Get-EnterpriseGuid $value; if ($id) { $ownerTenant[$id]=$true } }
            default { $id=Get-EnterpriseGuid $value; if ($id) { $ids[$id]=$true } }
        }
    }
    foreach ($p in $Record.additionalDetails) {
        switch ($p.key) {
            'AppId' { $id=Get-EnterpriseGuid $p.value; if ($id) { $ids[$id]=$true } }
            'AppOwnerOrganizationId' { $id=Get-EnterpriseGuid $p.value; if ($id) { $ownerTenant[$id]=$true } }
            'ServicePrincipalProvisioningType' { $provision=$p.value }
            'ServicePrincipalType' { if (!$type) { $type=$p.value } }
        }
    }
    # Keep actor and target identifiers separate. No join on names or IP addresses.
    $Context.Enterprise.Events.Add([pscustomobject]@{
        TimeUtc=$Event.Time; Operation=$Event.Operation; Result=$Event.Result; RecordId=$Event.Id
        CorrelationId=$Event.Correlation; AuditLink=$Context.Tables[11].Count; Reason=$Record.resultReason
        User=if ($Event.User) { $Event.User } else { $Record.initiatedBy.user.displayName }
        UserObjectId=$Event.UserId; DirectIP=$Event.IP; CreatorApp=$Event.AppName
        CreatorAppId=$Event.App; CreatorPrincipalId=$Event.Principal
        ObjectId=Get-EnterpriseGuid $target.id; TargetName=$target.displayName; TargetCount=$targets.Count
        ClientId=if ($ids.Count -eq 1) { @($ids.Keys)[0] }
        HomeTenant=if ($ownerTenant.Count -eq 1) { @($ownerTenant.Keys)[0] }
        Conflict=($ids.Count -gt 1 -or $ownerTenant.Count -gt 1)
        Provisioning=$provision; EnabledAtCreation=$enabled; PrincipalType=$type
    })
}

function Request-EnterpriseData($Context,$Ids,$Sources,[switch]$FromCollectedData) {
    if ($FromCollectedData) { return }
    $perms=$Context.Session.Auth.Graph.Permissions
    $appRead=$perms | Where-Object { $_ -in 'Application.Read.All','Directory.Read.All','Application.ReadWrite.All',
        'Directory.ReadWrite.All','Application.ReadWrite.OwnedBy' } | Select-Object -First 1
    $grantRead=$perms | Where-Object { $_ -in 'Directory.Read.All','Directory.ReadWrite.All',
        'DelegatedPermissionGrant.ReadWrite.All' } | Select-Object -First 1
    $jobs=foreach ($id in $Ids) {
        if (!(Get-EnterpriseGuid $id)) { continue }
        foreach ($source in $Sources) {
            $canRead=if ($source -eq 'EnterpriseDelegated') { $grantRead } else { $appRead }
            if ($perms.Count -and !$canRead) {
                Set-EvidenceGap $Context $source 'Read permission absent from token' $id
                continue
            }
            New-SourceJob $source $id $script:EnterpriseSelect[$source]
        }
    }
    if ($jobs) { Invoke-SourceJobs $Context $jobs 'Enterprise application details' }
}

function Get-EnterprisePartitions($Context,$Sources) {
    $lookup=@{}
    foreach ($source in $Sources) {
        foreach ($part in $Context.Sources[$source]) {
            $id=Get-EnterpriseGuid $part.Scope
            if (!$id) { continue }
            $unique=@{}
            foreach ($value in (Read-EvidenceRows $part)) {
                $key=Get-EvidenceKey $source $value
                if (!$unique.ContainsKey($key)) { $unique[$key]=$value }
            }
            $lookup["$source|$id"]=@{
                Status=$part.Status; AsOf=ConvertTo-UtcInstant $part.Collected
                Values=@($unique.Values | Sort-Object id); Count=$unique.Count
            }
        }
    }
    return $lookup
}

function Get-EnterpriseReadLabel($Partition) {
    if (!$Partition) { return 'Not collected' }
    if ($Partition.Status -eq 'Complete') { return $Partition.Count }
    if ($Partition.Count) { return "$($Partition.Count) · partial" }
    return 'Unavailable'
}

function Add-EnterpriseAccessRows($Context,$App,$Reads,$Resources,[int]$ParentIndex) {
    $first=$Context.Tables[29].Count
    $scopeCount=0
    foreach ($source in 'EnterpriseOwners','EnterpriseRoles','EnterpriseDelegated') {
        $read=$Reads["$source|$($App.ServicePrincipalId)"]
        foreach ($entry in $read.Values) {
            $resourceId=Get-EnterpriseGuid $entry.resourceId
            $resourceRead=$Resources["EnterpriseResource|$resourceId"]
            $resource=if ($resourceRead.Count) { $resourceRead.Values[0] }
            $resourceName=if ($resource.displayName) { $resource.displayName } else { $entry.resourceDisplayName }
            $permission=$subject=$subjectId=$kind=$resolution=$null
            $assigned=$null
            switch ($source) {
                'EnterpriseOwners' {
                    $kind='Owner'
                    $subject=if ($entry.displayName) { $entry.displayName } else { $entry.id }
                    $subjectId=$entry.id
                    $resolution=if ($entry.displayName) { 'Directory object' } else { 'Name unavailable' }
                }
                'EnterpriseRoles' {
                    $kind='Application permission'
                    $subject='Application'; $subjectId=$entry.principalId
                    $assigned=ConvertTo-UtcInstant $entry.createdDateTime
                    $role=@($resource.appRoles | Where-Object { $_.id -and $_.id -eq $entry.appRoleId })
                    if ($entry.appRoleId -eq [guid]::Empty.ToString()) {
                        $permission='Default access'; $resolution='No specific app role'
                    } elseif ($role.Count -eq 1 -and ($role[0].value -or $role[0].displayName)) {
                        $permission=if ($role[0].value) { $role[0].value } else { $role[0].displayName }
                        $resolution='Resource role ID matched'
                    } else { $permission=$entry.appRoleId; $resolution='Role name unavailable' }
                }
                'EnterpriseDelegated' {
                    $kind='Delegated grant'
                    $subject=if ($entry.consentType -eq 'AllPrincipals') { 'All users' }
                        elseif ($entry.principalId) { $entry.principalId } else { 'Not recorded' }
                    $subjectId=$entry.principalId; $permission=$entry.scope
                    $resolution=if ($resourceName) { 'Resource ID matched' } else { 'Resource name unavailable' }
                }
            }
            # Keep each grant ID for reconciliation while making individual
            # delegated scopes filterable. A missing scope still gets a row.
            $items=@($permission)
            if ($source -eq 'EnterpriseDelegated') {
                $items=@(([string]$permission -split '\s+') | Where-Object { $_ } | Sort-Object -CaseSensitive -Unique)
                $scopeCount+=$items.Count
                if (!$items.Count) { $items=@('Not recorded') }
            }
            foreach ($value in $items) {
                Add-ReportRow $Context 29 ([ordered]@{
                    EnterpriseApp=$App.EnterpriseApp; AccessType=$kind; OwnerOrScope=$subject
                    ResourceName=if ($resourceName) { $resourceName } else { $entry.resourceId }
                    Permission=$value; ConsentType=$entry.consentType; AssignedUtc=$assigned; SnapshotUtc=$read.AsOf
                    Resolution=$resolution; AppLink=$ParentIndex; ClientId=$App.ClientId; ServicePrincipalId=$App.ServicePrincipalId
                    SubjectId=$subjectId; ResourceId=$entry.resourceId; ResourceAppId=$resource.appId; AppRoleId=$entry.appRoleId
                    ObjectType=$entry.'@odata.type'; RecordId=$entry.id; Source=$source; Status=$read.Status
                    PartnerTenantId=$Context.Partner.Tenant
                })
            }
        }
    }
    $grants=$Reads["EnterpriseDelegated|$($App.ServicePrincipalId)"]
    $App.ScopesNow=if ($grants.Status -eq 'Complete') { $scopeCount }
        elseif ($scopeCount) { "$scopeCount · partial" } else { 'Unavailable' }
    if ($Context.Tables[29].Count -gt $first) { return $first }
}

function Import-EnterpriseApps($Context,[switch]$FromCollectedData) {
    $data=$Context.Enterprise
    if ($data.Resolved) { return }
    $data.Resolved=$true
    if (!$data.Events.Count) { return }

    # GETs are scoped to unambiguous in-period successful additions, once per
    # service principal. Historical events survive even if today's GET fails.
    $candidates=@{}
    foreach ($event in $data.Events) {
        if ($event.ObjectId -and !$event.Conflict -and $event.TimeUtc -and $event.TimeUtc -le $Context.AsOf -and
            $event.Result -eq 'Succeeded' -and (!$event.PrincipalType -or $event.PrincipalType -in 'Application','Legacy')) {
            Add-ToIndex $candidates $event.ObjectId $event
        }
    }
    Request-EnterpriseData $Context $candidates.Keys 'EnterpriseProfile' -FromCollectedData:$FromCollectedData
    $profiles=Get-EnterprisePartitions $Context 'EnterpriseProfile'
    $eligible=@{}
    foreach ($id in $candidates.Keys) {
        $profile=$profiles["EnterpriseProfile|$id"]
        if ($profile.Status -ne 'Complete' -or $profile.Count -ne 1) { continue }
        $app=$profile.Values[0]
        if ((Get-EnterpriseGuid $app.id) -ne $id -or $app.servicePrincipalType -notin 'Application','Legacy') { continue }
        foreach ($candidate in $candidates[$id]) {
            if ($candidate.ClientId -and $app.appId -and $candidate.ClientId -ne (Get-EnterpriseGuid $app.appId)) { continue }
            if ($candidate.HomeTenant -and $app.appOwnerOrganizationId -and $candidate.HomeTenant -ne (Get-EnterpriseGuid $app.appOwnerOrganizationId)) { continue }
            $eligible[$id]=$true
        }
    }
    $accessSources=@('EnterpriseOwners','EnterpriseRoles','EnterpriseDelegated')
    Request-EnterpriseData $Context $eligible.Keys $accessSources -FromCollectedData:$FromCollectedData
    $reads=Get-EnterprisePartitions $Context $accessSources
    $apiIds=@{}
    foreach ($id in $eligible.Keys) {
        foreach ($source in 'EnterpriseRoles','EnterpriseDelegated') {
            foreach ($entry in $reads["$source|$id"].Values) {
                $resourceId=Get-EnterpriseGuid $entry.resourceId
                if ($resourceId) { $apiIds[$resourceId]=$true }
            }
        }
    }
    Request-EnterpriseData $Context $apiIds.Keys 'EnterpriseResource' -FromCollectedData:$FromCollectedData
    $resources=Get-EnterprisePartitions $Context 'EnterpriseResource'

    $registrations=@{}; $n=0
    foreach ($reg in (Read-ReportRows $Context 19)) {
        $client=Get-EnterpriseGuid $reg.ClientId
        if ($client -and $reg.Source -like 'Entra *' -and $reg.Result -in 'Registered','Succeeded') {
            Add-ToIndex $registrations $client $n
        }
        $n++
    }
    $seen=@{}
    foreach ($event in ($data.Events | Sort-Object TimeUtc,RecordId)) {
        $id=$event.ObjectId
        $profile=$profiles["EnterpriseProfile|$id"]
        $current=if ($profile.Count -eq 1) { $profile.Values[0] }
        $conflict=$event.Conflict -or ($current -and (
            ((Get-EnterpriseGuid $current.id) -ne $id) -or
            ($event.ClientId -and $current.appId -and $event.ClientId -ne (Get-EnterpriseGuid $current.appId)) -or
            ($event.HomeTenant -and $current.appOwnerOrganizationId -and $event.HomeTenant -ne (Get-EnterpriseGuid $current.appOwnerOrganizationId))
        ))
        if ($conflict -or $event.Result -ne 'Succeeded' -or !$event.TimeUtc -or $event.TimeUtc -gt $Context.AsOf) { $current=$null }
        $type=$event.PrincipalType ?? $current.servicePrincipalType
        $ownerTenant=$event.HomeTenant ?? (Get-EnterpriseGuid $current.appOwnerOrganizationId)
        $client=$event.ClientId ?? (Get-EnterpriseGuid $current.appId)
        $evidence=if ($event.Result -ne 'Succeeded') { 'Attempt' }
            elseif (!$event.TimeUtc -or $event.TimeUtc -gt $Context.AsOf) { 'Time unconfirmed' }
            elseif (!$id) { 'Target unconfirmed' }
            elseif ($conflict) { 'Identifier conflict' }
            elseif (!$type) { 'Type unconfirmed' }
            elseif ($type -notin 'Application','Legacy') { 'Other service principal' }
            elseif ($seen.ContainsKey($id)) { 'Repeated addition record' }
            else { 'Added' }
        $counted=$evidence -eq 'Added'
        if ($counted) { $seen[$id]=$true; $data.Added++ }
        if ($evidence -in 'Type unconfirmed','Target unconfirmed','Identifier conflict','Time unconfirmed') { $data.Unverified++ }
        $origin=if (!$ownerTenant -or !$Context.Partner.Tenant) { 'Unknown' }
            elseif ($ownerTenant -eq $Context.Partner.Tenant) { 'This tenant' } else { 'External tenant' }
        $linked=if ($client -and !$conflict -and $counted -and $origin -ne 'External tenant' -and $registrations[$client].Count -eq 1) {
            $registrations[$client][0]
        }
        $name=if ($event.TargetName) { $event.TargetName } elseif ($current.displayName) { $current.displayName }
            elseif ($id) { $id } else { 'Not recorded' }
        $row=[ordered]@{
            EnterpriseApp=$name; TimeUtc=$event.TimeUtc; User=$event.User; DirectIP=$event.DirectIP
            CreatorApp=if ($event.CreatorApp) { $event.CreatorApp } elseif ($event.CreatorAppId) { $event.CreatorAppId } else { $event.CreatorPrincipalId }
            Result=$event.Result; Addition=$evidence; Origin=$origin; Provisioning=$event.Provisioning
            PrincipalType=$type; ClientId=$client; ServicePrincipalId=$id; HomeTenantId=$ownerTenant
            Publisher=if ($current.verifiedPublisher.displayName) { $current.verifiedPublisher.displayName } elseif ($current) { 'Not reported' }
            VerifiedPublisherId=$current.verifiedPublisher.verifiedPublisherId
            EnabledAtCreation=$event.EnabledAtCreation; EnabledNow=$current.accountEnabled
            AssignmentRequired=$current.appRoleAssignmentRequired; SsoMode=$current.preferredSingleSignOnMode
            SignInAudience=$current.signInAudience; CurrentName=$current.displayName
            OwnersNow=$null; RolesNow=$null; GrantsNow=$null; ScopesNow=$null; AccessLink=$null
            RegistrationLink=$linked; AuditLink=$event.AuditLink
            ProfileStatus=if ($conflict) { 'Identifier conflict' } elseif ($profile) { $profile.Status } else { 'Not collected' }
            SnapshotUtc=$profile.AsOf; RecordId=$event.RecordId; UserObjectId=$event.UserObjectId
            CreatorAppId=$event.CreatorAppId; CreatorPrincipalId=$event.CreatorPrincipalId; Operation=$event.Operation
            CorrelationId=$event.CorrelationId; Reason=$event.Reason; TargetCount=$event.TargetCount
            PartnerTenantId=$Context.Partner.Tenant
        }
        if ($counted -and $eligible[$id]) {
            $row.OwnersNow=Get-EnterpriseReadLabel $reads["EnterpriseOwners|$id"]
            $row.RolesNow=Get-EnterpriseReadLabel $reads["EnterpriseRoles|$id"]
            $row.GrantsNow=Get-EnterpriseReadLabel $reads["EnterpriseDelegated|$id"]
            $row.AccessLink=Add-EnterpriseAccessRows $Context $row $reads $resources $Context.Tables[28].Count
        }
        Add-ReportRow $Context 28 $row
    }
    $data.Events.Clear()
}

function Write-ApplicationLinks($Context,$Sheet) {
    $review=$Context.DirectoryReview
    $enterprise=$Context.Enterprise
    $display=if ($review.Status -in 'Unavailable','Excluded') { $review.Status }
        elseif ($enterprise.Unverified) { "$($enterprise.Added) added · $($enterprise.Unverified) to check" }
        elseif ($review.Status -eq 'Partial') { "$($enterprise.Added) added · partial" }
        else { "$($enterprise.Added) added" }
    Add-OverviewLink $Sheet 7 9 12 "Enterprise apps   /   $display" "'28_NewEnterpriseApps'!A1" 'DEF2EF'
    Add-OverviewLink $Sheet 7 13 16 "New app registrations   /   $($Context.Tables[19].Count) rows" "'19_NewAppRegistrations'!A1" 'E6EFF5'
}
