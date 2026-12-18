function Get-RelationshipSelection($Context) {
    $selected=@{}
    $seen=@{}
    foreach ($r in (Get-SourceData $Context Relationships)) {
        if (!$r.id -or $seen[$r.id]) { continue }
        $seen[$r.id]=$true
        $changes=if ($r.customer.tenantId) {
            foreach ($ev in $Context.History[$r.customer.tenantId]) {
                if ($ev.RelationshipId -eq $r.id -or $ev.New.id -eq $r.id -or $ev.Old.id -eq $r.id) { $ev }
            }
        }
        $window=Resolve-RelationshipWindow $Context $r $changes
        if ($window.Include) { $selected[$r.id]=@{Row=$r; Window=$window; Assignments=@{}; Updates=@{}; History=@{}} }
    }
    # Keep audit-only relationships when the event actually supplies the relationship ID and customer.
    foreach ($tenant in $Context.History.Keys) {
        $byId=@{}
        foreach ($ev in $Context.History[$tenant]) {
            if ($ev.Resource -ne 'granular_admin_relationship') { continue }
            $id=$ev.RelationshipId ?? $ev.New.id ?? $ev.Old.id
            if ($id -and !$seen[$id]) { Add-ToIndex $byId $id $ev }
        }
        foreach ($id in $byId.Keys) {
            $last=$byId[$id] | Where-Object Result -eq 'Succeeded' | Sort-Object Time | Select-Object -Last 1
            if (!$last) { continue }
            $state=$last.New ?? $last.Old
            $r=[pscustomobject]@{id=$id; customer=@{tenantId=$tenant;displayName=$last.CustomerName}
                status=$state.status; activatedDateTime=($state.activatedDateTime ?? $last.Activated); endDateTime=($state.endDateTime ?? $last.Expires)
                accessDetails=$state.accessDetails; displayName=($state.displayName ?? $state.name); createdDateTime=$state.createdDateTime}
            $window=Resolve-RelationshipWindow $Context $r $byId[$id]
            if ($window.Include) { $selected[$id]=@{Row=$r;Window=$window;AuditOnly=$true;Assignments=@{};Updates=@{};History=@{}} }
        }
    }
    return $selected
}

function Import-GdapHistory($Context,$Selected) {
    $owners=@{}
    foreach ($src in 'Assignments','Requests','Operations') {
        foreach ($stat in $Context.Sources[$src]) {
            $item=$Selected[$stat.Scope]
            if (!$item) { continue }
            if ($stat.Status -ne 'Complete') { $item.Gap=$true }
            foreach ($record in (Read-EvidenceRows $stat)) {
                if ($src -eq 'Assignments') {
                    if ($record.id) {
                        $item.Assignments[$record.id]=$record
                        $owners["$($item.Row.customer.tenantId)|$($record.id)"]=$stat.Scope
                    }
                    continue
                }
                $when=ConvertTo-UtcInstant $record.lastModifiedDateTime
                $data=ConvertFrom-Embedded $record.data
                $e=New-Activity $src $record $when
                $e.Tenant=$item.Row.customer.tenantId; $e.Kind='GDAP evidence'; $e.Operation=$record.operationType ?? $record.action
                $e.Result=Get-AuditResult $record.status; $e.Detail="Relationship $($stat.Scope), last modified, status $($record.status)"
                if ($when -and $when -ge $Context.Period.Start -and $when -lt $Context.Period.End) { $Context.Events.Add($e) }
                if ($record.operationType -eq 'delegatedAdminAccessAssignmentUpdate' -and $record.status -eq 'succeeded' -and $data.id -and $data.accessContainer.accessContainerId) {
                    $owners["$($e.Tenant)|$($data.id)"]=$stat.Scope
                    $e.New=$data
                    Add-ToIndex $item.Updates $data.id $e
                    if (!$item.Assignments[$data.id]) { $item.Assignments[$data.id]=$data; $item.History[$data.id]=$true }
                }
            }
        }
    }
    foreach ($tenant in $Context.History.Keys) {
        foreach ($ev in $Context.History[$tenant]) {
            if ($ev.Operation -notmatch '^granular_admin_access_assignment_' -or $ev.Result -ne 'Succeeded') { continue }
            $id=$ev.New.id ?? $ev.Old.id
            if (!$id) { continue }
            $rid=$owners["$tenant|$id"]
            if (!$rid -and $ev.RelationshipId -and $Selected[$ev.RelationshipId].Row.customer.tenantId -eq $tenant) {
                $rid=$ev.RelationshipId
                $Selected[$rid].Assignments[$id]=$ev.New ?? $ev.Old
                $Selected[$rid].History[$id]=$true
            }
            if (!$rid) { continue } # Do not infer the owning relationship from the customer alone.
            Add-ToIndex $Selected[$rid].Updates $id $ev
        }
    }
}

function Import-GroupEvidence($Context,$GroupIds) {
    foreach ($id in $GroupIds) {
        $Context.Groups[$id]=@{Id=$id; Name=''; Members=@{}; DirectUsers=@{}; Intervals=@{}; Gap=$false}
    }
    foreach ($src in 'Group','Direct','Transitive') {
        foreach ($stat in $Context.Sources[$src]) {
            $g=$Context.Groups[$stat.Scope]
            if (!$g) { continue }
            if ($stat.Status -ne 'Complete') { $g.Gap=$true }
            foreach ($row in (Read-EvidenceRows $stat)) {
                if ($src -eq 'Group') { $g.Name=$row.displayName; $list=$row.members }
                else { $list=@($row) }
                foreach ($member in $list) {
                    if (!$member.id) { continue }
                    $id=$member.id
                    if (!$g.Members[$id]) { $g.Members[$id]=@{Id=$id; Direct=$false; Transitive=$false; Expanded=$false} }
                    $m=$g.Members[$id]
                    if ($member.'@odata.type') { $m.Type=$member.'@odata.type' -replace '^#microsoft\.graph\.','' }
                    if ($member.displayName) { $m.Name=$member.displayName }
                    if ($member.userPrincipalName) { $m.UPN=$member.userPrincipalName }
                    if ($member.appId) { $m.App=$member.appId }
                    if ($src -eq 'Transitive') { $m.Transitive=$true } else { $m.Direct=$true }
                    if ($src -eq 'Group') { $m.Expanded=$true }
                    if ($m.Type -eq 'user') { $Context.Users[$id]=$m; if ($m.Direct) { $g.DirectUsers[$id]=$true } }
                }
            }
        }
    }
    foreach ($g in $Context.Groups.Values) {
        $changes=$Context.Membership[$g.Id]
        foreach ($uid in $changes.Keys) {
            $intervals=@(Get-MemberIntervals $changes[$uid])
            if ($intervals.Count) { $g.Intervals[$uid]=$intervals }
        }
    }
    $admin=$Context.Groups[$Context.Admin.Id]
    Add-ReportRow $Context 5 ([ordered]@{
        GroupId=$Context.Admin.Id; Name=$Context.Admin.Name; Identification=$Context.Admin.Resolution; VerifiedId=$Context.Admin.Verified
        DirectUsers=$admin.DirectUsers.Count; MembersObserved=$admin.Members.Count; PairedHistoricalUsers=$admin.Intervals.Count
        Limit='Current members do not establish historic access. Review 04 and 06.'
    })
    foreach ($g in $Context.Groups.Values) {
        $g.SharedNow=0
        foreach ($m in $g.Members.Values) {
            $both=($m.Type -eq 'user' -and $m.Direct -and $admin -and $admin.DirectUsers[$m.Id])
            if ($both) { $g.SharedNow++ }
            Add-ReportRow $Context 6 ([ordered]@{
                GroupId=$g.Id; GroupName=$g.Name; AdminAgents=($g.Id -eq $Context.Admin.Id); ObjectId=$m.Id; ObjectType=$m.Type
                DisplayName=$m.Name; UPN=$m.UPN; ApplicationId=$m.App; Direct=$m.Direct; TransitiveResult=$m.Transitive
                ExpandedResult=$m.Expanded; SameDirectAdminUser=[bool]$both; CurrentSnapshot=$true
                HistoricalIntervals=(Get-DetailText $g.Intervals[$m.Id])
                Authorization=if ($m.Type -ne 'user') { 'No delegated user proof' } elseif (!$m.Direct) { 'Nested or incompletely resolved' } else { 'User prerequisite evidence only' }
            })
        }
    }
}

function Get-AssignmentHistory($Item,$Assignment) {
    # Never backdate a snapshot. A successful activation/update with an explicit role set
    # and a subsequent bounding event for the same object can establish a historical slice.
    $open=$null
    foreach ($event in ($Item.Updates[$Assignment.id] | Sort-Object Time)) {
        if (!$event.Time) { continue }
        if ($event.Operation -in 'granular_admin_access_assignment_updated','granular_admin_access_assignment_deleted',
            'granular_admin_access_assignment_activated','delegatedAdminAccessAssignmentUpdate') {
            if ($open -and $open.Time -lt $event.Time) {
                [pscustomobject]@{Start=$open.Time; End=$event.Time; Record=$open.New; Evidence="$($open.Key) → $($event.Key)"}
            }
            $open=$null
            if ($event.Operation -ne 'granular_admin_access_assignment_deleted' -and
                ($event.Operation -eq 'granular_admin_access_assignment_activated' -or $event.New.status -eq 'active') -and
                $event.New.accessContainer.accessContainerId -and $event.New.accessDetails.unifiedRoles) { $open=$event }
        }
    }
}

function Write-AssignmentEvidence($Context,$Item,$C,$A,$Slice) {
    $rid=$Item.Row.id
    $groupId=[string]$A.accessContainer.accessContainerId
    $group=$Context.Groups[$groupId]
    $roles=@(Get-RoleIds $A)
    $caps=@(Get-RoleCapabilities $Context $roles)
    $relationshipRoles=@(Get-RoleIds $Item.Row)
    $strict=$false; $broad=$false
    foreach ($candidate in $caps) {
        if ($candidate.Strict -and $candidate.Id -in $relationshipRoles) { $strict=$true }
        if ($candidate.Broad) { $broad=$true }
    }
    $admin=($groupId -and $groupId -eq $Context.Admin.Id)
    $within=@(Get-WindowIntersection $Item.Window.Exposure.Segments @($Slice))
    $confirmed=($Slice -and $within.Count -and $Item.Window.Confidence -eq 'Confirmed' -and
        !$Item.Gap -and $A.accessContainer.accessContainerType -eq 'securityGroup')
    if ($confirmed -and !($roles | Where-Object { $_ -in $relationshipRoles -and $Context.RoleMap[$_].Broad })) { $confirmed=$false }
    $current=(!$Slice -and !$Item.History[$A.id] -and $A.status -eq 'active' -and
        $Item.Row.status -eq 'active' -and $A.accessContainer.accessContainerType -eq 'securityGroup')
    $potential=($current -and $strict -and $group.SharedNow -gt 0)
    $pathUsers=@{}
    if ($C -and $broad) {
        if ($groupId) {
            $C.Groups[$groupId]=$true
            if ($admin) { $C.Admin=$true } elseif ($Context.Admin.Id) { $C.OtherGroups[$groupId]=$group.Name ?? $groupId }
        }
        if ($potential) { $C.PathNow=$true }
        if (!$group -or $group.Gap) { $C.Gaps['Group visibility incomplete']=$true }
        if ($confirmed) {
            foreach ($interval in $within) { $C.Proven.Add($interval) }
            if ($strict -and $Context.Admin.Verified -and $group) {
                $agent=$Context.Groups[$Context.Admin.Id]
                foreach ($user in $group.Intervals.Keys) {
                    if (!$agent.Intervals[$user]) { continue }
                    $sameUser=Get-WindowIntersection $group.Intervals[$user] $agent.Intervals[$user]
                    foreach ($path in (Get-WindowIntersection $within $sameUser)) {
                        $C.Paths.Add(@{User=$user; Start=$path.Start; End=$path.End; Group=$groupId})
                        $pathUsers[$user]=$true
                    }
                }
            }
        }
    }
    $confidence=if ($confirmed) { 'Confirmed' } elseif ($Slice) { 'Partially confirmed' }
        elseif ($Item.Gap) { 'Unavailable due to retention or permission limitations' }
        elseif ($current) { 'Inferred from current configuration' } else { 'Unknown' }
    Add-ReportRow $Context 4 ([ordered]@{
        CustomerTenantId=$Item.Row.customer.tenantId; RelationshipId=$rid; AssignmentId=$A.id; Status=$A.status
        GroupId=$groupId; GroupName=$group.Name; ContainerType=$A.accessContainer.accessContainerType
        DirectAdminAgents=if ($Context.Admin.Id) { [bool]$admin }; AdminIdentification=$Context.Admin.Resolution; RoleIds=($roles -join ', '); Roles=($caps.Name -join ', ')
        StrictRole=$strict; BroaderPrivilege=$broad; ActiveNow=[bool]$current; SameUserCountNow=$group.SharedNow
        CurrentCandidate=[bool]$potential; HistoricalUserIds=($pathUsers.Keys -join ', '); HistoricalConfidence=$confidence
        StartUtc=$Slice.Start; EndUtc=$Slice.End; Evidence=$Slice.Evidence; CreatedUtc=(ConvertTo-UtcInstant $A.createdDateTime)
        ModifiedUtc=(ConvertTo-UtcInstant $A.lastModifiedDateTime); EffectiveAuthorization='Unestablished. Requires incident-time app, user, MFA and policy evidence.'
    })
}

function Resolve-GdapEvidence($Context,[switch]$FromCollectedData) {
    $selected=Get-RelationshipSelection $Context
    if (!$FromCollectedData) { Get-GdapAccessAssignments $Context @($selected.Values | Where-Object { !$_.AuditOnly } | ForEach-Object { $_.Row }) }
    Import-GdapHistory $Context $selected
    Get-AdminAgentsGroup $Context -FromCollectedData:$FromCollectedData
    $groups=@{}
    if ($Context.Admin.Id) { $groups[$Context.Admin.Id]=$true }
    foreach ($item in $selected.Values) {
        foreach ($a in $item.Assignments.Values) {
            $id=$a.accessContainer.accessContainerId
            if ($id -and $a.accessContainer.accessContainerType -eq 'securityGroup') { $groups[$id]=$true }
        }
        foreach ($updates in $item.Updates.Values) {
            foreach ($u in $updates) {
                $id=$u.New.accessContainer.accessContainerId
                if ($id -and $u.New.accessContainer.accessContainerType -eq 'securityGroup') { $groups[$id]=$true }
            }
        }
    }
    if (!$FromCollectedData) { Get-PrivilegedGroupMembers $Context @($groups.Keys) }
    Import-GroupEvidence $Context @($groups.Keys)
    foreach ($item in $selected.Values) {
        $r=$item.Row; $w=$item.Window; $x=$w.Exposure
        $ids=@(Get-RoleIds $r); $caps=@(Get-RoleCapabilities $Context $ids)
        $privileged=($true -in $caps.Broad); $strict=($true -in $caps.Strict)
        $c=Get-CustomerModel $Context $r.customer.tenantId $r.customer.displayName
        if ($c) {
            $c.Relationships++
            $c.History[$w.Confidence]=$true
            if ($privileged) {
                $c.Privileged++
                foreach ($cap in $caps) { if ($cap.Broad) { $c.Roles[$cap.Name]=$true } }
                foreach ($segment in $x.Segments) { $c.Windows.Add($segment) }
            }
            if ($item.Gap -or $item.AuditOnly) { $c.Gaps['GDAP history incomplete']=$true }
            if ($w.Confidence -ne 'Confirmed') { $c.Gaps['Uncertain relationship interval']=$true }
        }
        Add-ReportRow $Context 3 ([ordered]@{
            CustomerTenantId=$r.customer.tenantId; Customer=$r.customer.displayName; Domain=$c.Domain; RelationshipId=$r.id
            Name=$r.displayName; Status=$r.status; StrictRole=$strict; BroaderPrivilege=$privileged
            RoleIds=($ids -join ', '); Roles=($caps.Name -join ', '); AssignmentCount=$item.Assignments.Count
            CreatedUtc=(ConvertTo-UtcInstant $r.createdDateTime); ActivatedUtc=$w.Start; EndUtc=(ConvertTo-UtcInstant $r.endDateTime)
            TerminatedUtc=$w.Terminated; Duration=$r.duration; AutoExtend=$r.autoExtendDuration
            ModifiedUtc=(ConvertTo-UtcInstant $r.lastModifiedDateTime); OverlapStartUtc=$x.Start; OverlapEndUtc=$x.End
            Hours=$x.Hours; CalendarDays=$x.CalendarDays; Percent=$x.Percent; Continuity=$x.Continuity
            Confidence=$w.Confidence; AuditOnly=[bool]$item.AuditOnly; RoleHistory='Listed roles are snapshot or event data. See bounded assignment evidence in 04.'
        })
        foreach ($a in $item.Assignments.Values) {
            Write-AssignmentEvidence $Context $item $c $a $null
            foreach ($slice in (Get-AssignmentHistory $item $a)) { Write-AssignmentEvidence $Context $item $c $slice.Record $slice }
        }
    }
}
