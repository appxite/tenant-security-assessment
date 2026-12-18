function New-AssessmentModel($Context) {
    $Context.Customers=@{}
    $Context.Groups=@{}
    $Context.Users=@{}
    $Context.Apps=@{}
    $Context.RoleNames=@{}
    $Context.RoleMap=@{}
    foreach ($role in $Context.Roles.Definitions) {
        $Context.RoleMap[$role.Id]=$role
        $Context.RoleNames[$role.Id]=$role.Name
    }
    Initialize-SignInReview $Context
    $Context.EventIndex=@{}
    $Context.Events=[Collections.Generic.List[object]]::new()
    $Context.History=@{}
    $Context.Membership=@{}
    $Context.Links=@{}
    $Context.Actors=@{}
    $Context.AppActivity=@{}
    $Context.IPActivity=@{}
    $Context.Daily=@{}
    $Context.Tables=@{}
    $Context.Spool=Join-Path $Context.Session.Run ('work-'+[guid]::NewGuid().ToString('N'))
    $null=[IO.Directory]::CreateDirectory($Context.Spool)
    $Context.RegistrationEvents=[Collections.Generic.List[object]]::new()
    $Context.DirectorySteps=[Collections.Generic.List[object]]::new()
    $Context.DirectoryByActor=@{}
    $Context.DirectoryRegistrations=@{}
    $Context.DirectoryReview=@{Events=0; Successful=0; High=0; Counts=@{}; Resolved=$false}
    $Context.Enterprise=@{Events=[Collections.Generic.List[object]]::new(); Added=0; Unverified=0; Resolved=$false}
    foreach ($num in 2..29) {
        $Context.Tables[$num]=@{Rows=[Collections.Generic.List[object]]::new(); Count=0; Chunks=0}
    }
}

function Add-ReportRow($Context,[int]$Number,$Row) {
    $table=$Context.Tables[$Number]
    if (!$table.Headers) { $table.Headers=@($Row.psbase.Keys) }
    $table.Rows.Add([pscustomobject]$Row)
    $table.Count++
    # Bound report projection memory independently of the size of API payloads.
    if ($table.Rows.Count -ge 2000 -and $Number -ne 2) {
        $path=Join-Path $Context.Spool "$Number-$($table.Chunks).json"
        Write-AtomicText $path (ConvertTo-CompactJson $table.Rows.ToArray())
        $table.Chunks++
        $table.Rows.Clear()
    }
}

function Read-ReportRows($Context,[int]$Number) {
    $table=$Context.Tables[$Number]
    for ($i=0; $i -lt $table.Chunks; $i++) {
        $path=Join-Path $Context.Spool "$Number-$i.json"
        foreach ($row in (Read-JsonText ([IO.File]::ReadAllText($path)))) { $row }
    }
    foreach ($row in $table.Rows) { $row }
}

function Get-CustomerModel($Context,[string]$Id,[string]$Name='',[string]$Domain='') {
    if (!$Id) { return }
    if (!$Context.Customers.ContainsKey($Id)) {
        $Context.Customers[$Id]=@{
            Id=$Id; Name=''; Domain=''; Relationships=0; Privileged=0; Admin=$false; PathNow=$false
            Windows=[Collections.Generic.List[object]]::new(); Proven=[Collections.Generic.List[object]]::new()
            Paths=[Collections.Generic.List[object]]::new(); Events=[Collections.Generic.List[object]]::new()
            Roles=@{}; Groups=@{}; OtherGroups=@{}; History=@{}; Gaps=@{}; Activity=@{}
            Alerts=@{}; Indicators=@{}; ChangeCount=0; Increases=0; Decreases=0; Grants=0; FailedGrants=0
        }
    }
    $c=$Context.Customers[$Id]
    # Some relationship records use the tenant ID as the display name. Replace a
    # placeholder if another source for that tenant supplies a name, in either order.
    if ($Name -and (!$c.Name -or ($c.Name -eq $Id -and $Name -ne $Id))) { $c.Name=$Name }
    if (!$c.Domain -and $Domain) { $c.Domain=$Domain }
    return $c
}

function Get-EvidenceKey($Source,$Record) {
    $id=if ($Source -eq 'PartnerRequests') { $Record.requestId } else { $Record.id }
    if ($id) { return "$Source|$id" }
    return "$Source|sha256:$(Get-TextHash (ConvertTo-CompactJson $Record))"
}

function ConvertFrom-Embedded($Value) {
    if ($Value -is [string]) {
        if ($Value -notmatch '^\s*[\[\{]') { return }
        try { return Read-JsonText $Value }
        catch { return } # Keep the original sanitized string in the audit evidence.
    }
    return $Value
}

function Get-DetailText($Value) {
    if ($null -eq $Value -or $Value -is [string]) { return $Value }
    ConvertTo-CompactJson $Value
}

function Get-RoleIds($Value) {
    foreach ($role in $Value.accessDetails.unifiedRoles) { if ($role.roleDefinitionId) { [string]$role.roleDefinitionId } }
    if (!$Value.accessDetails.unifiedRoles) {
        foreach ($role in $Value.accessDetails.roles) { if ($role.id -as [guid]) { [string]$role.id } }
    }
}

function Get-RoleNames($Context,$Ids) {
    foreach ($id in $Ids) { if ($id) { $Context.RoleNames[$id] ?? $id } }
}

function Get-RoleCapabilities($Context,$Ids) {
    foreach ($id in $Ids) {
        if ($Context.RoleMap[$id]) { $Context.RoleMap[$id] }
        else {
            [pscustomobject]@{
                Id=$id; Name=($Context.RoleNames[$id] ?? $id); Strict=$false; Broad=$false
                Delegated='Unestablished'; Application='Unestablished'
                Reason='No documented Partner Center consent prerequisite. Review custom or unclassified rights separately.'
            }
        }
    }
}

function Resolve-HistoricalExposure($Period,$Intervals) {
    $clipped=foreach ($range in $Intervals) {
        if (!$range.Start -or !$range.End) { continue }
        $a=if ($range.Start -gt $Period.Start) { $range.Start } else { $Period.Start }
        $b=if ($range.End -lt $Period.End) { $range.End } else { $Period.End }
        if ($a -lt $b) { [pscustomobject]@{Start=$a; End=$b} }
    }
    $merged=[Collections.Generic.List[object]]::new()
    foreach ($r in ($clipped | Sort-Object Start,End)) {
        if (!$merged.Count -or $merged[-1].End -lt $r.Start) { $merged.Add($r) }
        elseif ($r.End -gt $merged[-1].End) { $merged[-1].End=$r.End }
    }
    $ticks=0L; $days=0; $previous=$null
    foreach ($r in $merged) {
        $ticks+=($r.End-$r.Start).Ticks
        $first=[TimeZoneInfo]::ConvertTimeFromUtc($r.Start,$Period.Zone).Date
        $last=[TimeZoneInfo]::ConvertTimeFromUtc($r.End.AddTicks(-1),$Period.Zone).Date
        $days+=($last-$first).Days+1
        if ($first -eq $previous) { $days-- }
        $previous=$last
    }
    [pscustomobject]@{
        Start=if ($merged.Count) { $merged[0].Start }
        End=if ($merged.Count) { $merged[-1].End }
        Hours=[math]::Round($ticks/[timespan]::TicksPerHour,6); CalendarDays=$days
        Percent=[math]::Round(100*$ticks/($Period.End-$Period.Start).Ticks,6); Segments=$merged.ToArray()
        Continuity=if (!$ticks) { 'None established' } elseif ($ticks -eq ($Period.End-$Period.Start).Ticks) { 'Full period' }
                   elseif ($merged.Count -eq 1) { 'Continuous partial' } else { 'Interrupted' }
    }
}

function Test-InWindow($When,$Intervals) {
    foreach ($r in $Intervals) { if ($When -ge $r.Start -and $When -lt $r.End) { return $true } }
    return $false
}

function Resolve-RelationshipWindow($Context,$Relationship,$Changes) {
    $start=ConvertTo-UtcInstant $Relationship.activatedDateTime
    $end=ConvertTo-UtcInstant $Relationship.endDateTime
    $terminated=$null; $ended=$null; $conflict=$false
    foreach ($change in ($Changes | Sort-Object Time)) {
        if ($change.Result -ne 'Succeeded') { continue }
        if (!$start -and $change.Activated) { $start=$change.Activated }
        switch ($change.Operation) {
            granular_admin_relationship_activated {
                if (!$start) { $start=$change.Time }
            }
            granular_admin_relationship_terminated { $terminated=$change.Time; $ended=$change.Time }
            granular_admin_relationship_expired { $ended=$change.Expired ?? $change.Time }
            {$_ -in 'extend_relationship','granular_admin_relationship_auto_extended'} {
                $newEnd=$change.Expires ?? (ConvertTo-UtcInstant $change.New.endDateTime)
                if (!$end -and $newEnd) { $end=$newEnd }
            }
        }
    }
    if ($ended) { $end=$ended }
    if ($Relationship.status -eq 'terminated' -and !$terminated -and $end -gt $Context.AsOf) { $end=$null }
    if (!$end -and $Relationship.status -eq 'active') { $end=$Context.AsOf }
    if ($end -gt $Context.AsOf) { $end=$Context.AsOf }
    if ($start -and $end -and $end -le $start) { $conflict=$true }
    $confidence=if ($conflict) { 'Unknown' }
        elseif ($start -and $end -and ($ended -or ($Relationship.activatedDateTime -and $Relationship.endDateTime -and $Relationship.status -in 'expired','active','expiring'))) { 'Confirmed' }
        elseif ($start -and $end) { 'Partially confirmed' }
        elseif ($Relationship.status -eq 'active') { 'Inferred from current configuration' }
        elseif ($Context.Period.Start -lt $Context.AsOf.AddDays(-90)) { 'Unavailable due to retention or permission limitations' }
        else { 'Unknown' }
    $exposure=Resolve-HistoricalExposure $Context.Period @(@{Start=$start; End=$end})
    $uncertain=(!$start -or !$end -or $conflict)
    $created=ConvertTo-UtcInstant $Relationship.createdDateTime
    $impossible=($created -and $created -ge $Context.Period.End) -or ($end -and $end -le $Context.Period.Start) -or ($start -and $start -ge $Context.Period.End)
    $include=($exposure.Segments.Count -gt 0 -or ($uncertain -and !$impossible -and ($Relationship.status -eq 'active' -or $Context.Options.IncludeInactiveRelationships)))
    [pscustomobject]@{Start=$start; End=$end; Terminated=$terminated; Exposure=$exposure; Confidence=$confidence; Include=$include}
}

function Get-MemberIntervals($Changes) {
    # Only paired, successful, object-specific directory changes establish an interval.
    $added=$null
    foreach ($event in ($Changes | Sort-Object Time)) {
        if ($event.Result -ne 'Succeeded') { continue }
        if ($event.Operation -eq 'Add member to group') { $added=$event }
        if ($event.Operation -eq 'Remove member from group' -and $added -and $event.Time -gt $added.Time) {
            [pscustomobject]@{Start=$added.Time; End=$event.Time; FromId=$added.Key; ToId=$event.Key}
            $added=$null
        }
    }
}

function Get-WindowIntersection($A,$B) {
    foreach ($x in $A) {
        foreach ($y in $B) {
            $s=if ($x.Start -gt $y.Start) { $x.Start } else { $y.Start }
            $e=if ($x.End -lt $y.End) { $x.End } else { $y.End }
            if ($s -and $e -and $s -lt $e) { [pscustomobject]@{Start=$s; End=$e} }
        }
    }
}
