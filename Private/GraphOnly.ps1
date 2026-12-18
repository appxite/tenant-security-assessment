# A tenant-only investigation uses the Graph collectors shared with the CSP
# assessment. The internal profile is reused for consistent tenant validation.
function Get-GraphTenantProfile($Context) {
    Invoke-SourceJobs $Context (New-SourceJob Organization -Query '$select=id,displayName,verifiedDomains,countryLetterCode' -Fresh) 'Graph tenant'
    $org=Get-SourceData $Context Organization | Select-Object -First 1
    $cred=$Context.Session.Auth.Graph
    $tenant=Assert-TenantConsistency @($Context.Options.ExpectedPartnerTenantId,$Context.PreviousTenant,$cred.Tenant,$org.id)
    if ($Context.Session.Resume -and !($org.id -or $cred.Tenant)) { throw 'Cannot establish the Graph tenant for resume.' }
    if (!$org.id -and $Context.Sources.Organization[0].Status -eq 'Complete') {
        Set-EvidenceGap $Context Organization 'Tenant ID unavailable from organization response'
    }
    $domain=($org.verifiedDomains | Where-Object isDefault | Select-Object -First 1).name
    $Context.Partner=[pscustomobject]@{
        Tenant=$tenant; Domain=$domain; Country=$org.countryLetterCode
        Name=if ($org.displayName) { $org.displayName } elseif ($domain) { $domain } else { 'Entra tenant' }
        Verification=if ($org.id) { 'Directory tenant ID returned by Graph' } else { 'Organization identity unavailable' }
    }
}

function Resolve-GraphActivity($Context) {
    # Never infer the address of a directory action from a sign-in.
    $summary=@{SignIns=0;Failures=0;Audits=0;Users=@{};AuthenticationIPs=@{};DirectIPs=@{}
        SignInDays=@{}; AuditDays=@{}; Operations=@{}; Results=[ordered]@{Succeeded=0;Failed=0;Indeterminate=0}}
    foreach ($event in $Context.Events) {
        if (!$event.Time -or $event.Source -notin 'Directory','SignIns','Preview') { continue }
        $date=[TimeZoneInfo]::ConvertTimeFromUtc($event.Time,$Context.Period.Zone).ToString('yyyy-MM-dd')
        $directory=$event.Source -eq 'Directory'
        if ($directory) {
            $summary.Audits++; $summary.AuditDays[$date]++
            if ($event.Operation) { $summary.Operations[$event.Operation]++ }
            if ($event.IP) { $summary.DirectIPs[$event.IP]=$true }
            $attribution='Directory action'; $role='Initiator'
        } else {
            $summary.SignIns++; $summary.SignInDays[$date]++; $summary.Results[$event.Result]++
            if ($event.Result -eq 'Failed') { $summary.Failures++ }
            if ($event.IP) { $summary.AuthenticationIPs[$event.IP]=$true }
            if ($event.UserId -or $event.User) { $summary.Users[(Get-ActorKey $event)]=$true }
            $attribution='Authentication'; $role='Sign-in app'
        }
        if ($event.IP) { Add-Aggregate $Context.IPActivity $event.IP $event $event.Source $attribution }
        if ($event.App -and !$event.AppName) { $event.AppName=$Context.Apps[$event.App].displayName }
        $key=if ($event.App) { $event.App } elseif ($event.Principal) { "Object $($event.Principal)" }
             elseif ($event.AppName) { "Name $($event.AppName)" }
        if ($key) { Add-Aggregate $Context.AppActivity $key $event $event.Source $role }
    }
    foreach ($a in ($Context.IPActivity.Values | Sort-Object Count -Descending)) {
        Add-ReportRow $Context 12 ([ordered]@{
            IP=$a.Id; Source=$a.Source; Attribution=$a.Attribution; Operations=$a.Count
            Successful=$a.Successful; Failed=$a.Failed; FirstUtc=$a.First; LastUtc=$a.Last
            Users=($a.Users.Keys -join ', '); Applications=($a.Apps.Keys -join ', ')
        })
    }
    foreach ($a in ($Context.AppActivity.Values | Sort-Object Count -Descending)) {
        Add-ReportRow $Context 13 ([ordered]@{
            Name=$a.Name; Role=$a.Attribution; Operations=$a.Count; Successful=$a.Successful; Failed=$a.Failed
            ApplicationIdOrLabel=$a.Id; FirstUtc=$a.First; LastUtc=$a.Last; Source=$a.Source
            ObservedPrincipalIds=($a.Principals.Keys -join ', '); DirectoryPrincipalId=$Context.Apps[$a.Id].id
            DirectIPs=if ($a.Source -eq 'Directory') { $a.IPs.Keys -join ', ' }
            AuthenticationIPs=if ($a.Source -ne 'Directory') { $a.IPs.Keys -join ', ' }
            Users=($a.Users.Keys -join ', ')
        })
    }
    $Context.TenantActivity=$summary
}

function Add-GraphMethodology($Context) {
    $profile=$Context.Partner
    Add-Method $Context 'Tenant' "$($profile.Name) | $($profile.Tenant) | $($profile.Domain) | $($profile.Country). $($profile.Verification)."
    Add-Method $Context 'Scope' 'Microsoft Graph only. Partner Center, GDAP, AdminAgents, customer consent inventory, subscription analysis and CSP risk scoring are outside this assessment.'
    Add-Method $Context 'Graph logs' $(if ($Context.Options.SkipEntraLogs) { 'Sign-ins and directory audits excluded by the operator.' }
        elseif ($Context.Options.IncludePreviewSignIns) { 'Sign-ins include the optional beta event types. IDs are deduplicated across stable and preview reads.' }
        else { 'Stable Graph sign-ins and directory audits. Preview sign-ins were not requested.' })
    Add-CollectorCredential $Context Graph
    Add-Method $Context 'Collection completeness' 'Each requested source counts once. All partitions must complete with valid event times. Access, licensing, retention and available records can still limit coverage. Missing data cannot establish absence of activity.'
    Add-Method $Context 'Time' 'The dates include the first local midnight and exclude midnight after the last day. Details include events with unknown times for investigation. Activity totals use dated events. The directory review also lists rows with unknown times, which earn no points.'
    Add-Method $Context 'Addresses and apps' 'Sign-in addresses are authentication evidence. Direct addresses are captured by directory audits. Apps are grouped by source and client ID, falling back to object ID or display name where needed. Names alone may match several apps.'
    Add-Method $Context 'App registrations' 'Sheet 19 combines available Add application events, including failures, with current application objects created during the period. Inventory alone cannot identify the creator. A linked successful audit and matching inventory object appear together.'
    Add-Method $Context 'Registration sources' (Get-RegistrationCoverage $Context)
}

function Write-GraphOverview($Context,$Sheet) {
    $activity=$Context.TenantActivity
    $coverage=$Context.CoverageBySource
    $complete=@($coverage.Values | Where-Object { $_ }).Count
    $status=if ($Context.Partial) { 'Partial evidence' } else { 'Requested reads complete' }
    $fill=if ($Context.Partial) { 'FFF3DA' } else { 'DEF2EF' }
    $ink=if ($Context.Partial) { '79460D' } else { '075F60' }
    Set-Panel $Sheet 3 1 12 "Microsoft Graph only     /     $status     /     $complete of $($coverage.Count) sources complete" $fill $ink 11
    Add-OverviewLink $Sheet 3 13 16 'Review coverage' "'16_EvidenceCoverage'!A1" $fill
    $Sheet.Row(3).Height=25
    Write-DirectoryPanel $Context $Sheet

    $availability=@{}
    foreach ($source in 'SignIns','Directory','AppRegistrations','Preview') {
        $availability[$source]=[bool]($Context.Sources[$source] | Where-Object { $_.Status -eq 'Complete' -or $_.Count } | Select-Object -First 1)
    }
    $logs=if ($Context.Options.SkipEntraLogs) { 'Excluded' } else { 'Unavailable' }
    $signIns=$availability.SignIns -or $availability.Preview
    Write-Metric $Sheet 5 1 'Sign-ins observed' $(if ($signIns) { $activity.SignIns } else { $logs }) -Lead
    Write-Metric $Sheet 5 5 'Failed sign-ins' $(if ($signIns) { $activity.Failures } else { $logs }) -Lead
    Write-Metric $Sheet 5 9 'Directory events' $(if ($availability.Directory) { $activity.Audits } else { $logs }) -Lead
    Write-Metric $Sheet 5 13 'Collection completeness' $Context.Coverage -Lead -Percent
    Set-Panel $Sheet 7 1 8 'Activity totals use dated events. Review collection gaps before interpreting zeros.' 'FFFFFF' '26475E' 11 'Left' $false
    Write-ApplicationLinks $Context $Sheet
    $Sheet.Cells['A7'].Style.ShrinkToFit=$true
    $Sheet.Row(7).Height=25
    Write-SignInStrip $Context $Sheet
    Set-Panel $Sheet 9 1 8 'Investigation sheets' '214766' 'FFFFFF' 12
    Set-Panel $Sheet 9 9 16 'Graph sources' '116865' 'FFFFFF' 12
    $Sheet.Row(9).Height=24
    $r=10
    foreach ($n in 10,11,19,12,13,16,17,18) {
        $bg=if ($r%2) { 'F2F6F9' } else { 'E7EFF6' }
        Add-OverviewLink $Sheet $r 1 6 $script:PageTitles[$n] "'$($script:SheetNames[$n])'!A1" $bg
        $label=if ($n -eq 18) { 'Guide' } else { "$($Context.Tables[$n].Count.ToString('N0')) rows" }
        Set-Panel $Sheet $r 7 8 $label $bg '314E66' 10 'Right' $false
        $Sheet.Row($r).Height=23
        $r++
    }
    $names=[ordered]@{Organization='Tenant profile'; Directory='Directory audits'; SignIns='Sign-ins'
        Preview='Preview sign-ins'; AppRegistrations='Application inventory'; Applications='Service principal lookup'}
    $r=10
    foreach ($key in $names.Keys) {
        $bg=if ($r%2) { 'F2F9F8' } else { 'E6F3F0' }
        $label='Not requested'; $color='52667B'
        if ($coverage.ContainsKey($key)) {
            if ($coverage[$key]) { $label='Complete'; $color='0B6359' }
            else { $label='Review gap'; $color='894602'; $bg='FFF2DC' }
        }
        Set-Panel $Sheet $r 9 13 $names[$key] $bg '314E66' 11 'Left' $false
        Set-Panel $Sheet $r 14 16 $label $bg $color 10 'Right'
        $r++
    }
    $enterpriseSources=@($coverage.Keys | Where-Object { $_ -like 'Enterprise*' })
    if ($enterpriseSources.Count) {
        $completeReads=@($enterpriseSources | Where-Object { $coverage[$_] }).Count
        $statusFill=if ($completeReads -eq $enterpriseSources.Count) { 'E6F3F0' } else { 'FFF2DC' }
        Add-OverviewLink $Sheet 16 9 16 "Enterprise app details    /    $completeReads of $($enterpriseSources.Count) sources complete" "'16_EvidenceCoverage'!A1" $statusFill
    } else {
        Add-OverviewLink $Sheet 16 9 16 'View collection issues' "'17_CollectionErrors'!A1"
    }
    Add-OverviewLink $Sheet 17 9 16 'Read scope and limitations' "'18_Methodology'!A1"
    $Sheet.Row(18).Height=7
    Write-Metric $Sheet 19 1 'Sign-in users' $(if ($signIns) { $activity.Users.Count } else { $logs })
    Write-Metric $Sheet 19 5 'Distinct sign-in IPs' $(if ($signIns) { $activity.AuthenticationIPs.Count } else { $logs })
    Write-Metric $Sheet 19 9 'Distinct audit IPs' $(if ($availability.Directory) { $activity.DirectIPs.Count } else { $logs })
    Write-Metric $Sheet 19 13 'App registration rows' $(if ($availability.Directory -or $availability.AppRegistrations) { $Context.Tables[19].Count } else { 'Unavailable' })
    Set-Panel $Sheet 22 1 16 'A sign-in IP identifies an authentication event. Sheet 11 shows the direct IP when the directory audit records one.' 'FFFFFF' '39516A' 11 'Left' $false
    $Sheet.Cells['A22'].Style.ShrinkToFit=$true
    $Sheet.Row(21).Height=6; $Sheet.Row(22).Height=22; $Sheet.Row(23).Height=6
    Set-Panel $Sheet 34 1 16 'Observed activity in local time' '214766' 'FFFFFF' 12
    $Sheet.Row(34).Height=24
    $dailySignIns=[ordered]@{}; $dailyAudits=[ordered]@{}; $operations=[ordered]@{}
    foreach ($day in (@($activity.SignInDays.Keys)+@($activity.AuditDays.Keys) | Sort-Object -Unique)) {
        $dailySignIns[$day]=[int]$activity.SignInDays[$day]
        $dailyAudits[$day]=[int]$activity.AuditDays[$day]
    }
    foreach ($item in ($activity.Operations.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8)) {
        $operations[$item.Key]=$item.Value
    }
    Write-OverviewCharts $Sheet @(
        @{Title='Sign-ins by day'; Type='ColumnClustered'; Data=$dailySignIns; NoData=if (!$signIns) { $logs }}
        @{Title='Directory events by day'; Type='ColumnClustered'; Data=$dailyAudits}
        @{Title='Sign-in outcomes'; Type='ColumnClustered'; Data=$activity.Results; NoData=if (!$signIns) { $logs }}
        @{Title='Most frequent directory operations'; Type='BarClustered'; Data=$operations}
    )
    Add-OverviewLink $Sheet 64 13 16 'Back to overview' "'01_ExecutiveSummary'!A1" 'DEF2EF'
    $Sheet.View.FreezePanes(2,1)
}
