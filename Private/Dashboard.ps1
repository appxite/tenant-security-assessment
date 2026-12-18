function Set-Panel($Sheet,$Row,$Left,$Right,$Text,$Fill,$Ink,$Size=11,$Align='Left',[bool]$Bold=$true) {
    $panel=$Sheet.Cells[$Row,$Left,$Row,$Right]
    if ($Right -gt $Left) { $panel.Merge=$true }
    Set-ReportBand $panel $Fill $Ink $Size
    $panel.Style.HorizontalAlignment=$Align
    if ($Align -ne 'Center') { $panel.Style.Indent=1 }
    $panel.Style.Font.Bold=$Bold
    $sheet.Cells[$Row,$Left].Value=$Text
}

function Add-OverviewLink($Sheet,$Row,$Left,$Right,$Text,$Address,$Fill='EEF5F8') {
    Set-Panel $Sheet $Row $Left $Right $Text $Fill '18597A' 11
    Set-InternalLink $Sheet.Cells[$Row,$Left] $Address $Text
    $Sheet.Cells[$Row,$Left].Style.ShrinkToFit=$true
}

function Write-Metric($Sheet,$Row,$Left,$Label,$Value,[switch]$Lead,[switch]$Percent) {
    $fill=if ($Left -in 1,9) { 'EDF4F8' } else { 'F5F8FA' }
    $ink='143855'
    if ($Lead -and $Left -eq 9) { $fill='DEF2EF'; $ink='06685F' }
    if ($Value -and $Label -match '^Operational · (Critical|High|Medium)$') {
        $band=$Matches[1]
        $fill=$script:PriorityColors[$band]
        if ($band -ne 'Medium') { $ink='FFFFFF' }
    }
    $labelInk=if ($ink -eq 'FFFFFF') { $ink } else { '3D566B' }
    $size=if ($Lead) { 22 } else { 16 }
    Set-Panel $Sheet $Row $Left ($Left+3) $Label $fill $labelInk 11 'Center'
    Set-Panel $Sheet ($Row+1) $Left ($Left+3) $Value $fill $ink $size 'Center'
    $Sheet.Cells[($Row+1),$Left].Style.Numberformat.Format=if ($Percent) { '0.0"%"' } else { '#,##0' }
    $Sheet.Row($Row).Height=20
    $Sheet.Row($Row+1).Height=if ($Lead) { 32 } else { 24 }
}

function Get-AxisCaption([string]$Label,[int]$Number,[int]$Rank) {
    # These are display labels only. The original source is on the evidence tab.
    if ($Number -eq 6) {
        $label=$label -replace ' \[[^\]]+\]$',''
        if (!$label) { $label='Unnamed customer' }
        if ($label.Length -gt 30) { $label=$label.Substring(0,29)+'…' }
        return "$Rank. $label"
    }
    if ($Label.Length -gt 30) { return $Label.Substring(0,12)+'…'+$Label.Substring($Label.Length-8) }
    return $Label
}

function Write-OverviewCharts($Sheet,$Charts) {
    $n=0
    foreach ($spec in $Charts) {
        $col=18+2*$n; $i=1
        if (!$spec.Data.Count) { $spec.Data['No observations']=0 }
        $any=$false
        foreach ($entry in $spec.Data.GetEnumerator()) {
            $Sheet.Cells[$i,$col].Value=Get-AxisCaption $entry.Key $n $i
            $Sheet.Cells[$i,($col+1)].Value=$entry.Value
            if ($entry.Value) { $any=$true }
            $i++
        }
        $Sheet.Column($col).Hidden=$true; $Sheet.Column($col+1).Hidden=$true
        $chart=$Sheet.Drawings.AddChart("Chart$n",[OfficeOpenXml.Drawing.Chart.eChartType]$spec.Type)
        $chart.Title.Text=if ($any) { $spec.Title } elseif ($spec.NoData) { "$($spec.Title)  ·  $($spec.NoData)" } else { "$($spec.Title)  ·  None observed" }
        $chart.Title.Font.Size=13; $chart.Title.Font.Bold=$true
        $chart.Title.Font.Color=Get-ReportColor '1B405B'
        $chart.RoundedCorners=$false
        $chart.ShowHiddenData=$true
        $series=$chart.Series.Add($Sheet.Cells[1,($col+1),($i-1),($col+1)],$Sheet.Cells[1,$col,($i-1),$col])
        $series.Fill.Color=Get-ReportColor $(if ($n -in 2,4,6) { '10827D' } else { '32658D' })
        $chart.Legend.Remove()
        $chart.Border.Fill.Color=Get-ReportColor 'E5EDF2'
        foreach ($axis in $chart.XAxis,$chart.YAxis) {
            $axis.MajorTickMark='None'; $axis.MinorTickMark='None'
            $axis.Font.Size=10; $axis.Font.Color=Get-ReportColor '3F586C'
            $axis.Border.Fill.Color=Get-ReportColor 'D1DEE8'
        }
        $chart.YAxis.MajorGridlines.Fill.Color=Get-ReportColor 'E1E9EF'
        $chart.YAxis.MinValue=0
        if (!$any) { $chart.YAxis.MaxValue=1; $chart.YAxis.MajorUnit=1 }
        elseif (($spec.Data.Values | Measure-Object -Maximum).Maximum -lt 6) { $chart.YAxis.MajorUnit=1 }
        $chart.SetPosition((35+14*[int][math]::Floor($n/2)),3,(8*($n%2)),5)
        $chart.SetSize(655,260)
        $n++
    }
}

function Write-Dashboard($Context,$Sheet) {
    $title=if ($Context.Options.GraphOnly) { 'Tenant security assessment' } else { 'CSP security assessment' }
    $Sheet.View.ShowGridLines=$false; $Sheet.View.ShowHeaders=$false
    $Sheet.TabColor=Get-ReportColor '132F49'
    $Sheet.Cells['A1:P91'].Style.Font.Name='Calibri'
    for ($i=1;$i -le 16;$i++) { $Sheet.Column($i).Width=12.2 }
    Set-Panel $Sheet 1 1 10 "$title     /     $($Context.Partner.Name)" '132F49' 'FFFFFF' 18
    Set-Panel $Sheet 1 11 16 $Context.Period.Label '132F49' 'DAECF6' 12 'Right'
    $Sheet.Cells['A1'].Style.ShrinkToFit=$true
    $Sheet.Row(1).Height=36
    $meta=@(
        if ($Context.Partner.Mpn) { "Partner ID $($Context.Partner.Mpn)" }
        if ($Context.Partner.Domain) { $Context.Partner.Domain }
        if ($Context.Partner.Country) { $Context.Partner.Country }
        if ($Context.Partner.Tenant) { "Tenant $($Context.Partner.Tenant)" }
    )
    Set-Panel $Sheet 2 1 12 ($meta -join '     /     ') '204461' 'E5EFF5' 10 'Left' $false
    Set-Panel $Sheet 2 13 16 "Generated $($Context.Generated.ToString('u'))" '204461' 'E5EFF5' 10 'Right' $false
    $Sheet.Cells['A2'].Style.ShrinkToFit=$true
    $Sheet.Row(2).Height=21
    if ($Context.Options.GraphOnly) { Write-GraphOverview $Context $Sheet; return }
    $data=Get-DashboardData $Context
    $cards=$data.Cards; $rows=$Context.Tables[2].Rows
    $unknown=$cards['Forensic unknown']
    $fill=if ($Context.Partial -or $unknown) { 'FFF3DA' } else { 'DEF2EF' }
    $ink=if ($Context.Partial -or $unknown) { '79460D' } else { '075F60' }
    $status=if ($Context.Partial) { 'Partial evidence' } else { 'Collection complete' }
    $notice=if ($unknown) { "$unknown forensic classifications are UNKNOWN. Operational scores rank observed activity only." }
        else { 'Zero observations cannot rule out activity.' }
    Set-Panel $Sheet 3 1 12 "$status     /     $notice" $fill $ink 11
    Set-Panel $Sheet 3 13 16 "Urgent review     $($data.Urgent)" $(if ($data.Urgent) {'FFE2D3'} else {$fill}) $ink 11 'Right'
    $Sheet.Row(3).Height=25
    Write-DirectoryPanel $Context $Sheet

    Write-Metric $Sheet 5 1 'Customers assessed' $cards['Customers assessed'] -Lead
    Write-Metric $Sheet 5 5 'Customers with privileged GDAP' $cards['Privileged GDAP'] -Lead
    Write-Metric $Sheet 5 9 'Customers with subscription changes' $cards['Subscription changes'] -Lead
    Write-Metric $Sheet 5 13 'Collection completeness' $cards['Collection completeness'] -Lead -Percent
    $changes=0; $overlap=0
    $active=for ($k=0;$k -lt $rows.Count;$k++) {
        $candidate=$rows[$k]
        $changes+=$candidate.SubscriptionChanges
        if ($candidate.SubscriptionChanges -and $candidate.PotentialHours) { $overlap++ }
        if ($candidate.Operations -or $candidate.RiskScore -or $candidate.UrgentReview) { [pscustomobject]@{Item=$candidate; Index=$k} }
    }
    # Use the same priority order as Customer review so every link retains its correct row.
    $highlights=@($active | Select-Object -First 5)
    Set-Panel $Sheet 7 1 8 "$changes subscription changes. $overlap customers also had potential privileged GDAP overlap." 'FFFFFF' '26475E' 11 'Left' $false
    $Sheet.Cells['A7'].Style.ShrinkToFit=$true
    Write-ApplicationLinks $Context $Sheet
    $Sheet.Row(7).Height=25
    Write-SignInStrip $Context $Sheet
    $distribution=$data.Charts[0].Data
    Set-Panel $Sheet 9 1 10 "Operational priority     /     $($distribution.CRITICAL) critical     $($distribution.HIGH) high     $($distribution.MEDIUM) medium     $($distribution.LOW) low     $($distribution.INFORMATIONAL) informational" '214766' 'FFFFFF' 12
    Set-Panel $Sheet 9 11 16 'Investigation sheets' '116865' 'FFFFFF' 12
    $Sheet.Row(9).Height=24
    Set-Panel $Sheet 10 1 4 'Customer' 'E6EFF5' '385166' 10
    Set-Panel $Sheet 10 5 6 'Operational Priority' 'E6EFF5' '385166' 10 'Center'
    Set-Panel $Sheet 10 7 8 'Subscription changes' 'E6EFF5' '385166' 10 'Right'
    Set-Panel $Sheet 10 9 10 'Risk Score' 'E6EFF5' '385166' 10 'Right'
    $shortcuts=@(2,3,8,12,16,17)
    # Resolve links using the same pagination as the customer worksheet.
    foreach ($r in 10..15) {
        $Sheet.Row($r).Height=22
        $alt=($r%2 -eq 0)
        $bg=if ($alt) { 'EDF7F6' } else { 'F6FBFB' }
        $target=$shortcuts[$r-10]
        Add-OverviewLink $Sheet $r 11 14 $script:PageTitles[$target] "'$($script:SheetNames[$target])'!A1" $bg
        Set-Panel $Sheet $r 15 16 "$($Context.Tables[$target].Count.ToString('N0')) rows" $bg '3D615E' 10 'Right' $false
        if ($r -eq 10) { continue }
        $bg=if ($alt) { 'F2F6F9' } else { 'FFFFFF' }
        if ($r-11 -ge $highlights.Count) {
            if ($r -eq 11) { Set-Panel $Sheet $r 1 10 'No customer activity observed in available records.' $bg '415D73' 11 'Left' $false }
            continue
        }
        $item=$highlights[$r-11]; $customer=$item.Item
        $label=if ($customer.Customer -and $customer.Customer.Length -lt 256 -and $customer.Customer -notmatch '[\x00-\x1F]') {
            "$($customer.Customer)$($Context.CustomerSuffixes[$customer.CustomerTenantId])"
        } else { "Customer row $($item.Index+5)" }
        $dest=Get-ReportCellAddress $Context 2 $item.Index
        Add-OverviewLink $Sheet $r 1 4 $label $dest $bg
        $ink=if ($customer.OperationalPriority -in 'HIGH','CRITICAL') { 'FFFFFF' } else { '23445A' }
        Set-Panel $Sheet $r 5 6 $customer.OperationalPriority $script:PriorityColors[$customer.OperationalPriority] $ink 10 'Center'
        Set-Panel $Sheet $r 7 8 $customer.SubscriptionChanges $bg '076C66' 11 'Right'
        Set-Panel $Sheet $r 9 10 $customer.RiskScore $bg '244764' 11 'Right'
        $Sheet.Cells[$r,9].Style.Numberformat.Format='0'
    }
    $Sheet.Row(16).Height=7
    $more=@(
        @('With GDAP','Customers with GDAP'),@('Privileged AdminAgents','Privileged AdminAgents'),
        @('Confirmed exposure','Confirmed exposure'),@('Successful grants','Customers with successful grants'),
        @('Both activities','With grants and subscription changes'),@('Unique request IPs','Unique request IPs'),
        @('Executing app IDs','Executing app IDs'),@('Failed requests','Failed requests'),
        @('Critical','Operational · Critical'),@('High','Operational · High'),@('Medium','Operational · Medium'),@('Forensic unknown','Forensic classification unknown')
    )
    for ($k=0;$k -lt $more.Count;$k++) {
        $r=17+2*[int][math]::Floor($k/4)
        Write-Metric $Sheet $r (1+4*($k%4)) $more[$k][1] $cards[$more[$k][0]]
    }
    $Sheet.Row(23).Height=7
    Set-Panel $Sheet 34 1 12 'Activity and operational priority' '214766' 'FFFFFF' 12
    Add-OverviewLink $Sheet 34 13 16 'Customer and supporting evidence' "'01_ExecutiveSummary'!I78"
    $Sheet.Row(34).Height=24
    Write-OverviewCharts $Sheet $data.Charts
    Set-Panel $Sheet 78 9 16 'Customer and supporting evidence' '214766' 'FFFFFF' 12
    for ($index=2;$index -le 19;$index++) {
        $line=79+(($index-2)%9); $col=if ($index -gt 10) {13} else {9}
        Add-OverviewLink $Sheet $line $col ($col+3) $script:PageTitles[$index] "'$($script:SheetNames[$index])'!A1"
        $Sheet.Row($line).Height=19
    }
    Add-OverviewLink $Sheet 88 13 16 'Back to overview' "'01_ExecutiveSummary'!A1" 'DEF2EF'
    $Sheet.View.FreezePanes(2,1)
}

function Write-DirectoryPanel($Context,$Sheet) {
    $review=$Context.DirectoryReview
    $available=$review.Status -in 'Complete','Partial'
    $status=$review.Status
    $tone=if ($status -eq 'Complete') { 'DEF2EF' } else { 'FFF3DA' }
    $summary=if ($available) { "$($review.Events) events   /   $($review.Successful) dated successes" } else { 'See evidence coverage' }
    $sequences=if ($available) { $Context.Tables[27].Count } else { '—' }
    $top=if ($review.Peak) { "$($review.Peak.Priority)   /   $($review.Peak.Score)" } else { 'No scored event' }
    $topFill=if ($review.Peak) { $script:PriorityColors[$review.Peak.Priority] } else { 'EDF4F8' }
    $topInk=if ($review.Peak.Priority -in 'HIGH','CRITICAL') { 'FFFFFF' } else { '214766' }
    $Sheet.Row(4).Height=25
    Add-OverviewLink $Sheet 4 1 4 "Directory review   /   $status" "'01_ExecutiveSummary'!A24" $tone
    Add-OverviewLink $Sheet 4 5 9 $summary "'16_EvidenceCoverage'!A1" 'EFF5F9'
    Add-OverviewLink $Sheet 4 10 13 "Suspicious sequences   /   $sequences" "'27_SuspiciousSequences'!A1" 'E6F3F0'
    Set-Panel $Sheet 4 14 16 "Peak   $top" $topFill $topInk 11 'Center'
    $Sheet.Cells['N4'].Style.ShrinkToFit=$true

    Set-Panel $Sheet 24 1 8 'Directory changes and sequences' '116865' 'FFFFFF' 12
    $headline=if ($available) { "$status audits    /    $($review.High) high or critical findings    /    Open a peak score for its evidence" }
        else { "Directory audits $status    /    No directory assessment possible" }
    Set-Panel $Sheet 24 9 16 $headline '116865' 'FFFFFF' 11 'Right'
    $Sheet.Cells['I24'].Style.ShrinkToFit=$true
    $Sheet.Row(24).Height=24
    foreach ($item in @(@(1,3,'Investigation'),@(4,4,'Rows'),@(5,5,'Succeeded'),@(6,8,'Peak priority and score'),@(9,13,'Initiating user or app at peak'),@(14,16,'Direct IP at peak'))) {
        Set-Panel $Sheet 25 $item[0] $item[1] $item[2] 'E3F0F0' '1A4D52' 10
        $Sheet.Cells[25,$item[0]].Style.ShrinkToFit=$true
    }
    $Sheet.Row(25).Height=21
    foreach ($n in 21..27) {
        $r=$n+5; $bg=if ($r%2) { 'F2F7F9' } else { 'FFFFFF' }
        $metrics=$review.Counts[$n]; $peak=$metrics.Peak
        $Sheet.Row($r).Height=22
        Add-OverviewLink $Sheet $r 1 3 $script:PageTitles[$n] "'$($script:SheetNames[$n])'!A1" $bg
        $count=if ($available) { $Context.Tables[$n].Count } else { '—' }
        $success=if ($available) { [int]$metrics.Successful } else { '—' }
        Set-Panel $Sheet $r 4 4 $count $bg '314E66' 11 'Right' $false
        Set-Panel $Sheet $r 5 5 $success $bg '116865' 11 'Right'
        if (!$peak) {
            Set-Panel $Sheet $r 6 16 $(if ($available) { 'No dated successful event' } else { $status }) $bg '53697B' 10 'Left' $false
            continue
        }
        $label="$($peak.Priority)    /    $($peak.Score)"
        $ink=if ($peak.Priority -in 'HIGH','CRITICAL') { 'FFFFFF' } else { '23445A' }
        Set-Panel $Sheet $r 6 8 $label $script:PriorityColors[$peak.Priority] $ink 10 'Center'
        Set-InternalLink $Sheet.Cells[$r,6] (Get-ReportCellAddress $Context $n $peak.Index) $label
        $Sheet.Cells[$r,6].Style.Font.Color.SetColor((Get-ReportColor $ink))
        $who=if ($peak.User -ne 'Not recorded') { $peak.User } elseif ($peak.ActorApp -ne 'Not recorded') { "App · $($peak.ActorApp)" } else { 'Not recorded' }
        foreach ($field in @(@(9,13,$who),@(14,16,$peak.DirectIP))) {
            $value=[string]$field[2]
            if ($value.Length -gt 120 -or $value -match '[\x00-\x1F]') { $value='See linked evidence' }
            Set-Panel $Sheet $r $field[0] $field[1] $value $bg '314E66' 10 'Left' $false
            $Sheet.Cells[$r,$field[0]].Style.ShrinkToFit=$true
        }
    }
    Set-Panel $Sheet 33 1 12 'One audit may appear on several sheets. Sequences show the final actor here. Review each step before drawing conclusions.' 'FFFFFF' '39516A' 10 'Left' $false
    $Sheet.Cells['A33'].Style.ShrinkToFit=$true
    Add-OverviewLink $Sheet 33 13 16 'Scoring and evidence limits' "'18_Methodology'!A1"
    $Sheet.Row(33).Height=24
}
