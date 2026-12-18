function Read-RiskConfig($Path) {
    $cfg=Read-JsonText ([IO.File]::ReadAllText($Path))
    $last=0
    foreach ($name in 'Low','Medium','High','Critical') {
        $n=$cfg.Thresholds.$name
        if ($n -isnot [long] -or $n -le $last -or $n -gt 100) { throw 'Thresholds must increase from Low through Critical in 1..100.' }
        $last=$n
    }
    foreach ($name in 'PrivilegedAssignment','ConsentPrerequisites','ChangeDuringExposure','ConfirmedConsent','LinkedChange','SuspiciousChange') {
        $n=$cfg.Weights.$name
        if ($n -isnot [long] -or $n -lt 0 -or $n -gt 100) { throw 'All six risk weights must be integers in 0..100.' }
    }
    if ($cfg.SequenceHours -isnot [long] -or $cfg.SequenceHours -lt 1 -or $cfg.SequenceHours -gt 8760) { throw 'Invalid sequence horizon.' }
    # Version 1.0 files contain only the original forensic weights.
    if (!$cfg.PSObject.Properties['OperationalWeights']) {
        $cfg | Add-Member NoteProperty OperationalWeights ([pscustomobject]@{
            SubscriptionChange=10L; QuantityMovement=20L; ConsentReview=10L
        })
    }
    foreach ($name in 'SubscriptionChange','QuantityMovement','ConsentReview') {
        $n=$cfg.OperationalWeights.$name
        if ($n -isnot [long] -or $n -lt 0 -or $n -gt 100) { throw "Invalid operational weight $name. Use an integer in 0..100." }
    }
    # Older custom configurations inherit the packaged directory policy.
    if (!$cfg.PSObject.Properties['DirectoryWeights'] -and $cfg.Version -in '1.0','1.1',$null) {
        $defaults=Read-JsonText ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../config/risk.json')))
        $cfg | Add-Member NoteProperty DirectoryWeights $defaults.DirectoryWeights
    }
    foreach ($name in 'CredentialAdded','CredentialOther','UserCreated','UserChange','MembershipChange','GroupChange',
        'RoleAssigned','RoleOther','PermissionGrant','PermissionChange','PolicyReduced','PolicyChange','SequenceBonus','LinkedCustomer') {
        $n=$cfg.DirectoryWeights.$name
        if ($n -isnot [long] -or $n -lt 0 -or $n -gt 100) { throw "Invalid directory weight $name. Use an integer in 0..100." }
    }
    return $cfg
}

function Get-RiskBand($Thresholds,[int]$Points,[int]$IndependentIndicators) {
    if ($Points -ge $Thresholds.Critical -and $IndependentIndicators -ge 2) { return 'CRITICAL' }
    if ($Points -ge $Thresholds.High -and $IndependentIndicators -ge 1) { return 'HIGH' }
    if ($Points -ge $Thresholds.Medium) { return 'MEDIUM' }
    if ($Points -ge $Thresholds.Low) { return 'LOW' }
    return 'INFORMATIONAL'
}

function Get-CustomerRiskAssessment($Config,$Factors,[int]$IndependentIndicators,[bool]$Complete) {
    # Score each supported fact once. Operational review can include additional
    # observed changes but those points never enter the strict assessment.
    $labels=[ordered]@{
        PrivilegedAssignment='Privileged assignment'; ConsentPrerequisites='Consent prerequisites'
        ChangeDuringExposure='Change during confirmed exposure'; ConfirmedConsent='Confirmed grant'
        LinkedChange='Same actor sequence'; SuspiciousChange='Supported indicator'
    }
    $points=0
    $basis=[Collections.Generic.List[string]]::new()
    $reasons=foreach ($key in $labels.Keys) {
        if (!$Factors[$key]) { continue }
        $weight=$Config.Weights.$key
        $points+=$weight
        $basis.Add("$($labels[$key]) +$weight")
        $key
    }
    $strictPoints=[math]::Min(100,[int]$points)
    $priority=if ($Complete) { Get-RiskBand $Config.Thresholds $strictPoints $IndependentIndicators } else { 'UNKNOWN' }

    $review=[ordered]@{}
    if ($Factors.SubscriptionChange -and !$Factors.ChangeDuringExposure) { $review.SubscriptionChange='Subscription change' }
    if ($Factors.QuantityMovement) { $review.QuantityMovement='Quantity change' }
    if ($Factors.ConsentReview -and !$Factors.ConfirmedConsent) { $review.ConsentReview='Consent to verify' }
    foreach ($key in $review.Keys) {
        $weight=$Config.OperationalWeights.$key
        $points+=$weight
        $basis.Add("$($review[$key]) +$weight")
    }
    $reviewIndicators=$IndependentIndicators
    if ($Factors.LinkedDirectorySequence) {
        $weight=$Config.DirectoryWeights.LinkedCustomer
        $points+=$weight
        $basis.Add("Directory sequence $($Factors.LinkedDirectorySequence) +$weight")
        $reviewIndicators++
    }
    $operational=[math]::Min(100,[int]$points)
    $confidence=if ($Complete) { 'Complete' }
        elseif ($Factors.ObservedActivity -or $basis.Count) { 'Partial' }
        else { 'Insufficient' }
    $basisText=if ($basis.Count) { $basis -join ', ' }
        elseif ($confidence -eq 'Insufficient') { 'No activity or confirmed access to assess' }
        elseif ($Factors.Renewal) { 'Renewal without other scored activity' }
        else { 'No scored activity observed' }
    [pscustomobject]@{
        OperationalPriority=Get-RiskBand $Config.Thresholds $operational $reviewIndicators
        RiskScore=$operational; EvidenceConfidence=$confidence; ScoreBasis=$basisText
        Priority=$priority; Score=if ($Complete) { $strictPoints }; Factors=($reasons -join ', ')
        Rank=@('CRITICAL','HIGH','MEDIUM','LOW','INFORMATIONAL','UNKNOWN').IndexOf($priority)
        Explanation=if (!$Complete) { 'Essential evidence incomplete. Forensic score withheld. See Limitations.' }
                    else { "Weighted evidence and $IndependentIndicators independent indicator(s). No determination of compromise." }
    }
}

function Get-EssentialGaps($Context) {
    foreach ($source in 'Customers','Relationships','PartnerAudit','Directory','SignIns','ConsentHistory') {
        $rows=$Context.Sources[$source]
        if (!$rows -or ($rows | Where-Object { $_.Status -ne 'Complete' -or $_.MissingTimes } | Select-Object -First 1)) {
            "$source incomplete"
        }
    }
    if (!$Context.Admin.Verified) { 'AdminAgents ID unverified' }
    if ($Context.Partner.Verification -ne 'Consistent available tenant identifiers') { 'Tenant verification incomplete' }
}

function Resolve-CustomerActivity($Context,$C) {
    $hours=$Context.Risk.SequenceHours
    $factors=@{PrivilegedAssignment=($C.Proven.Count -gt 0);ConsentPrerequisites=($C.Paths.Count -gt 0)}
    $signals=@{}; $grants=@{}; $latest=@{}; $timeline=@{}; $ips=@{}; $actors=@{}; $apps=@{}; $authIPs=@{}
    $events=@($C.Events | Sort-Object Time,Key)
    $first=$last=$null; $adminCount=0; $linkedChange=$null; $consentAttempts=0
    foreach ($e in $events) {
        $timeline[$e.Key]=$e
        foreach ($link in $Context.Links[$e.Key]) { $timeline[$link.Key]=$link }
        if ($e.Source -notin 'PartnerAudit','PartnerRequests') { continue }
        $adminCount++
        if (!$first) { $first=$e.Time }; $last=$e.Time
        if ($e.IP) { $ips[$e.IP]=$true }
        if ($e.RequestIP) { $ips[$e.RequestIP]=$true }
        if ($e.AuthIP) { $authIPs[$e.AuthIP]=$true }
        $actor=Get-ActorKey $e
        if ($actor) { $actors[$actor]=$true }
        if ($e.App) { $apps[$e.App]=$true }
        # Partner-directory findings belong to the partner. Link a single
        # operational factor only through a later successful customer audit.
        if (!$factors.LinkedDirectorySequence -and $e.Source -eq 'PartnerAudit' -and $e.Result -eq 'Succeeded' -and
            ($e.Change -or ($e.Kind -eq 'Consent' -and $e.Action -eq 'Grant')) -and ($e.AuditActorId -as [guid])) {
            $linked=Find-DirectoryStep $Context.DirectoryByActor ([guid]$e.AuditActorId).ToString() $e.Time $hours
            if ($linked) {
                $factors.LinkedDirectorySequence=$linked.Ref
                $C.Alerts["Same user ID as directory sequence $($linked.Ref) before customer activity"]=$true
            }
        }
        if ($e.Kind -like 'Consent*') {
            if ($e.Kind -eq 'Consent' -and $e.Result -in 'Attempted','Failed','Indeterminate') { $factors.ConsentReview=$true }
            if ($e.Result -eq 'Attempted') { $consentAttempts++; $C.Alerts['Verify consent request outcome']=$true }
            if ($e.Result -eq 'Indeterminate') { $C.Alerts['Verify unconfirmed consent outcome']=$true }
            if ($e.Kind -eq 'Consent candidate') { $C.Alerts['Review unclassified consent label']=$true }
            if ($e.Kind -eq 'Consent' -and $e.Action -eq 'Grant') {
                if ($e.Result -eq 'Succeeded') {
                    $C.Grants++; $factors.ConfirmedConsent=$true; $C.Alerts['Validate successful consent against approval']=$true
                    if ($actor) { $grants[$actor]=$e }
                    $latest.Grant=$e
                    if (($e.App -as [guid]) -and ($e.TargetApp -as [guid]) -and $e.App -ne $e.TargetApp) {
                        $signals.AppMismatch=$true; $C.Alerts['Consent application IDs differ']=$true
                    }
                }
                if ($e.Result -eq 'Failed') { $C.FailedGrants++; $C.Alerts['Review failed grant']=$true }
                $path=$false
                foreach ($p in $C.Paths) {
                    if ($p.User -eq $e.UserId -and $e.Time -ge $p.Start -and $e.Time -lt $p.End) { $path=$true }
                }
                if (!$path) { $C.Indicators['Consent user authorization path unresolved']=$true }
            }
            if ($e.Action -eq 'Removal' -and $e.Result -eq 'Succeeded' -and $linkedChange -and $e.TargetApp -and
                $e.TargetApp -eq $linkedChange.Grant.TargetApp -and $e.Time -gt $linkedChange.Change.Time -and
                ($e.Time-$linkedChange.Grant.Time).TotalHours -le $hours) {
                $signals.Removal=$true; $C.Alerts['Grant, change and consent removal']=$true
            }
        }
        if ($e.Change) {
            $C.ChangeCount++; $C.Increases+=$e.Increases; $C.Decreases+=$e.Decreases
            if ($e.Operation -eq 'subscription_renewed') { $factors.Renewal=$true }
            else { $factors.SubscriptionChange=$true }
            if (Test-InWindow $e.Time $C.Proven) { $factors.ChangeDuringExposure=$true }
            else { $C.Indicators['Change outside confirmed GDAP assignment intervals. Check reseller authority.']=$true }
            if ($latest.Grant -and $e.Time -gt $latest.Grant.Time -and ($e.Time-$latest.Grant.Time).TotalHours -le $hours) {
                $C.Alerts["Consent followed by change within $hours hours"]=$true
            }
            $grant=$grants[$actor]
            if ($grant -and $e.Time -gt $grant.Time -and ($e.Time-$grant.Time).TotalHours -le $hours -and (Test-SameActor $e $grant)) {
                $factors.LinkedChange=$true
                $linkedChange=@{Grant=$grant; Change=$e}
                $C.Alerts['Same actor granted consent and changed a subscription']=$true
                foreach ($groupId in $C.Groups.Keys) {
                    if (!$grant.UserId -or !$Context.Membership[$groupId]) { continue }
                    foreach ($window in (Get-MemberIntervals $Context.Membership[$groupId][$grant.UserId])) {
                        if ($window.Start -ge $grant.Time -or $window.End -le $e.Time -or ($window.End-$window.Start).TotalHours -gt $hours) { continue }
                        foreach ($auth in $Context.Links[$grant.Key]) {
                            if ($auth.Kind -eq 'Sign-in' -and $auth.Result -eq 'Succeeded' -and $auth.Time -ge $window.Start -and
                                $auth.Time -le $grant.Time -and $auth.UserId -eq $grant.UserId) {
                                $signals.Membership=$true
                                $C.Alerts['Membership, sign-in, grant, change and removal sequence']=$true
                            }
                        }
                    }
                }
            }
        }
    }
    # Include group events for actors linked to this customer only, avoiding tenant-wide fan-out.
    $relevant=@{}
    foreach ($e in $events) { if ($e.UserId) { $relevant[$e.UserId]=$true } }
    foreach ($id in (@($C.Groups.Keys)+@($Context.Admin.Id))) {
        if (!$id -or !$Context.Membership[$id]) { continue }
        foreach ($uid in $relevant.Keys) {
            foreach ($m in $Context.Membership[$id][$uid]) { $timeline[$m.Key]=$m }
        }
    }
    foreach ($item in ($timeline.Values | Sort-Object Time,Key)) {
        Add-ReportRow $Context 14 ([ordered]@{
            CustomerTenantId=$C.Id; Customer=$C.Name; TimeUtc=$item.Time; Source=$item.Source; Event=$item.Operation
            Result=$item.Result; Actor=(Get-ActorKey $item); AppId=$item.App; TargetApp=$item.TargetApp; Group=$item.Group; Member=$item.Member
            DirectIP=if ($item.Kind -ne 'Sign-in') { $item.IP }; AuthenticationIP=if ($item.Kind -eq 'Sign-in') { $item.IP }
            InConfirmedAssignment=(Test-InWindow $item.Time $C.Proven); EvidenceId=$item.Key
            Attribution=if ($item.Source -in 'Directory','Preview','SignIns') { 'Related partner evidence' } else { 'Customer event' }
            Details=$item.Detail
        })
    }
    if ($C.Increases -or $C.Decreases) { $C.Indicators['Review license quantity movement']=$true }
    if ($C.ChangeCount -and !$C.Paths.Count) { $C.Indicators['Business approval and commerce authorization unverified']=$true }
    if ($C.ChangeCount -and $consentAttempts) { $C.Alerts['Consent request and subscription change. Outcome unproven.']=$true }
    $factors.SuspiciousChange=($signals.Count -gt 0)
    $factors.ObservedActivity=($adminCount -gt 0)
    $factors.QuantityMovement=($C.Increases -gt 0 -or $C.Decreases -gt 0)
    if ($C.Privileged -and !$C.Proven.Count) { $C.Gaps['Historical privileged assignment unproven']=$true }
    if ($C.Privileged -and !$C.Paths.Count) { $C.Gaps['Historical user path unproven']=$true }
    $risk=Get-CustomerRiskAssessment $Context.Risk $factors $signals.Count (!$C.Gaps.Count -and !$Context.EssentialGaps.Count)
    $window=Resolve-HistoricalExposure $Context.Period $C.Windows
    $proven=Resolve-HistoricalExposure $Context.Period $C.Proven
    $classification=if ($C.Paths.Count) { 'Historical user prerequisites' } elseif ($C.Proven.Count) { 'Confirmed privileged assignment' }
        elseif ($C.PathNow) { 'Current user prerequisite candidate' } elseif ($window.Hours) { 'Potential privileged relationship overlap' }
        elseif ($C.Privileged) { 'Privileged relationship, overlap uncertain' } else { 'No privileged overlap established' }
    $actions=@(
        if ($C.Alerts.Count) { 'Preserve API traces immediately. Verify customer consent, app identity and approvals.' }
        if ($factors.LinkedDirectorySequence) { 'Compare sheet 27 step actors and direct IPs with the customer audit and approved change window.' }
        if ($C.ChangeCount) { 'Reconcile orders, quantities and reseller permissions against change tickets.' }
        if ($C.Privileged) { 'Verify historical assignment, AdminAgents and user membership intervals.' }
        if (!$C.Alerts.Count) { 'Obtain missing customer and partner audit evidence.' }
    )
    Add-ReportRow $Context 2 ([ordered]@{
        Customer=$C.Name; CustomerTenantId=$C.Id; Domain=$C.Domain
        OperationalPriority=$risk.OperationalPriority; RiskScore=$risk.RiskScore
        EvidenceConfidence=$risk.EvidenceConfidence; ScoreBasis=$risk.ScoreBasis
        ForensicClassification=$risk.Priority; ForensicScore=$risk.Score
        UrgentReview=[bool]$C.Alerts.Count; Alerts=($C.Alerts.Keys -join ' | '); Exposure=$classification
        GDAPCount=$C.Relationships; PrivilegedGDAP=$C.Privileged; PrivilegedRoles=($C.Roles.Keys -join ', ')
        AdminAgentsAssigned=if ($Context.Admin.Id) { $C.Admin }; OtherPrivilegedGroups=($C.OtherGroups.Keys -join ', '); CurrentUserCandidate=$C.PathNow
        HistoricalExposureConfirmed=[bool]$C.Proven.Count; ExposureStartUtc=$proven.Start; ExposureEndUtc=$proven.End; ExposureHours=$proven.Hours
        PotentialStartUtc=$window.Start; PotentialEndUtc=$window.End; PotentialHours=$window.Hours; PotentialDays=$window.CalendarDays
        PotentialPercent=$window.Percent; Continuity=$window.Continuity; HistoricalConfidence=($C.History.Keys -join ', ')
        SuccessfulGrants=$C.Grants; FailedGrants=$C.FailedGrants; ConsentAttempts=$consentAttempts; SubscriptionChanges=$C.ChangeCount
        QuantityIncreases=$C.Increases; QuantityDecreases=$C.Decreases; Operations=$adminCount; UniqueRequestIPs=$ips.Count
        ObservedRequestIPs=($ips.Keys -join ', '); InferredAuthIPs=($authIPs.Keys -join ', '); Identities=($actors.Keys -join ', '); Applications=($apps.Keys -join ', ')
        FirstUtc=$first; LastUtc=$last; Indicators=($C.Indicators.Keys -join ' | '); RiskFactors=$risk.Factors
        Limitations=(($Context.EssentialGaps+@($C.Gaps.Keys)) -join ' | '); Explanation=$risk.Explanation
        RecommendedActions=($actions -join ' '); Timeline=if ($timeline.Count) { 'View timeline' }; GDAP=if ($C.Relationships) { 'View GDAP' }
    })
}

function Resolve-Investigation($Context) {
    Connect-Activities $Context
    Write-ActivityAnalysis $Context
    $Context.EssentialGaps=@(Get-EssentialGaps $Context)
    $n=0
    foreach ($c in $Context.Customers.Values) {
        Resolve-CustomerActivity $Context $c
        $n++
        if ($n%250 -eq 0) { Write-Progress -Activity 'Assessing customers' -Status "$n / $($Context.Customers.Count)" -PercentComplete (100*$n/$Context.Customers.Count) }
    }
    Write-Progress -Activity 'Assessing customers' -Completed
    $order=@{CRITICAL=1;HIGH=2;MEDIUM=3;LOW=4;INFORMATIONAL=5;UNKNOWN=6}
    $rows=$Context.Tables[2].Rows
    $sorted=@($rows | Sort-Object @{Expression={$order[$_.OperationalPriority]}},@{Expression='RiskScore';Descending=$true},
        @{Expression='UrgentReview';Descending=$true},@{Expression='Operations';Descending=$true},'CustomerTenantId')
    $rows.Clear()
    foreach ($row in $sorted) { $rows.Add($row) }
}
