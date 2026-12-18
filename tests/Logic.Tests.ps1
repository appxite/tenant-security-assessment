BeforeAll {
    Import-Module ImportExcel -MinimumVersion 7.8.10
    foreach ($file in (Get-ChildItem (Join-Path $PSScriptRoot '../Private') -Filter '*.ps1')) { . $file.FullName }
    . (Join-Path $PSScriptRoot 'Offline.ps1')
}
Describe 'Historical boundaries' {
    BeforeEach { $ctx=New-TestContext $TestDrive; $p=$ctx.Period }
    It 'converts the December example and excludes next midnight' {
        $p.Start.ToString('u') | Should -Be '2026-12-09 22:00:00Z'
        $p.End.ToString('u') | Should -Be '2026-12-14 22:00:00Z'
        $window=Resolve-HistoricalExposure $p @(@{Start=$p.Start;End=$p.End},@{Start=$p.End;End=$p.End.AddDays(1)})
        $window.Hours | Should -Be 120
        $window.CalendarDays | Should -Be 5
        $window.Percent | Should -Be 100
        Test-InWindow $p.End $window.Segments | Should -BeFalse
    }
    It 'handles 23 and 25 hour local days' {
        foreach ($day in '2026-03-29','2026-10-25') {
            $r=Get-AssessmentPeriod $day $day Europe/Riga
            $x=Resolve-HistoricalExposure $r @($r)
            $x.Hours | Should -Be $(if ($day -match '-03-') {23} else {25})
            $x.CalendarDays | Should -Be 1
        }
    }
    It 'unions overlaps without counting a local date twice' {
        $x=Resolve-HistoricalExposure $p @(@{Start=$p.Start;End=$p.Start.AddHours(3)},
            @{Start=$p.Start.AddHours(1);End=$p.Start.AddHours(4)},@{Start=$p.Start.AddHours(5);End=$p.Start.AddHours(6)})
        $x.Hours | Should -Be 5
        $x.CalendarDays | Should -Be 1
        $x.Continuity | Should -Be 'Interrupted'
    }
    It 'keeps known terminated overlaps and does not use a termination request as the end' {
        $ctx.Options.IncludeInactiveRelationships=$false; $ctx.AsOf=$p.End.AddDays(10)
        $r=@{status='terminated';activatedDateTime=$p.Start.AddDays(-20);endDateTime=$p.End.AddDays(40)}
        $changes=@(@{Time=$p.Start;Operation='granular_admin_relationship_termination_requested';Result='Succeeded'},
            @{Time=$p.Start.AddHours(6);Operation='granular_admin_relationship_terminated';Result='Succeeded'})
        $w=Resolve-RelationshipWindow $ctx $r $changes
        $w.Include | Should -BeTrue
        $w.Exposure.Hours | Should -Be 6
        (Resolve-RelationshipWindow $ctx $r @()).Include | Should -BeFalse
        $ctx.Options.IncludeInactiveRelationships=$true
        (Resolve-RelationshipWindow $ctx $r @()).Include | Should -BeTrue
    }
    It 'does not use creation or modification as proof of activation' {
        $x=Resolve-RelationshipWindow $ctx @{status='approvalPending';createdDateTime=$p.Start;lastModifiedDateTime=$p.End} @()
        $x.Exposure.Hours | Should -Be 0
        $x.Confidence | Should -Be 'Unknown'
    }
    It 'bounds actual assignment and membership changes only' {
        $a=@{id='a';accessContainer=@{accessContainerId='g'};accessDetails=@{unifiedRoles=@(@{roleDefinitionId='role'})}}
        $start=$p.Start
        $item=@{Updates=@{a=@(@{Time=$start;New=$a;Operation='granular_admin_access_assignment_activated';Key='1'},
            @{Time=$start.AddHours(6);Operation='granular_admin_access_assignment_deleted';Key='2'})}}
        $slice=Get-AssignmentHistory $item $a
        $slice.End | Should -Be $start.AddHours(6)
        $add=@{Operation='Add member to group';Result='Succeeded';Time=$start.AddHours(1)}
        $remove=@{Operation='Remove member from group';Result='Succeeded';Time=$start.AddHours(9)}
        @(Get-MemberIntervals @($add)).Count | Should -Be 0
        $common=Get-WindowIntersection $slice (Get-MemberIntervals @($add,$remove))
        ($common.End-$common.Start).TotalHours | Should -Be 5
    }
    It 'uses at most 30 UTC dates per window and marks out-of-retention days' {
        $ctx.AsOf=[datetime]::SpecifyKind([datetime]'2026-12-15','Utc')
        $ctx.Period=Get-AssessmentPeriod '2026-08-01' '2026-12-14' 'Europe/Riga'
        Mock Invoke-SourceJobs { $script:windows=$Jobs }
        Get-PartnerCenterAuditRecords $ctx
        $ctx.Stats[0].Status | Should -Match 'retention'
        foreach ($w in $script:windows) {
            ($w.Until-$w.From).TotalDays | Should -BeLessOrEqual 30
            $w.From | Should -BeGreaterOrEqual $ctx.AsOf.AddDays(-90)
        }
        $script:windows.Count | Should -Be 3
    }
}
Describe 'Activity interpretation' {
    BeforeEach { $ctx=New-TestContext $TestDrive; $now=$ctx.Period.Start }
    It 'deduplicates missing record IDs and keeps unfamiliar independent operations' {
        $row=@{operationDate=$now;operationType='unmapped';customerId='a'}
        Add-PartnerEvent $ctx $row PartnerAudit
        Add-PartnerEvent $ctx $row PartnerAudit
        $row.operationType='different'
        Add-PartnerEvent $ctx $row PartnerAudit
        $ctx.Events.Count | Should -Be 2
        $ctx.Customers.ContainsKey('a') | Should -BeTrue
        $ctx.Events[0].Kind | Should -Be 'Other'
    }
    It 'uses subscription identifiers across reordered lines and preserves a missing quantity' {
        $old=@{lineItems=@(@{subscriptionId='A';quantity=1},@{subscriptionId='B';quantity=3})}
        $new=@{lineItems=@(@{subscriptionId='B';quantity=2},@{subscriptionId='A';quantity=8},@{subscriptionId='C';quantity=2})}
        $deltas=Get-SubscriptionDeltas @{operationType='update_order'} $old $new @{}
        ($deltas | Where-Object Subscription -eq 'A').Delta | Should -Be 7
        ($deltas | Where-Object Subscription -eq 'B').Delta | Should -Be -1
        ($deltas | Where-Object Subscription -eq 'C').Delta | Should -BeNullOrEmpty
    }
    It 'does not turn a registration, user license, failed update or path template into a successful customer grant' {
        foreach ($op in 'register_application','update_customer_user_licenses','update_subscription') {
            Add-PartnerEvent $ctx @{operationDate=$now;operationType=$op;operationStatus='failed';customerId='c'} PartnerAudit
        }
        Add-PartnerEvent $ctx @{requestDateTime=$now;operationName='Post /v{version}/customers/{customer_id}/applicationconsents';tenantId='partner'} PartnerRequests
        Resolve-Investigation $ctx
        $ctx.Tables[7].Count | Should -Be 1
        $ctx.Tables[7].Rows[0].CustomerTenantId | Should -BeNullOrEmpty
        $ctx.Tables[7].Rows[0].Result | Should -Be 'Attempted'
        $ctx.Tables[2].Rows[0].SuccessfulGrants | Should -Be 0
        $ctx.Tables[2].Rows[0].SubscriptionChanges | Should -Be 0
        $ctx.Customers.Count | Should -Be 1
    }
    It 'requires explicit evidence for a grant and flags linked changes without scoring missing data' {
        $cid='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        Add-PartnerEvent $ctx @{operationDate=$now;operationType="POST /v1/customers/$cid/applicationconsents";userPrincipalName='user';operationStatus='succeeded'} PartnerAudit
        Add-PartnerEvent $ctx @{operationDate=$now.AddMinutes(4);customerId=$cid;userPrincipalName='user';operationType='update_subscription';operationStatus='succeeded'} PartnerAudit
        Resolve-Investigation $ctx
        $risk=$ctx.Tables[2].Rows[0]
        $risk.UrgentReview | Should -BeTrue
        $risk.Alerts | Should -Match 'Same actor'
        $risk.ForensicClassification | Should -Be 'UNKNOWN'
        $risk.ForensicScore | Should -BeNullOrEmpty
        $risk.OperationalPriority | Should -Be 'MEDIUM'
        $risk.RiskScore | Should -Be 55
        $risk.EvidenceConfidence | Should -Be 'Partial'
    }
    It 'distinguishes a correlation from authentication IP proof and rejects tied or conflicting candidates' {
        $a=New-Activity PartnerAudit @{id=1} $now; $a.Correlation='correlation'; $a.UserId='user'
        $b=New-Activity SignIns @{id=2} $now.AddMinutes(5); $b.Correlation='correlation'; $b.IP='192.0.2.1'; $b.Kind='Sign-in'; $b.Result='Succeeded'
        (Resolve-AuditCorrelation $a @($b)).Confidence | Should -Be 'Exact'
        (Resolve-AuditCorrelation $a @($b) 4).Confidence | Should -Be 'Uncorrelated'
        $other=New-Activity SignIns @{id=3} $now; $other.Correlation='correlation'
        (Resolve-AuditCorrelation $a @($b,$other)).Match | Should -BeNullOrEmpty
        $other.UserId='another'
        (Resolve-AuditCorrelation $a @($other)).Confidence | Should -Be 'Uncorrelated'
        $ctx.Events.Add($a); $ctx.Events.Add($b)
        Connect-Activities $ctx
        $a.AuthIP | Should -Be $b.IP
        $a.IP | Should -BeNullOrEmpty
    }
    It 'separates strict Partner Center roles from broad consent roles' {
        $roles=Get-RoleCapabilities $ctx $ctx.RoleMap.Keys
        @($roles | Where-Object Strict).Count | Should -Be 2
        ($roles | Where-Object Name -eq 'Global Administrator').Strict | Should -BeFalse
        ($roles | Where-Object Name -eq 'Privileged Role Administrator').Broad | Should -BeTrue
        (Get-RoleCapabilities $ctx @('unrecognized')).Strict | Should -BeFalse
    }
    It 'requires the role in the relationship as well as a matching user across both groups' {
        $role='158c047a-c907-4556-b7ef-446551a6b5f7'
        $interval=@{Start=$ctx.Period.Start;End=$ctx.Period.End}
        $ctx.Admin=@{Id='admin';Verified=$true}
        $ctx.Groups.admin=@{Intervals=@{user1=@($interval)}}
        $ctx.Groups.g=@{Intervals=@{user1=@($interval);user2=@($interval)}}
        $c=Get-CustomerModel $ctx 'org'
        $a=@{accessContainer=@{accessContainerId='g';accessContainerType='securityGroup'};accessDetails=@{unifiedRoles=@(@{roleDefinitionId=$role})}}
        $item=@{Row=@{id='gdap';status='active'};History=@{};Window=@{Confidence='Confirmed';Exposure=@{Segments=@($interval)}}}
        Write-AssignmentEvidence $ctx $item $c $a $interval
        $c.Paths.Count | Should -Be 0
        $item.Row.accessDetails=$a.accessDetails
        Write-AssignmentEvidence $ctx $item $c $a $interval
        $c.Paths.Count | Should -Be 1
        $c.Paths[0].User | Should -Be 'user1'
        $c.Admin | Should -BeFalse
        $ctx.Admin.Verified=$false
        Write-AssignmentEvidence $ctx $item $c $a $interval
        $c.Paths.Count | Should -Be 1
    }
    It 'requires a single security-enabled AdminAgents candidate without a pin' {
        $ctx.Options.AdminAgentsGroupId=$null
        Add-ToIndex $ctx.Sources AdminLookup @{Status='Complete'}
        Mock Invoke-SourceJobs {}
        Mock Get-SourceData {
            foreach ($i in 1,2) { [pscustomobject]@{displayName='AdminAgents';securityEnabled=$true;id=[guid]::NewGuid().ToString()} }
        }
        Get-AdminAgentsGroup $ctx
        $ctx.Admin.Id | Should -BeNullOrEmpty
        $ctx.Admin.Verified | Should -BeFalse
    }
    It 'reads observed Partner Center IP keys and counts renewals separately from provisioning notices' {
        foreach ($op in 'subscription_active','subscription_pending','subscription_renewed') {
            Add-PartnerEvent $ctx @{id=$op;customerId='c';operationType=$op;operationStatus='succeeded';operationDate=$now
                resourceType='subscription';customizedData=@(@{key='X-IPAddress';value='192.0.2.42'},@{key='SubscriptionId';value='s'})} PartnerAudit
        }
        Add-PartnerEvent $ctx @{id='gdap';customerId='c';operationType='granular_admin_relationship_auto_extended';operationDate=$now
            resourceType='granular_admin_relationship';customizedData=@(@{key='ClientIpAddress';value='unknown'},@{key='GranularAdminRelationshipId';value='g'})} PartnerAudit
        Resolve-Investigation $ctx
        $ctx.Tables[2].Rows[0].SubscriptionChanges | Should -Be 1
        $ctx.Tables[12].Count | Should -Be 1
        $ctx.Tables[12].Rows[0].Operations | Should -Be 3
        $ctx.History.c[0].RelationshipId | Should -Be g
    }
    It 'separates operational scores from strict outcomes and never doubles a confirmed factor' {
        $facts=@{SubscriptionChange=$true; QuantityMovement=$true; ObservedActivity=$true}
        $r=Get-CustomerRiskAssessment $ctx.Risk $facts 0 $false
        $r.Priority | Should -Be UNKNOWN
        $r.Score | Should -BeNullOrEmpty
        $r.OperationalPriority | Should -Be MEDIUM
        $r.RiskScore | Should -Be 30
        $r.EvidenceConfidence | Should -Be Partial
        $facts.ChangeDuringExposure=$true
        $r=Get-CustomerRiskAssessment $ctx.Risk $facts 0 $true
        $r.EvidenceConfidence | Should -Be Complete
        $r.Priority | Should -Be LOW
        $r.Score | Should -Be 20
        $r.RiskScore | Should -Be 40
        $r.ScoreBasis | Should -Not -Match 'Subscription change'
        $r=Get-CustomerRiskAssessment $ctx.Risk @{ConsentReview=$true;ConfirmedConsent=$true} 0 $true
        $r.Score | Should -Be 30
        $r.RiskScore | Should -Be 30
    }
    It 'distinguishes partial renewals and no evidence from confirmed changes' {
        $null=Get-CustomerModel $ctx 'empty'
        foreach ($id in 'a','b','renew') {
            Add-PartnerEvent $ctx @{id=$id;operationDate=$now;customerId=if ($id -eq 'renew') {'auto'} else {'changed'}
                operationType=if ($id -eq 'renew') {'subscription_renewed'} else {'update_subscription'}
                operationStatus='succeeded';resourceType='subscription'} PartnerAudit
        }
        Resolve-Investigation $ctx
        $review=$ctx.Tables[2].Rows
        $review[0].CustomerTenantId | Should -Be 'changed'
        $review[0].RiskScore | Should -Be 10
        $review[0].SubscriptionChanges | Should -Be 2
        $review[1].RiskScore | Should -Be 0
        $review[1].EvidenceConfidence | Should -Be Partial
        $review[1].ScoreBasis | Should -Match 'Renewal'
        $review[2].EvidenceConfidence | Should -Be Insufficient
        $review[2].OperationalPriority | Should -Be INFORMATIONAL
        (Get-DashboardData $ctx).Charts[0].Data.INFORMATIONAL | Should -Be 2
    }
    It 'caps operational scores and preserves the high and critical evidence requirements with missing logs' {
        $ctx.Risk.OperationalWeights.SubscriptionChange=100
        $facts=@{SubscriptionChange=$true; QuantityMovement=$true}
        $op=Get-CustomerRiskAssessment $ctx.Risk $facts 0 $false
        $op.RiskScore | Should -Be 100
        $op.OperationalPriority | Should -Be MEDIUM
        (Get-CustomerRiskAssessment $ctx.Risk $facts 1 $false).OperationalPriority | Should -Be HIGH
        $op=Get-CustomerRiskAssessment $ctx.Risk $facts 2 $false
        $op.OperationalPriority | Should -Be CRITICAL
        $op.Score | Should -BeNullOrEmpty
    }
    It 'supports original scoring configs and rejects missing or invalid operational weights' {
        $path=Join-Path $TestDrive 'old.json'
        $ctx.Risk.PSObject.Properties.Remove('OperationalWeights')
        $ctx.Risk | ConvertTo-Json | Set-Content -LiteralPath $path
        $cfg=Read-RiskConfig $path
        $cfg.OperationalWeights.QuantityMovement | Should -Be 20
        $cfg.OperationalWeights.SubscriptionChange=-1
        $cfg | ConvertTo-Json | Set-Content -LiteralPath $path
        { Read-RiskConfig $path } | Should -Throw '*operational weight*'
    }
    It 'enforces coverage, thresholds and corroboration gates' {
        $f=@{PrivilegedAssignment=$true;ConsentPrerequisites=$true;ChangeDuringExposure=$true;ConfirmedConsent=$true;LinkedChange=$true;SuspiciousChange=$true}
        (Get-CustomerRiskAssessment $ctx.Risk $f 2 $false).Priority | Should -Be UNKNOWN
        (Get-CustomerRiskAssessment $ctx.Risk $f 2 $false).Score | Should -BeNullOrEmpty
        (Get-CustomerRiskAssessment $ctx.Risk $f 0 $true).Priority | Should -Be MEDIUM
        (Get-CustomerRiskAssessment $ctx.Risk $f 1 $true).Priority | Should -Be HIGH
        (Get-CustomerRiskAssessment $ctx.Risk $f 2 $true).Priority | Should -Be CRITICAL
        (Get-CustomerRiskAssessment $ctx.Risk $f 2 $true).Score | Should -Be 100
        (Get-CustomerRiskAssessment $ctx.Risk @{PrivilegedAssignment=$true} 0 $true).Priority | Should -Be LOW
        (Get-CustomerRiskAssessment $ctx.Risk @{} 0 $true).Priority | Should -Be INFORMATIONAL
    }
}
