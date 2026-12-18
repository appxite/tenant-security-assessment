# One version for the module manifest, the package name and the report.
$script:ToolVersion=(Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot '../CspSecurityAssessment.psd1')).ModuleVersion
$script:SheetNames=@('','01_ExecutiveSummary','02_CustomerRisk','03_GDAPRelationships','04_GDAPAssignments','05_AdminAgents',
    '06_PrivilegedMembers','07_ApplicationConsents','08_SubscriptionChanges','09_PartnerCenterAudit','10_EntraSignIns',
    '11_DirectoryAudit','12_IPAnalysis','13_ApplicationAnalysis','14_CustomerTimeline','15_Correlations','16_EvidenceCoverage',
    '17_CollectionErrors','18_Methodology','19_NewAppRegistrations','20_LongFields',
    '21_AppCredentialChanges','22_UserLifecycle','23_GroupChanges','24_PrivilegedRoles','25_AppPermissions',
    '26_ConditionalAccess','27_SuspiciousSequences','28_NewEnterpriseApps','29_EnterpriseAppAccess')
$script:EmptyHeaders=@{
    2='Customer CustomerTenantId Domain OperationalPriority RiskScore EvidenceConfidence ForensicClassification ForensicScore ScoreBasis UrgentReview Alerts Exposure RecommendedActions'
    3='CustomerTenantId RelationshipId Name Status Roles Confidence'
    4='CustomerTenantId RelationshipId AssignmentId GroupId Roles HistoricalConfidence'
    5='GroupId Name Identification VerifiedId'
    6='GroupId ObjectId ObjectType Direct TransitiveResult Authorization'
    7='CustomerTenantId TimeUtc Source Operation Result TargetApp Evidence'
    8='CustomerTenantId Customer TimeUtc SubscriptionId Operation User DirectIP IPField CountedChange Result PreviousQuantity NewQuantity Difference Changes SubscriptionName ProductName'
    9='CustomerTenantId TimeUtc Source Operation Result RecordId'
    10='SignInType TimeUtc SignInIdentity AuthenticationIP Result AppName Resource ServicePrincipalName ServicePrincipalId SessionId ClientAppUsed Source Code Failure User UserId UserDisplayName App ResourceTenantId EventTypes RequestedType Interactive CorrelationId RecordId'
    11='TimeUtc PartnerTenantId Operation Result User UserId DirectIP AppName Category RecordId'
    12='IP Source Attribution CustomerCount Operations'
    13='ApplicationIdOrLabel Name CustomerCount Operations'
    14='CustomerTenantId TimeUtc Source Event Result EvidenceId'
    15='CustomerTenantId TimeUtc SourceId MatchedId Confidence'
    16='Source Endpoint Status Records'
    17='Source Scope Status Impact'
    18='Topic Explanation'
    19='AppName TimeUtc Source Result User DirectIP ClientId AppObjectId SignInAudience RegisteredUtc CreatorApp CreatorAppId UserObjectId PartnerTenantId CustomerTenantId Operation OriginalStatus CorrelationId EvidenceId InventoryEvidenceId'
    21='ChangeType TimeUtc User DirectIP ActorApp Target Result CredentialType Rotation OperationalPriority RiskScore ScoreBasis AuditLink Operation ChangedFields AddedKeyIds RemovedKeyIds RelatedRecordId'
    22='ChangeType TimeUtc User DirectIP ActorApp Target Result AccountBefore AccountAfter OperationalPriority RiskScore ScoreBasis AuditLink Operation ChangedFields'
    23='ChangeType TimeUtc User DirectIP ActorApp Target Result GroupName MemberOrOwner OperationalPriority RiskScore ScoreBasis AuditLink Operation ChangedFields'
    24='ChangeType TimeUtc User DirectIP ActorApp Target Result DirectoryRole OperationalPriority RiskScore ScoreBasis AuditLink Operation ChangedFields'
    25='ChangeType TimeUtc User DirectIP ActorApp Target Result ConsentType PermissionsBefore PermissionsAfter OperationalPriority RiskScore ScoreBasis AuditLink Operation ChangedFields'
    26='ChangeType TimeUtc User DirectIP ActorApp Target Result StateBefore StateAfter OperationalPriority RiskScore ScoreBasis AuditLink Operation ChangedFields'
    27='Pattern TimeUtc User DirectIP ActorApp Target SequenceId OperationalPriority RiskScore ReviewNote ScoreBasis MatchBasis ElapsedSeconds Step1Utc Step1Operation Step1Target Step1User Step1DirectIP Step1ActorApp Step1AuditLink Step2Utc Step2Operation Step2Target Step2User Step2DirectIP Step2ActorApp Step2AuditLink Step3Utc Step3Operation Step3Target Step3User Step3DirectIP Step3ActorApp Step3AuditLink'
    28='EnterpriseApp TimeUtc User DirectIP CreatorApp Result Addition AccessLink Origin Provisioning Publisher EnabledNow OwnersNow RolesNow GrantsNow ScopesNow AssignmentRequired SsoMode ClientId ServicePrincipalId HomeTenantId EnabledAtCreation PrincipalType SignInAudience ProfileStatus SnapshotUtc RegistrationLink AuditLink'
    29='EnterpriseApp AccessType Permission ResourceName OwnerOrScope ConsentType AssignedUtc SnapshotUtc AppLink Resolution ServicePrincipalId ResourceId SubjectId'
}
$script:PriorityColors=[ordered]@{
    CRITICAL='851B32'; HIGH='CD3544'; MEDIUM='FFB45D'; LOW='C4E9CD'; INFORMATIONAL='C7E4FF'; UNKNOWN='D9DFE7'
}

function Add-Method($Context,$Topic,$Text) {
    Add-ReportRow $Context 18 ([ordered]@{Topic=$Topic; Explanation=$Text})
}

function Add-CollectorCredential($Context,$service) {
    $auth=$Context.Session.Auth[$service]
    $recognized=@($auth.Permissions | Where-Object { $_ -in 'DelegatedAdminRelationship.Read.All','DelegatedAdminRelationship.ReadWrite.All',
        'Directory.Read.All','GroupMember.Read.All','GroupMember.ReadBasic.All','Group.Read.All','Group.ReadWrite.All','RoleManagement.Read.Directory',
        'AuditLog.Read.All','Application.Read.All','Application.ReadWrite.All','Member.Read.Hidden','Organization.Read.All','user_impersonation' })
    Add-Method $Context "$service collector credential" "Source $($auth.Provider) interactive user sign-in | Mode $($auth.Mode) | Recognized audience $($auth.AudienceKnown) | Expiry UTC $($auth.Expires) | MFA hint $($auth.MfaHint) | Recognized permissions $($recognized -join ', '). Collection-time hints cannot establish incident-time authority."
}

function Complete-ReportData($Context) {
    Import-EnterpriseApps $Context -FromCollectedData
    Resolve-DirectoryReview $Context
    Complete-SignInReview $Context
    $failures=0; $coverage=@{}
    foreach ($stat in $Context.Stats) {
        $spec=$script:Sources[$stat.Source]
        $failures+=$stat.Failed
        $ok=$stat.Status -eq 'Complete' -and !$stat.MissingTimes
        if (!$coverage.ContainsKey($stat.Source)) { $coverage[$stat.Source]=$true }
        if (!$ok) { $coverage[$stat.Source]=$false }
        $impact=if ($stat.MissingTimes) { 'At least one record has unknown time. Period attribution is incomplete.' }
            elseif (!$ok) { 'Evidence unavailable or incomplete. Do not infer absence.' }
            else { 'Read completed within source limits. Observed boundaries are not guaranteed retention boundaries.' }
        Add-ReportRow $Context 16 ([ordered]@{
            Source=$stat.Source; Scope=$stat.Scope; Endpoint=$spec[1]; RequiredAccess=$spec[2]; Status=$stat.Status
            RequestedStartUtc=$stat.From; RequestedEndExclusiveUtc=$stat.Until; FirstObservedUtc=$stat.First; LastObservedUtc=$stat.Last
            Records=$stat.Count; Pages=$stat.Pages; Attempts=$stat.Attempts; FailedRequests=$stat.Failed; MissingTimes=$stat.MissingTimes
            RetentionAndLimitations=$spec[3]; Impact=$impact; CollectedUtc=$stat.Collected; Cached=$stat.Cached; Partition=$stat.Key
        })
        if (!$ok -or $stat.Failed) {
            Add-ReportRow $Context 17 ([ordered]@{
                Source=$stat.Source; Scope=$stat.Scope; Status=$stat.Status; LastFailureHttp=$stat.Http
                FailedRequests=$stat.Failed; Impact=$impact; CollectedUtc=$stat.Collected; Partition=$stat.Key
            })
        }
    }
    $Context.FailedRequests=$failures
    $Context.Coverage=if ($coverage.Count) { [math]::Round(100*@($coverage.Values | Where-Object { $_ }).Count/$coverage.Count,1) } else { 0 }
    Add-Method $Context 'Investigation' $Context.Period.Label
    Add-Method $Context 'Sign-in review' 'Overview row 8 links to the first recorded event or the affected source. Sheet 10 shows one row per sign-in event. Multiple events can share a session ID. Missing IDs are never synthesized. The sign-in IP is authentication evidence only.'
    Add-Method $Context 'Sign-in types' 'Graph beta requires -IncludePreviewSignIns for dedicated non-interactive user, service principal and managed identity queries. Preview results take precedence for duplicate record IDs. An application on a user sign-in does not turn it into a service principal sign-in.'
    foreach ($line in (Get-SignInSummary $Context)) {
        $totals=if ($null -ne $line.Events) { "$($line.Events) dated events, $($line.Failures) failed." } else { 'Event count unavailable.' }
        Add-Method $Context "$($line.Type) sign-ins" "$($line.Status) $($line.Detail)  /  $totals"
    }
    Add-Method $Context 'Report' "As of $($Context.AsOf.ToString('o')). Generated $($Context.Generated.ToString('o')) by CspSecurityAssessment $script:ToolVersion. PARTIAL when any collection gap exists."
    $review=$Context.DirectoryReview
    $review.Status=if ($Context.Options.SkipEntraLogs) { 'Excluded' }
        elseif ($coverage.Directory) { 'Complete' }
        elseif ($Context.Tables[11].Count -or ($Context.Sources.Directory | Where-Object Status -eq 'Complete')) { 'Partial' }
        else { 'Unavailable' }
    Add-Method $Context 'Directory review' "Directory reads $($review.Status) as of $($Context.AsOf.ToString('u')). Sheets 21–26 classify $($review.Events) distinct audit events. One event can cover several categories. Dated successes appear in the Succeeded column. Empty results cannot prove absence."
    Add-Method $Context 'Enterprise applications' "Sheet 28 uses Add service principal audits in the assessed directory. $($Context.Enterprise.Added) distinct applications added. $($Context.Enterprise.Unverified) records need confirmation. Failures, unknown types, duplicate IDs and managed identities stay separate. Missing audit events cannot be recovered from current inventory."
    Add-Method $Context 'Enterprise app attribution' 'The target service principal and its application ID identify the enterprise app. User, Direct IP and Calling app describe the creation audit only. Microsoft provisioning may have no user or IP. Origin compares the app home tenant with this tenant. External does not establish risk.'
    Add-Method $Context 'Enterprise app access' 'Sheet 29 lists current service principal owners, application permissions and one row per delegated scope. A grant can contain many scopes. Sheet 28 counts each grant ID once. Service principal owners can differ from app registration owners. Snapshot time can differ from the investigation period. These reads cannot establish who granted access or what existed at creation. Use sheet 25 for recorded changes. Empty permission labels or failed reads never establish absence.'
    Add-Method $Context 'Enterprise app links' 'Use View audit for the source event. View access opens the first matching owner or grant. View registration requires a unique successful local registration with the same client ID. Zero is a completed empty read. An unavailable or uncollected read does not count as zero. Creation alone does not add risk points.'
    Add-Method $Context 'Change attribution' 'User and Direct IP come from the initiating user on the directory event. Calling app is shown separately. Targets can include multiple objects. Not recorded means the source omitted that field. Sign-in IPs are never substituted. Open the audit link for the original sanitized record.'
    Add-Method $Context 'Credential changes' 'Only key identifiers and types are retained from credential values. A possible rotation requires distinct added and removed key IDs of the same known type on one app object. This does not prove use or retirement. Old checkpoints may lack identifiers.'
    Add-Method $Context 'Roles and policies' 'Workflow events and eligibility changes do not establish active role assignments. A requested permission configuration differs from a grant. Deleting a policy or changing enabled enforcement to disabled or report-only merits review. Check actual impact separately.'
    Add-Method $Context 'Suspicious sequences' "Sheet 27 links strictly ordered successful events within $($Context.Risk.SequenceHours) hours using unique object IDs. Top-level User and Direct IP refer to the final step. Each step has its own actor, IP and audit link. Ties are skipped. Verify authorization before drawing conclusions."
    Add-Method $Context 'Directory scoring' 'Only dated successful changes score. A sequence sums the step scores and one bonus, capped at 100. A chain provides one indicator. High requires one, Critical requires two independent indicators. The dashboard shows the highest priority and then highest score per category. There is no tenant-wide sum.'
    if (!$Context.Options.GraphOnly) {
        Add-Method $Context 'Customer linkage' "A later successful customer change or consent grant by the same final user object ID within $($Context.Risk.SequenceHours) hours adds the configured operational weight once. It has no effect on the strict forensic score."
    }
    if ($Context.Options.GraphOnly) {
        Add-Method $Context 'Directory scoring policy' (ConvertTo-CompactJson @{Thresholds=$Context.Risk.Thresholds; DirectoryWeights=$Context.Risk.DirectoryWeights; SequenceHours=$Context.Risk.SequenceHours})
        $Context.CoverageBySource=$coverage
        $Context.EssentialGaps=@($coverage.Keys | Where-Object { !$coverage[$_] } | Sort-Object)
        if ($Context.EssentialGaps.Count) { $Context.Partial=$true }
        Add-GraphMethodology $Context
        return
    }
    Add-Method $Context 'Partner' "$($Context.Partner.Name) | $($Context.Partner.Tenant) | MPN $($Context.Partner.Mpn) | $($Context.Partner.Domain) | $($Context.Partner.Country). Location ID and CSP classification unavailable from selected profiles."
    Add-Method $Context 'Identity checks' "$($Context.Partner.Verification). Graph $($Context.Session.Auth.Graph.Mode). Partner Center $($Context.Session.Auth.Partner.Mode). Decoded claims are diagnostic only."
    Add-Method $Context 'Collection completeness' 'Percentage of requested source categories with all attempted partitions completed and no unparseable event timestamps. Includes unavailable categories. This measures collection, never tenant-wide forensic completeness.'
    Add-Method $Context 'Operational Priority' 'Risk Score ranks observed evidence from 0 to 100. A zero score means no points were supported. It cannot establish safety. Review urgent flags independently. See each Risk Score breakdown on sheet 02.'
    Add-Method $Context 'Operational weights' 'Start with supported forensic factors. Add the configured subscription weight once for a successful non-renewal change unless a change during confirmed exposure already scores. Quantity movement scores once. An unresolved or failed explicit consent scores only without a confirmed grant. Missing logs add no points.'
    Add-Method $Context 'Evidence Confidence' 'Complete requires the full forensic evidence set. Partial means an in-period partner activity or supported score factor is present despite gaps. Insufficient means neither is available. These labels describe evidence, not likelihood of compromise.'
    Add-Method $Context 'Strict completeness' 'Any essential gap requires UNKNOWN Forensic Classification and a blank Forensic Score. Only the original six factors count toward that score. The two partner tokens cannot establish exhaustive customer consent coverage.'
    Add-Method $Context 'Essential gaps' ($Context.EssentialGaps -join ' | ')
    foreach ($service in 'Graph','Partner') { Add-CollectorCredential $Context $service }
    Add-Method $Context 'Scoring policy' (ConvertTo-CompactJson $Context.Risk)
    Add-Method $Context 'Scoring gates' 'Both classifications apply each weight at most once and cap points at 100. High requires a substantiated indicator and Critical requires two independent indicators. The operational result never overrides the forensic gate.'
    Add-Method $Context 'Time' 'Intervals include their start and exclude their end. Local dates use the selected zone. UTC controls correlation. Offset-free API timestamps are interpreted as UTC. Calendar days count distinct local dates.'
    Add-Method $Context 'Exposure' 'Relationship intervals describe potential exposure. Historical role assignments require explicit bounded evidence. User paths additionally require paired direct group changes. Snapshot membership cannot prove historical authority.'
    Add-Method $Context 'Consent' 'POST and DELETE requests are attempts. Effective App+User authorization also requires a matching app, eligible user, MFA and applicable policies. Customer grants and customer logs need independent authorization.'
    Add-Method $Context 'Commerce' 'Subscription purchases and changes can occur through reseller authority independently of GDAP. One successful audit record counts once, quantity movements count affected lines.'
    Add-Method $Context 'Attribution' "Tolerance $($Context.Options.CorrelationToleranceMinutes) minutes. Exact uses request or correlation ID. High uses actor plus application or principal plus IP. Medium uses actor or supporting context. Low uses app or IP. Ties remain uncorrelated."
    Add-Method $Context 'IP interpretation' 'Direct IP comes from the operation or request. A correlated request is a separate record. An authentication IP is inferred and cannot prove the originating API address.'
    Add-Method $Context 'Subscription attribution' 'Sheet 08 shows the audit user or their object ID and the direct IP recorded for that event. System is the source label for a system action. Not recorded means the field is unavailable. Expand level 2 for the IP source field, evidence ID and application identifiers. Sheet 15 shows correlated requests separately.'
    Add-Method $Context 'Known false positives' 'Shared egress, sanctioned automation, renewals, transfers and temporary admin elevation can all create patterns requiring review.'
    Add-Method $Context 'Missing data' 'Blank values and zero observed events do not prove absence. Consult Evidence Coverage and Collection Errors. Follow up with customer Graph audit logs, grant inventory, provider request traces and approval records.'
    Add-Method $Context 'New app registrations' 'Sheet 19 covers the partner tenant. App inventory uses the registration timestamp of current objects. Entra Add application and Partner Center register_application are separate events. Unsuccessful attempts are retained. The executing application can differ from the target. Partner Center registration alone cannot prove creation in Entra. Counts represent evidence rows, not distinct apps.'
    Add-Method $Context 'Registration sources' (Get-RegistrationCoverage $Context)
    Add-Method $Context 'Role catalog' $Context.Roles.Version
    foreach ($r in $Context.Roles.Definitions) {
        Add-Method $Context $r.Name "$($r.Id) | Partner consent role=$($r.Strict) | Delegated=$($r.Delegated) | Application=$($r.Application) | $($r.Reason)"
    }
}

function Get-DashboardData($Context) {
    $rows=$Context.Tables[2].Rows
    $priority=[ordered]@{}
    foreach ($p in $script:PriorityColors.Keys) { if ($p -ne 'UNKNOWN') { $priority[$p]=0 } }
    $unknown=0
    $gdap=$priv=$admin=$exposed=$consent=$mods=$both=$urgent=0
    foreach ($row in $rows) {
        $priority[$row.OperationalPriority]++
        if ($row.ForensicClassification -eq 'UNKNOWN') { $unknown++ }
        if ($row.GDAPCount) { $gdap++ }
        if ($row.PrivilegedGDAP) { $priv++ }
        if ($row.AdminAgentsAssigned) { $admin++ }
        if ($row.HistoricalExposureConfirmed) { $exposed++ }
        if ($row.SuccessfulGrants) { $consent++ }
        if ($row.SubscriptionChanges) { $mods++ }
        if ($row.SubscriptionChanges -and $row.SuccessfulGrants) { $both++ }
        if ($row.UrgentReview) { $urgent++ }
    }
    $ips=@{}; $apps=@{}
    foreach ($a in $Context.IPActivity.Values) { if ($a.Attribution -ne 'Inferred authentication') { $ips[$a.Id]+=$a.Count } }
    foreach ($a in $Context.AppActivity.Values) { if ($a.Attribution -eq 'Executing' -and ($a.Id -as [guid])) { $apps[$a.Id]+=$a.Count } }
    $cards=[ordered]@{
        'Customers assessed'=$rows.Count; 'With GDAP'=$gdap; 'Privileged GDAP'=$priv; 'Privileged AdminAgents'=$admin
        'Confirmed exposure'=$exposed; 'Successful grants'=$consent; 'Subscription changes'=$mods; 'Both activities'=$both
        'Unique request IPs'=$ips.Count; 'Executing app IDs'=$apps.Count; 'Critical'=$priority.CRITICAL; 'High'=$priority.HIGH
        'Medium'=$priority.MEDIUM; 'Forensic unknown'=$unknown; 'Failed requests'=$Context.FailedRequests
        'Collection completeness'=$Context.Coverage
    }
    $charts=[Collections.Generic.List[object]]::new()
    $charts.Add(@{Title='Operational priority by customer';Type='ColumnClustered';Data=$priority})
    foreach ($item in @(@('Total','Administrative activity'),@('Changes','Subscription changes'),@('Consents','Consent events and attempts'))) {
        $map=[ordered]@{}
        foreach ($day in ($Context.Daily.Keys | Sort-Object)) { $map[$day]=$Context.Daily[$day][$item[0]] }
        $charts.Add(@{Title="$($item[1]) by day";Type='ColumnClustered';Data=$map})
    }
    foreach ($item in @(@($ips,'Most frequent request IPs'),@($apps,'Most frequent executing apps'))) {
        $map=[ordered]@{}
        foreach ($key in ($item[0].GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8)) { $map[$key.Key]=$key.Value }
        $charts.Add(@{Title=$item[1];Type='BarClustered';Data=$map})
    }
    $map=[ordered]@{}
    foreach ($row in ($rows | Sort-Object Operations -Descending | Select-Object -First 8)) {
        $suffix=if ($Context.CustomerSuffixes) { $Context.CustomerSuffixes[$row.CustomerTenantId] }
        $map["$($row.Customer)$suffix [$($row.CustomerTenantId)]"]=$row.Operations
    }
    $charts.Add(@{Title='Customers by observed activity';Type='BarClustered';Data=$map})
    @{Cards=$cards; Charts=$charts; Urgent=$urgent}
}
