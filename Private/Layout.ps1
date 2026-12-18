# Display names and order are independent of the evidence schema. Unlisted fields
# always follow the visible columns in an expandable group, including future fields.
$script:PageTitles=@('','Overview','Customer review','GDAP relationships','GDAP assignments','AdminAgents',
    'Privileged members','Application consent','Subscription changes','Partner Center audit','Entra sign-ins',
    'Directory audit','IP addresses','Applications','Customer timeline','Correlations','Evidence coverage',
    'Collection issues','Methodology','New app registrations','Long fields',
    'App credential changes','User lifecycle','Group changes','Privileged roles','App permissions',
    'Conditional Access','Suspicious sequences','New enterprise apps','Enterprise app access')
$script:PageHints=@{
    2='Risk Score ranks observed activity. Zero does not establish safety. Forensic scoring requires full evidence.'
    3='Hours measure relationship overlap. See assignments for evidence of specific roles.'
    4='Current group membership alone cannot establish past access.'
    5='Only a supplied group ID verifies the intended group. Discovered names need confirmation.'
    6='Direct and nested members are shown separately. A member can appear in more than one group.'
    7='Requests show attempts. A successful grant requires supporting evidence.'
    8='User and direct IP come from the audit event. System denotes a service event. Filter Counted for changes.'
    9='Includes unassigned events. A request alone cannot establish a successful operation.'
    10='Authentication IPs describe sign-ins. They cannot establish an administrative request IP.'
    11='Changes describe the partner directory. Review targets and evidence before attributing access.'
    12='Direct addresses come from requests or operations. Sign-in addresses are inferred.'
    13='An application can have more than one role. Shared activity can be legitimate automation.'
    14='Events are ordered by time within each customer. Related partner events provide context.'
    15='Matches use the selected time tolerance. A tie leaves the result uncorrelated.'
    16='Filter Status for gaps. Completed reads remain subject to source retention and access limits.'
    17='Review failed requests, skipped sources and unavailable evidence before interpreting counts.'
    18='Evidence definitions, limits, scoring rules and row counts. Use the linked worksheet names below to open the corresponding evidence.'
    28='The audit records creation. Owners and grants describe current access. View access opens the permissions.'
    29='Each delegated scope is a row. Several scopes can share one grant ID. Current access can differ from original access.'
    21='Rotation compares distinct key IDs of the same type. Check approval and verify actual retirement.'
    22='User is the initiator. Target is the affected account. Review failed attempts separately.'
    23='Review group settings and changes to owners or members. User identifies the initiator.'
    24='Check the role and recipient. Eligibility and PIM workflows do not establish active access.'
    25='Separate grants, revocations and owner changes from changes to requested permissions.'
    26='Verify how the policy change affects sign-in enforcement. Audit details contain the recorded settings.'
    27='User and Direct IP describe the final step. Each step has its own actor, IP and source audit link.'
    20='Open a source sheet to return. Expand level 2 there for hidden fields. Join each reference in part order.'
}
$script:OverviewFields=@{
    2='Customer OperationalPriority RiskScore EvidenceConfidence UrgentReview SubscriptionChanges QuantityIncreases QuantityDecreases Operations Timeline GDAP ForensicClassification ForensicScore ScoreBasis Alerts Exposure PotentialHours SuccessfulGrants RecommendedActions'
    3='Customer Status Confidence Hours CalendarDays Percent AssignmentCount StrictRole BroaderPrivilege ActivatedLocal EndLocal Name'
    4='Customer GroupName Status ActiveNow StrictRole DirectAdminAgents SameUserCountNow HistoricalConfidence Roles'
    5='Name Identification VerifiedId DirectUsers MembersObserved PairedHistoricalUsers Limit'
    6='DisplayName GroupName ObjectType Direct TransitiveResult SameDirectAdminUser Authorization UPN'
    7='Customer TimeLocal Operation Result Action Source TargetName AppIdentity DirectIP Evidence'
    8='Customer TimeLocal Operation User DirectIP CountedChange Result PreviousQuantity NewQuantity Difference Changes SubscriptionName ProductName'
    9='Customer TimeLocal Operation Result Source DirectIP User Resource'
    10='SignInType TimeLocal SignInIdentity AuthenticationIP Result AppName Resource Source ServicePrincipalName ServicePrincipalId SessionId ClientAppUsed Code Failure User Interactive'
    11='TimeLocal Operation Result User Category AppName DirectIP Reason'
    12='IP Attribution Source CustomerCount Operations Successful Failed SubscriptionChanges ConsentEvents FirstLocal LastLocal'
    13='Name Role CustomerCount Operations Successful Failed SubscriptionChanges ConsentEvents FirstLocal LastLocal ApplicationIdOrLabel Source'
    14='Customer TimeLocal Event Result Source DirectIP InConfirmedAssignment Attribution Actor'
    15='Customer TimeLocal Confidence MatchedSource DifferenceSeconds OperationIP RequestIP InferredAuthIP Basis'
    16='Source Status Records FailedRequests MissingTimes Pages Attempts CollectedLocal Scope Impact'
    17='Source Status LastFailureHttp FailedRequests CollectedLocal Impact Scope'
    18='Topic Explanation'
    19='AppName TimeLocal Source Result User DirectIP ClientId AppObjectId SignInAudience RegisteredLocal CreatorApp'
    20='SourceSheet SourceCell Field Ref Part Encoding TextChunk'
    21='ChangeType TimeLocal User DirectIP ActorApp Target Result CredentialType Rotation OperationalPriority RiskScore AuditLink ScoreBasis Operation ChangedFields AddedKeyIds RemovedKeyIds RelatedRecordId'
    22='ChangeType TimeLocal User DirectIP ActorApp Target Result AccountBefore AccountAfter OperationalPriority RiskScore AuditLink ScoreBasis Operation ChangedFields'
    23='ChangeType TimeLocal User DirectIP ActorApp Target Result GroupName MemberOrOwner OperationalPriority RiskScore AuditLink ScoreBasis Operation ChangedFields'
    24='ChangeType TimeLocal User DirectIP ActorApp Target Result DirectoryRole OperationalPriority RiskScore AuditLink ScoreBasis Operation ChangedFields'
    25='ChangeType TimeLocal User DirectIP ActorApp Target Result ConsentType PermissionsBefore PermissionsAfter OperationalPriority RiskScore AuditLink ScoreBasis Operation ChangedFields'
    26='ChangeType TimeLocal User DirectIP ActorApp Target Result StateBefore StateAfter OperationalPriority RiskScore AuditLink ScoreBasis Operation ChangedFields'
    27='Pattern TimeLocal User DirectIP ActorApp Target SequenceId OperationalPriority RiskScore ReviewNote ScoreBasis MatchBasis ElapsedSeconds Step1Local Step1Operation Step1Target Step1User Step1DirectIP Step1ActorApp Step1AuditLink Step2Local Step2Operation Step2Target Step2User Step2DirectIP Step2ActorApp Step2AuditLink Step3Local Step3Operation Step3Target Step3User Step3DirectIP Step3ActorApp Step3AuditLink'
    28='EnterpriseApp TimeLocal User DirectIP CreatorApp Result Addition AccessLink Origin Provisioning Publisher EnabledNow OwnersNow RolesNow GrantsNow ScopesNow AssignmentRequired SsoMode ClientId ServicePrincipalId HomeTenantId EnabledAtCreation PrincipalType SignInAudience ProfileStatus SnapshotLocal RegistrationLink AuditLink'
    29='EnterpriseApp AccessType Permission ResourceName OwnerOrScope ConsentType AssignedLocal SnapshotLocal AppLink Resolution ServicePrincipalId ResourceId SubjectId'
}
$script:ColumnLabels=@{
    EnterpriseApp='Enterprise application'; Origin='Home tenant'; HomeTenantId='Home tenant ID'; PrincipalType='Principal type'
    Addition='Addition status'; Provisioning='Provisioning type'; Publisher='Verified publisher'; EnabledNow='Enabled now'
    OwnersNow='Owners now'; RolesNow='App roles now'; GrantsNow='Delegated grants now'; ScopesNow='Delegated scopes now'; AssignmentRequired='Assignment required now'
    SnapshotLocal='Read at (local)'; SnapshotUtc='Read at (UTC)'; SsoMode='SSO mode'; AccessLink='Current access'
    RegistrationLink='Registration'; AppLink='Addition'; Permission='Permission or scope'; OwnerOrScope='Owner or scope'
    ResourceName='Resource API'; AssignedLocal='Role assigned (local)'; AssignedUtc='Role assigned (UTC)'; AppRoleId='App role ID'
    SignInType='Sign-in type'; SignInIdentity='User or workload'; SessionId='Session ID'
    ClientAppUsed='Client app'; RequestedType='Requested sign-in type'; EventTypes='Recorded sign-in types'
    ServicePrincipalName='Service principal name'; ServicePrincipalId='Service principal ID'
    ChangeType='Change'; ActorApp='Calling app'; ActorAppId='Calling app ID'; AuditLink='Source audit'
    SequenceId='Sequence ID'; DirectoryRole='Directory role'; StateBefore='Previous state'; StateAfter='New state'
    Target='Affected target'; TargetIds='Target IDs'; MemberOrOwner='Member or owner'; CredentialType='Credential type'
    SourceSheet='Source sheet'; SourceCell='Cell'; Ref='Reference'; TextChunk='Text in part order'
    ClientId='Target client ID'; AppObjectId='Target object ID'; CreatorApp='Calling app'; CreatorAppId='Calling app ID'
    SignInAudience='Sign-in audience'; RegisteredLocal='Registered (local)'; RegisteredUtc='Registered (UTC)'
    IP='IP address'; TimeLocal='Local time'; TimeUtc='UTC time'; FirstLocal='First seen (local)'; LastLocal='Last seen (local)'
    CustomerTenantId='Customer tenant ID'; ApplicationIdOrLabel='Application ID or label'; Topic='Topic'; Explanation='Explanation'
    OperationalPriority='Operational Priority'; RiskScore='Risk Score'; EvidenceConfidence='Evidence Confidence'
    ForensicClassification='Forensic Classification'; ForensicScore='Forensic Score'; ScoreBasis='Risk Score breakdown'
    RiskFactors='Forensic factors'; UrgentReview='Urgent review'; SuccessfulGrants='Grants'; SubscriptionChanges='Subscription changes'
    PotentialHours='Potential hours'; QuantityIncreases='Qty up'; QuantityDecreases='Qty down'; CustomerCount='Customers'
    GDAPCount='Relationships'; DirectAdminAgents='AdminAgents'; StrictRole='Consent role'; BroaderPrivilege='Broader role'
    AssignmentCount='Assignments'; Hours='Overlap hours'; Percent='Overlap %'; HistoricalConfidence='Historical confidence'
    ActiveNow='Active now'; SameUserCountNow='Shared users'; SameDirectAdminUser='Direct in both'; TransitiveResult='Transitive'
    CountedChange='Counted'; PreviousQuantity='Qty before'; NewQuantity='Qty after'; Difference='Qty change'
    InConfirmedAssignment='In confirmed window'; DifferenceSeconds='Gap (sec)'; LastFailureHttp='HTTP code'; IPField='IP source field'
    CollectedLocal='Collected (local)'; OriginalTime='Original timestamp'; FailedRequests='Failed requests'
    MissingTimes='Missing times'; ObservedRequestIPs='Observed request IPs'; InferredAuthIPs='Inferred sign-in IPs'
    DirectIPs='Direct IPs'; UniqueRequestIPs='Unique request IPs'; DirectIP='Direct IP'; InferredAuthIP='Sign-in IP (inferred)'
    AuthenticationIPs='Authentication IPs'; AuthenticationIP='Sign-in IP'; UPN='User principal name'; VerifiedId='Verified ID'; MfaCompliant='MFA compliant'
    AdminAgents='AdminAgents'; AdminAgentsAssigned='AdminAgents assigned'; PairedHistoricalUsers='Historical users'
    PrivilegedGDAP='Privileged GDAP'; HistoricalExposureConfirmed='Exposure confirmed'; CurrentUserCandidate='Current user candidate'
}
$script:ColumnWidths=@{
    EnterpriseApp=40; Addition=27; Origin=22; AccessLink=19; AppLink=19; RegistrationLink=21; Provisioning=26; Publisher=35
    EnabledNow=16; OwnersNow=17; RolesNow=17; GrantsNow=18; ScopesNow=18; AssignmentRequired=19; SsoMode=21; CreatorApp=41
    OwnerOrScope=42; ResourceName=34; Permission=64; AccessType=28; ConsentType=22; Resolution=35; ProfileStatus=32
    SignInType=30; SignInIdentity=43; ServicePrincipalName=34; SessionId=40; ClientAppUsed=22
    ChangeType=34; ActorApp=32; Target=43; AuditLink=17; DirectoryRole=38; CredentialType=23; Rotation=37
    PermissionsBefore=52; PermissionsAfter=52; MemberOrOwner=41; StateBefore=36; StateAfter=36
    ElapsedSeconds=19; ReviewNote=84; Pattern=44; SequenceId=19; MatchBasis=61; AccountBefore=18; AccountAfter=18
    SourceSheet=32; SourceCell=12; Ref=14; Part=10; Encoding=14; TextChunk=110; Field=24
    OperationalPriority=20; EvidenceConfidence=19; ForensicClassification=21; ForensicScore=14; ScoreBasis=57
    Customer=34; UrgentReview=13; Operations=15; SubscriptionChanges=17; PotentialHours=14
    QuantityIncreases=11; QuantityDecreases=13; SuccessfulGrants=11; Timeline=14; GDAP=13; RiskScore=12
    Alerts=58; Exposure=47; RecommendedActions=72; Name=42; Confidence=25; Status=22; Hours=13; CalendarDays=14
    Percent=13; AssignmentCount=16; StrictRole=13; BroaderPrivilege=14; ActiveNow=12; DirectAdminAgents=17
    SameUserCountNow=13; HistoricalConfidence=45; GroupName=43; Roles=62; ObjectType=21; DisplayName=33
    Direct=11; TransitiveResult=15; SameDirectAdminUser=15; Authorization=35; Identification=40; Limit=64
    MembersObserved=17; PairedHistoricalUsers=16; DirectUsers=13; VerifiedId=13; Event=45; Operation=34
    Action=17; Result=16; Source=22; CountedChange=13; PreviousQuantity=12; NewQuantity=12; Difference=12
    Changes=50; DirectIP=23; AuthenticationIP=24; IP=27; RequestIP=22; OperationIP=22; InferredAuthIP=24
    Attribution=26; CustomerCount=15; Successful=15; Failed=11; ConsentEvents=14; Role=17; ApplicationIdOrLabel=43
    InConfirmedAssignment=21; MatchedSource=22; DifferenceSeconds=14; Records=13; FailedRequests=13; MissingTimes=13
    Pages=10; Attempts=12; Scope=48; LastFailureHttp=13; Impact=74; Topic=34; Explanation=126; User=38; AppName=35
}

function Get-ColumnLabel($Key) {
    if ($Key -match '^Step([123])(.+)$') { return "Step $($Matches[1]) · $(Get-ColumnLabel $Matches[2])" }
    if ($Key -eq 'Local') { return 'Local time' }
    if ($script:ColumnLabels[$Key]) { return $script:ColumnLabels[$Key] }
    $label=$Key -creplace '([a-z0-9])([A-Z])','$1 $2' -creplace '([A-Z])([A-Z][a-z])','$1 $2'
    $label=$label -creplace '\bUtc\b','UTC' -creplace '\bId(s?)\b','ID$1'
    return ($label -creplace '(?<= )[A-Z](?=[a-z])',{ $_.Value.ToLowerInvariant() })
}

# Names can be shared by multiple customer tenants. Use a short tenant prefix
# consistently on every sheet and keep the original text in the expanded fields.
function Get-CustomerSuffixes($Rows) {
    $groups=@{}; $suffixes=@{}
    foreach ($row in $Rows) {
        $name=([string]$row.Customer).Trim()
        if (!$name -or !$row.CustomerTenantId) { continue }
        Add-ToIndex $groups $name ([string]$row.CustomerTenantId)
    }
    foreach ($group in $groups.Values) {
        if ($group.Count -lt 2) { continue }
        $used=@{}
        foreach ($id in $group) {
            $short=$id.Substring(0,[math]::Min(8,$id.Length))
            $used[$short]++
        }
        foreach ($id in $group) {
            $short=$id.Substring(0,[math]::Min(8,$id.Length))
            if ($used[$short] -gt 1) { $short=$id }
            $suffixes[$id]="  [$short]"
        }
    }
    return $suffixes
}

function Get-DisplayColumns($Table,$Number,$ShowSourceName,$GraphOnly=$false) {
    $fields=if ($Table.Headers) { $Table.Headers } else { $script:EmptyHeaders[$Number].Split(' ') }
    $list=[ordered]@{}
    if ($Number -in 4,15 -and 'Customer' -notin $fields) {
        $list.Customer=@{Key='Customer';Name='Customer';Lookup=$true}
    }
    foreach ($field in $fields) {
        $list[$field]=@{Key=$field;Name=$field}
        if ($field -match 'Utc$') {
            $local=$field -replace 'Utc$','Local'
            $list[$local]=@{Key=$field;Name=$local;Local=$true}
        }
    }
    $visibleFields=$script:OverviewFields[$Number]
    if ($GraphOnly -and $Number -eq 13) { $visibleFields='Name Role Source Operations Successful Failed Users DirectIPs AuthenticationIPs FirstLocal LastLocal ApplicationIdOrLabel' }
    foreach ($field in $visibleFields.Split(' ')) {
        if (!$list.Contains($field)) { continue }
        $list[$field].Visible=$true
        $list[$field]
        $list.Remove($field)
    }
    foreach ($column in $list.Values) { $column }
    if ($ShowSourceName -and 'Customer' -in $fields) {
        @{Key='Customer';Name='SourceCustomer';Original=$true}
    }
}

function Get-ColumnWidth($Key,$Label,$Number) {
    if ($Key -match '^Step[123](.+)$') { return [math]::Max(26,[int](Get-ColumnWidth $Matches[1] $Label $Number)) }
    if ($Number -eq 28 -and $Key -eq 'User') { return 49 }
    if ($Number -eq 10 -and $Key -in 'AuthenticationIP','Resource') { return 34 }
    if ($Number -eq 27 -and $Key -match 'Local$|Utc$') { return 29 }
    if ($Number -ge 21 -and $Key -eq 'DirectIP') { return 34 }
    if ($Key -eq 'Status' -and $Number -in 16,17) { return 43 }
    if ($Key -eq 'Operation' -and $Number -eq 9) { return 45 }
    if ($Key -eq 'User' -and $Number -in 8,19) { return 54 }
    if ($Number -eq 19 -and $Key -eq 'Source') { return 29 }
    if ($Number -eq 19 -and $Key -eq 'AppName') { return 39 }
    if ($Key -eq 'IPField') { return 40 }
    if ($script:ColumnWidths[$Key]) { return $script:ColumnWidths[$Key] }
    switch -Regex ($Key) {
        'Utc$|Local$' { 24; break }
        'RelationshipId|Ids$|Details|State$|Evidence|Limit|Action|Factor|Impact|Indicator|Target|Roles|Scope|User[s]$|Applications|Identities|Intervals|Basis' { 62; break }
        'Id$|Tenant|Application|User|Name|Endpoint|Reason|Classification|TimeStamp|Confidence|App|UPN|Actor' { 43; break }
        default { [math]::Max(15,[math]::Min(38,$Label.Length+4)) }
    }
}

function New-TablePage($Context,$Package,$Number,$Part,$Parts) {
    $table=$Context.Tables[$Number]; $name=Get-ReportSheetName $Number $Part
    $sheet=$Package.Workbook.Worksheets[$name]
    if (!$sheet) { $sheet=$Package.Workbook.Worksheets.Add($name) }
    $sheet.View.ShowGridLines=$false; $sheet.View.ZoomScale=95
    $sheet.DefaultRowHeight=20; $sheet.CustomHeight=$true
    $sheet.TabColor=Get-ReportColor $(if ($Number -le 2) {'16578A'} elseif ($Number -le 6) {'087D78'}
        elseif ($Number -ge 21) { '106966' }
        elseif ($Number -le 11) {'42639C'} elseif ($Number -le 15) {'66588F'} else {'9C7446'})
    $columns=@(Get-DisplayColumns $table $Number $Context.CustomerSuffixes.Count $Context.Options.GraphOnly)
    if ($Context.Options.GraphOnly) {
        $columns=@($columns | Where-Object { $_.Key -notin 'CustomerTenantId','CustomerCount','SubscriptionChanges','ConsentEvents' })
    }
    $width=$columns.Count
    $positions=@{}; $visible=0; $span=0; $spanWidth=0
    for ($i=1;$i -le $width;$i++) {
        $spec=$columns[$i-1]; $key=$spec.Name
        $positions[$key]=$i
        $label=if ($Number -eq 19 -and $key -eq 'AppName') { 'Registered app' } else { Get-ColumnLabel $key }
        if ($Number -eq 2 -and $key -eq 'Explanation') { $label='Forensic explanation' }
        if ($Context.Options.GraphOnly -and $key -eq 'PartnerTenantId') { $label='Tenant ID' }
        $sheet.Cells[4,$i].Value=$label
        $size=Get-ColumnWidth $key $label $Number
        if ($i -eq 1) { $size=[math]::Max(30,[int]$size) }
        $sheet.Column($i).Width=$size
        if ($spec.Visible -or $i -le 2 -or ($Parts -gt 1 -and $i -eq 3)) {
            $visible=$i
            if ($i -gt 1 -and $spanWidth -lt 126) { $span=$i; $spanWidth+=$size }
        } else {
            $sheet.Column($i).OutlineLevel=1
            $sheet.Column($i).Hidden=$true
        }
    }
    if ($visible -lt $width) {
        $sheet.OutLineSummaryRight=$false
        $sheet.Column($visible).Collapsed=$true
    }
    # Keep the sheet title and status wholly inside the frozen column.
    $sheet.Cells[1,1].Value=$script:PageTitles[$Number]
    if ($Parts -gt 1) { $sheet.Cells[1,1].Value+="   /   $Part of $Parts"; $sheet.Cells[1,1].Style.ShrinkToFit=$true }
    $sheet.Cells[2,1].Value="$(if ($Context.Partial) { 'Partial' } else { 'Complete' })    /    $($table.Count.ToString('N0')) rows"
    Set-ReportBand $sheet.Cells[1,1,1,$width] '132F49' 'FFFFFF' 13
    Set-ReportBand $sheet.Cells[2,1,2,$width] 'F0F5F9' '39516A' 10
    $sheet.Cells[1,1].Style.Indent=1; $sheet.Cells[2,1].Style.Indent=1
    if ($Context.Partial) { Set-ReportBand $sheet.Cells[2,1] 'FFF2D8' '81500A' 10 }
    if ($span -ge 2) {
        if ($span -gt 2) {
            $sheet.Cells[1,2,1,$span].Merge=$true
            $sheet.Cells[2,2,2,$span].Merge=$true
        }
        $sheet.Cells[1,2].Value="$($Context.Partner.Name)     /     $($Context.Period.Label)"
        Set-ReportBand $sheet.Cells[1,2,1,$span] '132F49' 'DDEBF5' 11
        $note=if ($Number -eq 10) { Get-SignInHint $Context }
            elseif ($Number -eq 19) {
                $summary=if ($table.Count) { 'Evidence rows, including attempts.' } else { 'No registration evidence found.' }
                "$summary    $(Get-RegistrationCoverage $Context)"
            }
            elseif ($Number -eq 29 -and !$table.Count) { 'No current access rows available. Check the per-app read results on sheet 28 and source coverage on sheet 16.' }
            elseif ($Number -ge 21 -and $Context.DirectoryReview.Status -in 'Excluded','Unavailable') { "Directory audits $($Context.DirectoryReview.Status). No assessment possible. See Evidence coverage." }
            elseif (!$table.Count) { 'No records available. Check coverage before drawing conclusions.' }
            elseif ($Context.Options.GraphOnly -and $Number -eq 11) { 'Tenant directory audit. Review the actor, direct IP and target details for each event.' }
            elseif ($Context.Options.GraphOnly -and $Number -eq 12) { 'Sign-in addresses and directory action addresses are grouped separately.' }
            elseif ($Context.Options.GraphOnly -and $Number -eq 13) { 'Sign-in apps and initiating apps from directory audits are grouped by source.' }
            else { $script:PageHints[$Number] }
        if ($visible -lt $width -and $Number -notin 10,19) { $note+='    Select 2 above column A for all fields.' }
        $sheet.Cells[2,2].Value=$note
        $sheet.Cells[2,2].Style.Font.Bold=$false
        foreach ($r in 1,2) { $sheet.Cells[$r,2].Style.Indent=1; $sheet.Cells[$r,2].Style.ShrinkToFit=$true }
    }
    $sheet.Row(1).Height=28; $sheet.Row(2).Height=21
    if ($Parts -gt 1) {
        Set-ReportBand $sheet.Cells[3,1,3,$width] 'FFFFFF' '126461' 10
        Set-InternalLink $sheet.Cells[3,1] "'01_ExecutiveSummary'!A1" 'Overview'
        $col=2
        foreach ($index in @(($Part-1),($Part+1))) {
            if ($index -lt 1 -or $index -gt $Parts) { continue }
            $label=if ($index -lt $Part) { 'Previous' } else { 'Next' }
            $nextName=Get-ReportSheetName $Number $index
            Set-InternalLink $sheet.Cells[3,$col] "'$nextName'!A1" "$label · $index"
            $col++
        }
        foreach ($i in 1..($col-1)) {
            $sheet.Cells[3,$i].Style.Indent=1
            $sheet.Cells[3,$i].Style.ShrinkToFit=$true
        }
    } else {
        $links=@(1,2,16,18)
        if ($Number -eq 2) { $links=@(1,8,3,16) }
        if ($Number -eq 19) { $links=@(1,11,9,16) }
        if ($Number -in 11,13) { $links=@(1,19,2,16) }
        if ($Context.Options.GraphOnly) {
            $links=@(1,10,11,19,16,18) | Where-Object { $_ -ne $Number }
        }
        Set-ReportBand $sheet.Cells[3,1,3,$width] 'FFFFFF' '126461' 10
        if ($Number -eq 10) { $links=@(1,16,17,12,13,18) }
        if ($Number -eq 11) { $links=@(1,19,21,27,16) }
        if ($Number -ge 21) { $links=@(1,11,27,16,18) | Where-Object { $_ -ne $Number } }
        if ($Number -eq 19) { $links=if ($Context.Options.GraphOnly) { @(1,28,11,16) } else { @(1,28,11,9,16) } }
        if ($Number -eq 28) { $links=@(1,29,19,25,11,16) }
        if ($Number -eq 29) { $links=@(1,28,25,16,18) }
        $start=1
        foreach ($target in $links) {
            if ($start -gt $visible) { break }
            $end=$start; $length=$sheet.Column($end).Width
            while ($end -lt $visible -and $length -lt ($script:PageTitles[$target].Length+5)) {
                $end++; $length+=$sheet.Column($end).Width
            }
            if ($end -gt $start) { $sheet.Cells[3,$start,3,$end].Merge=$true }
            $cell=$sheet.Cells[3,$start]; $cell.Style.Indent=1
            Set-InternalLink $cell "'$($script:SheetNames[$target])'!A1" $script:PageTitles[$target]
            $cell.Style.ShrinkToFit=$true
            $start=$end+1
        }
    }
    $sheet.Row(3).Height=21
    $headers=$sheet.Cells[4,1,4,$width]
    Set-ReportBand $headers '244964' 'FFFFFF' 10
    if ($visible -lt $width) { Set-ReportBand $sheet.Cells[4,($visible+1),4,$width] '52667B' 'FFFFFF' 10 }
    $headers.Style.WrapText=$true
    $headers.Style.Indent=1; $headers.Style.HorizontalAlignment='Left'
    $sheet.Row(4).Height=33; $sheet.View.FreezePanes(5,2)
    @{Sheet=$sheet; Columns=$columns; Positions=$positions; Buffer=[Collections.Generic.List[object[]]]::new()
        Next=5; Part=$Part; FieldLinks=[Collections.Generic.List[object]]::new(); Width=$width; Number=$Number; Rows=0}
}

function Add-ReportHighlight($Sheet,$Cells,$Test,$Fill,$Ink) {
    $rule=$Sheet.ConditionalFormatting.AddExpression([OfficeOpenXml.ExcelAddress]::new($Cells.Address))
    $rule.Formula=$Test
    $rule.Style.Fill.PatternType='Solid'
    $rule.Style.Fill.BackgroundColor.Color=Get-ReportColor $Fill
    $rule.Style.Font.Color.Color=Get-ReportColor $Ink
    $rule.Style.Font.Bold=$true
    $rule.Priority=1
}

function Format-TablePage($Page) {
    $sheet=$Page.Sheet; $last=[math]::Max(5,$Page.Next-1)
    $sheet.Cells[4,1,$last,$Page.Width].AutoFilter=$true
    $range=$sheet.Cells[5,1,$last,$Page.Width]
    $range.Style.VerticalAlignment='Center'
    $range.Style.Font.Size=10.5
    $range.Style.Font.Color.SetColor((Get-ReportColor '213B53'))
    $stripe=$sheet.ConditionalFormatting.AddExpression([OfficeOpenXml.ExcelAddress]::new($range.Address))
    $stripe.Formula='MOD(ROW(),2)=0'
    $stripe.Style.Fill.PatternType='Solid'
    $stripe.Style.Fill.BackgroundColor.Color=Get-ReportColor 'F3F7FA'
    $first=$sheet.Cells[5,1,$last,1]; $first.Style.Indent=1
    $first.Style.Font.Bold=$true; $first.Style.HorizontalAlignment='Left'
    foreach ($key in $Page.Positions.Keys) {
        $column=$Page.Positions[$key]
        $cells=$sheet.Cells[5,$column,$last,$column]
        $origin=$sheet.Cells[5,$column].Address
        if ($key -match 'Utc$|Local$') { $cells.Style.Numberformat.Format='yyyy-mm-dd hh:mm:ss' }
        if ($Page.Number -eq 27 -and $key -match 'Utc$|Local$') { $cells.Style.Numberformat.Format='yyyy-mm-dd hh:mm:ss.000' }
        if ($key -eq 'ElapsedSeconds') { $cells.Style.Numberformat.Format='#,##0.000' }
        if ($key -match 'Percent$') { $cells.Style.Numberformat.Format='0.00"%"' }
        if ($key -in 'User','DirectIP','IP','Actor','Customer','GroupName','SignInIdentity','AuthenticationIP','ServicePrincipalName') { $cells.Style.ShrinkToFit=$true }
        if ($Page.Number -in 8,19 -and $key -in 'User','DirectIP') {
            $cells.Style.HorizontalAlignment='Left'
            $cells.Style.Indent=1
            $cells.Style.Font.Color.SetColor((Get-ReportColor '095F63'))
            $missing=$sheet.ConditionalFormatting.AddExpression([OfficeOpenXml.ExcelAddress]::new($cells.Address))
            $missing.Formula=$origin+'="Not recorded"'
            $missing.Style.Font.Color.Color=Get-ReportColor '63788A'
            $missing.Style.Font.Italic=$true
        }
        if ($key -match 'Hours$') { $cells.Style.Numberformat.Format='#,##0.00' }
        if ($key -match '^(OperationalPriority|EvidenceConfidence|ForensicClassification|UrgentReview|Timeline|GDAP|Status|Result|ActiveNow|StrictRole|BroaderPrivilege|DirectAdminAgents|CountedChange|InConfirmedAssignment)$') {
            $cells.Style.HorizontalAlignment='Center'
        }
        if ($key -match '^(Operations|SubscriptionChanges|QuantityIncreases|QuantityDecreases|SuccessfulGrants|RiskScore|ForensicScore|CustomerCount|Successful|Failed|ConsentEvents|AssignmentCount|SameUserCountNow|CalendarDays|Records|Attempts|Pages|FailedRequests|MissingTimes|PreviousQuantity|NewQuantity|Difference|Percent|.*Hours)$') {
            $cells.Style.HorizontalAlignment='Right'; $cells.Style.Indent=1
        }
        if ($key -match '^(TextChunk|Details|OldState|NewState|Roles|Evidence|Explanation|Alerts|Indicators|Limitations|RecommendedActions|Impact|PrivilegedRoles|RoleIds|CustomerIds|Users|Applications|HistoricalIntervals|Targets|RiskFactors|RetentionAndLimitations|Limit)$') {
            $cells.Style.WrapText=$true
        }
        switch ($key) {
            'EvidenceConfidence' {
                Add-ReportHighlight $sheet $cells ($origin+'="Complete"') 'DDF3E9' '15614C'
                Add-ReportHighlight $sheet $cells ($origin+'="Partial"') 'FFF2D8' '81500A'
                Add-ReportHighlight $sheet $cells ($origin+'="Insufficient"') 'EFF2F6' '4E6073'
            }
            { $_ -in 'OperationalPriority','ForensicClassification' } {
                foreach ($color in $script:PriorityColors.GetEnumerator()) {
                    $ink=if ($color.Key -in 'CRITICAL','HIGH') { 'FFFFFF' } else { '30445B' }
                    $fill=if ($color.Key -eq 'UNKNOWN') { 'E9EDF1' } else { $color.Value }
                    Add-ReportHighlight $sheet $cells ($origin+'="'+$color.Key+'"') $fill $ink
                }
            }
            'UrgentReview' { Add-ReportHighlight $sheet $cells ($origin+'=TRUE') 'FFE3C5' '893807' }
            'Difference' { Add-ReportHighlight $sheet $cells ('AND(ISNUMBER('+$origin+'),'+$origin+'<>0)') 'DBF2F1' '075F60' }
            'SubscriptionChanges' { Add-ReportHighlight $sheet $cells ($origin+'>0') 'DCF3F1' '075F60' }
            'FailedRequests' { Add-ReportHighlight $sheet $cells ($origin+'>0') 'FFE3C5' '893807' }
            'Result' { Add-ReportHighlight $sheet $cells ($origin+'="Failed"') 'FFE3C5' '893807' }
            'Status' {
                if ($Page.Number -eq 16) { Add-ReportHighlight $sheet $cells ('AND('+$origin+'<>"",'+$origin+'<>"Complete")') 'FFF2D8' '81500A' }
            }
        }
    }
    # Excel otherwise auto-fits the whole row to the longest wrapped payload, even
    # when that column is collapsed. Manual AutoFit remains available on demand.
    for ($r=5;$r -lt $Page.Next;$r++) {
        $height=20
        if ($Page.Number -eq 29) {
            $sheet.Cells[$r,$Page.Positions.Permission].Style.WrapText=$true
            $height=[math]::Min(112.0,12+16*[math]::Max(1.0,[math]::Ceiling($sheet.Cells[$r,$Page.Positions.Permission].Text.Length/56.0)))
        }
        if ($Page.Number -eq 27) {
            $height=40
            $sheet.Cells[$r,$Page.Positions.ReviewNote].Style.WrapText=$true
        }
        if ($Page.Number -eq 20) {
            $length=$sheet.Cells[$r,$Page.Positions.TextChunk].Text.Length
            $height=16*[math]::Ceiling($length/84.0)+10
        }
        if ($Page.Number -eq 18) {
            $lines=0
            foreach ($line in ($sheet.Cells[$r,2].Text -split '\r?\n')) {
                $lines+=[math]::Max(1.0,[math]::Ceiling($line.Length/108))
            }
            $height=[math]::Min(400.0,12+16*$lines)
        }
        $sheet.Row($r).Height=$height
    }
}
