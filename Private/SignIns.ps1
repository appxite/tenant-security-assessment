# Classification is independent of the calling app. User sign-ins often
# carry an application's service principal ID as well as a user ID.
$script:SignInLabels=[ordered]@{
    interactiveUser='Interactive user'
    nonInteractiveUser='Non-interactive user'
    servicePrincipal='Service principal'
    managedIdentity='Managed identity'
    unclassified='Unclassified'
}

function Initialize-SignInReview($Context) {
    $Context.SignInReview=[ordered]@{}
    foreach ($key in $script:SignInLabels.Keys) {
        $Context.SignInReview[$key]=@{
            Type=$key; Label=$script:SignInLabels[$key]; Rows=0; Dated=0; Failed=0; FirstIndex=$null
            CoverageIndex=$null; Partitions=0; Complete=0; Status='Unavailable'; Diagnostic=''
        }
    }
}

function Get-SignInCategory($Row,[string]$Source,[string]$RequestedType) {
    $reported=$null
    foreach ($value in $Row.signInEventTypes) {
        if (!$value) { continue }
        if (!$script:SignInLabels.Contains([string]$value) -or ($reported -and $reported -ne $value)) { return 'unclassified' }
        $reported=[string]$value
    }
    if ($reported) {
        if ($RequestedType -and $RequestedType -ne $reported) { return 'unclassified' }
        return $reported
    }
    # The beta collector issues a separate filtered GET for each type.
    if ($RequestedType -in 'nonInteractiveUser','servicePrincipal','managedIdentity') { return $RequestedType }
    if ($Row.isInteractive -eq $true) { return 'interactiveUser' }
    if ($Row.userId -or $Row.userPrincipalName) {
        if ($Row.isInteractive -eq $false) { return 'nonInteractiveUser' }
        if ($Source -eq 'SignIns') { return 'interactiveUser' }
    }
    return 'unclassified'
}

function Add-SignInRow($Context,$Row,$Event,[string]$RequestedType) {
    $type=Get-SignInCategory $Row $Event.Source $RequestedType
    $bucket=$Context.SignInReview[$type]
    $workload=$type -in 'servicePrincipal','managedIdentity'
    $Event.Kind='Sign-in'
    $Event.Operation="Authentication · $($bucket.Label)"
    $Event.IP=$Row.ipAddress; $Event.App=$Row.appId; $Event.Principal=$Row.servicePrincipalId
    $Event.AppName=$Row.appDisplayName
    if (!$Event.AppName -and $workload) { $Event.AppName=$Row.servicePrincipalName }
    if (!$workload) {
        $Event.User=$Row.userPrincipalName
        $Event.UserId=$Row.userId
    }
    $identity=if ($workload) {
        if ($Row.servicePrincipalName) { $Row.servicePrincipalName }
        elseif ($Event.AppName) { $Event.AppName }
        elseif ($Event.Principal) { "Object ID $($Event.Principal)" }
        elseif ($Event.App) { "App ID $($Event.App)" }
        else { 'Not recorded' }
    } elseif ($Event.User) { $Event.User }
      elseif ($Row.userDisplayName) { $Row.userDisplayName }
      elseif ($Event.UserId) { "User ID $($Event.UserId)" }
      else { 'Not recorded' }

    if ($null -ne $Row.status.errorCode) {
        $Event.Result=if ([string]$Row.status.errorCode -eq '0') { 'Succeeded' } else { 'Failed' }
    }
    if ($null -eq $bucket.FirstIndex) { $bucket.FirstIndex=$Context.Tables[10].Count }
    $bucket.Rows++
    if ($Event.Time) {
        $bucket.Dated++
        if ($Event.Result -eq 'Failed') { $bucket.Failed++ }
    }
    Add-ReportRow $Context 10 ([ordered]@{
        SignInType=$bucket.Label; TimeUtc=$Event.Time; SignInIdentity=$identity; AuthenticationIP=$Event.IP
        Result=$Event.Result; AppName=$Event.AppName; Resource=$Row.resourceDisplayName
        ServicePrincipalName=$Row.servicePrincipalName; ServicePrincipalId=$Event.Principal
        SessionId=$Row.sessionId; ClientAppUsed=$Row.clientAppUsed; Source=$Event.Source
        Code=$Row.status.errorCode; Failure=$Row.status.failureReason; User=$Row.userPrincipalName; UserId=$Row.userId
        UserDisplayName=$Row.userDisplayName; App=$Event.App; ResourceTenantId=$Row.resourceTenantId
        EventTypes=($Row.signInEventTypes -join ', '); RequestedType=$RequestedType; Interactive=$Row.isInteractive
        CorrelationId=$Event.Correlation; RecordId=$Event.Id
    })
}

function Import-SignInEvidence($Context) {
    # Preserve the typed beta record if the same Graph ID appears in both
    # feeds. Use the saved query scope even when a row omits signInEventTypes.
    foreach ($source in 'Preview','SignIns') {
        foreach ($part in $Context.Sources[$source]) {
            $filter=if ($source -eq 'Preview' -and $part.Scope -match '^(nonInteractiveUser|servicePrincipal|managedIdentity)(?:\s|$)') { $Matches[1] }
            Read-EvidenceRows $part | ForEach-Object { Add-EntraEvent $Context $_ $source $filter }
        }
    }
}

function Complete-SignInReview($Context) {
    foreach ($b in $Context.SignInReview.Values) {
        $b.Partitions=0; $b.Complete=0; $b.CoverageIndex=$null; $b.Diagnostic=''
    }
    $index=-1
    foreach ($part in $Context.Stats) {
        $index++
        if ($part.Source -eq 'SignIns') { $key='interactiveUser' }
        elseif ($part.Source -eq 'Preview' -and $part.Scope -match '^(nonInteractiveUser|servicePrincipal|managedIdentity)(?:\s|$)') { $key=$Matches[1] }
        else { continue }
        $b=$Context.SignInReview[$key]
        $b.Partitions++
        if ($part.Status -eq 'Complete' -and !$part.MissingTimes) { $b.Complete++ }
        if ($null -eq $b.CoverageIndex -or ($part.Http -and $part.Status -ne 'Complete')) { $b.CoverageIndex=$index }
        if ($part.Status -like 'Sign-in license*') { $b.Diagnostic='License (403)' }
        elseif (!$b.Diagnostic -and $part.Status -ne 'Complete') {
            if ($part.Http) { $b.Diagnostic="HTTP $($part.Http)" }
            elseif ($part.Status -match 'permission') { $b.Diagnostic='Permission missing' }
            elseif ($part.Status -match 'retention') { $b.Diagnostic='Outside retention' }
        }
    }
    foreach ($b in $Context.SignInReview.Values) {
        $b.Status=if ($b.Type -eq 'unclassified') { 'Unclassified' }
            elseif ($Context.Options.SkipEntraLogs) { 'Excluded' }
            elseif ($b.Partitions -and $b.Partitions -eq $b.Complete) { 'Complete' }
            elseif ($b.Complete -or $b.Rows) { 'Partial' }
            elseif ($b.Type -ne 'interactiveUser' -and !$Context.Options.IncludePreviewSignIns) { 'Preview off' }
            else { 'Unavailable' }
        $b.Display=if ($b.Status -eq 'Complete') { $b.Dated.ToString('N0') }
            elseif ($b.Status -eq 'Partial') { "$($b.Dated) · partial" }
            elseif ($b.Diagnostic) { $b.Diagnostic }
            else { $b.Status }
    }
}

function Get-SignInSummary($Context) {
    foreach ($b in $Context.SignInReview.Values) {
        if ($b.Type -eq 'unclassified' -and !$b.Rows) { continue }
        [pscustomobject]@{
            Type=$b.Label; Status=$b.Status; Detail=$b.Diagnostic
            Events=if ($b.Status -in 'Complete','Partial','Unclassified') { $b.Dated }
            Failures=if ($b.Status -in 'Complete','Partial','Unclassified') { $b.Failed }
        }
    }
}

function Get-SignInHint($Context) {
    if ($Context.Options.SkipEntraLogs) { return 'Sign-in collection excluded by -SkipEntraLogs.' }
    $types=@($Context.SignInReview.Values | Where-Object Type -ne 'unclassified')
    $requested=@($types | Where-Object Status -ne 'Preview off')
    if ($requested.Count -and !($requested | Where-Object { $_.Diagnostic -ne 'License (403)' -or $_.Rows })) {
        return 'Graph denied sign-ins (403). Check Entra ID P1/P2 or B2C restrictions. No sign-in data was available.'
    }
    if (!$Context.Options.IncludePreviewSignIns) {
        return 'Use -IncludePreviewSignIns for non-interactive users, service principals and managed identities (Graph beta).'
    }
    if ($Context.SignInReview.unclassified.Rows) {
        return 'Some events lack a unique type. Filter Sign-in type for Unclassified and check the recorded and requested types.'
    }
    if ($requested | Where-Object Status -ne 'Complete') {
        return 'Some sign-in reads are incomplete. Check the overview and Evidence coverage before interpreting counts.'
    }
    return 'Filter Sign-in type. Preview uses Graph beta. Each row is an event. A session ID may span several events.'
}

function Write-SignInStrip($Context,$Sheet) {
    $Sheet.Row(8).Height=24
    $col=1
    foreach ($b in $Context.SignInReview.Values) {
        if ($b.Type -eq 'unclassified') { continue }
        $label="$($b.Label) sign-ins   /   $($b.Display)"
        $dest=if ($null -ne $b.FirstIndex) { Get-ReportCellAddress $Context 10 $b.FirstIndex }
            elseif ($null -ne $b.CoverageIndex -and $b.Status -in 'Unavailable','Partial') {
                Get-ReportCellAddress $Context 16 $b.CoverageIndex
            } else { "'10_EntraSignIns'!A1" }
        $bg=if ($b.Status -in 'Partial','Unavailable') { 'FFF3DA' }
            elseif ($b.Status -eq 'Complete') { 'E2F3F0' }
            else { 'EDF3F7' }
        Add-OverviewLink $Sheet 8 $col ($col+3) $label $dest $bg
        $col+=4
    }
}
