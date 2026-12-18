function New-Activity($Source,$Row,$When) {
    $id=if ($Source -eq 'PartnerRequests') { $Row.requestId } else { $Row.id }
    [pscustomobject]@{
        Source=$Source; Key=(Get-EvidenceKey $Source $Row); Id=$id; Time=$When; Tenant=''; CustomerName=''
        Operation=''; Result='Indeterminate'; Resource=''; Kind='Other'; User=''; UserId=''; App=''; AppName=''
        Principal=''; Correlation=''; Request=''; IP=''; RequestIP=''; AuthIP=''; TargetApp=''; TargetName=''
        Action=''; Detail=''; New=$null; Old=$null; Group=''; Member=''; Change=$false; Increases=0; Decreases=0
        IPField=''; AuditActorId=''; RelationshipId=''; Expired=$null; Activated=$null; Expires=$null
        Confidence='Uncorrelated'; Match=''; Attempt=$false; Evidence=''; TargetPrincipal=''; Scopes=''; Resources=''; AppRoles=''
    }
}

function Get-AuditResult([string]$Status) {
    switch ($Status) {
        {$_ -in 'success','succeeded'} { 'Succeeded' }
        {$_ -in 'failed','failure','decline'} { 'Failed' }
        'progress' { 'Attempted' }
        default { 'Indeterminate' }
    }
}

function Get-SubscriptionDeltas($Record,$Before,$After,$Custom) {
    $order=($Record.resourceType -eq 'order' -or $Record.operationType -in 'create_order','update_order')
    $transfer=($Record.resourceType -eq 'transfer' -or $Record.operationType -in 'create_transfer','update_transfer','complete_transfer','fail_transfer')
    $lines=[ordered]@{}
    if ($order -or $transfer) {
        foreach ($side in 'Before','After') {
            $state=if ($side -eq 'Before') { $Before } else { $After }
            $i=0
            foreach ($item in $state.lineItems) {
                $idx=$item.lineItemNumber ?? $i
                $key=if ($item.subscriptionId) { 'id-'+$item.subscriptionId } else { "line-$idx" }
                if (!$lines[$key]) { $lines[$key]=@{Index=$idx} }
                $lines[$key][$side]=$item
                $i++
            }
        }
        foreach ($key in $Custom.Keys) {
            if ($key -match '^SubscriptionId-(\d+)$') {
                $n=$Matches[1]; $sid=$Custom[$key]
                if ($sid -and !$lines["id-$sid"] -and !$lines["line-$n"]) { $lines["id-$sid"]=@{Index=$n} }
            }
        }
        if (!$lines.Count) { $lines['unknown']=@{Index=0} }
    } else { $lines['subscription']=@{Before=$Before; After=$After; Index=0} }
    foreach ($pair in $lines.Values) {
        $old=$pair.Before; $new=$pair.After; $index=$pair.Index
        $sid=$new.subscriptionId ?? $old.subscriptionId ?? $Custom["SubscriptionId-$index"] ?? $Custom['SubscriptionId']
        if (!$order -and !$transfer) { $sid=$sid ?? $new.id ?? $old.id }
        $oldQty=$old.quantity; $newQty=$new.quantity ?? $Custom["Quantity-$index"] ?? $Custom['Quantity']
        $oldQty=if ("$oldQty" -match '^\d+$') { $oldQty -as [long] }
        $newQty=if ("$newQty" -match '^\d+$') { $newQty -as [long] }
        $diff=if ($null -ne $oldQty -and $null -ne $newQty) { $newQty-$oldQty }
        $changes= @(
            if ($order -and $sid) { 'Order with subscription' }
            # Observed lifecycle labels. Provisioning transitions are not additional user changes.
            if ($Record.operationType -eq 'subscription_renewed') { 'Renewal, possibly automatic' }
            if ($Record.operationType -eq 'subscription_pending') { 'Pending provisioning' }
            if ($Record.operationType -eq 'subscription_active') { 'Activation observed' }
            if ($transfer) { 'Transfer activity' }
            if ($Record.operationType -eq 'upgrade_subscription') { 'Upgrade' }
            if ($Record.operationType -eq 'convert_trial_subscription') { 'Trial conversion' }
            if ($Record.resourceType -eq 'third_party_add_on' -or $new.parentSubscriptionId) { 'Add-on' }
            if ($diff -gt 0) { 'Quantity increase' }
            if ($null -ne $diff -and $diff -lt 0) { 'Quantity decrease' }
            if ($old.status -and $new.status -and $old.status -ne $new.status) {
                "State $($old.status) to $($new.status)"
            }
            if ($null -ne $old.autoRenewEnabled -and $null -ne $new.autoRenewEnabled -and $old.autoRenewEnabled -ne $new.autoRenewEnabled) { 'Auto-renewal changed' }
            if ((Get-DetailText $old.scheduledNextTermInstructions) -ne (Get-DetailText $new.scheduledNextTermInstructions)) { 'Scheduled instructions changed' }
            if ($old.commitmentEndDate -and $new.commitmentEndDate -and $old.commitmentEndDate -ne $new.commitmentEndDate) { 'Term end changed' }
        )
        $mutation=($Record.operationType -in 'update_subscription','upgrade_subscription','convert_trial_subscription','subscription_renewed' -or
            ($order -and $sid -and ($Record.operationType -eq 'create_order' -or ($changes.Count -gt 1 -and $old -and $new))) -or
            ($transfer -and $Record.operationType -eq 'complete_transfer' -and $sid) -or
            (!$order -and !$transfer -and $old -and $new -and $changes.Count -gt 0 -and $Record.operationType -match 'update|change|cancel|suspend|reactivat|renew|creat|add|remove'))
        [pscustomobject]@{
            Subscription=$sid; Name=($new.friendlyName ?? $old.friendlyName ?? $Custom["SubscriptionName-$index"] ?? $Custom['SubscriptionName'])
            Product=($new.offerName ?? $old.offerName ?? $Custom['ProductName']); Offer=($new.offerId ?? $old.offerId ?? $Custom["OfferId-$index"] ?? $Custom['OfferId'])
            ProductId=($new.productId ?? $old.productId ?? $Custom['ProductId']); Sku=($new.skuId ?? $old.skuId ?? $Custom['SkuId'])
            Previous=$oldQty; Quantity=$newQty; Delta=$diff; Changes=($changes -join ', '); Mutation=[bool]$mutation
        }
    }
}

function Get-RequestTarget([string]$Operation) {
    if ($Operation -match '^\s*(?<method>POST|DELETE|PATCH|PUT)\s+(?:https://api\.partnercenter\.microsoft\.com)?/v(?:1|\{version\})/customers/(?<tenant>[^/?\s]+)/(?<resource>applicationconsents|subscriptions|orders)(?:/(?<target>[^/?\s]+))?(?:[/?\s]|$)') {
        return @{
            Tenant=if ($Matches.tenant -as [guid]) { $Matches.tenant } else { '' }
            Action=$Matches.method.ToUpperInvariant(); Resource=$Matches.resource
            Target=if ($Matches.target -as [guid]) { $Matches.target } else { '' }
        }
    }
}

function Set-ConsentDetails($Event,$Target,$New,$Old) {
    if ($Target.Resource -eq 'applicationconsents' -and $Target.Action -in 'POST','DELETE') {
        $Event.Kind='Consent'
        $Event.Action=if ($Target.Action -eq 'POST') { 'Grant' } else { 'Removal' }
        $Event.TargetApp=$Target.Target
        $Event.Evidence='Explicit endpoint and verb'
    } elseif ($Event.Operation -match '(?i)consent|permission.?grant|app.?role.?assignment') {
        $Event.Kind='Consent candidate'
        $Event.Evidence='Unmapped observed label, manual verification required'
        if (($New.applicationGrants -and $New.applicationId) -and $Event.Operation -match '(?i)grant|add|create|update' -and $Event.Operation -notmatch 'delet|remov|revok') {
            $Event.Kind='Consent'; $Event.Action='Grant'; $Event.Evidence='Observed operation with structured application grant state'
        } elseif ($Old.applicationGrants -and $Old.applicationId -and $Event.Operation -match 'delet|remov|revok') {
            $Event.Kind='Consent'; $Event.Action='Removal'; $Event.Evidence='Observed removal with previous grant state'
        }
    }
    if ($Event.Kind -like 'Consent*') {
        $data=if ($Event.Action -eq 'Removal') { $Old } else { $New }
        if ($data.applicationId) { $Event.TargetApp=$data.applicationId }
        $Event.TargetName=$data.displayName
        $Event.Resources=Get-UniqueText $data.applicationGrants.enterpriseApplicationId
        $Event.Scopes=Get-UniqueText $data.applicationGrants.scope
    }
}

function Add-PartnerEvent($Context,$Row,[string]$Source) {
    $isAudit=$Source -eq 'PartnerAudit'
    $rawTime=if ($isAudit) { $Row.operationDate } else { $Row.requestDateTime }
    $when=ConvertTo-UtcInstant $rawTime
    if ($when -and ($when -lt $Context.Period.Start -or $when -ge $Context.Period.End)) { return }
    $e=New-Activity $Source $Row $when
    if ($Context.EventIndex.ContainsKey($e.Key)) { return }
    $Context.EventIndex[$e.Key]=$true
    $e.Operation=if ($isAudit) { $Row.operationType } else { $Row.operationName }
    $target=Get-RequestTarget $e.Operation
    $e.App=$Row.applicationId
    $custom=@{}
    $before=$after=$null
    if ($isAudit) {
        $e.Resource=$Row.resourceType; $e.User=$Row.userPrincipalName; $e.Tenant=$Row.customerId; $e.CustomerName=$Row.customerName
        $e.Correlation=$Row.originalCorrelationId
        $e.Result=Get-AuditResult $Row.operationStatus
        $before=ConvertFrom-Embedded $Row.resourceOldValue
        $after=ConvertFrom-Embedded $Row.resourceNewValue
        foreach ($entry in $Row.customizedData) { if ($entry.key) { $custom[$entry.key]=$entry.value } }
        # The key/value bag is extensible. Use only explicit labels that actually occurred.
        foreach ($pair in $custom.GetEnumerator()) {
            switch ($pair.Key) {
                'RequestId' { $e.Request=$pair.Value }
                'CorrelationId' { if (!$e.Correlation) { $e.Correlation=$pair.Value } }
                {$_ -in 'IpAddress','X-IPAddress','ClientIpAddress'} {
                    if ($pair.Value -as [ipaddress] -and (!$e.IP -or $pair.Key -eq 'X-IPAddress')) {
                        $e.IP=([ipaddress]$pair.Value).ToString(); $e.IPField="customizedData.$($pair.Key)"
                    }
                }
                'CustomerTenantId' { if (!$e.Tenant -and $pair.Value -as [guid]) { $e.Tenant=$pair.Value } }
                'GranularAdminRelationshipId' { $e.RelationshipId=$pair.Value }
                'ActivatedDateTime' { $e.Activated=ConvertTo-UtcInstant $pair.Value }
                'ExpiredDateTime' { $e.Expired=ConvertTo-UtcInstant $pair.Value }
                'ExpiresDateTime' { $e.Expires=ConvertTo-UtcInstant $pair.Value }
                'UserObjectId' { $e.UserId=$pair.Value; $e.AuditActorId=$pair.Value }
                'ServicePrincipalId' { $e.Principal=$pair.Value }
                'ApplicationName' { $e.AppName=$pair.Value }
            }
        }
        if ($when -and $e.Operation -eq 'register_application') {
            Add-RegistrationEvent $Context $e $Row $after
        }
        if ($e.Resource -in 'granular_admin_relationship','granular_admin_access_assignment' -or $e.Operation -match '^granular_admin_|^extend_relationship$') {
            $e.Kind='GDAP'; $e.New=$after; $e.Old=$before
            if (!$e.RelationshipId -and $e.Resource -eq 'granular_admin_relationship') { $e.RelationshipId=$after.id ?? $before.id }
            if ($when -and $e.Tenant) { Add-ToIndex $Context.History $e.Tenant $e }
        } elseif ($e.Resource -in 'subscription','order','third_party_add_on','transfer' -or $e.Operation -in
            'update_subscription','upgrade_subscription','convert_trial_subscription','create_order','update_order','create_transfer','update_transfer','complete_transfer','fail_transfer',
            'subscription_active','subscription_pending','subscription_renewed') {
            $e.Kind='Subscription'
            $deltas=@(Get-SubscriptionDeltas $Row $before $after $custom)
            foreach ($d in $deltas) {
                $counted=$d.Mutation -and $e.Result -eq 'Succeeded' -and $null -ne $when
                if ($counted) {
                    $e.Change=$true
                    if ($d.Delta -gt 0) { $e.Increases++ }
                    if ($null -ne $d.Delta -and $d.Delta -lt 0) { $e.Decreases++ }
                }
                Add-ReportRow $Context 8 ([ordered]@{
                    CustomerTenantId=$e.Tenant; Customer=$e.CustomerName; TimeUtc=$when; Operation=$e.Operation; Result=$e.Result
                    CountedChange=$counted; Changes=$d.Changes; SubscriptionId=$d.Subscription; SubscriptionName=$d.Name
                    ProductName=$d.Product; OfferId=$d.Offer; ProductId=$d.ProductId; SkuId=$d.Sku
                    PreviousQuantity=$d.Previous; NewQuantity=$d.Quantity; Difference=$d.Delta
                    User=$e.User; UserObjectId=$e.UserId; AppName=$e.AppName; AppId=$e.App; ServicePrincipalId=$e.Principal
                    DirectIP=$e.IP; IPField=$e.IPField; CorrelationId=$e.Correlation; RequestId=$e.Request; Resource=$e.Resource
                    AuditRecordId=$e.Id; EvidenceId=$e.Key; OldState=(Get-DetailText $Row.resourceOldValue)
                    NewState=(Get-DetailText $Row.resourceNewValue); Details=(Get-DetailText $Row.customizedData)
                })
            }
        }
    } else {
        $e.Resource=$target.Resource; $e.Result='Attempted'; $e.Attempt=$true
        $e.Request=$Row.requestId; $e.Correlation=$Row.correlationId; $e.IP=$Row.ipAddress
        if ($e.IP) { $e.IPField='ipAddress' }
        $e.User=$Row.upn; $e.UserId=$Row.objectId
        if ($target.Resource -in 'subscriptions','orders') { $e.Kind='Subscription request' }
    }
    if (!$e.Tenant -and $target.Tenant) { $e.Tenant=$target.Tenant }
    if ($e.Tenant -and $target.Tenant -and $e.Tenant -ne $target.Tenant) { $e.Tenant=''; $e.Detail='Customer identifier conflict' }
    Set-ConsentDetails $e $target $after $before
    Add-ReportRow $Context 9 ([ordered]@{
        CustomerTenantId=$e.Tenant; Customer=$e.CustomerName; TimeUtc=$when; Source=$Source; Operation=$e.Operation
        Result=$e.Result; OriginalStatus=$Row.operationStatus; Resource=$e.Resource; User=$e.User; UserObjectId=$e.UserId
        ApplicationId=$e.App; ServicePrincipalId=$e.Principal; DirectIP=$e.IP; CorrelationId=$e.Correlation
        RequestId=$e.Request; RecordId=$e.Id; EvidenceId=$e.Key; OriginalTime=[string]$rawTime
        SourceTenant=($Row.tenantId ?? $Row.partnerId); MfaCompliant=$Row.mfaCompliant
        OldState=(Get-DetailText $Row.resourceOldValue); NewState=(Get-DetailText $Row.resourceNewValue)
        Details=(Get-DetailText $Row.customizedData); Limitation=$e.Detail; IPField=$e.IPField
        RelationshipId=$e.RelationshipId; ClientLabel=$custom['ClientName']; OperationId=$custom['OperationId']
    })
    if ($e.Tenant) { $null=Get-CustomerModel $Context $e.Tenant $e.CustomerName }
    if (!$when) { $e.Detail='Unknown time, excluded from period counts' }
    $Context.Events.Add($e)
}

function Add-EntraEvent($Context,$Row,[string]$Source,[string]$RequestedType='') {
    $audit=($Source -eq 'Directory')
    $when=if ($audit) { ConvertTo-UtcInstant $Row.activityDateTime } else { ConvertTo-UtcInstant $Row.createdDateTime }
    if ($when -and ($when -lt $Context.Period.Start -or $when -ge $Context.Period.End)) { return }
    $e=New-Activity $Source $Row $when
    $dedupe=if ($audit) { $e.Key } else { Get-EvidenceKey 'SignIns' $Row }
    if ($Context.EventIndex.ContainsKey($dedupe)) { return }
    $Context.EventIndex[$dedupe]=$true
    $e.Correlation=$Row.correlationId
    if ($audit) {
        $e.Operation=$Row.activityDisplayName; $e.Kind='Directory'; $e.Resource=$Row.category
        $e.Result=Get-AuditResult $Row.result; $e.IP=$Row.initiatedBy.user.ipAddress
        $e.User=$Row.initiatedBy.user.userPrincipalName; $e.UserId=$Row.initiatedBy.user.id
        $e.App=$Row.initiatedBy.app.appId; $e.AppName=$Row.initiatedBy.app.displayName; $e.Principal=$Row.initiatedBy.app.servicePrincipalId
        if ($when -and $e.Operation -eq 'Add application') { Add-RegistrationEvent $Context $e $Row }
        if ($e.Operation -in 'Add member to group','Remove member from group') {
            $groups=@{}; $members=@{}
            foreach ($obj in $Row.targetResources) {
                if ($obj.type -eq 'Group' -and $obj.id) { $groups[$obj.id]=$true }
                if ($obj.type -eq 'User' -and $obj.id) { $members[$obj.id]=$true }
                foreach ($prop in $obj.modifiedProperties) {
                    if ($prop.displayName -eq 'Group.ObjectID') {
                        foreach ($v in $prop.newValue,$prop.oldValue) {
                            $id=([string]$v).Trim('"')
                            if ($id -as [guid]) { $groups[$id]=$true }
                        }
                    }
                }
            }
            if ($groups.Count -eq 1 -and $members.Count -eq 1 -and $when) {
                $e.Group=@($groups.Keys)[0]; $e.Member=@($members.Keys)[0]
                if (!$Context.Membership[$e.Group]) { $Context.Membership[$e.Group]=@{} }
                Add-ToIndex $Context.Membership[$e.Group] $e.Member $e
            }
        }
        if (([string]$e.Operation).Trim() -eq 'Add service principal') { Add-EnterpriseAppEvent $Context $e $Row }
        Add-DirectoryChange $Context $Row $e
        Add-ReportRow $Context 11 ([ordered]@{
            TimeUtc=$when; PartnerTenantId=$Context.Partner.Tenant; Operation=$e.Operation; Category=$e.Resource; Result=$e.Result
            Reason=$Row.resultReason; User=$e.User; UserId=$e.UserId; App=$e.App; AppName=$e.AppName; PrincipalId=$e.Principal
            DirectIP=$e.IP; GroupId=$e.Group; MemberId=$e.Member; CorrelationId=$e.Correlation; RecordId=$e.Id
            Targets=(Get-DetailText $Row.targetResources); Details=(Get-DetailText $Row.additionalDetails)
        })
    } else {
        Add-SignInRow $Context $Row $e $RequestedType
    }
    if ($when) { $Context.Events.Add($e) }
}

function Import-Activities($Context,[switch]$FromCollectedData) {
    $sources=if ($Context.Options.GraphOnly) { 'Directory' }
        else { 'PartnerAudit','PartnerRequests','Directory' }
    foreach ($source in $sources) {
        Get-SourceData $Context $source | ForEach-Object {
            if ($source -like 'Partner*') { Add-PartnerEvent $Context $_ $source }
            else { Add-EntraEvent $Context $_ $source }
        }
    }
    Import-SignInEvidence $Context
    Import-RegistrationEvidence $Context -FromCollectedData:$FromCollectedData
    Import-EnterpriseApps $Context -FromCollectedData:$FromCollectedData
    $apps=@{}
    foreach ($e in $Context.Events) {
        if ($e.App -as [guid]) { $apps[$e.App]=$true }
        if ($e.TargetApp -as [guid]) { $apps[$e.TargetApp]=$true }
    }
    if ($apps.Count) {
        if (!$FromCollectedData) { Invoke-SourceJobs $Context (New-SourceJob Applications -Query '$select=id,appId,displayName') 'Tenant application identities' }
        Get-SourceData $Context Applications | ForEach-Object {
            if ($_.appId -and $apps[$_.appId]) { $Context.Apps[$_.appId]=$_ }
        }
    }
}
