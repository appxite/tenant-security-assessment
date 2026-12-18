# All projections come from the already deduplicated and sanitized sheet 11
# stream. No lookup of current owners, users or policies can prove past state.
function Get-DirectoryObjectId($Targets,[string]$Types) {
    $id=$null
    foreach ($t in $Targets) {
        if ($t.type -notmatch $Types) { continue }
        $candidate=$t.id -as [guid]
        if (!$candidate -or $candidate -eq [guid]::Empty -or ($id -and $id -ne $candidate)) { return }
        $id=$candidate
    }
    if ($id) { $id.ToString() }
}

function Get-AuditPropertyText($Properties,$Pattern,[string]$Side='Both') {
    $texts=foreach ($p in $Properties) {
        if ($p.displayName -notmatch $Pattern) { continue }
        $values=switch ($Side) {
            'Before' { $p.oldValue }
            'After'  { $p.newValue }
            default { $p.newValue; $p.oldValue }
        }
        foreach ($v in $values) {
            if ($null -eq $v) { continue }
            if ($v -is [string] -or $v -is [ValueType]) { ([string]$v).Trim().Trim('"') }
            else { ConvertTo-CompactJson $v }
        }
    }
    Get-UniqueText $texts
}

function Get-PolicyState($Properties,$Side) {
    $states=foreach ($p in $Properties) {
        $raw=$p.$Side
        if (!$raw) { continue }
        if ($p.displayName -match '^(?:ConditionalAccessPolicy\.)?State$') { ([string]$raw).Trim('"') }
        elseif ($p.displayName -match 'Conditional.?Access.?Policy|^Policy$') {
            $policy=ConvertFrom-Embedded $raw
            if ($policy.state) { $policy.state }
        }
    }
    Get-UniqueText $states
}

function Get-CredentialDelta($Properties,$Operation) {
    $added=@{}; $removed=@{}; $types=@{}
    foreach ($p in $Properties) {
        $ev=$p.CspKeyEvidence
        foreach ($kind in (@($ev.Before.Types)+@($ev.After.Types))) {
            if ($kind -in 'Secret','Certificate','Unknown') { $types[$kind]=$true }
        }
        if ($p.displayName -match 'PasswordCredentials?|ClientSecrets?') { $types.Secret=$true }
        if (!$ev.Before.Known -or !$ev.After.Known) { continue }
        $old=@{}; $new=@{}
        foreach ($item in $ev.Before.KeysFound) { $old[$item.Id]=$item.Kind }
        foreach ($item in $ev.After.KeysFound) { $new[$item.Id]=$item.Kind }
        foreach ($id in $new.Keys) { if (!$old.ContainsKey($id)) { $added[$id]=$new[$id] } }
        foreach ($id in $old.Keys) { if (!$new.ContainsKey($id)) { $removed[$id]=$old[$id] } }
    }
    $add=($added.Count -gt 0 -or $Operation -match '^Add (?:application|service principal) (?:credentials?|secrets?|passwords?|certificates?)\b')
    $remove=($removed.Count -gt 0 -or $Operation -match '^(Remove|Delete) (?:application|service principal) (?:credentials?|secrets?|passwords?|certificates?)\b')
    $action=if ($add -and $remove) { 'Added and removed' } elseif ($add) { 'Added' } elseif ($remove) { 'Removed' } else { 'Change, direction unknown' }
    $kinds=if ($added.Count -or $removed.Count) { @($added.Values)+@($removed.Values) }
        elseif ($types.Count) { $types.Keys } else { 'Unknown' }
    @{Added=$added; Removed=$removed; HasAddition=$add; Action=$action; Kind=Get-UniqueText $kinds}
}

function Update-DirectoryPeak($Context,$Number,$Index,$SourceRow) {
    $review=$Context.DirectoryReview
    $Score=$SourceRow.RiskScore; $Priority=$SourceRow.OperationalPriority
    $row=@{Score=[int]$Score; Priority=$Priority; Index=$Index; Sheet=$Number
        User=$SourceRow.User; DirectIP=$SourceRow.DirectIP; ActorApp=$SourceRow.ActorApp}
    $ranks=@{INFORMATIONAL=0; LOW=1; MEDIUM=2; HIGH=3; CRITICAL=4}
    foreach ($summary in $review,$review.Counts[$Number]) {
        if (!$summary.Peak -or $ranks[$Priority] -gt $ranks[$summary.Peak.Priority] -or
            ($Priority -eq $summary.Peak.Priority -and $Score -gt $summary.Peak.Score)) { $summary.Peak=$row }
        if ($Priority -in 'HIGH','CRITICAL') { $summary.High++ }
    }
}

function Add-DirectoryProjection($Context,$Base,[int]$Number,$Action,$Factor,$Details,$Step='',$Keys=$null) {
    $review=$Context.DirectoryReview
    if (!$review.Counts[$Number]) { $review.Counts[$Number]=@{High=0; Successful=0} }
    $ok=$Base.Result -eq 'Succeeded' -and $null -ne $Base.TimeUtc
    $score=if ($ok) { [int]$Context.Risk.DirectoryWeights.$Factor } else { 0 }
    $row=[ordered]@{
        ChangeType=$Action; TimeUtc=$Base.TimeUtc; User=$Base.User; DirectIP=$Base.DirectIP; ActorApp=$Base.ActorApp
        Target=$Base.Target; Result=$Base.Result; RiskScore=$score
        OperationalPriority=Get-RiskBand $Context.Risk.Thresholds $score 0
        ScoreBasis=if (!$Base.TimeUtc) { 'Time missing. No points.' } elseif (!$ok) { 'Success unconfirmed. No points.' } else { "$Factor +$score" }
        AuditLink=$Base.AuditLink; Operation=$Base.Operation; ChangedFields=$Base.ChangedFields
        UserId=$Base.UserId; ActorAppId=$Base.ActorAppId; PrincipalId=$Base.PrincipalId; TargetIds=$Base.TargetIds
        TargetTypes=$Base.TargetTypes; RecordId=$Base.RecordId; CorrelationId=$Base.CorrelationId; OriginalResult=$Base.OriginalResult
        PartnerTenantId=$Context.Partner.Tenant
    }
    foreach ($field in $Details.Keys) { $row[$field]=$Details[$field] }
    $review.Counts[$Number].Successful+=[int]$ok
    if ($ok -and $Step) {
        $Context.DirectorySteps.Add([pscustomobject]@{
            Time=$Base.TimeUtc; Audit=$Base.AuditLink; Type=$Step; UserId=$Base.UserId; AppId=$Base.AppObject
            Subject=$Base.UserObject; Row=$row; Keys=$Keys
        })
        if ($Number -eq 21) { return } # Rotations need chronological comparison before spooling.
    }
    if ($ok) { Update-DirectoryPeak $Context $Number $Context.Tables[$Number].Count $row }
    Add-ReportRow $Context $Number $row
}

function Add-DirectoryChange($Context,$Row,$Event) {
    # Entra emits both hyphen and en dash spellings, occasionally with trailing spaces.
    $op=([string]$Event.Operation).Trim() -replace '[\u2010-\u2015\u2212]','-' -replace '\s+',' '
    if (!$op) { return }
    $targets=@($Row.targetResources | Where-Object { $_ })
    $props=@(foreach ($t in $targets) { foreach ($p in $t.modifiedProperties) { if ($p.displayName) { $p } } })
    $fields=@(foreach ($p in $props) { $p.displayName })
    $appPattern='^(?:Application|Service ?Principal)$'
    $appOp=$op -match '\b(application|service principal)\b'
    $credential=$appOp -and ($op -match '^(?:Add|Update|Remove|Delete) (application|service principal) (?:credentials?|passwords?|certificates?|secrets?)(?:$| )|^(?:Create|Update) (?:application|service principal)\s*-\s*Certificates and secrets management' -or
        ($op -match '^(?:Add|Update) (?:application|service principal)$' -and ($fields -match 'KeyDescription|KeyCredentials?|PasswordCredentials?|ClientSecrets?|^Credentials?$|^Certificates?$')))
    if ($credential) {
        $keys=Get-CredentialDelta $props $op
        # A newly provisioned service principal often has a generic Credential
        # placeholder. An empty creation snapshot is also not a key change.
        if ($op -match '^(?:Add|Create) (?:application|service principal)(?:$|\s*-)') {
            $credential=$keys.HasAddition
        }
    }
    $userOp=$op -match '^(?:(?:Add|Create|Update|Delete|Hard Delete|Restore|Enable|Disable) user|(?:Enable|Disable) (?:user )?account|Invite external user)$'
    $groupOp=$op -match '^(?:(?:Add|Create|Delete|Hard Delete|Restore|Update) group$|(?:Add|Remove|Update) (?:eligible |scoped )?(?:member|owner)(?:ship)? (?:to|from|of) group\b|(?:Assign|Remove) label (?:to|from) group$|Set group to be managed by user$)'
    $roleOp=($Event.Resource -ne 'GroupManagement' -and $op -match '^(?:Add|Remove|Update|Activate|Deactivate|Renew|Extend|Cancel|Approve|Deny) (?:an? )?(?:(?:eligible|permanent|active|scoped|time-bound) )?(?:(?:member|assignment) (?:to|from|in) (?:directory )?role\b|(?:eligible)?role ?assignment\b|(?:directory )?role\b)')
    $elevated=$Event.Resource -eq 'AzureRBACRoleManagementElevateAccess' -and
        $op -eq 'User has elevated their access to User Access Administrator for their Azure Resources'
    $revoked=$Event.Resource -eq 'AzureRBACRoleManagementElevateAccess' -and
        $op -eq 'The role assignment of User Access Administrator has been removed from the user'
    $roleOp=$roleOp -or $elevated -or $revoked
    $permissionOp=$op -match '^(?:(?:Consent to|Grant (?:contextual |admin )?consent to) application|Restore consent|(?:Add|Update|Remove|Delete) (?:delegated permission grant|OAuth2PermissionGrant|app role assignment\b.*|owner (?:to|from) (?:application|service principal)))$'
    $requestOp=$op -match '^(?:Add|Update) (?:application|service principal)$' -and ($fields -match 'RequiredResourceAccess|AppRoles|OAuth2PermissionScopes|ExposedPermissions|DelegatedPermissionGrant|AppRoleAssignment')
    $policyOp=$op -match '^(?:Add|Create|Update|Delete|Remove|Restore) (?:a )?Conditional Access policy$'
    if (!($credential -or $userOp -or $groupOp -or $roleOp -or $permissionOp -or $requestOp -or $policyOp)) { return }

    $actor=if ($Event.User) { $Event.User } elseif ($Row.initiatedBy.user.displayName) { $Row.initiatedBy.user.displayName }
        elseif ($Event.UserId) { "User ID $($Event.UserId)" } else { 'Not recorded' }
    $caller=if ($Event.AppName) { $Event.AppName } elseif ($Event.App) { $Event.App } elseif ($Event.Principal) { $Event.Principal } else { 'Not recorded' }
    $names=foreach ($t in $targets) {
        if ($t.userPrincipalName) { $t.userPrincipalName } elseif ($t.displayName) { $t.displayName } elseif ($t.id) { $t.id }
    }
    $target=Get-UniqueText $names
    $base=@{
        Operation=$Event.Operation; Result=$Event.Result; OriginalResult=$Row.result; TimeUtc=$Event.Time
        User=$actor; UserId=$Event.UserId; DirectIP=if ($Event.IP) { $Event.IP } else { 'Not recorded' }
        ActorApp=$caller; ActorAppId=$Event.App; PrincipalId=$Event.Principal
        Target=if ($target) { $target } else { 'Not recorded' }
        TargetIds=Get-UniqueText $targets.id; TargetTypes=Get-UniqueText $targets.type
        AppObject=Get-DirectoryObjectId $targets $appPattern; UserObject=Get-DirectoryObjectId $targets '^User$'
        ChangedFields=Get-UniqueText $fields; RecordId=$Event.Id; CorrelationId=$Event.Correlation
        AuditLink=$Context.Tables[11].Count
    }
    $Context.DirectoryReview.Events++
    if ($Event.Result -eq 'Succeeded' -and $Event.Time) { $Context.DirectoryReview.Successful++ }
    if ($credential) {
        $factor=if ($keys.HasAddition) { 'CredentialAdded' } else { 'CredentialOther' }
        Add-DirectoryProjection $Context $base 21 $keys.Action $factor ([ordered]@{
            CredentialType=$keys.Kind; Rotation='Unconfirmed'; AddedKeyIds=Get-UniqueText $keys.Added.Keys
            RemovedKeyIds=Get-UniqueText $keys.Removed.Keys; AppObjectId=$base.AppObject; RelatedRecordId=$null
        }) 'Credential' $keys
    }
    if ($userOp) {
        $before=Get-AuditPropertyText $props '(^|\.)AccountEnabled$' Before
        $after=Get-AuditPropertyText $props '(^|\.)AccountEnabled$' After
        if ($before -match '^\[\s*"?(true|false)"?\s*\]$') { $before=$Matches[1] }
        if ($after -match '^\[\s*"?(true|false)"?\s*\]$') { $after=$Matches[1] }
        $action=switch -Regex ($op) {
            '^(?:Add|Create) user$' { 'Created'; break }
            '^Invite' { 'Invitation'; break }
            '^Hard Delete' { 'Permanently deleted'; break }
            '^Delete' { 'Deleted'; break }
            '^Restore' { 'Restored'; break }
            '^Enable' { 'Enabled'; break }
            '^Disable' { 'Disabled'; break }
            default {
                if ($after -eq 'True' -and $before -ne $after) { 'Enabled' }
                elseif ($after -eq 'False' -and $before -ne $after) { 'Disabled' }
                else { 'Updated' }
            }
        }
        $factor=if ($action -eq 'Created') { 'UserCreated' } else { 'UserChange' }
        $step=if ($action -eq 'Created') { 'NewUser' }
        Add-DirectoryProjection $Context $base 22 $action $factor ([ordered]@{
            AccountBefore=$before; AccountAfter=$after; AffectedUserId=$base.UserObject
        }) $step
    }
    if ($groupOp) {
        $group=Get-UniqueText @($targets | Where-Object type -eq 'Group' | ForEach-Object { $_.displayName })
        if (!$group) { $group=Get-AuditPropertyText $props '^Group\.DisplayName$' }
        $id=Get-DirectoryObjectId $targets '^Group$'
        if (!$id) { $id=Get-AuditPropertyText $props '^Group\.ObjectId$' }
        $subject=Get-UniqueText @($targets | Where-Object type -ne 'Group' | ForEach-Object { $_.userPrincipalName ?? $_.displayName ?? $_.id })
        $factor=if ($op -match 'member|owner') { 'MembershipChange' } else { 'GroupChange' }
        Add-DirectoryProjection $Context $base 23 $op $factor ([ordered]@{
            GroupName=$group; GroupId=$id; MemberOrOwner=$subject; AffectedUserId=$base.UserObject
        })
    }
    if ($roleOp) {
        $role=Get-UniqueText @($targets | Where-Object type -Match '^(?:DirectoryRole|Role|RoleDefinition)$' | ForEach-Object { $_.displayName })
        if (!$role) { $role=Get-AuditPropertyText $props '^(?:Role|RoleDefinition)\.DisplayName$|^RoleName$' }
        $roleId=Get-AuditPropertyText $props '^Role\.(?:TemplateId|ObjectId)$|^RoleDefinitionId$'
        $action=if ($op -match 'request(ed)?|approv|deni|den[y]|cancel|pending|expir(y|ing)') { 'Workflow' }
            elseif ($op -match 'eligible|eligibility') { 'Eligibility change' }
            elseif ($op -match '^(?:Remove|Deactivate) ') { 'Removal' }
            elseif ($op -match '^Add (?:scoped |active |permanent )?(?:member to (?:directory )?role|role assignment to role definition)(?:$| completed\b| scoped over\b)') { 'Assignment' }
            else { 'Role change' }
        if ($elevated -or $revoked) {
            $role='User Access Administrator (Azure root)'
            $base.Target=$role
            if ($elevated) {
                $action='Self-elevation'
                if (($Event.UserId -as [guid]) -and $Event.UserId -ne [guid]::Empty.ToString()) {
                    $base.UserObject=([guid]$Event.UserId).ToString()
                    $base.TargetIds=$base.UserObject
                }
            } else {
                $action='Removal'
                $removedIds=@(foreach ($d in $Row.additionalDetails) {
                    if ($d.key -eq 'Principal ID linked to Role Assignment' -and $d.value -as [guid]) { $d.value }
                })
                if ($removedIds.Count -eq 1) { $base.TargetIds=$removedIds[0] }
            }
        }
        $step=if ($action -in 'Assignment','Self-elevation') { 'Role' }
        $factor=if ($step) { 'RoleAssigned' } else { 'RoleOther' }
        Add-DirectoryProjection $Context $base 24 $action $factor ([ordered]@{
            DirectoryRole=$role; DirectoryRoleId=$roleId; AffectedUserId=$base.UserObject
        }) $step
    }
    if ($permissionOp -or $requestOp) {
        $action=if ($requestOp) { 'Permission configuration' }
            elseif ($op -match '^Add owner') { 'Owner added' }
            elseif ($op -match '^Remove owner') { 'Owner removed' }
            elseif ($op -match '^(?:Delete|Remove)') { 'Revocation' }
            elseif ($op -match '^Update') { 'Grant updated' }
            else { 'Grant' }
        $factor=if ($action -eq 'Grant') { 'PermissionGrant' } else { 'PermissionChange' }
        $step=if ($action -eq 'Grant') { 'Grant' } elseif ($action -eq 'Owner added') { 'Owner' }
        $pattern='Permission(s|Grant)?(\.Scope)?$|AppRole\.(?:Value|DisplayName|Id)$|RequiredResourceAccess|OAuth2PermissionScopes|^AppRoles$'
        Add-DirectoryProjection $Context $base 25 $action $factor ([ordered]@{
            ConsentType=Get-AuditPropertyText $props 'ConsentType$|ConsentAction\.ConsentType$'
            PermissionsBefore=Get-AuditPropertyText $props $pattern Before
            PermissionsAfter=Get-AuditPropertyText $props $pattern After
            AppObjectId=$base.AppObject; AffectedUserId=$base.UserObject
        }) $step
    }
    if ($policyOp) {
        $before=Get-PolicyState $props oldValue
        $after=Get-PolicyState $props newValue
        $action=if ($op -match '^(Delete|Remove)') { 'Deleted' } elseif ($op -match '^(Create|Add)') { 'Created' }
            elseif ($op -match '^Restore') { 'Restored' }
            elseif ($before -eq 'enabled' -and $after -in 'disabled','enabledForReportingButNotEnforced') { 'Enforcement reduced' }
            else { 'Updated' }
        $step=if ($action -in 'Deleted','Enforcement reduced') { 'Policy' }
        $factor=if ($step) { 'PolicyReduced' } else { 'PolicyChange' }
        Add-DirectoryProjection $Context $base 26 $action $factor ([ordered]@{
            StateBefore=$before; StateAfter=$after
        }) $step
    }
}

# Find the nearest strictly earlier step. Reject tied candidates rather than
# attributing an action on the strength of the API's page order.
function Find-DirectoryStep($Index,[string]$Key,$Time,$Hours) {
    if (!$Key -or !$Time) { return }
    $list=$Index[$Key]
    $lo=0; $hi=$list.Count
    while ($lo -lt $hi) {
        $mid=($lo+$hi) -shr 1
        if ($list[$mid].Time -lt $Time) { $lo=$mid+1 } else { $hi=$mid }
    }
    if (!$lo) { return }
    $prior=$list[$lo-1]
    if (($Time-$prior.Time).TotalHours -gt $Hours) { return }
    if ($lo -gt 1 -and $list[$lo-2].Time -eq $prior.Time) { return }
    return $prior
}

function Add-DirectorySequence($Context,$Steps,$Pattern,$MatchBasis) {
    $review=$Context.DirectoryReview
    $first=$Steps[0]; $last=$Steps[-1]
    if (($last.Time-$first.Time).TotalHours -gt $Context.Risk.SequenceHours) { return }
    if (!$review.Counts[27]) { $review.Counts[27]=@{Successful=0; High=0} }
    $ref='SEQ-{0:D5}' -f ($Context.Tables[27].Count+1)
    $bonus=[int]$Context.Risk.DirectoryWeights.SequenceBonus
    $points=$bonus
    $reasons=foreach ($step in $Steps) { $points+=$step.Row.RiskScore; $step.Row.ScoreBasis }
    $score=[math]::Min(100,[int]$points)
    # A linked chain is a single review indicator, even with three steps.
    $priority=Get-RiskBand $Context.Risk.Thresholds $score 1
    $reviewNote=if ($last.Type -eq 'Credential') {
        $creation=Find-DirectoryStep $Context.DirectoryRegistrations $last.AppId $last.Time $Context.Risk.SequenceHours
        if ($creation -and $creation.UserId -and $creation.UserId -eq $last.UserId) {
            $seconds=[math]::Round(($last.Time-$creation.Time).TotalSeconds,3)
            "The same user registered this app $seconds seconds earlier. Check whether the credential was part of approved setup."
        } else { 'Verify the credential addition and preceding privilege or ownership change against approval records.' }
    } else { 'Check the grant or role assignment against the approved change and verify the preceding activity.' }
    $row=[ordered]@{
        SequenceId=$ref; Pattern=$Pattern; User=$last.Row.User; DirectIP=$last.Row.DirectIP; ActorApp=$last.Row.ActorApp
        Target=$last.Row.Target; TimeUtc=$last.Time; FirstUtc=$first.Time; ElapsedHours=($last.Time-$first.Time).TotalHours
        ElapsedSeconds=($last.Time-$first.Time).TotalSeconds; ReviewNote=$reviewNote
        OperationalPriority=$priority; RiskScore=$score; ScoreBasis=($reasons -join ', ')+", sequence +$bonus"
        MatchBasis=$MatchBasis; UserId=$last.UserId; PartnerTenantId=$Context.Partner.Tenant
    }
    foreach ($n in 1..3) {
        $item=$Steps[$n-1]
        $row["Step$($n)Utc"]=$item.Time
        foreach ($field in 'Operation','Target','User','DirectIP','ActorApp','UserId','ActorAppId','PrincipalId','TargetIds','RecordId','CorrelationId','AuditLink') {
            $row["Step$n$field"]=$item.Row.$field
        }
    }
    $review.Counts[27].Successful++
    Update-DirectoryPeak $Context 27 $Context.Tables[27].Count $row
    Add-ReportRow $Context 27 $row
    $uid=$last.UserId -as [guid]
    if ($uid -and $uid -ne [guid]::Empty) {
        Add-ToIndex $Context.DirectoryByActor $uid.ToString() @{Time=$last.Time; Ref=$ref}
    }
}

function Resolve-DirectoryReview($Context) {
    $review=$Context.DirectoryReview
    if ($review.Resolved) { return }
    $review.Resolved=$true
    $hours=$Context.Risk.SequenceHours
    # Sheet 19 is already sorted by registration time. Spool pages restore dates as strings.
    foreach ($registration in (Read-ReportRows $Context 19)) {
        if ($registration.Source -like 'Entra audit*' -and $registration.Result -eq 'Succeeded' -and
            ($registration.AppObjectId -as [guid]) -and ($registration.UserObjectId -as [guid]) -and $registration.TimeUtc) {
            Add-ToIndex $Context.DirectoryRegistrations ([guid]$registration.AppObjectId).ToString() @{
                Time=ConvertTo-UtcInstant $registration.TimeUtc; UserId=$registration.UserObjectId
            }
        }
    }
    $users=@{}; $roles=@{}; $owners=@{}; $creds=@{}; $policies=@{}; $newKeys=@{}
    foreach ($step in ($Context.DirectorySteps | Sort-Object Time,Audit)) {
        $actor=$step.UserId -as [guid]
        if ($actor -eq [guid]::Empty) { $actor=$null }
        $app=$step.AppId
        $subject=$step.Subject
        $time=$step.Time
        switch ($step.Type) {
            'NewUser' { Add-ToIndex $users $subject $step }
            'Policy' { Add-ToIndex $policies $actor $step }
            'Owner' {
                if ($app -and $subject) { Add-ToIndex $owners "$app|$subject" $step }
            }
            'Role' {
                Add-ToIndex $roles $subject $step
                $policy=Find-DirectoryStep $policies $actor $time $hours
                if ($policy) { Add-DirectorySequence $Context @($policy,$step) 'Policy change → role assignment' 'Same initiating user ID' }
            }
            'Credential' {
                $row=$step.Row
                # Within one record or between records, a plausible rotation
                # requires a single target, matching types and distinct key IDs.
                if ($app) {
                    foreach ($id in $step.Keys.Removed.Keys) {
                        $kind=$step.Keys.Removed[$id]
                        if ($kind -eq 'Unknown') { continue }
                        if ($kind -in $step.Keys.Added.Values -and !$step.Keys.Added.ContainsKey($id)) {
                            $row.Rotation='Possible rotation in one event'
                            break
                        }
                        $prior=Find-DirectoryStep $newKeys "$app|$kind" $time $hours
                        if ($prior -and !$prior.Keys.Added.ContainsKey($id)) {
                            $row.Rotation='Possible rotation across events'
                            $row.RelatedRecordId=$prior.Row.RecordId
                            break
                        }
                    }
                    foreach ($kind in @($step.Keys.Added.Values | Sort-Object -Unique)) {
                        if ($kind -ne 'Unknown') { Add-ToIndex $newKeys "$app|$kind" $step }
                    }
                }
                Update-DirectoryPeak $Context 21 $Context.Tables[21].Count $row
                Add-ReportRow $Context 21 $row
                if (!$step.Keys.HasAddition -or !$app) { break }
                Add-ToIndex $creds $app $step
                $role=Find-DirectoryStep $roles $actor $time $hours
                if ($role) {
                    $new=Find-DirectoryStep $users $actor $role.Time $hours
                    if ($new -and ($time-$new.Time).TotalHours -le $hours) {
                        Add-DirectorySequence $Context @($new,$role,$step) 'New user → role → credential' 'Created user ID equals role recipient ID and final initiating user ID'
                    } else {
                        Add-DirectorySequence $Context @($role,$step) 'Role → credential' 'Role recipient ID equals final initiating user ID'
                    }
                }
                $owner=Find-DirectoryStep $owners "$app|$actor" $time $hours
                if ($owner) { Add-DirectorySequence $Context @($owner,$step) 'New owner → credential' 'Same app object ID and new owner ID equals final initiating user ID' }
            }
            'Grant' {
                $prior=Find-DirectoryStep $creds $app $time $hours
                if ($prior) { Add-DirectorySequence $Context @($prior,$step) 'Credential → permission grant' 'Same application or service principal object ID' }
                $policy=Find-DirectoryStep $policies $actor $time $hours
                if ($policy) { Add-DirectorySequence $Context @($policy,$step) 'Policy change → permission grant' 'Same initiating user ID' }
            }
        }
    }
    $Context.DirectorySteps.Clear()
    $Context.DirectoryRegistrations.Clear()
}
