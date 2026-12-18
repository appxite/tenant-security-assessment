BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1')
    Import-Module ImportExcel -MinimumVersion 7.8.10
}
Describe 'Directory review from Microsoft Graph audits' {
    InModuleScope CspSecurityAssessment {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Offline.ps1')
            $uid='44444444-4444-4444-4444-444444444444'
            $admin='33333333-3333-3333-3333-333333333333'
            $app='55555555-5555-5555-5555-555555555555'
            $key1='66666666-6666-6666-6666-666666666666'
            $key2='77777777-7777-7777-7777-777777777777'
            function New-Audit($Op,$Hour,$Type='User',$Id=$uid,$Actor=$admin,$Props=@(),$Status='success') {
                $time=[datetime]::SpecifyKind([datetime]'2026-12-11','Utc').AddHours($Hour)
                @{
                    activityDisplayName=$Op; id=[guid]::NewGuid().ToString(); activityDateTime=$time.ToString('o')
                    initiatedBy=@{user=@{id=$Actor; userPrincipalName=if ($Actor -eq $uid) { 'new@example.invalid' } else { 'admin@example.invalid' }
                        ipAddress=if ($Actor -eq $uid) { '2001:db8::1' } else { '192.0.2.1' }}}
                    targetResources=@(@{id=$Id;type=$Type;displayName='=1+2';modifiedProperties=$Props}); result=$Status
                }
            }
            function New-KeyChange($Hour,$Old,$New,$Kind='Password') {
                $oldText=if ($Old) { '["[KeyIdentifier='+$Old+',KeyType='+$Kind+',KeyUsage=Verify,DisplayName=private-canary]"]' } else { '[]' }
                $newText=if ($New) { '["[KeyIdentifier='+$New+',KeyType='+$Kind+',KeyUsage=Verify,DisplayName=private-canary]"]' } else { '[]' }
                New-Audit 'Update application - Certificates and secrets management' $Hour Application $app $uid @(
                    @{displayName='KeyDescription';oldValue=$oldText;newValue=$newText}
                )
            }
            function Add-Sample($Ctx,$Rows) {
                Protect-DirectoryCredentials $Rows
                foreach ($entry in $Rows) { Add-EntraEvent $Ctx (Protect-EvidenceValue $entry @()) Directory }
            }
            function New-Chain {
                New-KeyChange 3 '' $key1
                New-Audit 'Add member to role' 2 User $uid $admin @(@{displayName='Role.DisplayName';newValue='"Global Administrator"'})
                New-Audit 'Add user' 1
            }
        }
        BeforeEach { $c=New-TestContext $TestDrive }
        It 'reconstructs a three-step chain in time order with independent actor and IP provenance' {
            $entries=@(New-Chain)
            Add-Sample $c $entries
            Add-EntraEvent $c $entries[1] Directory
            Resolve-DirectoryReview $c
            $c.Tables[24].Rows[0].DirectoryRole | Should -Be 'Global Administrator'
            $c.Tables[24].Count | Should -Be 1
            $c.Tables[27].Count | Should -Be 1
            $finding=$c.Tables[27].Rows[0]
            $finding.Step1User | Should -Be 'admin@example.invalid'
            $finding.Step2DirectIP | Should -Be '192.0.2.1'
            $finding.Step3DirectIP | Should -Be '2001:db8::1'
            $finding.UserId | Should -Be $uid
            $finding.Step3AuditLink | Should -Be 0
            $finding.RiskScore | Should -Be 85
            $finding.OperationalPriority | Should -Be 'HIGH'
            $c.DirectoryReview.Events | Should -Be 3
            $c.DirectoryReview.Peak.Score | Should -Be 85
        }
        It 'tracks secrets and certificates without saving credential material or marking rollback as rotation' {
            $native=New-Audit 'Update application' 9 Application $app $admin @(
                @{displayName='passwordCredentials';oldValue='[]'; newValue=('[{"keyId":"'+$key2+'","secretText":"private-canary","hint":"private-canary"}]')}
            )
            Add-Sample $c @(
                (New-KeyChange 1 $key1 $key2 'AsymmetricX509Cert')
                (New-KeyChange 2 '' $key1)
                (New-KeyChange 3 $key1 '')
                (New-KeyChange 4 '' $key2)
                (New-KeyChange 5 $key1 '')
                $native
                (New-Audit 'Update application - Certificates and secrets management' 10 Application $app)
            )
            Resolve-DirectoryReview $c
            $rows=$c.Tables[21].Rows
            $rows[0].CredentialType | Should -Be 'Certificate'
            $rows[0].Rotation | Should -Match 'one event'
            $rows[1].CredentialType | Should -Be 'Secret'
            $rows[2].Rotation | Should -Be 'Unconfirmed'
            $rows[4].Rotation | Should -Match 'across events'
            $rows[4].RelatedRecordId | Should -Be $rows[3].RecordId
            $rows[5].AddedKeyIds | Should -Be $key2
            $rows[6].ChangeType | Should -Match 'unknown'
            (ConvertTo-CompactJson $c.Tables[11].Rows) | Should -Not -Match 'private-canary|secretText'
        }
        It 'keeps user lifecycle, group ownership, PIM workflow and app role assignments separate' {
            Add-Sample $c @(
                (New-Audit 'Update user' 1 User $uid $admin @(@{displayName='AccountEnabled';oldValue='[true]';newValue='[false]'}))
                (New-Audit 'Enable account' 2)
                (New-Audit 'Delete user' 3)
                (New-Audit 'Add owner to group' 4 User $uid $admin @(@{displayName='Group.DisplayName';newValue='"Finance"'}))
                (New-Audit 'Update group' 5 Group $app)
                (New-Audit 'Remove member from group' 6)
                (New-Audit 'Add member to role requested (PIM activation)' 7)
                (New-Audit 'Add eligible member to role' 8)
                (New-Audit 'Remove member from role' 9)
                (New-Audit 'Add app role assignment to group' 10)
                (New-KeyChange 11 '' $key1)
            )
            Resolve-DirectoryReview $c
            $c.Tables[22].Rows.ChangeType -join ',' | Should -Be 'Disabled,Enabled,Deleted'
            $c.Tables[23].Rows[0].GroupName | Should -Be 'Finance'
            $c.Tables[23].Count | Should -Be 3
            $c.Tables[24].Rows.ChangeType -join ',' | Should -Be 'Workflow,Eligibility change,Removal'
            $c.Tables[25].Rows[0].ChangeType | Should -Be 'Grant'
            $c.Tables[27].Count | Should -Be 0
        }
        It 'distinguishes requested permissions from grants and detects reduced policy enforcement' {
            $policy=@{displayName='ConditionalAccessPolicy';oldValue='{"state":"enabled"}';newValue='{"state":"enabledForReportingButNotEnforced"}'}
            $requested=New-Audit 'Update application' 1 Application $app $admin @(@{displayName='RequiredResourceAccess';newValue='["requested"]'})
            Add-Sample $c @(
                $requested
                (New-Audit 'Update conditional access policy' 2 Policy $app $admin @($policy))
                (New-Audit 'Add service principal credentials' 3 ServicePrincipal $app)
                (New-Audit 'Add delegated permission grant' 4 ServicePrincipal $app $admin @(@{displayName='DelegatedPermissionGrant.Scope';newValue='"User.Read"'}))
                (New-Audit 'Remove delegated permission grant' 5 ServicePrincipal $app)
            )
            Resolve-DirectoryReview $c
            $c.Tables[25].Rows[0].ChangeType | Should -Be 'Permission configuration'
            $c.Tables[25].Rows[1].PermissionsAfter | Should -Be 'User.Read'
            $c.Tables[25].Rows[2].ChangeType | Should -Be 'Revocation'
            $c.Tables[26].Rows[0].ChangeType | Should -Be 'Enforcement reduced'
            $c.Tables[26].Rows[0].RiskScore | Should -Be 30
            $c.Tables[27].Count | Should -Be 2
        }
        It 'requires a single matching owner, target app and a successful addition within the inclusive window' {
            $owner=New-Audit 'Add owner to application' 1 Application $app
            $owner.targetResources+=@{type='User';id=$uid}
            $bad=New-KeyChange 2 '' $key2
            $bad.targetResources+=@{type='Application';id=$admin}
            Add-Sample $c @($owner,$bad,(New-KeyChange 25 '' $key1),(New-KeyChange 26 '' $key2))
            Resolve-DirectoryReview $c
            $c.Tables[27].Count | Should -Be 1
            $c.Tables[27].Rows[0].ElapsedHours | Should -Be 24
        }
        It 'does not borrow sign-in addresses or join failed, undated or ambiguous actions' {
            $appOnly=New-Audit 'Disable account' 3
            $appOnly.initiatedBy=@{app=@{displayName='Automation';servicePrincipalId=$app}}
            $failed=New-KeyChange 4 '' $key1
            $failed.result='failure'
            $missing=New-Audit 'Add user' 0
            $missing.activityDateTime=''
            Add-EntraEvent $c @{id='sign';createdDateTime=$appOnly.activityDateTime;ipAddress='192.0.2.22';appId=$app} SignIns
            Add-Sample $c @($missing,$appOnly,(New-Audit 'Add member to role' 1),(New-Audit 'Add member to role' 1),$failed,(New-KeyChange 6 '' $key2))
            Resolve-DirectoryReview $c
            $c.Tables[22].Rows[0].RiskScore | Should -Be 0
            $c.Tables[22].Rows[1].User | Should -Be 'Not recorded'
            $c.Tables[22].Rows[1].DirectIP | Should -Be 'Not recorded'
            $c.Tables[22].Rows[1].ActorApp | Should -Be 'Automation'
            $c.Tables[21].Rows[0].Result | Should -Be 'Failed'
            $c.Tables[21].Rows[0].RiskScore | Should -Be 0
            $c.Tables[27].Count | Should -Be 0
        }
        It 'handles the sandbox dash and self-elevation variants without treating service provisioning as a secret' {
            $placeholder=New-Audit 'Add service principal' 1 ServicePrincipal $app $admin @(@{displayName='Credential';oldValue='[]';newValue='["opaque-canary"]'})
            $empty=New-KeyChange 2 '' ''
            $empty.activityDisplayName='Create application – Certificates and secrets management '
            $created=New-KeyChange 4 '' $key1
            $created.activityDisplayName='Update application – Certificates and secrets management '
            $raised=New-Audit 'User has elevated their access to User Access Administrator for their Azure Resources' 1 User $uid $uid
            $lowered=New-Audit 'The role assignment of User Access Administrator has been removed from the user' 5
            foreach ($r in $raised,$lowered) { $r.category='AzureRBACRoleManagementElevateAccess'; $r.targetResources=@() }
            Add-Sample $c @($placeholder,$empty,(New-Audit 'Consent to application' 3 ServicePrincipal $app),$created,$raised,$lowered)
            Resolve-DirectoryReview $c
            $c.Tables[21].Count | Should -Be 1
            $c.Tables[21].Rows[0].CredentialType | Should -Be 'Secret'
            $c.Tables[24].Rows.ChangeType -join ',' | Should -Be 'Self-elevation,Removal'
            $c.Tables[27].Count | Should -Be 1
            $c.Tables[27].Rows[0].Pattern | Should -Be 'Role → credential'
            (ConvertTo-CompactJson $c.Tables[11].Rows) | Should -Not -Match 'opaque-canary'
        }
        It 'only links a successful later change by the same object ID and awards one operational factor' {
            Add-Sample $c @(New-Chain)
            Resolve-DirectoryReview $c
            $c.EssentialGaps=@('incomplete')
            $idx=0
            foreach ($who in $uid,$admin,$uid,$uid,$uid) {
                $idx++
                $hours=@(5,6,2,28,8)[$idx-1]
                $state=if ($idx -eq 5) { 'failed' } else { 'succeeded' }
                foreach ($j in 1,2) {
                    Add-PartnerEvent $c @{
                        operationType='update_subscription'; resourceType='subscription';operationStatus=$state
                        operationDate=([datetime]'2026-12-11T00:00:00Z').ToUniversalTime().AddHours($hours).ToString('o')
                        customerId="cust$idx";id="$idx-$j";userPrincipalName='new@example.invalid'
                        customizedData=@(@{key='UserObjectId';value=$who})
                    } PartnerAudit
                }
            }
            Connect-Activities $c
            foreach ($idx in 1..5) { Resolve-CustomerActivity $c $c.Customers["cust$idx"] }
            $rows=$c.Tables[2].Rows
            $rows[0].ScoreBasis | Should -Match 'SEQ-00001'
            $rows[0].RiskScore | Should -Be 35
            $rows[0].ForensicClassification | Should -Be UNKNOWN
            $rows[0].ForensicScore | Should -BeNullOrEmpty
            @($rows | Where-Object { $_.ScoreBasis -match 'SEQ-' }).Count | Should -Be 1
            $strict=Get-CustomerRiskAssessment $c.Risk @{LinkedDirectorySequence='SEQ-00001';ConfirmedConsent=$true} 0 $true
            $strict.Score | Should -Be 30
            $strict.RiskScore | Should -Be 55
        }
        It 'reports subsecond app setup timing and registration context from the same user and object' {
            $owner=New-Audit 'Add owner to application' 1 Application $app $uid
            $owner.targetResources+=@{type='User';id=$uid}
            $registration=New-Audit 'Add application' 1 Application $app $uid
            $change=New-KeyChange 1 '' $key1
            $change.activityDateTime='2026-12-11T01:00:00.762Z'
            Add-Sample $c @($registration,$owner,$change)
            Import-RegistrationEvidence $c -FromCollectedData
            Resolve-DirectoryReview $c
            $finding=$c.Tables[27].Rows[0]
            $finding.ElapsedSeconds | Should -Be 0.762
            $finding.ReviewNote | Should -Match 'same user registered this app'
            $finding.RiskScore | Should -Be 55
        }
        It 'keeps older risk configurations usable and rejects invalid directory factors' {
            $old=Join-Path $TestDrive 'old.json'
            $c.Risk.Version='1.1'
            $c.Risk.PSObject.Properties.Remove('DirectoryWeights')
            Write-AtomicText $old (ConvertTo-CompactJson $c.Risk)
            $cfg=Read-RiskConfig $old
            $cfg.DirectoryWeights.LinkedCustomer | Should -Be 25
            $cfg.DirectoryWeights.CredentialAdded=-1
            Write-AtomicText $old (ConvertTo-CompactJson $cfg)
            {Read-RiskConfig $old} | Should -Throw '*directory weight*'
        }
        It 'renders all linked investigations and reconciles sanitized evidence in <Mode> mode' -ForEach @(
            @{Mode='GraphOnly'},@{Mode='CSP'}
        ) {
            $opt=New-TestOptions $TestDrive
            $opt.GraphOnly=$Mode -eq 'GraphOnly'
            $opt.StartDate=$opt.EndDate
            Enable-OfflineCli @{Graph='offline-only-token'}
            if ($opt.GraphOnly) { $opt.Remove('AdminAgentsGroupId') }
            $script:auditHandler=New-TestHandler
            Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:auditHandler) }
            $entries=@(New-Chain)+@(
                (New-Audit 'Add member to group' 5)
                (New-Audit 'Add Conditional Access policy' 6 Policy $app)
                (New-Audit 'Add app role assignment to user' 7 ServicePrincipal $admin)
            )
            foreach ($e in $entries) {
                $e.activityDateTime=[datetime]::UtcNow.Date.AddDays(-2).AddHours(9+([datetime]$e.activityDateTime).ToUniversalTime().Hour).ToString('o')
            }
            $script:auditHandler.Add('/v1.0/auditLogs/directoryAudits',200,(ConvertTo-CompactJson @{value=$entries}))
            $script:auditHandler.Add('/v1.0/auditLogs/signIns',403,'{"error":{"code":"Authentication_RequestFromNonPremiumTenantOrB2CTenant","message":"private-canary"}}')
            $script:auditHandler.Add('/v1.0/applications',200,'{"value":[]}')
            $result=Start-CspSecurityAssessment $opt
            $result.DirectoryChangeEvents | Should -Be 6
            $result.SuspiciousSequences | Should -Be 1
            $result.DirectoryCoverage | Should -Be 'Complete'
            $result.DirectoryRiskScore | Should -Be 85
            $result.Partial | Should -BeTrue
            $book=Open-ExcelPackage -Path $result.Report
            try {
                $s=$book.Workbook.Worksheets
                $dash=$s['01_ExecutiveSummary']
                $dash.Cells['N4'].Text | Should -Match 'HIGH.*85'
                $dash.Cells['A4'].Hyperlink.ReferenceAddress | Should -Match 'A24'
                $dash.Cells['N32'].Text | Should -Be '2001:db8::1'
                $dash.Cells['I32'].Text | Should -Be 'new@example.invalid'
                foreach ($i in 21..27) {
                    $tab=$s[$script:SheetNames[$i]]
                    $tab.Dimension.Rows | Should -Be 5
                    foreach ($field in 'User','Direct IP','Calling app','Risk Score') {
                        $cell=Get-ReportTestCell $tab $field
                        $tab.Column($cell.Start.Column).Hidden | Should -BeFalse
                    }
                    $dash.Cells[($i+5),1].Hyperlink.ReferenceAddress | Should -Match $tab.Name
                    $dash.Cells[($i+5),6].Hyperlink.ReferenceAddress | Should -Be "'$($tab.Name)'!A5"
                    (Get-ReportTestCell $tab 'Affected target').Formula | Should -BeNullOrEmpty
                }
                $tab=$s['21_AppCredentialChanges']
                (Get-ReportTestCell $tab 'Affected target').Text | Should -Be '=1+2'
                (Get-ReportTestCell $tab 'Credential type').Text | Should -Be 'Secret'
                (Get-ReportTestCell $tab 'Source audit').Hyperlink.ReferenceAddress | Should -Be "'11_DirectoryAudit'!A5"
                $tab=$s['27_SuspiciousSequences']
                (Get-ReportTestCell $tab 'Step 1 · Direct IP').Text | Should -Be '192.0.2.1'
                (Get-ReportTestCell $tab 'Step 3 · Source audit').Hyperlink.ReferenceAddress | Should -Be "'11_DirectoryAudit'!A5"
                @($s['17_CollectionErrors'].Cells | Where-Object { $_.Text -like 'Sign-in license*' }).Count | Should -Be 1
            } finally { $book.Dispose() }
            $files=Get-ChildItem -LiteralPath $result.RunDirectory -File -Recurse | Where-Object Extension -in '.json','.jsonl','.done'
            ($files | Select-String -Pattern 'private-canary|offline-only-token') | Should -BeNullOrEmpty
            $manifest=Get-Content $result.Manifest -Raw | ConvertFrom-Json
            $part=$manifest.Files | Where-Object Source -eq 'Directory' | Select-Object -First 1
            $path=Join-Path $result.RunDirectory $part.RelativeToRun
            (Get-FileHash -LiteralPath $path).Hash | Should -Be $part.SHA256
            (Get-Content $path -Raw) | Should -Match 'CspKeyEvidence'
        }
        It 'follows the exact source audit on later pages and leaves the score blank when logs are unavailable' {
            $c.TestPageRows=1
            $c.EssentialGaps=@('missing')
            Add-Sample $c @(New-Chain)
            Complete-ReportData $c
            $book=Open-ExcelPackage -Path (Export-SecurityAssessmentReport $c)
            try {
                $tab=$book.Workbook.Worksheets['27_SuspiciousSequences']
                (Get-ReportTestCell $tab 'Step 1 · Source audit').Hyperlink.ReferenceAddress | Should -Be "'11_DirectoryAudit_003'!A5"
            } finally { $book.Dispose() }
            $empty=New-TestContext $TestDrive
            $empty.EssentialGaps=@('missing')
            Complete-ReportData $empty
            $empty.DirectoryReview.Status | Should -Be 'Unavailable'
            $empty.DirectoryReview.Peak.Score | Should -BeNullOrEmpty
        }
    }
}
