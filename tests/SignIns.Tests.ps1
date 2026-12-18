BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1')
    Import-Module ImportExcel -MinimumVersion 7.8.10
}
Describe 'Entra sign-in categories' {
    InModuleScope CspSecurityAssessment {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Offline.ps1')
            function New-SignInFixture($Type,$Id,$Stamp) {
                $entry=@{
                    id=$Id;createdDateTime=$Stamp;appDisplayName='Deployment service'
                    ipAddress='192.0.2.21'; servicePrincipalId='sp1';status=@{errorCode=0}
                    resourceDisplayName='Directory';sessionId='11111111-2222-3333-4444-555555555555'
                    isInteractive=($Type -eq 'interactiveUser')
                }
                if ($Type -like '*User') { $entry.userPrincipalName='worker@example.invalid';$entry.userId='user1' }
                if ($Type -eq 'servicePrincipal') {
                    $entry.servicePrincipalName='=literal workload'
                    $entry.ipAddress='2001:db8::32'
                    $entry.status=@{errorCode=7000215; failureReason='Authentication failed'}
                }
                if ($Type -ne 'interactiveUser') { $entry.signInEventTypes=@($Type) }
                return $entry
            }
        }
        BeforeEach { $c=New-TestContext $TestDrive }
        It 'separates user activity from workload authentication and keeps repeated session events' {
            $when='2026-12-11T00:00:00Z'
            $one=New-SignInFixture nonInteractiveUser record1 $when
            $two=New-SignInFixture nonInteractiveUser record2 $when
            $two.Remove('signInEventTypes')
            Add-EntraEvent $c $one Preview nonInteractiveUser
            Add-EntraEvent $c $one SignIns
            Add-EntraEvent $c $two SignIns
            Add-EntraEvent $c (New-SignInFixture servicePrincipal record3 $when) Preview servicePrincipal
            Add-EntraEvent $c (New-SignInFixture managedIdentity record4 $when) Preview managedIdentity
            $c.Tables[10].Count | Should -Be 4
            $c.SignInReview.nonInteractiveUser.Dated | Should -Be 2
            $c.SignInReview.servicePrincipal.Failed | Should -Be 1
            $c.SignInReview.managedIdentity.Dated | Should -Be 1
            $c.Tables[10].Rows[0].SignInIdentity | Should -Be 'worker@example.invalid'
            $c.Tables[10].Rows[1].SignInType | Should -Be 'Non-interactive user'
            $c.Tables[10].Rows[2].SignInIdentity | Should -Be '=literal workload'
            $c.Tables[10].Rows[2].SessionId | Should -Be $c.Tables[10].Rows[0].SessionId
            $c.Events[2].User | Should -BeNullOrEmpty
            $c.Tables[10].Rows[3].SignInIdentity | Should -Be 'Deployment service'
        }
        It 'does not guess a user from an app or recast ambiguous types as service principals' {
            $when='2026-12-11T12:00:00Z'
            Add-EntraEvent $c @{createdDateTime=$when;id='x';isInteractive=$false;servicePrincipalId='sp'} SignIns
            Add-EntraEvent $c (New-SignInFixture servicePrincipal rec2 $when) Preview nonInteractiveUser
            Add-EntraEvent $c @{id='y';createdDateTime=$when;signInEventTypes=@('nonInteractiveUser','servicePrincipal')} Preview
            $c.SignInReview.unclassified.Rows | Should -Be 3
            $c.SignInReview.servicePrincipal.Rows | Should -Be 0
            $c.Tables[10].Rows[0].SignInIdentity | Should -Be 'Not recorded'
            $c.Tables[10].Rows[0].SessionId | Should -BeNullOrEmpty
        }
        It 'distinguishes preview off, operator exclusion, license denial, incomplete windows and successful zero' {
            Complete-SignInReview $c
            $c.SignInReview.servicePrincipal.Status | Should -Be 'Preview off'
            (Get-SignInHint $c) | Should -Match 'IncludePreviewSignIns'
            $c.Options.SkipEntraLogs=$true
            Complete-SignInReview $c
            $c.SignInReview.nonInteractiveUser.Status | Should -Be 'Excluded'
            $c.Options.SkipEntraLogs=$false
            $c.Options.IncludePreviewSignIns=$true
            Set-EvidenceGap $c Preview 'Sign-in license unavailable (P1/P2 or B2C restriction)' servicePrincipal
            Add-CollectionStatus $c ([pscustomobject]@{Source='Preview';Scope='nonInteractiveUser 2026-12-11';Status='Complete';Count=0})
            Add-CollectionStatus $c ([pscustomobject]@{Source='Preview';Scope='managedIdentity 2026-12-11';Status='Complete';Count=0})
            Set-EvidenceGap $c Preview 'Outside native log retention' managedIdentity
            Complete-SignInReview $c
            $c.SignInReview.nonInteractiveUser.Display | Should -Be '0'
            $c.SignInReview.servicePrincipal.Display | Should -Match 'License.*403'
            $c.SignInReview.managedIdentity.Display | Should -Match 'partial'
            (Get-SignInSummary $c | Where-Object Type -eq 'Service principal').Events | Should -BeNullOrEmpty
        }
        It 'shows separate categories, session IDs, workload and IP with working links in <Mode>' -ForEach @(
            @{Mode='GraphOnly'},@{Mode='CSP'}
        ) {
            $opt=New-TestOptions $TestDrive
            $opt.GraphOnly=$Mode -eq 'GraphOnly'
            if ($opt.GraphOnly) { $opt.Remove('AdminAgentsGroupId') }
            Enable-OfflineCli @{Graph='offline-synthetic-graph'}
            $opt.IncludePreviewSignIns=$true
            $opt.StartDate=$opt.EndDate
            $script:signHandler=New-TestHandler
            Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:signHandler) }
            $when=[datetime]::UtcNow.Date.AddDays(-2).AddHours(12).ToString('o')
            $interactive=New-SignInFixture interactiveUser a $when
            $background=New-SignInFixture nonInteractiveUser b $when
            $service=New-SignInFixture servicePrincipal c $when
            $identity=New-SignInFixture managedIdentity d $when
            $service.Remove('signInEventTypes') # Preserve the typed beta query on a sparse response.
            $script:signHandler.Add('/v1.0/auditLogs/directoryAudits',200,'{"value":[]}')
            $script:signHandler.Add('/v1.0/applications',200,'{"value":[]}')
            $script:signHandler.Add('/v1.0/auditLogs/signIns',200,(ConvertTo-CompactJson @{value=@($interactive,$background)}))
            foreach ($r in $background,$service,$identity) {
                $script:signHandler.Add('/beta/auditLogs/signIns',200,(ConvertTo-CompactJson @{value=@($r)}))
            }
            $result=Start-CspSecurityAssessment $opt
            $result.SignIns | Should -Be 4
            $result.SignInsByType.Count | Should -Be 4
            foreach ($item in $result.SignInsByType) { $item.Events | Should -Be 1; $item.Status | Should -Be Complete }
            $calls=$script:signHandler.Seen.ToArray()
            @($calls | Where-Object { $_ -eq 'GET graph.microsoft.com/beta/auditLogs/signIns' }).Count | Should -Be 3
            $package=Open-ExcelPackage -Path $result.Report
            try {
                $dash=$package.Workbook.Worksheets['01_ExecutiveSummary']
                $tab=$package.Workbook.Worksheets['10_EntraSignIns']
                $tab.Dimension.Rows | Should -Be 8
                foreach ($cell in 'A8','E8','I8','M8') {
                    $jump=$dash.Cells[$cell]
                    $addr=$jump.Hyperlink.ReferenceAddress
                    $addr | Should -Match "^'10_EntraSignIns'!A[5-8]$"
                    $r=[int]($addr.Split('!')[-1].Trim('A'))
                    $type=(Get-ReportTestCell $tab 'Sign-in type' $r).Text
                    $jump.Text | Should -BeLike "$type sign-ins*1"
                    foreach ($label in 'Sign-in type','User or workload','Sign-in IP','Session ID','Service principal ID','Service principal name') {
                        $tab.Column((Get-ReportTestCell $tab $label $r).Start.Column).Hidden | Should -BeFalse
                    }
                    if ($type -eq 'Service principal') {
                        (Get-ReportTestCell $tab 'User or workload' $r).Text | Should -Be '=literal workload'
                        (Get-ReportTestCell $tab 'User or workload' $r).Formula | Should -BeNullOrEmpty
                        (Get-ReportTestCell $tab 'Result' $r).Text | Should -Be Failed
                        (Get-ReportTestCell $tab 'Sign-in IP' $r).Text | Should -Be '2001:db8::32'
                        (Get-ReportTestCell $tab 'Source' $r).Text | Should -Be 'Preview'
                        (Get-ReportTestCell $tab 'Session ID' $r).Text | Should -Be $service.sessionId
                    }
                    if ($type -eq 'Non-interactive user') {
                        (Get-ReportTestCell $tab 'User or workload' $r).Text | Should -Be 'worker@example.invalid'
                        (Get-ReportTestCell $tab 'Source' $r).Text | Should -Be 'Preview'
                    }
                }
            } finally { $package.Dispose() }
        }
    }
}
