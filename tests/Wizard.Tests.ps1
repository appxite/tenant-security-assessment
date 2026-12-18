BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1')
    Import-Module ImportExcel -MinimumVersion 7.8.10
}
# Nothing here signs in, opens a report, looks up a real domain or touches the user profile.
Describe 'Guided start' {
    InModuleScope CspSecurityAssessment {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Offline.ps1')
            $script:collectAudit=${function:Get-PartnerCenterAuditRecords}
            function Add-Answers { foreach ($answer in $args) { $script:answers.Enqueue([string]$answer) } }
            function Get-Day([int]$Offset) { [datetime]::Today.AddDays($Offset).ToString('yyyy-MM-dd') }
        }
        BeforeEach {
            $script:tid='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $script:answers=[Collections.Generic.Queue[string]]::new()
            $script:out=Join-Path $TestDrive "out-$([guid]::NewGuid().ToString('N'))"
            # An empty queue is the end of the input, as with a closed console.
            Mock Read-Host { if ($script:answers.Count) { $script:answers.Dequeue() } }
            Mock Invoke-Item { }
            Mock Clear-AssessmentCliProfiles { 0 }
            Mock Get-AssessmentCliLeftovers { }
            Mock Get-AssessmentTenantMetadata {
                @{Status=200; Body='{"issuer":"https://login.microsoftonline.com/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/v2.0"}'}
            }
            Enable-OfflineCli
        }
        Context 'setup check' {
            It 'lists every requirement and says how to fix a missing one' {
                Mock Find-ReportModule { @{Source='bundled'; Version=[version]'7.8.10'} }
                $rows=@(Test-CspAssessmentSetup)
                $rows.Name | Should -Be @('PowerShell','Azure CLI','Excel report module')
                @($rows | Where-Object { !$_.Ok }).Count | Should -Be 0
                $rows[2].Detail | Should -Be 'ImportExcel 7.8.10, bundled'
                Mock Get-AssessmentCliPath { throw 'Azure CLI was not found.' }
                Mock Find-ReportModule { }
                $rows=@(Test-CspAssessmentSetup)
                $rows[1].Ok | Should -BeFalse
                $rows[1].Fix | Should -Match 'Microsoft\.AzureCLI.*install-azure-cli'
                $rows[2].Ok | Should -BeFalse
                $rows[2].Fix | Should -Match 'complete package'
            }
            It 'starts nothing and asks nothing while a requirement is missing' {
                Mock Test-CspAssessmentSetup { [pscustomobject]@{Name='Azure CLI';Ok=$false;Detail='not found';Fix='Install it.'} }
                Mock Start-CspSecurityAssessment { throw 'must not start' }
                $said=@(Start-CspAssessmentWizard 6>&1) -join "`n"
                $said | Should -Match 'MISSING\s+Azure CLI'
                $said | Should -Match 'Install it\.'
                Should -Invoke Read-Host -Times 0
                Should -Invoke Start-CspSecurityAssessment -Times 0
                Should -Invoke Invoke-AssessmentCliSignIn -Times 0
            }
        }
        Context 'tenant lookup' {
            It 'takes a tenant ID as it is and looks nothing up' {
                (Resolve-AssessmentTenant " $script:tid ").Id | Should -Be $script:tid
                (Resolve-AssessmentTenant '{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}').Id | Should -Be $script:tid
                { Resolve-AssessmentTenant ([guid]::Empty.ToString()) } | Should -Throw '*empty*'
                { Resolve-AssessmentTenant '9188040d-6c67-4c5b-b112-36a304b66dad' } | Should -Throw '*personal Microsoft accounts*'
                { Resolve-AssessmentTenant 'F8CDEF31-A31E-4B4A-93E4-5F571E91255A' } | Should -Throw '*personal Microsoft accounts*'
                { Resolve-AssessmentTenant '   ' } | Should -Throw 'Type a tenant ID*'
                Should -Invoke Get-AssessmentTenantMetadata -Times 0
            }
            It 'sends the domain of an e-mail address and never the mailbox name' {
                $tenant=Resolve-AssessmentTenant ' First.Last@Contoso.COM '
                $tenant.Id | Should -Be $script:tid
                $tenant.Domain | Should -Be 'contoso.com'
                (Resolve-AssessmentTenant 'Example Person <person@sub.contoso.com>').Domain | Should -Be 'sub.contoso.com'
                Should -Invoke Get-AssessmentTenantMetadata -Times 1 -Exactly -ParameterFilter { $Domain -ceq 'contoso.com' }
                Should -Invoke Get-AssessmentTenantMetadata -Times 1 -Exactly -ParameterFilter { $Domain -ceq 'sub.contoso.com' }
                Should -Invoke Get-AssessmentTenantMetadata -Times 2 -Exactly
            }
            It 'converts an international domain before the lookup' {
                $tenant=Resolve-AssessmentTenant "uz$([char]0x0146)$([char]0x0113)mums.example"
                $tenant.Domain | Should -Match '^xn--[a-z0-9-]+\.example$'
                Should -Invoke Get-AssessmentTenantMetadata -Times 1 -Exactly -ParameterFilter { $Domain -cmatch '^xn--[a-z0-9-]+\.example$' }
            }
            It 'looks up nothing that is not a plain host name' {
                foreach ($text in 'contoso','https://contoso.com/path','contoso.com/../x','a b.com','10.0.0.1','-bad.com','bad-.com',
                    "contoso.com`r`nHost: other.example",'contoso.com?x=1','contoso.com#x','user@','contoso..com',('a'*64+'.com')) {
                    { Resolve-AssessmentTenant $text } | Should -Throw '*not a tenant ID, a domain or an e-mail address*'
                }
                Should -Invoke Get-AssessmentTenantMetadata -Times 0
            }
            It 'explains an unknown domain, a personal domain, another cloud and a failed lookup' {
                Mock Get-AssessmentTenantMetadata { @{Status=400; Body='{"error":"invalid_tenant","error_description":"AADSTS90002 lookup-canary"}'} }
                { Resolve-AssessmentTenant 'missing.example' } | Should -Throw 'No Microsoft Entra tenant uses the domain missing.example.*'
                foreach ($personal in '9188040d-6c67-4c5b-b112-36a304b66dad','f8cdef31-a31e-4b4a-93e4-5f571e91255a') {
                    $script:body='{"issuer":"https://login.microsoftonline.com/'+$personal+'/v2.0"}'
                    Mock Get-AssessmentTenantMetadata { @{Status=200; Body=$script:body} }
                    { Resolve-AssessmentTenant 'someone@outlook.com' } | Should -Throw 'outlook.com belongs to personal Microsoft accounts*'
                }
                foreach ($body in '{"issuer":"https://login.microsoftonline.us/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/v2.0"}',
                    '{"issuer":"https://login.microsoftonline.com.other.example/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/v2.0"}','not json','{}','') {
                    $script:body=$body
                    Mock Get-AssessmentTenantMetadata { @{Status=200; Body=$script:body} }
                    { Resolve-AssessmentTenant 'contoso.com' } | Should -Throw 'Could not look up contoso.com in the commercial Microsoft cloud*'
                }
                Mock Get-AssessmentTenantMetadata { @{Status=503; Body='lookup-canary'} }
                { Resolve-AssessmentTenant 'contoso.com' } | Should -Throw 'Could not look up contoso.com in the commercial*'
                Mock Get-AssessmentTenantMetadata { throw 'proxy-canary' }
                $message=try { Resolve-AssessmentTenant 'contoso.com' } catch { $_.Exception.Message }
                $message | Should -Be 'Could not look up contoso.com. Check the network connection, or type the tenant ID instead.'
            }
        }
        Context 'questions and answers' {
            BeforeEach {
                $script:seen=[Collections.Generic.List[hashtable]]::new()
                $script:failures=[Collections.Generic.Queue[object]]::new()
                Mock Test-CspAssessmentSetup { [pscustomobject]@{Name='Everything';Ok=$true;Detail='present';Fix=''} }
                Mock Start-CspSecurityAssessment {
                    $script:seen.Add($Options)
                    if ($script:failures.Count) { throw $script:failures.Dequeue() }
                    [pscustomobject]@{
                        Report=Join-Path $Options.OutputPath 'report.xlsx'; RunDirectory=$Options.OutputPath
                        Mode=if ($Options.GraphOnly) { 'GraphOnly' } else { 'CSP' }
                        Partial=$false; SignIns=3; DirectoryAudits=4; Customers=2
                    }
                }
            }
            It 'starts a tenant-only run of the last 30 days from four answers and Enter' {
                Add-Answers 1 'first.last@contoso.com' '' $script:out '' N
                $result=@(Start-CspAssessmentWizard 6>$null)
                $result.Count | Should -Be 1
                $result[0].Mode | Should -Be 'GraphOnly'
                $script:seen.Count | Should -Be 1
                $o=$script:seen[0]
                $o.GraphOnly | Should -BeTrue
                [string]$o.ExpectedPartnerTenantId | Should -Be $script:tid
                $o.StartDate | Should -Be (Get-Day -29)
                $o.EndDate | Should -Be (Get-Day 0)
                $o.OutputPath | Should -Be $script:out
                [IO.Directory]::Exists($script:out) | Should -BeTrue
                $o.TimeZone | Should -Be ([TimeZoneInfo]::Local.Id)
                foreach ($off in 'IncludePreviewSignIns','IncludeRawData','IncludeInactiveRelationships','BrowserSignIn','SkipEntraLogs') {
                    $o[$off] | Should -BeFalse -Because $off
                }
                $o.ResumeFrom | Should -BeNullOrEmpty
                $o.AdminAgentsGroupId | Should -BeNullOrEmpty
                [IO.File]::Exists($o.RiskConfigPath) | Should -BeTrue
                @($o.Keys | Where-Object { $_ -match 'Token|Secret|Password|Credential' }).Count | Should -Be 0
                Should -Invoke Get-AssessmentTenantMetadata -Times 1 -Exactly -ParameterFilter { $Domain -ceq 'contoso.com' }
                Should -Invoke Invoke-Item -Times 0
            }
            It 'uses the same defaults as the script' {
                $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../Invoke-CspSecurityAssessment.ps1'),[ref]$null,[ref]$null)
                foreach ($name in $script:WizardDefaults.Keys) {
                    $parameter=$ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq $name }
                    $parameter.DefaultValue.Extent.Text | Should -Be ([string]$script:WizardDefaults[$name]) -Because $name
                }
                $zone=$ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'TimeZone' }
                $zone.DefaultValue.Extent.Text | Should -Be '[TimeZoneInfo]::Local.Id'
            }
            It 'offers 90 days and every option for a CSP run' {
                $options=@('Y','Y','Y'); if ($IsWindows) { $options+='Y' }
                Add-Answers 2 "{$script:tid}" 3 $script:out O @options '' N
                $result=Start-CspAssessmentWizard 6>$null
                $result.Mode | Should -Be 'CSP'
                $o=$script:seen[0]
                $o.GraphOnly | Should -BeFalse
                [string]$o.ExpectedPartnerTenantId | Should -Be $script:tid
                $o.StartDate | Should -Be (Get-Day -89)
                $o.EndDate | Should -Be (Get-Day 0)
                foreach ($on in 'IncludePreviewSignIns','IncludeRawData','IncludeInactiveRelationships') { $o[$on] | Should -BeTrue -Because $on }
                $o.BrowserSignIn | Should -Be $IsWindows
                Should -Invoke Get-AssessmentTenantMetadata -Times 0
            }
            It 'accepts other dates and asks again for dates that cannot be used' {
                Add-Answers 1 $script:tid 3 yesterday (Get-Day -10) (Get-Day 1) (Get-Day -10) (Get-Day -12) (Get-Day -10) (Get-Day -3) $script:out '' N
                $null=Start-CspAssessmentWizard 6>$null
                $script:seen[0].StartDate | Should -Be (Get-Day -10)
                $script:seen[0].EndDate | Should -Be (Get-Day -3)
            }
            It 'asks again for a tenant, a folder and a choice that cannot be used' {
                $blocked=Join-Path $TestDrive 'a-file'
                [IO.File]::WriteAllText($blocked,'x')
                Add-Answers 9 2 'not a tenant' $script:tid 7 1 (Join-Path $blocked 'below') $script:out X S N
                $null=Start-CspAssessmentWizard 6>$null
                $script:seen[0].GraphOnly | Should -BeFalse
                $script:seen[0].StartDate | Should -Be (Get-Day -6)
                $script:seen[0].OutputPath | Should -Be $script:out
            }
            It 'opens the report only on request' -Skip:(!$IsWindows) {
                Add-Answers 1 $script:tid '' $script:out '' ''
                $null=Start-CspAssessmentWizard 6>$null
                Should -Invoke Invoke-Item -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq (Join-Path $script:out 'report.xlsx') }
            }
            It 'continues an interrupted run from its checkpoint, also after a later sign-in problem' {
                $script:failures.Enqueue([Management.Automation.ErrorRecord]::new(
                    [Exception]::new('Assessment stopped at partner audit (Exception in Collection.ps1 line 1).'),'AssessmentStopped','OperationStopped','X:\runs\CSP-1'))
                $script:failures.Enqueue('The Microsoft sign-in was cancelled.')
                Add-Answers 2 $script:tid '' $script:out '' R R N
                $said=@(Start-CspAssessmentWizard 6>&1) -join "`n"
                $said | Should -Match 'Assessment stopped at partner audit'
                $said | Should -Match 'continue from where it stopped'
                $said | Should -Match 'Finished\.'
                $script:seen.Count | Should -Be 3
                $script:seen[0].ResumeFrom | Should -BeNullOrEmpty
                $script:seen[1].ResumeFrom | Should -Be 'X:\runs\CSP-1'
                $script:seen[2].ResumeFrom | Should -Be 'X:\runs\CSP-1'
                # The table of the first attempt is not reused.
                [object]::ReferenceEquals($script:seen[0],$script:seen[1]) | Should -BeFalse
            }
            It 'tries again through the web browser when asked' -Skip:(!$IsWindows) {
                $script:failures.Enqueue('The Microsoft sign-in was cancelled.')
                Add-Answers 1 $script:tid '' $script:out '' B N
                $said=@(Start-CspAssessmentWizard 6>&1) -join "`n"
                $said | Should -Match 'The Microsoft sign-in was cancelled\.'
                $said | Should -Not -Match 'continue from where it stopped|without Partner Center'
                $script:seen[0].BrowserSignIn | Should -BeFalse
                $script:seen[1].BrowserSignIn | Should -BeTrue
                $script:seen[1].ResumeFrom | Should -BeNullOrEmpty
            }
            It 'offers the tenant alone when Partner Center refuses the account, and only then' {
                $script:failures.Enqueue('Azure CLI could not obtain the Partner Center token. Sign in with an account that has Partner Center access and MFA, or assess the tenant alone with -GraphOnly. (AADSTS65002)')
                Add-Answers 2 $script:tid 3 $script:out '' T N
                $result=Start-CspAssessmentWizard 6>$null
                $result.Mode | Should -Be 'GraphOnly'
                $script:seen[0].GraphOnly | Should -BeFalse
                $script:seen[1].GraphOnly | Should -BeTrue
                $script:seen[1].IncludeInactiveRelationships | Should -BeFalse
                $script:seen.Clear()
                $script:failures.Enqueue('The Microsoft sign-in was cancelled.')
                Add-Answers 2 $script:tid '' $script:out '' T T T T T
                { Start-CspAssessmentWizard 6>$null } | Should -Throw 'No valid answer was given.'
                $script:seen.Count | Should -Be 1
            }
            It 'quits before or after an attempt without a result' {
                Add-Answers 1 $script:tid '' $script:out Q
                Start-CspAssessmentWizard 6>$null | Should -BeNullOrEmpty
                $script:seen.Count | Should -Be 0
                $script:failures.Enqueue('The Microsoft sign-in was cancelled.')
                Add-Answers 1 $script:tid '' $script:out '' Q
                Start-CspAssessmentWizard 6>$null | Should -BeNullOrEmpty
                $script:seen.Count | Should -Be 1
            }
            It 'stops when the input ends instead of asking for ever' {
                Add-Answers 1
                { Start-CspAssessmentWizard 6>$null } | Should -Throw 'No answer was given.'
                $script:seen.Count | Should -Be 0
            }
            It 'tells when a sign-in cache could not be deleted' {
                $stuck=Join-Path $TestDrive "CspSecurityAssessment/cli-$([guid]::NewGuid().ToString('N'))"
                $null=[IO.Directory]::CreateDirectory($stuck)
                $script:stuck=$stuck
                Mock Get-AssessmentCliLeftovers { $script:stuck }
                Add-Answers 1 $script:tid '' $script:out '' N
                $said=@(Start-CspAssessmentWizard 6>&1) -join "`n"
                $said | Should -Match 'could not be deleted'
                $said | Should -Not -Match 'was deleted from this computer'
            }
        }
        Context 'with the collector' {
            BeforeEach {
                $script:handler=New-TestHandler
                Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:handler) }
            }
            It 'writes a CSP report after one sign-in and leaves no sign-in behind' {
                Add-Answers 2 $script:tid '' $script:out '' N
                $said=@(Start-CspAssessmentWizard 6>&1)
                $result=$said | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties['Report'] }
                $result.Mode | Should -Be 'CSP'
                $result.TenantId | Should -Be $script:tid
                $result.Customers | Should -Be 2
                [IO.File]::Exists($result.Report) | Should -BeTrue
                $result.RunDirectory | Should -BeLike "$script:out*"
                $script:OfflineCli.SignIns.Count | Should -Be 1
                [IO.Directory]::Exists($script:OfflineCli.Profile) | Should -BeFalse
                $text=($said | Where-Object { $_ -is [Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData }) -join "`n"
                $text | Should -Match 'Finished\.'
                $text | Should -Match '2 customers'
                $text | Should -Match 'was deleted from this computer'
                $text | Should -Not -Match 'notSigned|offline\.'
            }
            It 'writes a tenant-only report without Partner Center' {
                $script:handler=[CspTestHandler]::new()
                $script:handler.Add('/v1.0/organization',200,'{"value":[{"id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","displayName":"Non CSP","verifiedDomains":[{"isDefault":true,"name":"ordinary.invalid"}]}]}')
                foreach ($path in 'auditLogs/directoryAudits','auditLogs/signIns','applications','servicePrincipals') {
                    $script:handler.Add("/v1.0/$path",200,'{"value":[]}')
                }
                Add-Answers 1 $script:tid 3 (Get-Day -2) (Get-Day -2) $script:out '' N
                $result=Start-CspAssessmentWizard 6>$null
                $result.Mode | Should -Be 'GraphOnly'
                $result.TenantId | Should -Be $script:tid
                [IO.File]::Exists($result.Report) | Should -BeTrue
                @($script:handler.Seen | Where-Object { $_ -notlike 'GET graph.microsoft.com/*' }).Count | Should -Be 0
                Should -Invoke Invoke-AssessmentCli -Times 0 -ParameterFilter { $Service -eq 'Partner' }
            }
            It 'resumes the run that stopped instead of starting a second one' {
                $script:failOnce=$true
                Mock Get-PartnerCenterAuditRecords {
                    if ($script:failOnce) {
                        $script:failOnce=$false
                        $script:handler=New-TestHandler
                        throw 'synthetic stop with secret-canary'
                    }
                    & $script:collectAudit $Context
                }
                Add-Answers 2 $script:tid '' $script:out '' R N
                $said=@(Start-CspAssessmentWizard 6>&1)
                $result=$said | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties['Report'] }
                $text=($said | Where-Object { $_ -is [Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData }) -join "`n"
                $text | Should -Match 'Assessment stopped at partner audit'
                $text | Should -Match 'Continuing the interrupted run\.'
                $text | Should -Not -Match 'secret-canary'
                $runs=@(Get-ChildItem -LiteralPath $script:out -Directory -Filter 'CSP-*')
                $runs.Count | Should -Be 1
                $result.RunDirectory | Should -Be $runs[0].FullName
                $result.Customers | Should -Be 2
                $script:OfflineCli.SignIns.Count | Should -Be 2
                [IO.Directory]::Exists($script:OfflineCli.Profile) | Should -BeFalse
            }
            It 'offers a plain retry when the run stopped before its first checkpoint' {
                Mock New-AssessmentHttpClient { throw 'no client' }
                Add-Answers 2 $script:tid '' $script:out '' Q
                $text=(@(Start-CspAssessmentWizard 6>&1) | ForEach-Object { [string]$_ }) -join "`n"
                $text | Should -Match 'Assessment stopped at initialization'
                $text | Should -Match 'R  Try again'
                $text | Should -Not -Match 'continue from where it stopped'
                [IO.Directory]::Exists($script:OfflineCli.Profile) | Should -BeFalse
            }
        }
    }
}

Describe 'Launcher files' {
    BeforeAll { $script:root=Join-Path $PSScriptRoot '..' }
    It 'keeps the batch file in plain ASCII with Windows line ends and no credential option' {
        $bytes=[IO.File]::ReadAllBytes((Join-Path $script:root 'Start-Assessment.cmd'))
        @($bytes | Where-Object { $_ -gt 126 -or ($_ -lt 32 -and $_ -notin 13,10,9) }).Count | Should -Be 0
        $text=[Text.Encoding]::ASCII.GetString($bytes)
        [regex]::Matches($text,'(?<!\r)\n').Count | Should -Be 0
        $text | Should -Match '-NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"'
        $text | Should -Not -Match '(?i)token|password|secret|-Command|-EncodedCommand|iex|Invoke-Expression|http://'
    }
    It 'exports what the manifest names and carries a release version' {
        $manifest=Import-PowerShellDataFile -LiteralPath (Join-Path $script:root 'CspSecurityAssessment.psd1')
        [version]$manifest.ModuleVersion | Should -BeGreaterOrEqual ([version]'2.0.0')
        $manifest.RootModule | Should -Be 'CspSecurityAssessment.psm1'
        # Compare with the module that these tests loaded. A second copy under the same name would confuse later tests.
        $module=Get-Module CspSecurityAssessment
        @($module.ExportedFunctions.Keys | Sort-Object) | Should -Be @($manifest.FunctionsToExport | Sort-Object)
    }
    It 'offers no credential, token or non-interactive sign-in parameter on the script' {
        $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $script:root 'Invoke-CspSecurityAssessment.ps1'),[ref]$null,[ref]$null)
        $names=@($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $names | Should -Contain 'TenantId'
        $names | Should -Contain 'BrowserSignIn'
        @($names | Where-Object { $_ -match '(?i)token|secret|password|credential|certificate|UseAzureCli|ServicePrincipal|Identity|DeviceCode' }).Count | Should -Be 0
    }
    It 'passes no credential or device-code option to Azure CLI anywhere in the tool' {
        $source=Get-ChildItem -LiteralPath $script:root -Recurse -File -Include *.ps1,*.psm1,*.cmd |
            Where-Object { $_.FullName -notmatch '[\\/](tests|build|Modules)[\\/]' } | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }
        ($source -join "`n") | Should -Not -Match '(?i)--use-device-code|--service-principal|--identity\b|--username|--password|--federated-token|--client-id|--certificate'
    }
}
