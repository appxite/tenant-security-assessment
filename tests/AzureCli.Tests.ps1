BeforeDiscovery { Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1') -Force }
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../CspSecurityAssessment.psm1')
    Import-Module ImportExcel -MinimumVersion 7.8.10
}
Describe 'Offline interactive sign-in' {
    InModuleScope CspSecurityAssessment {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Offline.ps1')
            function New-CliReply($Service,$Tenant,$Lifetime=3600) {
                [pscustomobject]@{
                    tenant=$Tenant;tokenType='Bearer';accessToken=New-OfflineToken $Service $Tenant $Lifetime
                    expires_on=[datetimeoffset]::UtcNow.AddSeconds($Lifetime).ToUnixTimeSeconds()
                }
            }
        }
        BeforeEach {
            $script:tid='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $script:other='dddddddd-dddd-dddd-dddd-dddddddddddd'
            $script:account=[pscustomobject]@{user=@{type='user';name='auditor@example.invalid'};environmentName='AzureCloud';tenantId=$script:tid}
            $script:graph=New-CliReply Graph $script:tid
            $script:partner=New-CliReply Partner $script:tid
            $script:cliFolder=Join-Path $TestDrive "CspSecurityAssessment/cli-$([guid]::NewGuid().ToString('N'))"
            # One entry per sign-in window: Tenant for the first, then the API that asked again.
            $script:prompts=[Collections.Generic.List[string]]::new()
            # Number of token requests per API that still demand a new prompt.
            $script:demand=@{}
            $script:wanted=@{ExpectedPartnerTenantId=[guid]$script:tid}
            Mock Get-AssessmentCliPath { 'never-use-a-real-cli' }
            Mock New-AssessmentCliProfile {
                $null=[IO.Directory]::CreateDirectory($script:cliFolder)
                @{Path=$script:cliFolder}
            }
            Mock Invoke-AssessmentCliSignIn { $script:prompts.Add($(if ($Scope) { [string]$Scope } else { 'Tenant' })) }
            Mock Invoke-AssessmentCli {
                if ($Service -eq 'Account') { return $script:account }
                if ($script:demand[[string]$Service] -gt 0) {
                    $script:demand[[string]$Service]--
                    throw [Management.Automation.ErrorRecord]::new([Exception]::new("$Service needs a prompt (AADSTS50076)"),
                        'CliInteractionRequired','AuthenticationError',$null)
                }
                if ($Service -eq 'Graph') { return $script:graph }
                return $script:partner
            }
        }
        It 'accepts no access token and needs a tenant before it consults the CLI' {
            { New-AssessmentAuth @{} } | Should -Throw '*-TenantId*'
            $opt=@{ExpectedPartnerTenantId=[guid]$script:tid;GraphAccessToken='opaque-manual'}
            { New-AssessmentAuth $opt } | Should -Throw '*Access tokens are not accepted*'
            $opt.ContainsKey('GraphAccessToken') | Should -BeFalse
            { New-AssessmentAuth @{ExpectedPartnerTenantId=[guid]$script:tid;PartnerCenterAccessToken=$null} } |
                Should -Throw '*Access tokens are not accepted*'
            { New-AssessmentAuth @{GraphOnly=$true;GraphAccessToken=(ConvertTo-SecureString 'manual' -AsPlainText -Force)} $script:tid } |
                Should -Throw '*Access tokens are not accepted*'
            Should -Invoke Get-AssessmentCliPath -Times 0
            Should -Invoke New-AssessmentCliProfile -Times 0
            Should -Invoke Invoke-AssessmentCliSignIn -Times 0
        }
        It 'signs in once and obtains two resources bound to the requested tenant, including opaque tokens' {
            $script:graph.accessToken='opaque-graph'
            $script:partner.accessToken='opaque-partner'
            $auth=New-AssessmentAuth $script:wanted 6>$null
            foreach ($service in 'Graph','Partner') {
                $auth[$service].Value | Should -Be "opaque-$service"
                $auth[$service].Provider | Should -Be 'Azure CLI'
                $auth[$service].Tenant | Should -Be $script:tid
                $auth[$service].Expires.Kind | Should -Be 'Utc'
            }
            $script:prompts -join ',' | Should -Be 'Tenant'
            $auth.Cli.Profile | Should -Be $script:cliFolder
            Should -Invoke Invoke-AssessmentCliSignIn -Times 1 -Exactly -ParameterFilter { [string]$Cli.Tenant -eq $script:tid -and $Cli.Profile -eq $script:cliFolder }
            Should -Invoke Invoke-AssessmentCli -Times 1 -Exactly -ParameterFilter { $Service -eq 'Account' -and $ConfigDir -eq $script:cliFolder }
            Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter {
                $Service -in 'Graph','Partner' -and [string]$Tenant -eq $script:tid -and $ConfigDir -eq $script:cliFolder }
        }
        It 'names the account that signed in' {
            $out=@(New-AssessmentAuth $script:wanted 6>&1)
            $said=@($out | Where-Object { $_ -is [Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData })
            $said | Should -Be @('Signed in as auditor@example.invalid.')
        }
        It 'checks prior and expected tenant before any CLI invocation' {
            { New-AssessmentAuth @{ExpectedPartnerTenantId=[guid]$script:other} $script:tid } | Should -Throw '*tenant mismatch*'
            Should -Invoke Get-AssessmentCliPath -Times 0
            Should -Invoke New-AssessmentCliProfile -Times 0
        }
        It 'binds a resumed run to the tenant of its checkpoint when none is given' {
            $auth=New-AssessmentAuth @{} $script:tid 6>$null
            $auth.Cli.Tenant | Should -Be $script:tid
            Should -Invoke Invoke-AssessmentCliSignIn -Times 1 -Exactly -ParameterFilter { [string]$Cli.Tenant -eq $script:tid }
        }
        It 'rejects another tenant, a non-user identity and a sovereign cloud, and removes the private profile' {
            $script:account.tenantId=$script:other
            { New-AssessmentAuth $script:wanted } | Should -Throw '*tenant mismatch*'
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
            $script:account.tenantId=$script:tid; $script:account.user.type='servicePrincipal'
            { New-AssessmentAuth $script:wanted } | Should -Throw '*user account*commercial*'
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
            $script:account.user.type='user'; $script:account.environmentName='AzureChinaCloud'
            { New-AssessmentAuth $script:wanted } | Should -Throw '*user account*commercial*'
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
            # No token is requested for an account that failed these checks.
            Should -Invoke Invoke-AssessmentCli -Times 0 -ParameterFilter { $Service -ne 'Account' }
        }
        It 'rejects conflicting metadata or readable claims before creating any run or client' {
            Mock New-AssessmentHttpClient { throw 'Unexpected network' }
            $opt=New-TestOptions $TestDrive
            $script:partner.tenant=$script:other
            { Start-CspSecurityAssessment $opt } | Should -Throw '*tenant mismatch*'
            @(Get-ChildItem -LiteralPath $TestDrive -Filter 'CSP-*').Count | Should -Be 0
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
            $script:partner.tenant=$script:tid
            $script:partner.accessToken=New-OfflineToken Partner $script:other
            { New-AssessmentAuth $script:wanted } | Should -Throw '*tenant mismatch*'
            Should -Invoke New-AssessmentHttpClient -Times 0
        }
        It 'checks audience and expiry' {
            $script:partner.accessToken=New-OfflineToken Graph
            { New-AssessmentAuth $script:wanted } | Should -Throw '*audience*'
            $script:graph.expires_on=1
            { New-AssessmentAuth $script:wanted } | Should -Throw '*expired*'
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
        }
        It 'uses the earlier expiry and supports local time from older CLI versions' {
            $script:graph.expires_on=[datetimeoffset]::UtcNow.AddMinutes(15).ToUnixTimeSeconds()
            $script:partner.accessToken='opaque-partner'
            $script:partner.expires_on=$null
            $script:partner | Add-Member NoteProperty expiresOn ([datetime]::Now.AddMinutes(30).ToString('yyyy-MM-dd HH:mm:ss.ffffff'))
            $auth=New-AssessmentAuth $script:wanted 6>$null
            ($auth.Graph.Expires-[datetime]::UtcNow).TotalMinutes | Should -BeLessOrEqual 15
            ($auth.Partner.Expires-[datetime]::UtcNow).TotalMinutes | Should -BeGreaterThan 28
            ($auth.Partner.Expires-[datetime]::UtcNow).TotalMinutes | Should -BeLessOrEqual 30
        }
        It 'asks once more for the one API that needs it and reports a second refusal as it is' {
            $script:demand=@{Partner=1}
            $auth=New-AssessmentAuth $script:wanted 6>$null
            $auth.Partner.Provider | Should -Be 'Azure CLI'
            $script:prompts -join ',' | Should -Be 'Tenant,Partner'
            Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter { $Service -eq 'Partner' }
            Should -Invoke Invoke-AssessmentCli -Times 1 -Exactly -ParameterFilter { $Service -eq 'Graph' }
            $script:prompts.Clear()
            $script:demand=@{Graph=2}
            { New-AssessmentAuth $script:wanted } | Should -Throw '*AADSTS50076*'
            $script:prompts -join ',' | Should -Be 'Tenant,Graph'
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
        }
        It 'asks for a tenant-only run nothing from Partner Center' {
            $auth=New-AssessmentAuth @{GraphOnly=$true;ExpectedPartnerTenantId=[guid]$script:tid} 6>$null
            $auth.Graph.Provider | Should -Be 'Azure CLI'
            $auth.ContainsKey('Partner') | Should -BeFalse
            Should -Invoke Invoke-AssessmentCli -Times 0 -ParameterFilter { $Service -eq 'Partner' }
        }
        It 'recognizes delegated audit access and uses only the approved partner log endpoints' {
            $payload=@{tid=$script:tid;scp='AuditLog.Read.All';aud='https://graph.microsoft.com'}
            $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-CompactJson $payload)))
            $script:graph.accessToken='offline.'+$encoded.TrimEnd('=').Replace('+','-').Replace('/','_')+'.notSigned'
            $handler=[CspTestHandler]::new()
            $ctx=New-TestContext $TestDrive
            $ctx.Session=New-TestSession $TestDrive $handler
            $ctx.Session.Auth=New-AssessmentAuth $script:wanted 6>$null
            $ctx.Period.End=$ctx.Period.Start.AddHours(12)
            $ctx.AsOf=$ctx.Period.End
            try {
                $handler.Add('/v1.0/auditLogs/directoryAudits',200,'{"value":[]}')
                $handler.Add('/v1.0/auditLogs/signIns',200,'{"value":[]}')
                Get-EntraDirectoryAuditLogs $ctx
                Get-EntraSignInLogs $ctx
                $ctx.Sources.Directory[0].Status | Should -Be 'Complete'
                $ctx.Sources.SignIns[0].Status | Should -Be 'Complete'
                $handler.Seen.Count | Should -Be 2
                @($handler.Seen | Where-Object { $_ -notlike 'GET graph.microsoft.com/v1.0/auditLogs/*' }).Count | Should -Be 0
            } finally { $ctx.Session.Client.Dispose() }
        }
        It 'stops when the CLI user object changes within the same tenant' {
            foreach ($service in 'Graph','Partner') {
                $reply=if ($service -eq 'Graph') { $script:graph } else { $script:partner }
                $payload=@{tid=$script:tid;oid=[guid]::NewGuid().ToString()}
                $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-CompactJson $payload)))
                $reply.accessToken='offline.'+$encoded.TrimEnd('=').Replace('+','-').Replace('/','_')+'.notSigned'
            }
            { New-AssessmentAuth $script:wanted } | Should -Throw '*account changed*'
        }
        It 'explains a refused sign-in in plain words' {
            $cases=[ordered]@{
                AADSTS50020="That account does not belong to tenant $script:tid. Use an account from the tenant being assessed."
                AADSTS90002="Tenant $script:tid was not found. Check the tenant ID."
                AADSTS53003='A Conditional Access policy blocked the sign-in. Use a device and network that your organization allows.'
                AADSTS50105='Azure CLI sign-in is restricted in this tenant. Ask an administrator to allow the Microsoft Azure CLI application for your account.'
                AADSTS50126='Check the account and try again.'
            }
            foreach ($code in $cases.Keys) {
                Get-AssessmentSignInError Failed $code $script:tid | Should -Be "The Microsoft sign-in did not complete ($code). $($cases[$code])"
            }
            Get-AssessmentSignInError Failed '' $script:tid | Should -Be 'The Microsoft sign-in did not complete. Check the account and try again.'
            Get-AssessmentSignInError Device 'AADSTS50020' $script:tid | Should -BeLike '*device-code sign-in is not permitted*'
            Get-AssessmentSignInError Timeout '' $script:tid | Should -BeLike '*not completed in time*'
            Get-AssessmentSignInError Cancelled '' $script:tid | Should -Be 'The Microsoft sign-in was cancelled.'
        }
        Context 'HTTP and renewal' {
            BeforeEach {
                $handler=[CspTestHandler]::new()
                $session=New-TestSession $TestDrive $handler
                $script:graph.accessToken='old-graph-canary'
                $script:partner.accessToken='old-partner-canary'
                $session.Auth=New-AssessmentAuth $script:wanted 6>$null
                $session.Retries=0
            }
            AfterEach { $session.Client.Dispose() }
            It 'renews before expiry without a prompt and redacts retired and current credentials from output' {
                $session.Auth.Graph.RefreshAt=[datetime]::UtcNow.AddSeconds(-1)
                $script:graph.accessToken='new-graph-canary'
                $handler.Add('/v1.0/groups',200,'{"value":[{"id":"one","note":"Echo old-graph-canary new-graph-canary old-partner-canary"}]}')
                $stats=Invoke-EvidenceJob $session (New-SourceJob AdminLookup)
                $stats.Status | Should -Be Complete
                $session.Auth.Graph.Value | Should -Be 'new-graph-canary'
                (Read-EvidenceRows $stats).note | Should -Be 'Echo [redacted] [redacted] [redacted]'
                (Get-ChildItem -LiteralPath $TestDrive -Recurse -File | Get-Content) -join '' | Should -Not -Match 'canary'
                Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter { $Service -eq 'Graph' }
                Should -Invoke Invoke-AssessmentCliSignIn -Times 1 -Exactly
            }
            It 'replays a 401 with a fresh CLI credential for either API even when the transient retry budget is zero' {
                $script:graph.accessToken='replacement-canary'
                $handler.Add('/v1.0/groups',401,'rejected')
                $handler.Add('/v1.0/groups',200,'{"value":[{"note":"Echo replacement-canary"}]}')
                $stats=Invoke-EvidenceJob $session (New-SourceJob AdminLookup)
                $stats.Status | Should -Be Complete
                $stats.Attempts | Should -Be 2
                $stats.Failed | Should -Be 1
                (Read-EvidenceRows $stats).note | Should -Be 'Echo [redacted]'
                $script:partner.accessToken='replacement-partner-canary'
                $handler.Add('/v1/customers',401,'rejected')
                $handler.Add('/v1/customers',200,'{"items":[]}')
                $partnerStats=Invoke-EvidenceJob $session (New-SourceJob Customers)
                $partnerStats.Status | Should -Be Complete
                $partnerStats.Attempts | Should -Be 2
                Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter { $Service -eq 'Partner' }
                Should -Invoke Invoke-AssessmentCliSignIn -Times 1 -Exactly
            }
            It 'stops retries when the CLI returns the same rejected bearer, and keeps the other API usable' {
                $handler.Add('/v1.0/groups',401,'rejected')
                (Invoke-EvidenceJob $session (New-SourceJob AdminLookup)).Status | Should -Be 'Authentication failed'
                (Invoke-EvidenceJob $session (New-SourceJob Roles)).Attempts | Should -Be 0
                $handler.Add('/v1/customers',200,'{"items":[]}')
                (Invoke-EvidenceJob $session (New-SourceJob Customers)).Status | Should -Be Complete
                $handler.Seen.Count | Should -Be 2
                Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter { $Service -eq 'Graph' }
            }
            It 'limits renewal on a repeated 401 and never refreshes for 403' {
                $handler.Add('/v1.0/groups',403,'forbidden')
                (Invoke-EvidenceJob $session (New-SourceJob AdminLookup)).Status | Should -Be 'Permission denied'
                Should -Invoke Invoke-AssessmentCli -Times 1 -Exactly -ParameterFilter { $Service -eq 'Graph' }
                $script:graph.accessToken='replacement-canary'
                $handler.Add('/v1.0/groups',401,'denied')
                $handler.Add('/v1.0/groups',401,'denied')
                (Invoke-EvidenceJob $session (New-SourceJob AdminLookup)).Attempts | Should -Be 2
                Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter { $Service -eq 'Graph' }
            }
            It 'stops before sending a request if renewal switches partner' {
                $ctx=New-TestContext $TestDrive
                $ctx.Session=$session
                $session.Auth.Graph.RefreshAt=[datetime]::UtcNow.AddSeconds(-1)
                $script:graph.tenant=$script:other
                { Invoke-SourceJobs $ctx (New-SourceJob Roles) 'Read' } | Should -Throw '*tenant mismatch*'
                $handler.Seen.Count | Should -Be 0
            }
            It 'never opens a sign-in window during collection, isolates the failed renewal and persists no error text' {
                $session.Auth.Graph.RefreshAt=[datetime]::UtcNow.AddSeconds(-1)
                $script:demand=@{Graph=1}
                (Invoke-EvidenceJob $session (New-SourceJob Roles)).Status | Should -Be 'Azure CLI renewal failed'
                Mock Invoke-AssessmentCli { throw 'sensitive-cli-error' }
                (Invoke-EvidenceJob $session (New-SourceJob AdminLookup)).Attempts | Should -Be 0
                $handler.Add('/v1/customers',200,'{"items":[]}')
                (Invoke-EvidenceJob $session (New-SourceJob Customers)).Status | Should -Be Complete
                $session.Auth.Partner.RefreshAt=[datetime]::UtcNow.AddSeconds(-1)
                (Invoke-EvidenceJob $session (New-SourceJob Customers)).Status | Should -Be 'Azure CLI renewal failed'
                (Get-ChildItem -LiteralPath $TestDrive -Recurse -File | Get-Content) -join '' | Should -Not -Match 'sensitive-cli-error|AADSTS'
                Should -Invoke Invoke-AssessmentCliSignIn -Times 1 -Exactly
            }
        }
        It 'runs from one sign-in, labels the credential source, signs in again on resume and leaves no profile behind' {
            $script:handler=New-TestHandler
            Mock New-AssessmentHttpClient { [Net.Http.HttpClient]::new($script:handler) }
            $result=Start-CspSecurityAssessment (New-TestOptions $TestDrive) 6>$null
            $result.Customers | Should -Be 2
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
            $p=Open-ExcelPackage -Path $result.Report
            try {
                $method=$p.Workbook.Worksheets['18_Methodology']
                @($method.Cells | Where-Object { $_.Text -like 'Source Azure CLI interactive user sign-in*' }).Count | Should -Be 2
            } finally { $p.Dispose() }
            $script:handler=New-TestHandler
            $opt=New-TestOptions $TestDrive
            $opt.Remove('ExpectedPartnerTenantId')
            $opt.ResumeFrom=$result.RunDirectory
            $again=Start-CspSecurityAssessment $opt 6>$null
            $again.Customers | Should -Be 2
            $again.RunDirectory | Should -Be $result.RunDirectory
            [IO.Directory]::Exists($script:cliFolder) | Should -BeFalse
            $script:prompts -join ',' | Should -Be 'Tenant,Tenant'
            Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter { $Service -eq 'Graph' -and [string]$Tenant -eq $script:tid }
            Should -Invoke Invoke-AssessmentCli -Times 2 -Exactly -ParameterFilter { $Service -eq 'Partner' -and [string]$Tenant -eq $script:tid }
            $saved=Get-ChildItem -LiteralPath $again.RunDirectory -File -Recurse | Where-Object { $_.Extension -ne '.xlsx' } | Get-Content
            ($saved -join '') | Should -Not -Match 'notSigned|accessToken|auditor@example|cli-[0-9a-f]{32}'
        }
    }
}

Describe 'Private Azure CLI profile' {
    InModuleScope CspSecurityAssessment {
        BeforeEach {
            $root=Join-Path $TestDrive "profiles-$([guid]::NewGuid().ToString('N'))/CspSecurityAssessment"
        }
        It 'creates a locked folder of its own and clears only what an interrupted run left behind' {
            $live=New-AssessmentCliProfile $root
            $live.Path | Should -Match '[\\/]CspSecurityAssessment[\\/]cli-[0-9a-f]{32}$'
            [IO.Directory]::Exists($live.Path) | Should -BeTrue
            $stale=Join-Path $root ('cli-'+[guid]::NewGuid().ToString('N'))
            $null=[IO.Directory]::CreateDirectory((Join-Path $stale 'nested'))
            [IO.File]::WriteAllText((Join-Path $stale 'nested/msal_token_cache.json'),'stale-cache-canary')
            [IO.File]::WriteAllText("$stale.lock",'')
            # A folder whose lock is gone, and a lock whose folder is gone.
            $orphan=Join-Path $root ('cli-'+[guid]::NewGuid().ToString('N'))
            $null=[IO.Directory]::CreateDirectory($orphan)
            $lockOnly=Join-Path $root ('cli-'+[guid]::NewGuid().ToString('N'))
            [IO.File]::WriteAllText("$lockOnly.lock",'')
            $unrelated=Join-Path $root 'cli-notes'
            $null=[IO.Directory]::CreateDirectory($unrelated)
            [IO.File]::WriteAllText("$unrelated.lock",'')
            @(Get-AssessmentCliLeftovers $root | Sort-Object) | Should -Be @($stale,$orphan,$lockOnly | Sort-Object)
            $next=New-AssessmentCliProfile $root
            try {
                $next.Path | Should -Not -Be $live.Path
                foreach ($gone in $stale,$orphan) { [IO.Directory]::Exists($gone) | Should -BeFalse }
                foreach ($gone in $stale,$lockOnly) { [IO.File]::Exists("$gone.lock") | Should -BeFalse }
                @(Get-AssessmentCliLeftovers $root).Count | Should -Be 0
                Clear-AssessmentCliProfiles $root | Should -Be 0
                # A running assessment keeps its sign-in. A folder of another shape is never deleted.
                [IO.Directory]::Exists($live.Path) | Should -BeTrue
                [IO.Directory]::Exists($unrelated) | Should -BeTrue
                [IO.File]::Exists("$unrelated.lock") | Should -BeTrue
            } finally {
                Remove-AssessmentCliProfile @{Profile=$live.Path;Lock=$live.Lock}
                Remove-AssessmentCliProfile @{Profile=$next.Path;Lock=$next.Lock}
            }
        }
        It 'deletes the sign-in cache and its lock when the run ends, and tolerates a second call' {
            $private=New-AssessmentCliProfile $root
            $cli=@{Profile=$private.Path;Lock=$private.Lock}
            [IO.File]::WriteAllText((Join-Path $private.Path 'msal_token_cache.json'),'cache-canary')
            Remove-AssessmentCliProfile $cli
            [IO.Directory]::Exists($private.Path) | Should -BeFalse
            [IO.File]::Exists("$($private.Path).lock") | Should -BeFalse
            $cli.Profile | Should -BeNullOrEmpty
            { Remove-AssessmentCliProfile $cli; Remove-AssessmentCliProfile $null; Remove-AssessmentCliProfile @{} } | Should -Not -Throw
            [IO.Directory]::Exists($root) | Should -BeFalse
        }
        It 'counts the sign-ins that it clears and leaves a missing folder alone' {
            Clear-AssessmentCliProfiles (Join-Path $root 'absent') | Should -Be 0
            [IO.Directory]::Exists((Join-Path $root 'absent')) | Should -BeFalse
            foreach ($i in 1..2) {
                $left=Join-Path $root ('cli-'+[guid]::NewGuid().ToString('N'))
                $null=[IO.Directory]::CreateDirectory($left)
                [IO.File]::WriteAllText("$left.lock",'')
            }
            Clear-AssessmentCliProfiles $root | Should -Be 2
            [IO.Directory]::Exists($root) | Should -BeFalse
        }
        It 'warns when a sign-in folder cannot be deleted' {
            $private=New-AssessmentCliProfile $root
            $held=[IO.File]::Open((Join-Path $private.Path 'in-use.bin'),'CreateNew','ReadWrite','None')
            try {
                $warned=@(Remove-AssessmentCliProfile @{Profile=$private.Path;Lock=$private.Lock} 3>&1)
                "$warned" | Should -Match 'could not be removed.*cli-[0-9a-f]{32}'
            } finally { $held.Dispose() }
            # The next start clears it.
            Clear-AssessmentCliProfiles $root | Should -Be 1
        }
        It 'refuses to delete any folder that is not one of its profiles' {
            $keep=@(
                (Join-Path $TestDrive 'Documents'), $root, (Join-Path $root 'cli-short'),
                (Join-Path $root "cli-$([guid]::NewGuid().ToString('N'))/child"),
                (Join-Path $TestDrive "Elsewhere/cli-$([guid]::NewGuid().ToString('N'))")
            )
            foreach ($folder in $keep) {
                $null=[IO.Directory]::CreateDirectory($folder)
                [IO.File]::WriteAllText((Join-Path $folder 'keep.txt'),'keep')
            }
            foreach ($folder in $keep) {
                Remove-AssessmentCliFolder $folder
                Remove-AssessmentCliFolder "$folder\"
                Remove-AssessmentCliProfile @{Profile=$folder}
                [IO.File]::Exists((Join-Path $folder 'keep.txt')) | Should -BeTrue
            }
        }
        It 'starts no CLI process without the private profile' {
            { New-AssessmentCliProcess 'never-use-a-real-cli' @('account','show') '' } | Should -Throw '*private sign-in profile*'
        }
        It 'finds the CLI on PATH, then in the default installation folder, and says how to install it' -Skip:(!$IsWindows) {
            $bin=Join-Path $TestDrive "bin $([guid]::NewGuid().ToString('N'))"
            $programs=Join-Path $TestDrive "Program Files $([guid]::NewGuid().ToString('N'))"
            $installed=Join-Path $programs 'Microsoft SDKs\Azure\CLI2\wbin'
            $null=[IO.Directory]::CreateDirectory($bin)
            $saved=@{PATH=$env:PATH;ProgramFiles=$env:ProgramFiles;'ProgramFiles(x86)'=${env:ProgramFiles(x86)}}
            try {
                $env:PATH=$bin; $env:ProgramFiles=$programs; ${env:ProgramFiles(x86)}=$programs
                { Get-AssessmentCliPath } | Should -Throw '*Azure CLI was not found*install-azure-cli*'
                $null=[IO.Directory]::CreateDirectory($installed)
                [IO.File]::WriteAllText((Join-Path $installed 'az.cmd'),'@exit /b 0')
                Get-AssessmentCliPath | Should -Be (Join-Path $installed 'az.cmd')
                [IO.File]::WriteAllText((Join-Path $bin 'az.cmd'),'@exit /b 0')
                Get-AssessmentCliPath | Should -Be (Join-Path $bin 'az.cmd')
            } finally {
                foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name,$saved[$name]) }
            }
        }
    }
}

# Exercise the real child process boundary on the Windows MSI command path.
# This stub never calls the installed Azure CLI, reads its profile or uses a network.
Describe 'Windows CLI process and shared renewal' -Skip:(!$IsWindows) {
    InModuleScope CspSecurityAssessment {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Offline.ps1')
            $script:createProfile=${function:New-AssessmentCliProfile}
        }
        BeforeEach {
            $folder=Join-Path $TestDrive ('CLI with spaces '+[guid]::NewGuid().ToString('N'))
            $null=New-Item -ItemType Directory -Force -Path $folder
            $script:stub=Join-Path $folder 'az.cmd'
            $script:cliRoot=Join-Path $folder 'CspSecurityAssessment'
            $calls=Join-Path $folder 'calls.txt'
            $tenant='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $wanted=@{ExpectedPartnerTenantId=[guid]$tenant}
            $fixture=@'
@echo off
echo %*>>"%~dp0calls.txt"
if "%AZURE_CONFIG_DIR%"=="" exit /b 9
if defined AZURE_CORE_ENABLE_BROKER_ON_WINDOWS echo %~1 %AZURE_CORE_ENABLE_BROKER_ON_WINDOWS%>>"%~dp0broker.txt"
if "%~1"=="login" goto login
if not exist "%AZURE_CONFIG_DIR%\signed-in" goto nosession
if "%~2"=="show" goto account
if not "%~4"=="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" exit /b 4
if exist "%~dp0deny" goto denied
if exist "%~dp0malformed" goto malformed
if exist "%~dp0switch" goto mismatch
if "%~6"=="https://graph.microsoft.com" goto graph
if "%~6"=="https://api.partnercenter.microsoft.com" goto partner
exit /b 8
:login
if not "%~2"=="--tenant" exit /b 5
if not "%~3"=="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" exit /b 5
if exist "%~dp0login-device" goto device
if exist "%~dp0login-hang" goto hang
if exist "%~dp0login-deny" goto refused
echo fake-login-stdout-canary
echo WARNING: A web browser has been opened at https://login.example.invalid/fake-login-canary 1>&2
if "%~5"=="--scope" echo %~6>"%AZURE_CONFIG_DIR%\scoped"
echo yes>"%AZURE_CONFIG_DIR%\signed-in"
exit /b 0
:device
echo To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code FAKECANARY to authenticate. 1>&2
ping -n 8 127.0.0.1 >nul
exit /b 0
:hang
if exist "%~dp0python.exe" goto interpreter
ping -n 8 127.0.0.1 >nul
exit /b 0
:interpreter
echo yes>"%~dp0interpreter-started"
"%~dp0python.exe" /d /c ping -n 8 127.0.0.1 >nul
exit /b 0
:refused
echo fake-login-stdout-canary
echo AADSTS50020: fake-login-stderr-canary 1>&2
exit /b 1
:nosession
echo Please run 'az login' to setup account. fake-session-canary 1>&2
exit /b 1
:account
echo {"environmentName":"AzureCloud","user":{"type":"user","name":"auditor@example.invalid"},"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}
exit /b 0
:graph
echo {"tenant":"%~4","accessToken":"fake-graph-canary","expires_on":4102444800,"tokenType":"Bearer"}
exit /b 0
:partner
if exist "%~dp0deny-partner" goto denied
if exist "%~dp0interaction" if not exist "%AZURE_CONFIG_DIR%\scoped" goto interaction
echo {"tenant":"%~4","accessToken":"fake-partner-canary","expires_on":4102444800,"tokenType":"Bearer"}
exit /b 0
:interaction
echo Interactive authentication is needed. Please run: fake-stderr-canary 1>&2
echo az login --scope https://api.partnercenter.microsoft.com/.default 1>&2
exit /b 1
:denied
echo fake-stdout-canary
echo AADSTS65002 fake-stderr-canary 1>&2
exit /b 1
:malformed
echo {"accessToken":"fake-parser-canary"
exit /b 0
:mismatch
echo {"tenant":"dddddddd-dddd-dddd-dddd-dddddddddddd","accessToken":"wrong-tenant-canary","expires_on":4102444800,"tokenType":"Bearer"}
exit /b 0
'@
            [IO.File]::WriteAllText($script:stub,($fixture -replace '\r?\n', [Environment]::NewLine))
            Mock Get-AssessmentCliPath { $script:stub }
            # The real profile code, pointed at the test drive instead of the user profile.
            Mock New-AssessmentCliProfile { & $script:createProfile $script:cliRoot }
            $brokerSetting=$env:AZURE_CORE_ENABLE_BROKER_ON_WINDOWS
            $env:AZURE_CORE_ENABLE_BROKER_ON_WINDOWS=$null
        }
        AfterEach { $env:AZURE_CORE_ENABLE_BROKER_ON_WINDOWS=$brokerSetting }
        It 'signs in first, then runs separated account and resource requests in the private profile' {
            $out=@(New-AssessmentAuth $wanted 6>&1)
            $auth=$out | Where-Object { $_ -is [hashtable] }
            try {
                $auth.Graph.Value | Should -Be 'fake-graph-canary'
                $auth.Partner.Value | Should -Be 'fake-partner-canary'
                $argsUsed=Get-Content -LiteralPath $calls
                $argsUsed.Count | Should -Be 4
                $argsUsed[0] | Should -Be "login --tenant $tenant --allow-no-subscriptions --output none"
                $argsUsed[1] | Should -Be 'account show --only-show-errors --output json'
                $argsUsed[2] | Should -Be "account get-access-token --tenant $tenant --resource https://graph.microsoft.com --only-show-errors --output json"
                $argsUsed[3] | Should -Be "account get-access-token --tenant $tenant --resource https://api.partnercenter.microsoft.com --only-show-errors --output json"
                $auth.Cli.Profile | Should -BeLike "$script:cliRoot*"
                $auth.Cli.Profile | Should -Match '[\\/]CspSecurityAssessment[\\/]cli-[0-9a-f]{32}$'
                [IO.File]::Exists((Join-Path $auth.Cli.Profile 'signed-in')) | Should -BeTrue
                $said=@($out | Where-Object { $_ -is [Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData }) -join ' '
                $said | Should -Match 'Sign in to Microsoft\..*Signed in as auditor@example\.invalid\.'
                $said | Should -Not -Match 'canary|login\.example'
                [IO.File]::Exists((Join-Path $folder 'broker.txt')) | Should -BeFalse
            } finally { Remove-AssessmentCliProfile $auth.Cli }
            [IO.Directory]::Exists($script:cliRoot) | Should -BeFalse
        }
        It 'uses the web browser for every CLI call of a run when asked, never for one alone' {
            $out=@(New-AssessmentAuth @{ExpectedPartnerTenantId=[guid]$tenant;BrowserSignIn=$true} 6>&1)
            $auth=$out | Where-Object { $_ -is [hashtable] }
            try {
                Get-Content -LiteralPath (Join-Path $folder 'broker.txt') | Should -Be @('login false','account false','account false','account false')
                "$($out | Where-Object { $_ -isnot [hashtable] })" | Should -Match 'Your web browser opens now\.'
                $auth.Graph.RefreshAt=[datetime]::UtcNow.AddSeconds(-1)
                $session=@{Auth=$auth; Rejected=[hashtable]::Synchronized(@{})}
                (Update-AzureCliCredential $session Graph $auth.Graph).Provider | Should -Be 'Azure CLI'
                @(Get-Content -LiteralPath (Join-Path $folder 'broker.txt')).Count | Should -Be 5
            } finally { Remove-AssessmentCliProfile $auth.Cli }
        }
        It 'asks again for Partner Center alone when only that token needs a new prompt' {
            $null=New-Item -ItemType File -Path (Join-Path $folder 'interaction')
            $auth=New-AssessmentAuth $wanted 6>$null
            try {
                $auth.Partner.Value | Should -Be 'fake-partner-canary'
                $argsUsed=Get-Content -LiteralPath $calls
                $argsUsed.Count | Should -Be 6
                $argsUsed[4] | Should -Be "login --tenant $tenant --allow-no-subscriptions --scope https://api.partnercenter.microsoft.com/.default --output none"
            } finally { Remove-AssessmentCliProfile $auth.Cli }
        }
        It 'reports the denied service, the tenant-only alternative and the safe error code alone' {
            $null=New-Item -ItemType File -Path (Join-Path $folder 'deny-partner')
            $message=try { New-AssessmentAuth $wanted 6>$null } catch { $_.Exception.Message }
            $message | Should -Match 'Partner Center token.*-GraphOnly.*AADSTS65002'
            $message | Should -Not -Match 'canary'
            $null=New-Item -ItemType File -Path (Join-Path $folder 'deny')
            $message=try { New-AssessmentAuth @{GraphOnly=$true;ExpectedPartnerTenantId=[guid]$tenant} 6>$null } catch { $_.Exception.Message }
            $message | Should -Match 'Microsoft Graph token.*AADSTS65002'
            $message | Should -Not -Match 'canary|GraphOnly'
            [IO.Directory]::Exists($script:cliRoot) | Should -BeFalse
        }
        It 'does not forward a malformed response or expose its token' {
            $null=New-Item -ItemType File -Path (Join-Path $folder 'malformed')
            $message=try { New-AssessmentAuth $wanted 6>$null } catch { $_.Exception.Message }
            $message | Should -Match 'Microsoft Graph token'
            $message | Should -Not -Match 'canary|AADSTS'
        }
        It 'reports a refused sign-in by its code and requests nothing afterwards' {
            $null=New-Item -ItemType File -Path (Join-Path $folder 'login-deny')
            $out=@(try { New-AssessmentAuth $wanted 6>&1 } catch { $_.Exception.Message })
            $text=$out -join ' '
            $text | Should -Match 'did not complete \(AADSTS50020\)\. That account does not belong to tenant aaaaaaaa-'
            $text | Should -Not -Match 'canary'
            @(Get-Content -LiteralPath $calls).Count | Should -Be 1
            [IO.Directory]::Exists($script:cliRoot) | Should -BeFalse
        }
        It 'refuses the device-code fallback at once and never shows the code' {
            $null=New-Item -ItemType File -Path (Join-Path $folder 'login-device')
            $watch=[Diagnostics.Stopwatch]::StartNew()
            $out=@(try { New-AssessmentAuth $wanted 6>&1 } catch { $_.Exception.Message })
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 30
            $text=$out -join ' '
            $text | Should -Match 'device-code sign-in is not permitted'
            $text | Should -Not -Match 'CANARY|devicelogin'
            @(Get-Content -LiteralPath $calls).Count | Should -Be 1
            [IO.Directory]::Exists($script:cliRoot) | Should -BeFalse
        }
        It 'gives up on a sign-in that is not completed in time and stops the CLI' {
            $null=New-Item -ItemType File -Path (Join-Path $folder 'login-hang')
            $private=& $script:createProfile $script:cliRoot
            $cli=@{Path=$script:stub;Tenant=$tenant;Profile=$private.Path;Lock=$private.Lock}
            $watch=[Diagnostics.Stopwatch]::StartNew()
            try { { Invoke-AssessmentCliSignIn $cli '' 2 6>$null } | Should -Throw '*not completed in time*' }
            finally { Remove-AssessmentCliProfile $cli }
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 30
            [IO.Directory]::Exists($script:cliRoot) | Should -BeFalse
        }
        It 'stops the interpreter of a CLI that it gives up on' {
            # A copy of the command processor stands in for the Python interpreter of the CLI.
            Copy-Item -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') -Destination (Join-Path $folder 'python.exe')
            $null=New-Item -ItemType File -Path (Join-Path $folder 'login-hang')
            $private=& $script:createProfile $script:cliRoot
            $cli=@{Path=$script:stub;Tenant=$tenant;Profile=$private.Path;Lock=$private.Lock}
            $mine={ @(Get-Process -Name python -ErrorAction Ignore | Where-Object { $_.Path -like "$folder*" }) }
            try { { Invoke-AssessmentCliSignIn $cli '' 3 6>$null } | Should -Throw '*not completed in time*' }
            finally { Remove-AssessmentCliProfile $cli }
            # It was started, would have run for seconds more, and is gone.
            [IO.File]::Exists((Join-Path $folder 'interpreter-started')) | Should -BeTrue
            (& $mine).Count | Should -Be 0
        }
        It 'reports a session that the CLI did not keep without repeating its text' {
            $private=& $script:createProfile $script:cliRoot
            try {
                $message=try { Invoke-AssessmentCli $script:stub Account ([guid]::Empty) $private.Path } catch { $_.Exception.Message }
                $message | Should -Be 'The Microsoft sign-in was not kept. Start the assessment again and complete the sign-in window.'
            } finally { Remove-AssessmentCliProfile @{Profile=$private.Path;Lock=$private.Lock} }
        }
        It 'allows only one proactive renewal across eight concurrent evidence jobs' {
            $handler=[CspTestHandler]::new()
            $ctx=New-TestContext $TestDrive
            $ctx.Session=New-TestSession $TestDrive $handler
            $ctx.Session.Auth=New-AssessmentAuth $wanted 6>$null
            $ctx.Session.Auth.Graph.RefreshAt=[datetime]::UtcNow.AddSeconds(-1)
            $ctx.Options.ThrottleLimit=4
            $ctx.Pool=[runspacefactory]::CreateRunspacePool(1,4)
            $ctx.Pool.Open()
            try {
                $jobs=foreach ($i in 1..8) {
                    $handler.Add("/v1.0/groups/$i/members",200,'{"value":[]}')
                    New-SourceJob Direct "$i"
                }
                Invoke-SourceJobs $ctx $jobs 'Offline refresh'
                $handler.Seen.Count | Should -Be 8
                @($ctx.Stats | Where-Object Status -eq 'Complete').Count | Should -Be 8
                # One token per API at sign-in, then a single shared Graph renewal and no new prompt.
                @(Get-Content -LiteralPath $calls | Where-Object { $_ -match 'get-access-token' }).Count | Should -Be 3
                @(Get-Content -LiteralPath $calls | Where-Object { $_ -match '^login ' }).Count | Should -Be 1
                $null=New-Item -ItemType File -Path (Join-Path $folder 'switch')
                $ctx.Session.Auth.Graph.RefreshAt=[datetime]::UtcNow.AddSeconds(-1)
                { Invoke-SourceJobs $ctx $jobs 'Offline tenant guard' } | Should -Throw '*tenant mismatch*'
                $handler.Seen.Count | Should -Be 8
            } finally {
                $ctx.Pool.Dispose(); $ctx.Session.Client.Dispose()
                Remove-AssessmentCliProfile $ctx.Session.Auth.Cli
            }
        }
    }
}
