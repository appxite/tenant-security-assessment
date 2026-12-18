#requires -Version 7.0
foreach ($component in 'Transport','Collection','Model','Registrations','EnterpriseApps','SignIns','Events','Gdap','Correlation','Risk','DirectoryReview','ReportData','Excel','GraphOnly','Wizard') {
    . (Join-Path $PSScriptRoot "Private/$component.ps1")
}

function Write-EvidenceManifest($Context) {
    $run=$Context.Session.Run
    $manifestPath=Join-Path $Context.ReportFolder 'manifest.json'
    $files=[Collections.Generic.List[object]]::new()
    foreach ($s in $Context.Stats) {
        if (!$s.RawFile) { continue }
        $files.Add([ordered]@{
            Source=$s.Source; Scope=$s.Scope; CollectedUtc=$s.Collected; Records=$s.Count; Status=$s.Status
            RelativeToRun=[IO.Path]::GetRelativePath($run,$s.RawFile); SHA256=$s.RawHash
        })
    }
    foreach ($file in (Get-ChildItem -LiteralPath $Context.ReportFolder -File)) {
        if ($file.Extension -notin '.xlsx','.jsonl') { continue }
        $files.Add([ordered]@{
            Source='Report'; RelativeToRun=[IO.Path]::GetRelativePath($run,$file.FullName)
            SHA256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        })
    }
    $manifest=[ordered]@{
        Version=1; Tool=$script:ToolVersion; Period=$Context.Period.Label; AsOfUtc=$Context.AsOf
        GeneratedUtc=$Context.Generated; Partial=$Context.Partial; Files=$files.ToArray()
    }
    if ($Context.Options.GraphOnly) { $manifest.Mode='GraphOnly'; $manifest.TenantId=$Context.Partner.Tenant }
    else { $manifest.PartnerTenant=$Context.Partner.Tenant }
    Write-AtomicText $manifestPath (ConvertTo-CompactJson $manifest)
    return $manifestPath
}

function Find-ReportModule {
    # The package carries its own copy so that a partner needs no gallery access.
    $minimum=[version]'7.8.10'
    $loaded=Get-Module -Name ImportExcel | Where-Object Version -ge $minimum | Select-Object -First 1
    if ($loaded) { return @{Source='loaded'; Version=$loaded.Version} }
    $bundled=Join-Path $PSScriptRoot 'Modules/ImportExcel/ImportExcel.psd1'
    if ([IO.File]::Exists($bundled)) {
        return @{Source='bundled'; Path=$bundled; Version=(Import-PowerShellDataFile -LiteralPath $bundled).ModuleVersion}
    }
    $installed=Get-Module -ListAvailable -Name ImportExcel -Verbose:$false | Where-Object Version -ge $minimum |
        Sort-Object Version -Descending | Select-Object -First 1
    if ($installed) { return @{Source='installed'; Path=$installed.Path; Version=$installed.Version} }
}

function Import-ReportModule {
    $found=Find-ReportModule
    if (!$found) { throw 'The ImportExcel module 7.8.10 or later is required. Use the complete package or run Install-Module ImportExcel -Scope CurrentUser.' }
    if ($found.Path) { Import-Module $found.Path -ErrorAction Stop -Verbose:$false }
}

function Step-Assessment([string]$Name) {
    Write-Information "  $Name" -InformationAction Continue
    $Name
}

function Start-CspSecurityAssessment {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Options)
    $ErrorActionPreference='Stop'
    $DebugPreference=$VerbosePreference='SilentlyContinue'
    if ($Options.SkipEntraLogs -and $Options.IncludePreviewSignIns) { throw 'Choose either SkipEntraLogs or IncludePreviewSignIns.' }
    if ($Options.IncludePreviewSignIns) { Write-Warning 'Experimental Graph beta sign-ins enabled. Microsoft does not support beta APIs in production.' }
    Import-ReportModule
    $period=Get-AssessmentPeriod $Options.StartDate $Options.EndDate $Options.TimeZone
    $risk=Read-RiskConfig ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Options.RiskConfigPath))
    $roles=$null
    if (!$Options.GraphOnly) {
        $roles=Read-JsonText ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'config/roles.json')))
    }
    $output=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Options.OutputPath)
    $scope=[ordered]@{
        Schema=1; Start=$Options.StartDate; End=$Options.EndDate; Zone=$Options.TimeZone; Raw=[bool]$Options.IncludeRawData
        Inactive=[bool]$Options.IncludeInactiveRelationships; Admin=[string]$Options.AdminAgentsGroupId
        Preview=[bool]$Options.IncludePreviewSignIns; Skip=[bool]$Options.SkipEntraLogs
    }
    # Keep prior CSP scope hashes stable. Never reuse CSP partitions for a tenant-only report.
    if ($Options.GraphOnly) {
        $scope.Mode='GraphOnly'
        $scope.Remove('Inactive'); $scope.Remove('Admin')
    }
    $signature=Get-TextHash (ConvertTo-CompactJson $scope)
    $utc=[datetime]::UtcNow
    $attempt=$utc.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
    $prior=$null; $run=$null
    if ($Options.ResumeFrom) {
        $run=(Get-Item -LiteralPath $Options.ResumeFrom -ErrorAction Stop).FullName
        $prior=Read-JsonText ([IO.File]::ReadAllText((Join-Path $run 'run.json')))
        if ($prior.Signature -ne $signature -or !$prior.Tenant) { throw 'Incompatible checkpoint. Match original dates, scope, tenant, timezone and collection switches.' }
        $utc=ConvertTo-UtcInstant $prior.AsOfUtc
        if (!$utc) { throw 'Invalid checkpoint collection boundary.' }
    }
    if (!$prior) {
        # Find out before the sign-in prompt, not after it.
        try { $null=[IO.Directory]::CreateDirectory($output) }
        catch { throw 'Cannot create the output folder. Choose a folder you can write to.' }
    }
    # The interactive sign-in is bound to the original tenant before a resumed run starts.
    # It removes its private CLI profile itself if it fails.
    $auth=New-AssessmentAuth $Options $prior.Tenant
    $stage='initialization'; $lock=$null; $ctx=@{}
    try {
        $tenant=Assert-TenantConsistency @($auth.Graph.Tenant,$auth.Partner.Tenant,$Options.ExpectedPartnerTenantId,$prior.Tenant)
        if (!$prior) {
            $prefix=if ($Options.GraphOnly) { 'Graph' } else { 'CSP' }
            $run=Join-Path $output "$prefix-$attempt"
            $null=[IO.Directory]::CreateDirectory($run)
        }
        try { $lock=[IO.File]::Open((Join-Path $run '.lock'),'OpenOrCreate','ReadWrite','None') }
        catch { throw 'The run directory is in use by another assessment.' }
        $ctx=@{Options=$Options; AsOf=$utc; PreviousTenant=$prior.Tenant; Period=$period; Risk=$risk; Roles=$roles
            Stats=[Collections.Generic.List[object]]::new(); Sources=@{}; Partial=$false; ReportFolder=(Join-Path $run "reports/$attempt")}
        Write-Information "Assessment run directory $run" -InformationAction Continue
        $ctx.Session=@{
            Run=$run; Attempt=$attempt; Auth=$auth; Client=New-AssessmentHttpClient; Raw=[bool]$Options.IncludeRawData
            Resume=[bool]$Options.ResumeFrom; Retries=$Options.MaxRetryCount; GraphOnly=[bool]$Options.GraphOnly
            Pause=[hashtable]::Synchronized(@{}); Rejected=[hashtable]::Synchronized(@{})
        }
        $null=[IO.Directory]::CreateDirectory($ctx.ReportFolder)
        $ctx.Log=[IO.StreamWriter]::new((Join-Path $ctx.ReportFolder 'collection.jsonl'),$false,[Text.UTF8Encoding]::new($false))
        $ctx.Log.AutoFlush=$true
        $ctx.Pool=[runspacefactory]::CreateRunspacePool(1,$Options.ThrottleLimit)
        $ctx.Pool.Open()
        New-AssessmentModel $ctx
        $runInfo=[ordered]@{Signature=$signature; Tenant=$tenant; AsOfUtc=$utc}
        if (!$prior) { Write-AtomicText (Join-Path $run 'run.json') (ConvertTo-CompactJson $runInfo) }
        $stage=Step-Assessment 'tenant identification'
        if ($Options.GraphOnly) { Get-GraphTenantProfile $ctx } else { Get-PartnerProfile $ctx }
        $runInfo.Tenant=$ctx.Partner.Tenant
        Write-AtomicText (Join-Path $run 'run.json') (ConvertTo-CompactJson $runInfo)
        if (!$Options.GraphOnly) {
            $stage=Step-Assessment 'partner audit'
            Get-PartnerCenterAuditRecords $ctx
            Get-CustomerApplicationConsents $ctx
        }
        if (!$Options.GraphOnly -or !$Options.SkipEntraLogs) {
            $stage=Step-Assessment 'tenant directory logs'
            Get-EntraDirectoryAuditLogs $ctx
            Get-EntraSignInLogs $ctx
        }
        if (!$Options.GraphOnly) {
            $stage=Step-Assessment 'customer inventory'
            Get-PartnerCustomers $ctx
            Get-SourceData $ctx Customers | ForEach-Object {
                $null=Get-CustomerModel $ctx ($_.companyProfile.tenantId ?? $_.id) $_.companyProfile.companyName $_.companyProfile.domain
            }
        }
        $stage=Step-Assessment 'activity normalization'
        Import-Activities $ctx
        $stage=Step-Assessment 'directory change analysis'
        Resolve-DirectoryReview $ctx
        if ($Options.GraphOnly) {
            $stage=Step-Assessment 'tenant activity analysis'
            Resolve-GraphActivity $ctx
        } else {
            $stage=Step-Assessment 'GDAP collection and reconstruction'
            Get-DirectoryRoleDefinitions $ctx
            Get-GdapRelationships $ctx
            Resolve-GdapEvidence $ctx
            $stage=Step-Assessment 'correlation and assessment'
            Resolve-Investigation $ctx
        }
        $ctx.Generated=[datetime]::UtcNow
        $stage=Step-Assessment 'report rendering'
        Complete-ReportData $ctx
        $report=Export-SecurityAssessmentReport $ctx
        $ctx.Log.Dispose()
        $stage=Step-Assessment 'manifest generation'
        $manifest=Write-EvidenceManifest $ctx
        [pscustomobject]@{
            Report=$report; RunDirectory=$run; Manifest=$manifest
            Mode=if ($Options.GraphOnly) { 'GraphOnly' } else { 'CSP' }
            TenantId=$ctx.Partner.Tenant
            Customers=if (!$Options.GraphOnly) { $ctx.Customers.Count }
            SignInsByType=@(Get-SignInSummary $ctx)
            SignIns=$ctx.Tables[10].Count; DirectoryAudits=$ctx.Tables[11].Count; AppRegistrationRows=$ctx.Tables[19].Count
            EnterpriseAppsAdded=if ($ctx.DirectoryReview.Status -in 'Complete','Partial') { $ctx.Enterprise.Added }
            EnterpriseAppReviewRows=$ctx.Tables[28].Count; EnterpriseAppAccessRows=$ctx.Tables[29].Count
            DirectoryCoverage=$ctx.DirectoryReview.Status
            DirectoryChangeEvents=if ($ctx.DirectoryReview.Status -in 'Complete','Partial') { $ctx.DirectoryReview.Events }
            SuspiciousSequences=if ($ctx.DirectoryReview.Status -in 'Complete','Partial') { $ctx.Tables[27].Count }
            DirectoryPriority=$ctx.DirectoryReview.Peak.Priority
            DirectoryRiskScore=$ctx.DirectoryReview.Peak.Score
            Partial=$ctx.Partial; FailedRequests=$ctx.FailedRequests; EssentialGaps=$ctx.EssentialGaps
        }
    } catch {
        $message=$_.Exception.Message
        if ($message -notin 'Partner tenant mismatch. Collection stopped.','Cannot establish both token tenants for resume.','Cannot establish the Graph tenant for resume.','Azure CLI account changed. Collection stopped.','The run directory is in use by another assessment.') {
            # The exception text could contain HTTP headers or data from either tenant.
            $line=$_.InvocationInfo.ScriptLineNumber
            $file=[IO.Path]::GetFileName([string]$_.InvocationInfo.ScriptName)
            $kind=$_.Exception.GetType().Name
            $message="Assessment stopped at $stage ($kind in $file line $line). Inspect sanitized collection logs and the checkpoint."
        }
        # The target names the run directory once it has a checkpoint, so that a caller can resume it.
        $resumable=if ($run -and [IO.File]::Exists((Join-Path $run 'run.json'))) { $run }
        throw [Management.Automation.ErrorRecord]::new([Exception]::new($message),'AssessmentStopped','OperationStopped',$resumable)
    } finally {
        if ($ctx.Log) { $ctx.Log.Dispose() }
        if ($ctx.Pool) { $ctx.Pool.Dispose() }
        if ($ctx.Session.Client) { $ctx.Session.Client.Dispose() }
        # End the sign-in on every exit path. Nothing stays cached for a later run.
        Remove-AssessmentCliProfile $auth.Cli
        $auth.Clear()
        if ($lock) { $lock.Dispose() }
    }
}
Export-ModuleMember -Function Start-CspSecurityAssessment,Start-CspAssessmentWizard,Test-CspAssessmentSetup
