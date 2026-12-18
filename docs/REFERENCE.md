# Tenant Security Assessment: reference

`README.txt` in the package is the short version. This guide covers the sign-in, every option, the command line, resuming and evidence handling.

The assessment reads Microsoft Graph and, for a CSP partner, Partner Center in the commercial Microsoft cloud. You sign in interactively. No other credential is accepted. All Graph and Partner Center evidence requests use HTTPS GET. Nothing is changed in the tenant. The assessment writes only local files.

**The report is a single, self-contained Excel file.** Open or move the file at `$result.Report` on its own. It contains the dashboard, all report tables, and any extra tabs for large tables or values. Reviewing the workbook offline requires no sign-in, PowerShell, external data connections or linked files. Keep the original run folder separately for verification and resume.

**For a tenant without Partner Center**, use [Graph-only mode](#assess-one-tenant). Start on `01_ExecutiveSummary` for tenant activity.

**For both modes**, select **Directory review** in row 4 of the overview. Sheets 21–27 show app credential changes and possible rotations, user lifecycle, group changes, privileged roles, application permissions and ownership, Conditional Access, and suspicious sequences. Each view shows the recorded user, direct IP, calling app and affected target, with links to the source audit. Open a colored peak score to review its evidence. [Read the directory scoring and attribution guide](METHODOLOGY.md#directory-review-in-both-modes).

**For a CSP assessment, start on `02_CustomerRisk`.** **Operational Priority** and **Risk Score** rank observed activity even when evidence is incomplete. **Evidence Confidence** indicates how much customer evidence is available. The score breakdown explains which facts contributed points. Check **Urgent review** independently.

**Forensic Classification** and **Forensic Score** retain the strict completeness rule. A partner sign-in cannot provide exhaustive customer consent history, so a normal run shows `UNKNOWN` and a blank forensic score, and the report of a CSP assessment is always marked `PARTIAL`. Zero operational points do not establish that a customer was safe. See [the scoring guide](METHODOLOGY.md#scoring-and-completeness) for weights, limits and examples.

Open **Subscription changes** on the overview. On `08_SubscriptionChanges`, columns D and E show **User** and **Direct IP** from each audit event. Filter **Counted** to TRUE to see changes. Excel outline level **2** exposes the technical fields, including UTC times and the original IP field name. Level **1** returns to the compact view.

**Enterprise apps** in overview row 7 opens `28_NewEnterpriseApps`. Both modes show enterprise applications added to the assessed tenant in the selected period, with the recorded user or provisioning app, direct IP, home tenant, application and service principal IDs, and a link to the creation audit. Select **View access** for service principal owners, application permissions and delegated scopes on `29_EnterpriseAppAccess`. Counts describe the snapshot when each source was read. [Interpret enterprise application evidence](METHODOLOGY.md#enterprise-applications).

The feature runs automatically with Entra directory auditing. It uses Graph v1.0 and requires no preview switch. Use `AuditLog.Read.All` or a supported alternative for directory audits, `Application.Read.All` for service principal details and `Directory.Read.All` for delegated grants, with the appropriate directory roles. Individual source denials leave the audit evidence visible. `-SkipEntraLogs` excludes the addition history. No customer-tenant token is used.

Use **New app registrations** on the overview for partner app registrations. Sheet `19_NewAppRegistrations` combines available Partner Center registration events, Entra creation events, and current partner application objects created within the selected dates. The inventory uses a separate read-only Graph request. It can run with `Application.Read.All` even without audit-log access. `-SkipEntraLogs` skips logs only. No customer tenant is queried. Missing sources appear on the sheet and in evidence coverage.

## Requirements

| Requirement | Notes |
|---|---|
| 64-bit PowerShell 7 | `winget install --id Microsoft.PowerShell`, or <https://aka.ms/powershell>. Windows PowerShell 5.1 is not supported. |
| Azure CLI | `winget install --id Microsoft.AzureCLI`, or <https://learn.microsoft.com/cli/azure/install-azure-cli>. It performs the sign-in. Use a current version from a trusted installation. |
| ImportExcel 7.8.10 | Included in the package under `app/Modules/ImportExcel`. Nothing is installed from the PowerShell Gallery. |
| Microsoft Excel | To read the report. Not needed to create it. |
| A user account of the assessed tenant | With a role that can read sign-in and audit logs, for example Security Reader, Reports Reader or Global Reader. Sign-in logs also need Microsoft Entra ID P1 or P2. A CSP assessment needs Partner Center access and MFA. [API permissions and roles](API.md). |

Version 2.0 was tested with PowerShell 7.6, Azure CLI 2.74 and ImportExcel 7.8.10 on Windows 11. Keep the entire extracted folder together. Review [API feasibility and permissions](API.md) and the [analysis and workbook guide](METHODOLOGY.md) before interpreting results.

## Sign-in

The sign-in is interactive, and that is the only way in. The tool starts the Microsoft sign-in itself through Azure CLI. There is no parameter for an access token, a client secret, a certificate, a managed identity, a user name and password, or a device code. A run cannot be scheduled or left unattended.

1. The tool creates an empty Azure CLI profile for the run in `%LOCALAPPDATA%\CspSecurityAssessment\cli-<random>`. An Azure CLI session that already exists on the computer is neither read nor changed.
2. It runs `az login --tenant <tenant GUID> --allow-no-subscriptions` in that profile. Azure CLI opens the Windows account window or the default web browser. You choose the account and complete MFA. If Azure CLI cannot open a window and falls back to a device code, the tool stops.
3. It checks that the result is a user account, in the commercial Microsoft cloud, in the tenant you named. Then it asks Azure CLI for one access token per API with `az account get-access-token --tenant <tenant GUID> --resource <API>`: Microsoft Graph, and Partner Center in a CSP assessment. When one API demands a further prompt, for MFA or Conditional Access, the tool opens one more sign-in for that API.
4. Tokens stay in memory. They are excluded from reports, evidence, logs and checkpoints. Azure CLI output is captured and never shown or stored.
5. When the run ends, the profile folder is deleted. That holds for a finished, failed and cancelled run. If the process is killed, the next start deletes what was left.

During collection the tool asks Azure CLI for a replacement token shortly before one expires. That never opens a prompt. If the sign-in is no longer valid, the affected API pauses and the run can be [resumed](#resume-or-recover) with a new sign-in.

**What stays on the computer.** Deleting the profile removes the sign-in cache of Azure CLI. Windows and the web browser keep their own state, which the tool cannot remove. The Windows account window uses the accounts that Windows knows. If Windows offers to use the account for all apps on the device, choose **No, sign in to this app only**. A web browser keeps its own session cookies.

**Browser instead of the Windows account window.** On Windows, `-BrowserSignIn` signs in through the default web browser. In the guided start choose **O** for options before starting, or **B** after a failed sign-in. Use it when the account window does not appear or offers the wrong account. The sign-in stays interactive, and the Windows account manager is not used.

Press **Esc** in the console to stop waiting for a sign-in. The tool waits up to 10 minutes.

**Network.** The assessment itself contacts `login.microsoftonline.com` for the tenant lookup of the guided start, `graph.microsoft.com` and, in a CSP assessment, `api.partnercenter.microsoft.com`. Azure CLI contacts `login.microsoftonline.com` and `management.azure.com` during the sign-in. In a new profile it also looks up its own latest version at `raw.githubusercontent.com`. The assessment does not depend on that lookup. Azure CLI telemetry is switched off for these calls.

## Guided start

Double-click `Start-Assessment.cmd`. It finds PowerShell 7, verifies the package against `checksums.sha256`, checks PowerShell, Azure CLI and the Excel module, and asks four questions.

| Step | Question | Notes |
|---|---|---|
| 1 | What to assess | One Microsoft Entra tenant, or a CSP partner tenant with Partner Center, GDAP and customer review. |
| 2 | Which tenant | The tenant ID, a domain of the tenant or a work e-mail address. For a domain or address the tool looks up the tenant ID in the public sign-in metadata of Microsoft Entra. Only the domain leaves the computer. |
| 3 | Which period | The last 7 or 30 days, 90 days for a CSP assessment, or your own dates. |
| 4 | Where to save | Default `TenantAssessments` in your user folder. Choose a private folder that is not shared or synchronized. |

Before starting you can type **O** to include preview sign-ins, inactive GDAP relationships or raw responses, or to sign in through the web browser. Time zone, concurrency, retries and the AdminAgents pin use their defaults. Use the command line to set them.

When a run does not finish, the guided start offers to try again. **R** signs in again and continues from the checkpoint when one exists. **B** does the same through the web browser. **T** appears when Partner Center refused the account and assesses the tenant alone. Closing the window ends the guided start. Continue such a run from the command line with `-ResumeFrom`.

| Exit code | Meaning |
|---|---|
| 0 | A report was written. |
| 1 | No report was written. |
| 2 | PowerShell 7 was not found. |
| 3 | The package is incomplete or a file was changed. |
| 4 | PowerShell is restricted on this computer (Constrained Language Mode). |

## Command line

Use a private, encrypted directory **outside any checkout, deployment package or shared sync folder**. The report contains sensitive customer and identity data. Avoid tracing and debugging the process.

Run the commands from the extracted folder in PowerShell 7. Each one opens the Microsoft sign-in. If PowerShell refuses to run the script because it is not digitally signed, the files still carry the mark of a download. Unblock the zip before extracting it, or run `Get-ChildItem -Recurse | Unblock-File` in the extracted folder.

```powershell
Get-Help ./app/Invoke-CspSecurityAssessment.ps1 -Full
```

### Assess one tenant

Add `-GraphOnly` for a Microsoft Entra tenant. The script never requests a Partner Center token or contacts Partner Center in this mode. It ignores the AdminAgents ID, the inactive relationship option and the CSP scoring configuration. A Partner Center access failure in a CSP run never silently changes the scope to Graph only.

```powershell
$tenantId = [guid](Read-Host 'Entra tenant GUID')
$tenantRun = @{
    GraphOnly  = $true
    TenantId   = $tenantId
    StartDate  = '2026-12-10'
    EndDate    = '2026-12-14'
    OutputPath = Join-Path $HOME "TenantAssessments/$tenantId"
}
$result = ./app/Invoke-CspSecurityAssessment.ps1 @tenantRun
$result | Select-Object Report, Mode, TenantId, SignIns, DirectoryAudits, AppRegistrationRows, Partial, EssentialGaps
```

The workbook includes the directory profile, sign-ins, directory audits, new application registrations, enterprise app additions and access, all seven directory review sheets, IP and app summaries, coverage, errors and methodology. It omits partner relationships, subscriptions and per-customer scoring. [Read the Graph-only workbook guide](METHODOLOGY.md#graph-only-tenant-assessment). Use `-SkipEntraLogs` to limit this mode to organization and application inventory reads. A Graph-only checkpoint can resume only as Graph only.

### Assess a CSP partner tenant

Sign in with a user account of the partner tenant that has Partner Center access and MFA. For multiple partners, give the intended partner tenant GUID from your own records.

```powershell
$tenantId = [guid](Read-Host 'Partner tenant GUID')
$assessment = @{
    TenantId   = $tenantId
    StartDate  = '2026-12-10'
    EndDate    = '2026-12-14'
    OutputPath = Join-Path $HOME "CspInvestigations/$tenantId"
}
$result = ./app/Invoke-CspSecurityAssessment.ps1 @assessment
$result | Select-Object Report, RunDirectory, Manifest, Customers, FailedRequests, Partial
```

For a verified AdminAgents object ID, supply the GUID from trusted inventory. This example also skips both Entra log categories intentionally.

```powershell
$result = ./app/Invoke-CspSecurityAssessment.ps1 @assessment -AdminAgentsGroupId $VerifiedAdminAgentsId `
    -SkipEntraLogs -ThrottleLimit 3
```

**If Partner Center refuses the account**, the sign-in cannot add missing access. Use an account with Partner Center access and MFA, or assess the tenant alone with `-GraphOnly`. Check sheets 16, 17 and 18 for coverage, permission errors, the credential source and recognized permissions. For Graph sign-ins check for `AuditLog.Read.All`, the user role and the required license. See [API permissions and sign-in behavior](API.md#azure-cli-sign-in).

Directory audits and sign-ins are evaluated independently. Delegated user roles, licensing, Conditional Access and service responses govern access.

### Review non-interactive and service principal sign-ins

In either mode, add `-IncludePreviewSignIns` for three additional Microsoft Graph beta reads. The default uses stable APIs. Microsoft does not support beta APIs for production applications. Use a new run when changing this switch. Sign-in reporting requires appropriate Graph permissions and Entra ID P1 or P2. [Microsoft reporting prerequisites](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-prerequisites-for-reporting-api)

```powershell
# For a tenant without Partner Center, also add -GraphOnly.
$result = ./app/Invoke-CspSecurityAssessment.ps1 -TenantId $tenantId `
    -StartDate $startDate -EndDate $endDate -OutputPath $privateOutput `
    -IncludePreviewSignIns
$result.SignInsByType | Format-Table
```

Select a category in overview row 8 or filter **Sign-in type** on `10_EntraSignIns`. The workbook shows the user or workload name, authentication IP, result, app, resource and any recorded session and service principal IDs. Preview off, excluded, denied and zero-event reads have distinct labels. [How to interpret sign-ins](METHODOLOGY.md#sign-in-events-and-sessions)

### Options

| Option | Behavior |
|---|---|
| `TenantId` | Tenant GUID to assess. Required for a new run. The sign-in is bound to it, and it is checked against the readable token and the available service identities. A conflict stops collection. Aliases: `ExpectedPartnerTenantId`, `ExpectedTenantId`. |
| `GraphOnly` | Assess a single Entra tenant using Graph only. Customer and partner-specific checks are excluded. |
| `BrowserSignIn` | On Windows, sign in through the default web browser instead of the Windows account window. |
| `StartDate`, `EndDate` | Mandatory inclusive local dates in yyyy-MM-dd format. The final midnight is exclusive. |
| `TimeZone` | Defaults to the time zone of the computer. Any time zone supported by the host is accepted. Before version 2.0 the default was Europe/Riga. |
| `OutputPath` | Mandatory base directory for a new run. A unique subfolder is created. |
| `IncludeInactiveRelationships` | Known overlaps are always analyzed. Include additional inactive objects with uncertain overlap for manual review. |
| `IncludeRawData` | Keep separate sanitized response pages and hash each exported evidence file. |
| `AdminAgentsGroupId` | Verify a trusted group ID against the partner directory. Discovery by unique name has lower confidence. |
| `CorrelationToleranceMinutes` | Default 5, allowed 1–1,440. Separate from the sequence window. |
| `ThrottleLimit`, `MaxRetryCount` | Default 4 workers and 6 retries. Bounds are 1–32 and 0–12. Reduce concurrency under sustained throttling. |
| `SkipEntraLogs` | Suppress all Graph audit and sign-in calls and show the gap. |
| `IncludePreviewSignIns` | Experimental lab-only Graph beta reads for non-interactive users, service principals and managed identities. Incompatible with SkipEntraLogs. |
| `RiskConfigPath` | Both modes use config/risk.json by default. Thresholds and SequenceHours are shared. DirectoryWeights control directory review and its CSP operational linkage. OperationalWeights affect customer review. Only Weights feed the strict forensic score. |
| `ResumeFrom` | Supply the original RunDirectory. Keep OutputPath and the collection options in the invocation. New reports stay under the original run. |

The token parameters `-GraphAccessToken` and `-PartnerCenterAccessToken` and the switch `-UseAzureCli` of version 1 were removed in version 2.0.

## Audit another partner

Start a new run without `-ResumeFrom` and sign in to the intended partner. Set `-TenantId` to that partner's tenant GUID from your own records. Use that partner's verified `-AdminAgentsGroupId` or omit it for discovery. Use a separate private output folder per partner. Keep the report, checkpoints and evidence outside the package folder.

The summary and filename use the partner profile returned for this run. A confirmed mismatch stops collection. If tenant identity evidence is incomplete, check the identity notes on sheet 18. Available users, addresses and activity depend on permissions, retention and the fields supplied for each operation. The same strict scoring rule applies across partners.

## Resume or recover

The script prints the run directory before collection. Retain that directory. A stopped run also names it in the error record, in `$Error[0].TargetObject`, once a checkpoint exists. Completed API partitions have SHA-256 integrity checks and atomic markers. A failed or interrupted partition restarts at its first page, so no bearer or continuation token needs to persist.

The tool asks Azure CLI for a replacement token within four minutes of expiry. On HTTP 401 it allows one retry with a different token. A failed renewal or a repeated 401 pauses the affected API while the other continues. A 403 records an access gap. A recognized sign-in licensing denial is labeled separately. A report can be partial even with zero failed HTTP calls.

```powershell
# Opens the Microsoft sign-in again and continues from the checkpoint.
$resumed = ./app/Invoke-CspSecurityAssessment.ps1 @assessment -ResumeFrom $runDirectory
```

Resume requires the same assessment mode, dates, time zone, raw export and Entra switches. CSP runs also require the original group pin and inactive option. A run that version 1 started without `-TimeZone` used Europe/Riga, so add `-TimeZone Europe/Riga` to resume it. The sign-in is bound to the tenant of the original run, and each selected API must provide consistent tenant identity evidence. Identity reads are refreshed. The original acquisition cutoff is retained. The next report goes to a new attempt folder. Completed windows are reused, so start a fresh run for late-arriving logs or to change the collection scope. Never resume untrusted, edited or cross-partner checkpoints. An integrity mismatch creates a gap. Preserve the affected files and collect a fresh run.

Version 1.2 and later preserve only credential key IDs and types needed to compare changes, together with parse status. A resumed pre-1.2 checkpoint cannot recover metadata already stripped. Start a new run while the original events are available for the most detailed credential review.

The returned object includes `DirectoryCoverage`, `DirectoryChangeEvents`, `SuspiciousSequences`, `DirectoryPriority` and `DirectoryRiskScore`. The last two describe the highest-priority dated success or sequence. Unavailable and excluded reads leave directory counts and scores blank.

## Evidence handling

- `run.json` records the scope fingerprint, known partner tenant and UTC collection boundary. `.lock` prevents concurrent use of a run.
- `checkpoint/` holds sanitized data partitions and completion markers. `work-*/` holds report row batches. These files contain sensitive business data even when raw export is disabled.
- `reports/<attempt>/` contains one standalone `.xlsx` report, the structured diagnostic log `collection.jsonl` and the integrity manifest `manifest.json`. The log, raw exports, checkpoints and manifest are private acquisition records. They are separate from the workbook and unnecessary for viewing it. Store and share the workbook only with authorized reviewers. Changes in Excel will change its checksum.
- `raw/<attempt>/` appears with raw export. Each JSON Lines file contains sanitized response objects, page numbers and UTC collection times. The request feed can include entries outside the requested dates. The workbook filters events to the requested interval. Checkpoints may contain broader UTC date windows.
- Sanitization strips authentication and continuation material, links, known secret fields, recognizable credentials and sensitive nested data. Raw exports are sanitized derivatives. Preserve original service logs separately if required for litigation or formal evidence custody.
- Store the manifest independently in controlled storage. SHA-256 detects changes relative to a trusted manifest and does not authenticate the evidence origin. Apply your retention schedule to the entire run directory, including abandoned partial files.

Verify the exported files from a trusted local run with the following command.

```powershell
$manifest = Get-Content -LiteralPath $result.Manifest -Raw | ConvertFrom-Json
foreach ($file in $manifest.Files) {
    $path = Join-Path $result.RunDirectory $file.RelativeToRun
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $file.SHA256) {
        throw "Evidence hash mismatch for $($file.RelativeToRun)"
    }
}
```

Rendering keeps the entire Excel workbook in memory. For very large investigations use a 64-bit machine with adequate RAM.

## Verify the package

- **Origin.** Compare the SHA-256 of the zip with the value that its publisher gave you through a separate channel: `Get-FileHash ./TenantSecurityAssessment-<version>.zip`.
- **Completeness.** `checksums.sha256` lists the SHA-256 of every file in the package. The guided start checks the list before it runs anything else and stops when a file is missing or changed. The list detects a damaged download, an incomplete extraction and an edited file. It does not show where the package came from.
- **Signatures.** A signed package carries an Authenticode signature on every PowerShell file. Check one with `Get-AuthenticodeSignature ./app/Start-Assessment.ps1`. `Start-Assessment.cmd` and `EPPlus.dll` carry no signature.
- **Contents.** Everything is readable text except `app/Modules/ImportExcel/EPPlus.dll`, the spreadsheet library. `THIRD-PARTY-NOTICES.txt` names the included third-party software.

## Troubleshooting

| What you see | What to do |
|---|---|
| `PowerShell 7 is required and was not found` | Install PowerShell 7 and start again. |
| `MISSING  Azure CLI` | Install Azure CLI, close the window and start again. |
| `The package is incomplete` or `This copy of the package is incomplete or was changed` | Extract the whole zip again. Do not start the file from inside the zip. |
| Windows does not run `Start-Assessment.cmd`, or PowerShell reports that scripts are disabled or not digitally signed | Unblock the zip in its Properties and extract it again. If your organization allows signed scripts only, you need a signed package from its publisher. |
| `PowerShell is restricted on this computer` | Application control limits PowerShell on this computer. Use another computer, or ask your IT administrator to allow the package. |
| No sign-in window appears | Look behind the console window. Press Esc, then sign in through the web browser. |
| `This computer could not open a sign-in window, and device-code sign-in is not permitted` | Run the assessment on a workstation with a web browser. |
| `That account does not belong to tenant …` | Sign in with an account of the tenant you named. |
| `A Conditional Access policy blocked the sign-in` | Use a device and network that your organization allows. |
| `Azure CLI sign-in is restricted in this tenant` | Ask an administrator to allow the Microsoft Azure CLI application for your account. |
| `Azure CLI could not obtain the Partner Center token` | Use an account with Partner Center access and MFA, or assess the tenant alone. |
| `Sign in with a user account in the commercial Microsoft cloud` | Service principals, managed identities and national clouds are not supported. |
| `Assessment stopped at … Inspect sanitized collection logs and the checkpoint` | Resume the run. The details are in `collection.jsonl` under `reports` in the run folder. |
| `The temporary sign-in folder could not be removed` | Start the assessment once more, or delete the folder that the message names. |
| The file name ends in `PARTIAL` | Normal for a CSP assessment and for a tenant without Entra ID P1 or P2. Sheets `16_EvidenceCoverage` and `17_CollectionErrors` list what was not read. |
| A proxy or firewall blocks the run | Allow the hosts listed under [Sign-in](#sign-in). |
