# Tenant Security Assessment

Read-only security assessment of a Microsoft Entra tenant or a CSP partner tenant. You sign in with your own Microsoft account, and the tool writes one Excel report to your computer.

- **It only reads.** Every evidence request is an HTTPS GET to Microsoft Graph or Partner Center. Nothing is changed in the tenant.
- **It stays local.** The report is written to your computer. Nothing is uploaded.
- **You sign in yourself.** The sign-in is interactive, in a Microsoft window. The tool takes no access token, app secret, certificate or device code, and it cannot run unattended.

## Quick start

1. Download `TenantSecurityAssessment-<version>.zip` from [Releases](https://github.com/appxite/tenant-security-assessment/releases).
2. Right-click the zip, choose **Properties**, tick **Unblock** if that box is shown, and choose **OK**. Then right-click the zip and choose **Extract All**.
3. Open the extracted folder and double-click `Start-Assessment.cmd`.
4. Answer four questions: what to assess, which tenant, which period and where to save the report.
5. Type `S` to start, and sign in with your work account in the Microsoft window that opens.
6. Wait for `Finished.` The tool shows where the report is and offers to open it.

```text
Checking this computer
  OK       PowerShell (7.6.11, 64-bit)
  OK       Azure CLI (C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin\az.cmd)
  OK       Excel report module (ImportExcel 7.8.10, bundled)

Step 1 of 4. What do you want to assess?
  1  The Microsoft Entra tenant of my organization
  2  My CSP partner tenant, with Partner Center, GDAP and a review of each customer
```

To build the zip yourself, see [Develop](#develop).

## What you need

| Requirement | Notes |
|---|---|
| Windows | Tested on Windows 11. |
| PowerShell 7, 64-bit | `winget install --id Microsoft.PowerShell` |
| Azure CLI | `winget install --id Microsoft.AzureCLI`. It performs the sign-in. |
| Microsoft Excel | To read the report. Not needed to create it. |
| A work account of the tenant | With a role that can read sign-in and audit logs, for example Security Reader, Reports Reader or Global Reader. |
| For a CSP assessment | The account also needs Partner Center access and multi-factor authentication (MFA). |

The launcher checks the software when it starts and says what is missing. The Excel module is included in the zip, so nothing is installed from the PowerShell Gallery.

## What it assesses

| | One tenant | CSP partner tenant |
|---|---|---|
| Guided start | Choice 1 | Choice 2 |
| Command line | `-GraphOnly` | Default |
| Evidence | Sign-ins, directory audits, new app registrations, new enterprise apps and their access, and directory changes | The same for the partner tenant, plus GDAP relationships and assignments, the AdminAgents group, application consents, subscription changes and the Partner Center audit, with a risk review of each customer |
| Period | The last 7 or 30 days, or your own dates. Entra keeps these logs for 7 or 30 days, depending on the license. | Also the last 90 days, which is what Partner Center keeps. |

## The sign-in

- The tool starts `az login` for the tenant you named. Azure CLI opens the Windows account window or your web browser. You choose the account and complete MFA.
- The sign-in lives in a private, temporary Azure CLI profile. The tool deletes that profile when the run ends, also after a failure. An Azure CLI session that you already have is neither used nor changed.
- Access tokens stay in memory. They are never written to the report, the logs or the checkpoints.
- If Windows offers to use the account for all apps on the device, choose **No, sign in to this app only**.
- No window? Look behind the console window. Press **Esc** to stop waiting, then choose **B** to sign in through the web browser.

[The sign-in in detail](docs/REFERENCE.md#sign-in), with the hosts to allow in a proxy or firewall.

## The report

One Excel file in a new subfolder of the folder you chose. The default folder is `TenantAssessments` in your user folder. Start on `01_ExecutiveSummary`. For a CSP assessment continue with `02_CustomerRisk`.

| Sheets | Content | One tenant | CSP |
|---|---|---|---|
| 01 | Executive summary with charts and links to the other sheets | Yes | Yes |
| 02–09 | Customer risk, GDAP relationships and assignments, AdminAgents, privileged members, application consents, subscription changes, Partner Center audit | – | Yes |
| 10–13 | Entra sign-ins, directory audit, activity by IP address and by application | Yes | Yes |
| 14–15 | Customer timeline and correlations | – | Yes |
| 16–18 | Evidence coverage, collection errors, methodology | Yes | Yes |
| 19, 28–29 | New app registrations, new enterprise apps and their access | Yes | Yes |
| 21–27 | Directory review: app credential changes, user lifecycle, group changes, privileged roles, app permissions, Conditional Access, suspicious sequences | Yes | Yes |

**`PARTIAL` in the file name is normal.** Sign-in logs need Microsoft Entra ID P1 or P2. A CSP report is always partial, because Microsoft offers no way to read the complete consent history of customers. Sheets `16_EvidenceCoverage` and `17_CollectionErrors` list what was read and what was not.

The report and the other files of its run folder contain names, e-mail addresses, IP addresses and activity. Keep them in a private folder that is not shared or synchronized, and share them with authorized reviewers only.

[What the sheets and the scores mean](docs/METHODOLOGY.md)

## Command line

For a run without questions, use the script in PowerShell 7 from the extracted folder. It opens the same Microsoft sign-in.

```powershell
$tenantId = '<tenant GUID>'

# One Microsoft Entra tenant
./app/Invoke-CspSecurityAssessment.ps1 -GraphOnly -TenantId $tenantId `
    -StartDate 2026-12-10 -EndDate 2026-12-14 -OutputPath $HOME/TenantAssessments

# CSP partner tenant
./app/Invoke-CspSecurityAssessment.ps1 -TenantId $tenantId `
    -StartDate 2026-12-10 -EndDate 2026-12-14 -OutputPath $HOME/TenantAssessments
```

| Option | Effect |
|---|---|
| `-GraphOnly` | Assess one tenant, without Partner Center, GDAP and customer scoring. |
| `-TenantId` | Tenant GUID. The sign-in is bound to it. Required for a new run. |
| `-StartDate`, `-EndDate` | Inclusive local dates in `yyyy-MM-dd` format. |
| `-OutputPath` | Folder for the run. A unique subfolder is created. |
| `-BrowserSignIn` | Sign in through the web browser instead of the Windows account window. |
| `-IncludePreviewSignIns` | Also read non-interactive, service principal and managed identity sign-ins through Microsoft Graph beta. |
| `-SkipEntraLogs` | Leave out the Entra sign-in and audit logs. The report shows the gap. |
| `-IncludeRawData` | Keep the sanitized API responses with the run. |
| `-ResumeFrom` | Continue an interrupted run from its run folder. Keep the other options as they were. |

[Every option](docs/REFERENCE.md#options) and [how to resume a run](docs/REFERENCE.md#resume-or-recover)

## If something goes wrong

| What you see | What to do |
|---|---|
| `PowerShell 7 is required` or `MISSING  Azure CLI` | Install it with the command shown, close the window and start again. |
| `The package is incomplete` or `This copy of the package is incomplete or was changed` | Extract the whole zip again. Do not start the file from inside the zip. |
| PowerShell says that scripts are disabled or not digitally signed | Unblock the zip as in step 2 and extract it again. |
| No sign-in window | Look behind the console window. Press **Esc**, then choose **B**. |
| `That account does not belong to tenant ...` | Choose **R** and sign in with an account of the tenant that you typed. |
| `Azure CLI could not obtain the Partner Center token` | The account has no Partner Center access or no MFA. Use another account, or choose **T** to assess the tenant alone. |
| `The assessment did not finish` | Choose **R**. What was collected is kept, and the run continues there. |

[All messages and what to do](docs/REFERENCE.md#troubleshooting)

## Verify the download

```powershell
Get-FileHash ./TenantSecurityAssessment-*.zip -Algorithm SHA256
```

Compare the result with the SHA-256 that is published with the release. Inside the zip, `checksums.sha256` lists every file. The launcher checks that list before it runs anything else, and it stops when a file is missing or was changed. `VERSION.txt` says whether the PowerShell files are signed.

## Develop

```powershell
# Offline tests with synthetic data. They never sign in. Needs Pester 5.
$PesterPreference = New-PesterConfiguration
$PesterPreference.TestRegistry.Enabled = $false
Invoke-Pester -Path ./tests

# Build the zip and its SHA-256 file into ../dist
./build/Build-Package.ps1
```

The tool also runs from a clone: `Start-Assessment.cmd` and `Invoke-CspSecurityAssessment.ps1` are at the top of the repository. The Excel module then comes from the computer.

```powershell
Install-Module -Name ImportExcel -RequiredVersion 7.8.10 -Scope CurrentUser -Repository PSGallery
```

[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) covers the layout, the tests, signing and the release checklist.

## Documentation

| Document | Content |
|---|---|
| [docs/REFERENCE.md](docs/REFERENCE.md) | The sign-in, every option, resuming a run, evidence handling and troubleshooting |
| [docs/METHODOLOGY.md](docs/METHODOLOGY.md) | What the sheets and the scores mean |
| [docs/API.md](docs/API.md) | The APIs that are read, with permissions and roles |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Repository layout, tests, build, signing and release |
| [README.txt](README.txt) | The quick start that ships in the zip |

## Third-party software

The zip includes ImportExcel 7.8.10 (Apache-2.0) with its spreadsheet library EPPlus 4.5.3.2 (LGPL). [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) and [licenses/](licenses) hold the notices and the license texts.
