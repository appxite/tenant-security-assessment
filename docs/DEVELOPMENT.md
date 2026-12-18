# Tenant Security Assessment: development

This repository is the source. People who run the tool get the zip that `build/Build-Package.ps1` produces. [REFERENCE.md](REFERENCE.md) is their guide. The paths below start at the top of the repository.

| Path | Content | In the package |
|---|---|---|
| `Start-Assessment.cmd` | Launcher for a double-click. Finds PowerShell 7 and starts the guided questions. | Top folder |
| `Start-Assessment.ps1` | Checks the package against `checksums.sha256` and runs the guided start. | `app/` |
| `Invoke-CspSecurityAssessment.ps1` | Command-line entry point with every option. | `app/` |
| `CspSecurityAssessment.psd1`, `CspSecurityAssessment.psm1`, `Private/`, `config/` | The module. `ModuleVersion` in the manifest names the package. | `app/` |
| `README.txt`, `THIRD-PARTY-NOTICES.txt`, `licenses/` | Quick start for the package, third-party notices and license texts. | Top folder |
| `docs/REFERENCE.md`, `docs/METHODOLOGY.md`, `docs/API.md` | Reference, workbook guide and API matrix. | `docs/` |
| `README.md`, `docs/DEVELOPMENT.md` | Front page of the repository and this guide. | No |
| `build/Build-Package.ps1` | Builds the package. | No |
| `tests/` | Offline tests. | No |

## Run from source

Double-click `Start-Assessment.cmd`, or use the script.

```powershell
./Invoke-CspSecurityAssessment.ps1 -GraphOnly -TenantId $tenantId -StartDate 2026-12-10 -EndDate 2026-12-14 -OutputPath $HOME/TenantAssessments
```

From source the Excel module comes from the computer. The package carries its own copy.

```powershell
Install-Module -Name ImportExcel -RequiredVersion 7.8.10 -Scope CurrentUser -Repository PSGallery
```

The paths in `REFERENCE.md` start with `app/`, as in the package. From source, leave that part out.

Reports hold personal data. Write them to a folder outside the repository. `.gitignore` names the usual report files only as a second barrier.

## Test

Tests use an in-process HTTP handler with no external fallback. CLI tests use synthetic responses and a Windows command stub. They never sign in or request real tokens. All identities and activity in the fixtures are synthetic. Install Pester 5 for development only.

```powershell
Install-Module -Name Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Repository PSGallery
Import-Module Pester -MinimumVersion 5.7.1
$PesterPreference = New-PesterConfiguration
$PesterPreference.TestRegistry.Enabled = $false
Invoke-Pester -Path ./tests -Output Detailed
```

| Tag | Content |
|---|---|
| `Scale` | Assesses 10,000 synthetic inventory rows, writes a workbook and reopens it. This exercises local analysis and reporting. Actual duration and memory use also depend on event volume, live API latency and throttling. |
| `Package` | Builds the zip into a temporary folder and checks its contents, its checksum list, the launcher from the extracted copy and one offline assessment with the module and the spreadsheet library of the package. |

Use `-ExcludeTag Scale,Package` for a shorter check.

The tests cannot cover the Microsoft sign-in window. Before a release, complete one real sign-in for each mode from an extracted package.

## Build the package

```powershell
./build/Build-Package.ps1
```

The script writes `TenantSecurityAssessment-<version>.zip` and a `.sha256` file to `dist` next to the repository folder. Use `-OutputPath` for another folder. It needs ImportExcel 7.8.10 on the build computer and installs or downloads nothing. It stops when

- a source file is missing or PowerShell cannot read it,
- the files of ImportExcel differ from the reviewed copy,
- a file for the package names the user folder of the build computer or the folder above the repository,
- the finished zip does not match its checksum list or does not load in a new PowerShell session.

The zip has no folder around its contents, so **Extract All** in Windows creates one folder with `Start-Assessment.cmd` at the top. Tests and build files are never included.

## Sign the package

```powershell
./build/Build-Package.ps1 -CertificateThumbprint $thumbprint -TimestampServer $timeStampUrl
```

With a code-signing certificate in the personal store, the build signs every PowerShell file in the package, including those of ImportExcel. People whose organization allows signed scripts only need a signed package, and they need to trust the certificate. `Start-Assessment.cmd` cannot carry a signature. `EPPlus.dll` is not signed by its author, and the build leaves it as it is. Signing was not tested with a real certificate.

The launcher starts PowerShell with `-ExecutionPolicy Bypass` for that one process. A policy that an organization sets through Group Policy still wins. Windows marks a downloaded zip and every file extracted from it. The launcher runs marked files. A direct call of the scripts under the default RemoteSigned policy needs unblocked or signed files.

## Release checklist

1. Set `ModuleVersion` and `ReleaseNotes` in `CspSecurityAssessment.psd1`.
2. Run all tests.
3. Build the package, with the signing certificate where signed scripts are needed.
4. On a clean Windows computer, extract the zip, start `Start-Assessment.cmd` and complete a real sign-in for each mode.
5. Publish the zip and its `.sha256` file as a release of this repository, with the tag `v<version>`.

## Rules that the tests enforce

- An interactive Azure CLI user sign-in is the only credential source. No file passes a credential option to Azure CLI, and no script takes a token, secret or non-interactive switch.
- The sign-in uses a private Azure CLI profile that is deleted on every exit path.
- `Start-Assessment.cmd` is ASCII with CRLF line ends. The build checks that as well.
- The wizard uses the same defaults as `Invoke-CspSecurityAssessment.ps1`, so a run can be resumed from either.

`.gitattributes` keeps every file byte for byte, so a clone has the line ends that the launcher and the tests expect.

## Update ImportExcel

`build/Build-Package.ps1` names the version and a digest of the files that go into the package. To move to another version, review it, install it, set the version in the script and run the build. The error message shows the digest of the installed files. Enter it in the script, update `THIRD-PARTY-NOTICES.txt` and the version in `Find-ReportModule`, and run the tests.

## Changes in version 2.0

- Interactive Azure CLI sign-in is the only credential source. `-GraphAccessToken`, `-PartnerCenterAccessToken` and `-UseAzureCli` were removed. The tool starts the sign-in itself, in a private profile, and `-TenantId` is required for a new run.
- `-BrowserSignIn` signs in through the web browser instead of the Windows account window.
- `-TimeZone` defaults to the time zone of the computer. It was Europe/Riga.
- Guided start with `Start-Assessment.cmd`, a setup check and a tenant lookup by domain.
- Module manifest with a version, package build with checksums, and ImportExcel included in the package.
- The guides moved to `docs/`. The former `README.md` became `docs/REFERENCE.md`.
