#requires -Version 7.0

<#
.SYNOPSIS
Assesses a Microsoft Entra tenant, or a CSP partner tenant, and writes one Excel report.
.DESCRIPTION
Start-Assessment.cmd asks the same questions step by step. Use this script to run without prompts.
The script opens the Microsoft sign-in itself through Azure CLI and accepts an interactive user
sign-in only. It uses a private Azure CLI profile that is deleted when the run ends. Access tokens,
service principals, managed identities, passwords and device codes are not accepted.
All Graph and Partner Center evidence requests use HTTPS GET. Nothing is changed in the tenant.
StartDate and EndDate are inclusive local dates. The result object contains the report and run paths.
See docs/REFERENCE.md for coverage rules, required permissions, retention, privacy and resuming collection.
.PARAMETER TenantId
Tenant GUID to assess. The sign-in is bound to this tenant. Required for a new run.
A resumed run takes the tenant from its checkpoint.
.PARAMETER GraphOnly
Collect Microsoft Graph evidence for one tenant without Partner Center, GDAP or customer scoring.
.PARAMETER BrowserSignIn
On Windows, sign in through the default web browser instead of the Windows account window.
The sign-in stays interactive. Use it when the account window does not appear or offers the wrong account.
.PARAMETER TimeZone
Time zone for the local dates. Defaults to the time zone of this computer.
.PARAMETER IncludePreviewSignIns
Include non-interactive user, service principal and managed identity events through Microsoft Graph beta.
Requires access to sign-in logs. Keep disabled for stable API-only runs.
.PARAMETER ResumeFrom
Run directory of an interrupted assessment. Keep the dates and collection switches of the original run.
.EXAMPLE
./Invoke-CspSecurityAssessment.ps1 -GraphOnly -TenantId $tenantId -StartDate 2026-12-10 -EndDate 2026-12-14 -OutputPath C:\Reports\Entra
.EXAMPLE
./Invoke-CspSecurityAssessment.ps1 -TenantId $tenantId -StartDate 2026-12-10 -EndDate 2026-12-14 -OutputPath C:\Reports\CSP
.EXAMPLE
./Invoke-CspSecurityAssessment.ps1 -TenantId $tenantId -StartDate 2026-12-10 -EndDate 2026-12-14 -OutputPath C:\Reports\CSP -ResumeFrom $result.RunDirectory
#>
[CmdletBinding()]
param(
    [switch]$GraphOnly,
    [Parameter(Mandatory)] [string]$StartDate,
    [Parameter(Mandatory)] [string]$EndDate,
    [Parameter(Mandatory)] [string]$OutputPath,
    [string]$TimeZone = [TimeZoneInfo]::Local.Id,
    [switch]$IncludeInactiveRelationships,
    [switch]$IncludeRawData,
    [ValidateRange(1,1440)] [int]$CorrelationToleranceMinutes = 5,
    [ValidateRange(1,32)] [int]$ThrottleLimit = 4,
    [ValidateRange(0,12)] [int]$MaxRetryCount = 6,
    [guid]$AdminAgentsGroupId,
    [Alias('ExpectedPartnerTenantId','ExpectedTenantId')] [guid]$TenantId,
    [switch]$SkipEntraLogs,
    [switch]$IncludePreviewSignIns,
    [switch]$BrowserSignIn,
    [string]$ResumeFrom,
    [string]$RiskConfigPath = (Join-Path $PSScriptRoot 'config/risk.json')
)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = 'SilentlyContinue'
Import-Module (Join-Path $PSScriptRoot 'CspSecurityAssessment.psd1') -Force -Verbose:$false
# Sign-in is always interactive. There is no parameter that carries a credential.
$options=@{
    GraphOnly=$GraphOnly.IsPresent
    StartDate=$StartDate; EndDate=$EndDate; OutputPath=$OutputPath; TimeZone=$TimeZone
    IncludeInactiveRelationships=$IncludeInactiveRelationships.IsPresent; IncludeRawData=$IncludeRawData.IsPresent
    CorrelationToleranceMinutes=$CorrelationToleranceMinutes; ThrottleLimit=$ThrottleLimit; MaxRetryCount=$MaxRetryCount
    AdminAgentsGroupId=$AdminAgentsGroupId; ExpectedPartnerTenantId=$TenantId
    SkipEntraLogs=$SkipEntraLogs.IsPresent; IncludePreviewSignIns=$IncludePreviewSignIns.IsPresent
    ResumeFrom=$ResumeFrom; RiskConfigPath=$RiskConfigPath; BrowserSignIn=$BrowserSignIn.IsPresent
}
Start-CspSecurityAssessment -Options $options
