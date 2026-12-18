@{
    RootModule           = 'CspSecurityAssessment.psm1'
    ModuleVersion        = '2.0.0'
    GUID                 = '583714f1-0d05-4c1f-bf78-85808a716a7f'
    Description          = 'Read-only security assessment of a Microsoft Entra tenant or CSP partner tenant. Interactive Azure CLI sign-in only. Writes one Excel report.'
    PowerShellVersion    = '7.0'
    CompatiblePSEditions = @('Core')
    FunctionsToExport    = @('Start-CspSecurityAssessment','Start-CspAssessmentWizard','Test-CspAssessmentSetup')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    # ImportExcel 7.8.10 or later is loaded at run time, from the copy in the package when present.
    PrivateData          = @{
        PSData = @{
            Tags         = @('Security','Entra','CSP','PartnerCenter','Assessment')
            ReleaseNotes = '2.0.0: Interactive Azure CLI sign-in is the only credential source. Token parameters and -UseAzureCli removed. Guided launcher and bundled ImportExcel.'
        }
    }
}
