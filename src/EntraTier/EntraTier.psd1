@{
    RootModule        = 'EntraTier.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'e2a4b6c8-1d3f-4e5a-9b7c-2d4e6f8a0c1b'
    Author            = 'Chad Rothermel'
    CompanyName       = 'chadrothermel-dev'
    Copyright         = '(c) 2026 Chad Rothermel. Licensed under Apache-2.0.'
    Description       = 'EntraTier: Unified Microsoft Entra ID Enterprise Access Model (Tier 0/1/2) classifier, cross-tier breach detector, role-assignment drift watcher, and proactive Conditional Access gap analyzer.'
    PowerShellVersion = '7.0'
    FunctionsToExport = @(
        'Invoke-EntraTier'
        'New-EntraTierDemoSnapshot'
        'Test-EntraTierPosture'
        'Compare-EntraTierSnapshot'
        'Export-EntraTierReport'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags       = @('EntraID', 'EAM', 'Tiering', 'Tier0', 'IAM', 'PIM', 'ConditionalAccess', 'SARIF', 'Drift')
            LicenseUri = 'https://github.com/chadrothermel-dev/entra-tier/blob/main/LICENSE'
            ProjectUri = 'https://github.com/chadrothermel-dev/entra-tier'
        }
    }
}
