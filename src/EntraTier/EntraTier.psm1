#Requires -Version 7.0
Set-StrictMode -Version Latest

$ModuleRoot = $PSScriptRoot

Get-ChildItem -Path (Join-Path $ModuleRoot 'Private') -Filter '*.ps1' -ErrorAction SilentlyContinue |
    Sort-Object Name |
    ForEach-Object { . $_.FullName }

Get-ChildItem -Path (Join-Path $ModuleRoot 'Public') -Filter '*.ps1' -ErrorAction SilentlyContinue |
    Sort-Object Name |
    ForEach-Object { . $_.FullName }

Export-ModuleMember -Function @(
    'Invoke-EntraTier'
    'New-EntraTierDemoSnapshot'
    'Test-EntraTierPosture'
    'Compare-EntraTierSnapshot'
    'Export-EntraTierReport'
)
