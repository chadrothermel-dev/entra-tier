#Requires -Version 7.0
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\src\EntraTier\EntraTier.psd1') -Force
}

Describe 'EntraTier Module' {
    It 'exports all expected public functions' {
        $exported = (Get-Module EntraTier).ExportedFunctions.Keys
        $exported | Should -Contain 'Invoke-EntraTier'
        $exported | Should -Contain 'New-EntraTierDemoSnapshot'
        $exported | Should -Contain 'Test-EntraTierPosture'
        $exported | Should -Contain 'Compare-EntraTierSnapshot'
        $exported | Should -Contain 'Export-EntraTierReport'
    }

    It 'classifies Tier 0/1/2 assets, flags cross-tier breaches and CA gaps on baseline snapshot' {
        $res = Test-EntraTierPosture -Snapshot (New-EntraTierDemoSnapshot)
        $res.tiers.tier0 | Should -BeGreaterOrEqual 4
        $res.summary.caGaps | Should -Be 4
        $res.summary.critical | Should -BeGreaterOrEqual 3
        $res.eamScore | Should -BeLessThan 50
    }

    It 'scores hardened snapshot at 100 Grade A with zero violations' {
        $res = Test-EntraTierPosture -Snapshot (New-EntraTierDemoSnapshot -Hardened)
        $res.eamScore | Should -Be 100
        $res.grade | Should -Be 'A'
        $res.summary.failed | Should -Be 0
    }

    It 'detects actual tenant role & permission assignment drift between snapshots' {
        $b = Test-EntraTierPosture -Snapshot (New-EntraTierDemoSnapshot)
        $h = Test-EntraTierPosture -Snapshot (New-EntraTierDemoSnapshot -Hardened)
        $d = Compare-EntraTierSnapshot -BaselineAssessment $b -CurrentAssessment $h
        $d.scoreDelta | Should -BeGreaterThan 50
        $d.removedCount | Should -BeGreaterThan 0
    }

    It 'applies waivers, redacts PII, and exports HTML, SARIF 2.1.0, Markdown/Mermaid, CSV, JSON, and remediation script' {
        $outDir = Join-Path $TestDrive 'out'
        $waivers = Join-Path $PSScriptRoot '..\examples\waivers.example.json'
        $res = Invoke-EntraTier -Demo -WaiversPath $waivers -Redact -OutputDirectory $outDir -FailOn Critical

        $res.gateFailed | Should -BeTrue
        $res.assessment.summary.waived | Should -Be 1
        $res.assessment.tenantId | Should -Not -Match '77777777-8888-9999-aaaa-bbbbbbbbbbbb'

        $sarif = Get-Content (Join-Path $outDir 'entratier.sarif') -Raw | ConvertFrom-Json
        $sarif.version | Should -Be '2.1.0'
        $html = Get-Content (Join-Path $outDir 'entratier-report.html') -Raw
        $html | Should -Not -Match 'https?://cdn\.'
        $md = Get-Content (Join-Path $outDir 'entratier-summary.md') -Raw
        $md | Should -Match '```mermaid'
        Test-Path (Join-Path $outDir 'remediate-tier-draft.ps1') | Should -BeTrue
    }
}
