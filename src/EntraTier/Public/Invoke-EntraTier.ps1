function Invoke-EntraTier {
    <#
    .SYNOPSIS
        Runs EntraTier end-to-end: EAM Tier-0/1/2 classification, cross-tier breach detection, proactive CA gap matrix, optional drift watcher, and multi-format export.
    #>
    [CmdletBinding()]
    param(
        [switch]$Demo,
        [switch]$DemoHardened,
        [string]$InputSnapshotPath,
        [string]$BaselineSnapshotPath,
        [string]$WaiversPath,
        [switch]$Redact,
        [string]$OutputDirectory = './entratier-output',
        [ValidateSet('HTML', 'SARIF', 'Markdown', 'JSON', 'CSV', 'Remediation')]
        [string[]]$Formats = @('HTML', 'SARIF', 'Markdown', 'JSON', 'CSV', 'Remediation'),
        [ValidateSet('None', 'Critical', 'High', 'Medium', 'Low')]
        [string]$FailOn = 'None'
    )

    if ($Demo -or $DemoHardened) {
        $snap = New-EntraTierDemoSnapshot -Hardened:$DemoHardened
    }
    elseif ($InputSnapshotPath) {
        $snap = Get-Content -Path $InputSnapshotPath -Raw | ConvertFrom-Json
    }
    else {
        throw "Specify -Demo, -DemoHardened, or -InputSnapshotPath."
    }

    $waivers = $null
    if ($WaiversPath -and (Test-Path -Path $WaiversPath)) {
        $rawW = Get-Content -Path $WaiversPath -Raw | ConvertFrom-Json
        $waivers = if ($rawW.PSObject.Properties['waivers']) { @($rawW.waivers) } else { @($rawW) }
    }

    $assessment = Test-EntraTierPosture -Snapshot $snap -Waivers $waivers
    if ($Redact) {
        $assessment.tenantId = Protect-TierText $assessment.tenantId
        foreach ($f in $assessment.findings) {
            $f.resourceName = Protect-TierText $f.resourceName
            $f.evidence = Protect-TierText $f.evidence
        }
    }

    $drift = $null
    if ($BaselineSnapshotPath -and (Test-Path -Path $BaselineSnapshotPath)) {
        $baseObj = Get-Content -Path $BaselineSnapshotPath -Raw | ConvertFrom-Json
        $baseAssessment = if ($baseObj.PSObject.Properties['assessment']) { $baseObj.assessment } else { Test-EntraTierPosture -Snapshot $baseObj }
        $drift = Compare-EntraTierSnapshot -BaselineAssessment $baseAssessment -CurrentAssessment $assessment
    }

    $files = Export-EntraTierReport -Assessment $assessment -OutputDirectory $OutputDirectory -Drift $drift -Formats $Formats

    $gateFailed = $false
    if ($FailOn -ne 'None') {
        $thr = Get-TierSeverityRank $FailOn
        $breaches = @($assessment.findings | Where-Object { $_.status -eq 'Fail' -and (Get-TierSeverityRank $_.severity) -ge $thr })
        if ($breaches.Count -gt 0) {
            $gateFailed = $true
            Write-Warning "EntraTier gate triggered: $($breaches.Count) active breach(es) >= '$FailOn'."
        }
    }

    return [pscustomobject]@{
        assessment    = $assessment
        drift         = $drift
        exportedFiles = $files
        gateFailed    = $gateFailed
    }
}
