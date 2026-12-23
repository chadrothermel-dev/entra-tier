function Export-EntraTierReport {
    <#
    .SYNOPSIS
        Exports EntraTier EAM classification, cross-tier violations, CA gap matrix, and role drift to offline HTML, SARIF 2.1.0, Markdown (w/ Mermaid), JSON, CSV, and safe remediation script.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Assessment,

        [Parameter(Mandatory)]
        [string]$OutputDirectory,

        [AllowNull()]
        [pscustomobject]$Drift,

        [ValidateSet('HTML', 'SARIF', 'Markdown', 'JSON', 'CSV', 'Remediation')]
        [string[]]$Formats = @('HTML', 'SARIF', 'Markdown', 'JSON', 'CSV', 'Remediation')
    )

    if (-not (Test-Path -Path $OutputDirectory)) {
        New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
    }
    $files = [System.Collections.Generic.List[string]]::new()

    if ($Formats -contains 'JSON') {
        $p = Join-Path $OutputDirectory 'entratier-report.json'
        [pscustomobject]@{ assessment = $Assessment; drift = $Drift } | ConvertTo-Json -Depth 10 | Set-Content -Path $p -Encoding UTF8
        $files.Add($p)
    }

    if ($Formats -contains 'CSV') {
        $p = Join-Path $OutputDirectory 'entratier-findings.csv'
        $Assessment.findings | Select-Object ruleId, severity, status, resourceName, title, evidence | Export-Csv -Path $p -NoTypeInformation -Encoding UTF8
        $files.Add($p)
    }

    if ($Formats -contains 'SARIF') {
        $p = Join-Path $OutputDirectory 'entratier.sarif'
        $rules = @($Assessment.findings | Sort-Object ruleId -Unique | ForEach-Object {
            @{ id = $_.ruleId; name = $_.title; shortDescription = @{ text = $_.title }; properties = @{ securitySeverity = $_.severity } }
        })
        $resArr = @($Assessment.findings | Where-Object { $_.status -eq 'Fail' } | ForEach-Object {
            @{
                ruleId  = $_.ruleId
                level   = $(if ($_.severity -in @('Critical','High')) { 'error' } elseif ($_.severity -eq 'Medium') { 'warning' } else { 'note' })
                message = @{ text = "$($_.title) [$($_.resourceName)]: $($_.evidence)" }
            }
        })
        $sarif = @{
            '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
            version   = '2.1.0'
            runs      = @(@{
                tool    = @{ driver = @{ name = 'EntraTier'; version = '1.0.0'; informationUri = 'https://github.com/chadrothermel-dev/entra-tier'; rules = $rules } }
                results = $resArr
            })
        }
        $sarif | ConvertTo-Json -Depth 10 | Set-Content -Path $p -Encoding UTF8
        $files.Add($p)
    }

    if ($Formats -contains 'Remediation') {
        $p = Join-Path $OutputDirectory 'remediate-tier-draft.ps1'
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.AppendLine("#Requires -Version 7.0")
        [void]$sb.AppendLine("# EntraTier Draft Remediation Script (all mutating commands commented / -WhatIf)")
        [void]$sb.AppendLine("")
        foreach ($f in ($Assessment.findings | Where-Object { $_.status -eq 'Fail' })) {
            [void]$sb.AppendLine("# [$($f.severity)] $($f.ruleId) — $($f.resourceName)")
            [void]$sb.AppendLine($f.remediationScript)
            [void]$sb.AppendLine("")
        }
        $sb.ToString() | Set-Content -Path $p -Encoding UTF8
        $files.Add($p)
    }

    if ($Formats -contains 'Markdown') {
        $p = Join-Path $OutputDirectory 'entratier-summary.md'
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.AppendLine("# EntraTier EAM Posture & Gap Summary")
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("**EAM Score:** **$($Assessment.eamScore)/100 (Grade $($Assessment.grade))** | Tier-0: $($Assessment.tiers.tier0) | Tier-1: $($Assessment.tiers.tier1) | Tier-2: $($Assessment.tiers.tier2) | CA Gaps: $($Assessment.summary.caGaps)")
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine('```mermaid')
        [void]$sb.AppendLine('flowchart LR')
        [void]$sb.AppendLine("  T0[`"Tier 0: Control Plane ($($Assessment.tiers.tier0))`"]")
        [void]$sb.AppendLine("  T1[`"Tier 1: Management Plane ($($Assessment.tiers.tier1))`"]")
        [void]$sb.AppendLine("  T2[`"Tier 2: Standard / Read ($($Assessment.tiers.tier2))`"]")
        [void]$sb.AppendLine('  T2 -.->|Never escalate| T1 -.->|Never escalate| T0')
        [void]$sb.AppendLine('```')
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("| Severity | Status | Rule | Resource | Evidence |")
        [void]$sb.AppendLine("| :--- | :--- | :--- | :--- | :--- |")
        foreach ($f in $Assessment.findings) {
            [void]$sb.AppendLine("| **$($f.severity)** | $($f.status) | ``$($f.ruleId)`` | $($f.resourceName) | $($f.evidence) |")
        }
        $sb.ToString() | Set-Content -Path $p -Encoding UTF8
        $files.Add($p)
    }

    if ($Formats -contains 'HTML') {
        $p = Join-Path $OutputDirectory 'entratier-report.html'
        $sColor = if ($Assessment.eamScore -ge 85) { '#10b981' } elseif ($Assessment.eamScore -ge 65) { '#f59e0b' } else { '#ef4444' }
        $tTotal = [math]::Max(1, $Assessment.tiers.total)
        $p0 = [math]::Round(($Assessment.tiers.tier0 / $tTotal) * 100, 1)
        $p1 = [math]::Round(($Assessment.tiers.tier1 / $tTotal) * 100, 1)
        $p2 = [math]::Round(($Assessment.tiers.tier2 / $tTotal) * 100, 1)

        $caHtml = [System.Text.StringBuilder]::new()
        foreach ($c in $Assessment.caMatrix) {
            $cls = if ($c.status -eq 'GAP') { 'st-fail' } else { 'st-pass' }
            [void]$caHtml.AppendLine("<tr><td>$($c.identityType)</td><td>$($c.app)</td><td>$($c.client)</td><td>$($c.location)</td><td class='mono'>$($c.control)</td><td><span class='badge $cls'>$($c.status)</span></td></tr>")
        }

        $fHtml = [System.Text.StringBuilder]::new()
        foreach ($f in ($Assessment.findings | Sort-Object { switch ($_.status) { 'Fail' { 0 } default { 1 } } }, { -(Get-TierSeverityRank $_.severity) }, ruleId)) {
            $svCls = "sev-$($f.severity.ToLower())"
            $stCls = "st-$($f.status.ToLower())"
            $wNote = if ($f.status -eq 'Waived') { "<div class='w'>Waived by $(ConvertTo-TierHtmlEncoded $f.waiverOwner) until $(ConvertTo-TierHtmlEncoded $f.waiverExpiresOn)</div>" } else { '' }
            [void]$fHtml.AppendLine("<tr><td><span class='badge $svCls'>$($f.severity)</span></td><td><span class='badge $stCls'>$($f.status)</span></td><td class='mono'>$(ConvertTo-TierHtmlEncoded $f.ruleId)</td><td><strong>$(ConvertTo-TierHtmlEncoded $f.title)</strong><div class='muted'>$(ConvertTo-TierHtmlEncoded $f.resourceName) — $(ConvertTo-TierHtmlEncoded $f.evidence)</div>$wNote</td></tr>")
        }

        $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>EntraTier EAM Report — $(ConvertTo-TierHtmlEncoded $Assessment.tenantName)</title>
<style>
  :root{--bg:#0b1120;--card:#131c31;--border:#273449;--text:#f1f5f9;--muted:#94a3b8}
  *{box-sizing:border-box} body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--text)}
  .wrap{max-width:1240px;margin:0 auto;padding:28px 20px 60px}
  header{border-bottom:1px solid var(--border);padding-bottom:16px;margin-bottom:20px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px}
  h1{margin:0;font-size:1.7rem} .muted{color:var(--muted);font-size:.86rem}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-bottom:20px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px;margin-bottom:20px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px}
  .num{font-size:1.6rem;font-weight:700} .lbl{font-size:.75rem;color:var(--muted);text-transform:uppercase}
  .tier-bar{display:flex;height:14px;border-radius:99px;overflow:hidden;margin-top:10px;background:#1e293b}
  .t0{background:#ef4444} .t1{background:#f59e0b} .t2{background:#10b981}
  .legend{display:flex;gap:18px;font-size:.82rem;color:var(--muted);margin-top:8px}
  table{width:100%;border-collapse:collapse;font-size:.87rem} th,td{text-align:left;padding:10px;border-bottom:1px solid var(--border);vertical-align:top}
  th{color:var(--muted);font-size:.75rem;text-transform:uppercase}
  .badge{padding:3px 8px;border-radius:6px;font-size:.72rem;font-weight:700;text-transform:uppercase}
  .sev-critical,.st-fail{background:rgba(239,68,68,.18);color:#fca5a5}
  .sev-high{background:rgba(249,115,22,.18);color:#fdba74}
  .sev-medium{background:rgba(234,179,8,.18);color:#fde047}
  .st-pass{background:rgba(16,185,129,.18);color:#6ee7b7}
  .st-waived{background:rgba(167,139,250,.18);color:#c4b5fd}
  .mono{font-family:ui-monospace,Consolas,monospace;font-size:.82rem}
  .w{margin-top:4px;font-size:.78rem;color:#c4b5fd}
  h2{margin:0 0 12px;font-size:1.12rem}
  footer{text-align:center;color:var(--muted);font-size:.8rem;margin-top:24px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div><h1>EntraTier EAM &amp; CA Gap Report</h1><div class="muted">Tenant: $(ConvertTo-TierHtmlEncoded $Assessment.tenantName) ($(ConvertTo-TierHtmlEncoded $Assessment.tenantId)) &middot; $(ConvertTo-TierHtmlEncoded $Assessment.evaluatedAt)</div></div>
    <div style="text-align:right"><div class="num" style="color:$sColor">$($Assessment.eamScore)/100</div><div class="lbl">Grade $($Assessment.grade) EAM Score</div></div>
  </header>
  <div class="kpis">
    <div class="kpi"><div class="num" style="color:#ef4444">$($Assessment.tiers.tier0)</div><div class="lbl">Tier 0 Assets</div></div>
    <div class="kpi"><div class="num" style="color:#f59e0b">$($Assessment.tiers.tier1)</div><div class="lbl">Tier 1 Assets</div></div>
    <div class="kpi"><div class="num" style="color:#10b981">$($Assessment.tiers.tier2)</div><div class="lbl">Tier 2 Assets</div></div>
    <div class="kpi"><div class="num" style="color:#f97316">$($Assessment.summary.caGaps)</div><div class="lbl">CA Coverage Gaps</div></div>
    <div class="kpi"><div class="num" style="color:#ef4444">$($Assessment.summary.failed)</div><div class="lbl">Active Violations</div></div>
    <div class="kpi"><div class="num" style="color:#a78bfa">$($Assessment.summary.waived)</div><div class="lbl">Waived</div></div>
  </div>
  <div class="card">
    <h2>Enterprise Access Model Distribution</h2>
    <div class="tier-bar"><div class="t0" style="width:$p0%"></div><div class="t1" style="width:$p1%"></div><div class="t2" style="width:$p2%"></div></div>
    <div class="legend"><span>Tier 0 Control Plane: $p0%</span><span>Tier 1 Management: $p1%</span><span>Tier 2 Standard/Read: $p2%</span></div>
  </div>
  <div class="card">
    <h2>Proactive Conditional Access Gap Matrix</h2>
    <table><thead><tr><th>Identity</th><th>App</th><th>Client</th><th>Location</th><th>Control</th><th>Status</th></tr></thead><tbody>$($caHtml.ToString())</tbody></table>
  </div>
  <div class="card">
    <h2>Cross-Tier Violations &amp; Findings</h2>
    <table><thead><tr><th>Severity</th><th>Status</th><th>Rule</th><th>Details</th></tr></thead><tbody>$($fHtml.ToString())</tbody></table>
  </div>
  <footer>Generated offline by EntraTier (zero external CDN dependencies)</footer>
</div>
</body>
</html>
"@
        $html | Set-Content -Path $p -Encoding UTF8
        $files.Add($p)
    }

    return $files.ToArray()
}
