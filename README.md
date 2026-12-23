# EntraTier

**EntraTier** is a unified, lightweight **PowerShell 7+** tool for **Microsoft Entra ID Enterprise Access Model (Tier 0 / Tier 1 / Tier 2) classification, cross-tier breach detection, actual role-assignment drift monitoring, and proactive Conditional Access gap analysis**.

Built from scratch as an independent, clean-room tool after cloning and analyzing four Category-1 repositories:
* `Cloud-Architekt/EntraOps`
* `emiliensocchi/azure-tiering`
* `emiliensocchi/az-role-watcher`
* `emiliensocchi/entra-ca-insight`

## Screenshot

### EAM Tiering Distribution, Proactive CA Gap Matrix & Cross-Tier Violations
![EntraTier offline HTML dashboard showing Tier 0/1/2 distribution bar, CA gap matrix, and cross-tier violation findings with waivers](docs/screenshots/eam-dashboard.png)

---

## Gaps Found Across Those 4 Repos (and How `EntraTier` Fixes Them)

| Capability | `EntraOps` (`760` files) | `azure-tiering` (`16` files) | `az-role-watcher` (`25` files) | `entra-ca-insight` (`45` files) | **`EntraTier`** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SARIF 2.1.0 Export** | `0` hits | `0` hits | `0` hits | `0` hits | **First-class SARIF 2.1.0** for GitHub Security tab |
| **Expiring Waivers (`expiresOn`)** | `0` hits | `0` hits | `0` hits | `0` hits | **Built-in `waivers.json`** (expired waivers auto-reopen as `Fail`) |
| **Role-Assignment Drift** | Heavy Sentinel/repo setup | Static JSON catalog | Watches MS role *catalog* via RSS (not assignments) | None | **`Compare-EntraTierSnapshot`** watches *actual* tenant role & Graph app assignments |
| **Proactive CA Gap Matrix** | Separate report app | None | None | Separate Python/Web stack (`0` tests) | **Integrated CA gap matrix** (`Identity × App × Client × Location`) in one run |
| **Single-Run Offline HTML** | 11 separate web apps | None | None | Separate web portal | **1 self-contained zero-CDN HTML dashboard** |
| **Remediation Draft Script** | Prose/templates | None | None | None | **Generates `remediate-tier-draft.ps1`** (commented/`-WhatIf`-safe) |

---

## Architecture

```mermaid
flowchart LR
    S["Tenant Snapshot<br/>(or -Demo / -DemoHardened)"] --> E["Test-EntraTierPosture"]
    M["tier-model.json<br/>(Tier 0 / 1 / 2)"] --> E
    W["waivers.json<br/>(Expiring Exceptions)"] --> E
    E --> D["Compare-EntraTierSnapshot<br/>(Role Assignment Drift)"]
    E --> R["Export-EntraTierReport"]
    D --> R
    R --> O["HTML · SARIF 2.1.0 · Markdown (Mermaid)<br/>CSV · JSON · remediate-tier-draft.ps1"]
```

---

## Quick Start

```powershell
Import-Module ./src/EntraTier/EntraTier.psd1 -Force

# Run baseline assessment with expiring waivers + redaction + all 6 output formats
$res = Invoke-EntraTier `
    -Demo `
    -WaiversPath ./examples/waivers.example.json `
    -Redact `
    -OutputDirectory ./entratier-output `
    -FailOn Critical

# Compare hardened snapshot vs baseline for actual role-assignment drift
Invoke-EntraTier -Demo -OutputDirectory ./base -Formats JSON | Out-Null
$driftRun = Invoke-EntraTier -DemoHardened -BaselineSnapshotPath ./base/entratier-report.json -OutputDirectory ./hardened
$driftRun.drift | Select-Object baselineScore, currentScore, scoreDelta, addedCount, removedCount
```

Open `./entratier-output/entratier-report.html` in your browser to inspect the Tier 0/1/2 distribution bar, CA gap matrix, and violation table.

---

## Running Tests

```powershell
Install-Module -Name Pester -MinimumVersion 5.0 -Scope CurrentUser
Invoke-Pester -Path ./tests -Output Detailed
```

---

## License & Attribution

Licensed under the [Apache License 2.0](LICENSE).  
Inspired by defensive gap analysis of [Cloud-Architekt/EntraOps](https://github.com/Cloud-Architekt/EntraOps), [emiliensocchi/azure-tiering](https://github.com/emiliensocchi/azure-tiering), [emiliensocchi/az-role-watcher](https://github.com/emiliensocchi/az-role-watcher), and [emiliensocchi/entra-ca-insight](https://github.com/emiliensocchi/entra-ca-insight). EntraTier is an independent, clean-room implementation written from scratch.
