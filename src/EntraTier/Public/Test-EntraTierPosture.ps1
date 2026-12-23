function Test-EntraTierPosture {
    <#
    .SYNOPSIS
        Classifies Entra ID roles & MS Graph app permissions into EAM Tier 0/1/2, flags cross-tier violations, and evaluates the proactive Conditional Access gap matrix.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Snapshot,

        [string]$TierModelPath,

        [AllowNull()]
        [object[]]$Waivers,

        [datetime]$ReferenceDate = (Get-Date).ToUniversalTime()
    )

    if (-not $TierModelPath) {
        $TierModelPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'Models\tier-model.json'
    }
    $model = Get-Content -Path $TierModelPath -Raw | ConvertFrom-Json

    $classified = [System.Collections.Generic.List[object]]::new()
    $findings   = [System.Collections.Generic.List[object]]::new()

    function Get-RoleTier([string]$RoleName) {
        $prop = $model.entraRoles.PSObject.Properties[$RoleName]
        if ($prop) { return [string]$prop.Value }
        return 'Untiered'
    }
    function Get-PermTier([string]$PermName) {
        $prop = $model.graphAppPermissions.PSObject.Properties[$PermName]
        if ($prop) { return [string]$prop.Value }
        return 'Untiered'
    }

    foreach ($ra in @($Snapshot.roleAssignments)) {
        $tier = Get-RoleTier $ra.roleName
        $classified.Add([pscustomobject]@{
            kind      = 'EntraRole'
            principal = $ra.principal
            asset     = $ra.roleName
            tier      = $tier
            permanent = [bool]$ra.isPermanent
            synced    = [bool]$ra.isSynced
        })

        if ($tier -eq 'Tier0' -and $ra.isSynced) {
            $findings.Add([pscustomobject]@{
                ruleId            = 'ET-TIER0-SYNCED'
                severity          = 'Critical'
                status            = 'Fail'
                resourceId        = "role/$($ra.id)"
                resourceName      = "$($ra.principal) -> $($ra.roleName)"
                title             = 'On-Premises Synced Identity Holds Tier-0 Role'
                evidence          = "Hybrid-synced principal '$($ra.principal)' holds control-plane role '$($ra.roleName)' (on-prem compromise = tenant takeover)."
                remediationScript = "# Replace with a dedicated cloud-only Tier-0 identity assigned via PIM eligibility`n# Remove-MgDirectoryRoleMemberByRef -DirectoryRoleId '<role-id>' -DirectoryObjectId '<user-id>' -WhatIf"
            })
        }
        if ($tier -eq 'Tier0' -and $ra.isPermanent -and -not $ra.isEmergency) {
            $findings.Add([pscustomobject]@{
                ruleId            = 'ET-TIER0-STANDING'
                severity          = 'High'
                status            = 'Fail'
                resourceId        = "role/$($ra.id)"
                resourceName      = "$($ra.principal) -> $($ra.roleName)"
                title             = 'Standing Permanent Tier-0 Role (No PIM)'
                evidence          = "Non-emergency principal '$($ra.principal)' holds permanent '$($ra.roleName)'."
                remediationScript = "# Convert to time-bound PIM eligible role assignment`n# New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest -BodyParameter @{ action='adminAssign'; ... } -WhatIf"
            })
        }
        if ($tier -eq 'Tier0' -and -not $ra.hasPhishingResistantMfa) {
            $findings.Add([pscustomobject]@{
                ruleId            = 'ET-TIER0-NO-PRMFA'
                severity          = 'Critical'
                status            = 'Fail'
                resourceId        = "role/$($ra.id)"
                resourceName      = "$($ra.principal) -> $($ra.roleName)"
                title             = 'Tier-0 Principal Missing Phishing-Resistant MFA'
                evidence          = "Principal '$($ra.principal)' holding '$($ra.roleName)' lacks FIDO2/WHfB/CBA enforcement."
                remediationScript = "# Enforce built-in 'Phishing-resistant MFA' Authentication Strength in Conditional Access for Tier-0 roles."
            })
        }
    }

    foreach ($ap in @($Snapshot.appPermissions)) {
        $tier = Get-PermTier $ap.permission
        $classified.Add([pscustomobject]@{
            kind      = 'GraphAppPermission'
            principal = $ap.appName
            asset     = $ap.permission
            tier      = $tier
            permanent = $true
            synced    = $false
        })

        if ($tier -eq 'Tier0' -and [int]$ap.ownersCount -eq 0) {
            $findings.Add([pscustomobject]@{
                ruleId            = 'ET-APP-TIER0-ORPHAN'
                severity          = 'Critical'
                status            = 'Fail'
                resourceId        = "app/$($ap.id)"
                resourceName      = "$($ap.appName) ($($ap.permission))"
                title             = 'Orphaned Tier-0 Workload Identity (No Owner)'
                evidence          = "App '$($ap.appName)' holds Tier-0 permission '$($ap.permission)' with 0 owners."
                remediationScript = "# Assign >=2 owners (or a Tier-0 security group) immediately`n# New-MgApplicationOwnerByRef -ApplicationId '<app-id>' -BodyParameter @{ '@odata.id'='https://graph.microsoft.com/v1.0/directoryObjects/<owner-id>' } -WhatIf"
            })
        }
        if ($tier -eq 'Tier0' -and -not $ap.usesFederatedCred) {
            $findings.Add([pscustomobject]@{
                ruleId            = 'ET-APP-TIER0-SECRET'
                severity          = 'High'
                status            = 'Fail'
                resourceId        = "app/$($ap.id)"
                resourceName      = "$($ap.appName) ($($ap.permission))"
                title             = 'Tier-0 App Uses Static Secret/Cert Instead of OIDC/FIC'
                evidence          = "App '$($ap.appName)' holds Tier-0 permission '$($ap.permission)' without Federated Identity Credentials."
                remediationScript = "# Migrate to OIDC Federated Identity Credentials or Managed Identity and remove static client secrets."
            })
        }
    }

    # Proactive Conditional Access Gap Matrix evaluation
    $caGaps = [System.Collections.Generic.List[object]]::new()
    foreach ($cell in @($Snapshot.caCoverageMatrix)) {
        $isGap = ($cell.control -eq 'None') -or ($cell.identityType -eq 'Admin' -and $cell.control -ne 'AuthStrength')
        $caGaps.Add([pscustomobject]@{
            identityType = $cell.identityType
            app          = $cell.app
            client       = $cell.client
            location     = $cell.location
            control      = $cell.control
            status       = $(if ($isGap) { 'GAP' } else { 'COVERED' })
        })
        if ($isGap) {
            $sev = if ($cell.identityType -eq 'Admin') { 'Critical' } elseif ($cell.client -eq 'Legacy' -or $cell.identityType -eq 'Workload') { 'High' } else { 'Medium' }
            $findings.Add([pscustomobject]@{
                ruleId            = 'ET-CA-GAP'
                severity          = $sev
                status            = 'Fail'
                resourceId        = "ca-gap/$($cell.identityType)/$($cell.app)/$($cell.client)"
                resourceName      = "$($cell.identityType) -> $($cell.app) ($($cell.client))"
                title             = 'Proactive Conditional Access Coverage Gap'
                evidence          = "Access combination ($($cell.identityType), $($cell.app), $($cell.client), $($cell.location)) has control '$($cell.control)'."
                remediationScript = "# Add an enabled Conditional Access policy covering $($cell.identityType) / $($cell.app) / $($cell.client) with strong grant control."
            })
        }
    }

    $resolvedFindings = Resolve-TierWaivers -Findings $findings.ToArray() -Waivers $Waivers -ReferenceDate $ReferenceDate

    $activeFails = @($resolvedFindings | Where-Object { $_.status -eq 'Fail' })
    $penalty = 0
    foreach ($f in $activeFails) {
        $penalty += switch ($f.severity) {
            'Critical' { 20 }
            'High'     { 10 }
            'Medium'   { 5 }
            default    { 2 }
        }
    }
    $score = [math]::Max(0, 100 - $penalty)
    $grade = if ($score -ge 90) { 'A' } elseif ($score -ge 80) { 'B' } elseif ($score -ge 70) { 'C' } elseif ($score -ge 60) { 'D' } else { 'F' }

    return [pscustomobject]@{
        tenantId    = $Snapshot.tenantId
        tenantName  = $Snapshot.tenantName
        source      = $Snapshot.source
        evaluatedAt = $ReferenceDate.ToString('o')
        eamScore    = $score
        grade       = $grade
        tiers       = [pscustomobject]@{
            tier0 = @($classified | Where-Object { $_.tier -eq 'Tier0' }).Count
            tier1 = @($classified | Where-Object { $_.tier -eq 'Tier1' }).Count
            tier2 = @($classified | Where-Object { $_.tier -eq 'Tier2' }).Count
            total = $classified.Count
        }
        summary     = [pscustomobject]@{
            totalFindings  = @($resolvedFindings).Count
            failed         = $activeFails.Count
            waived         = @($resolvedFindings | Where-Object { $_.status -eq 'Waived' }).Count
            expiredWaivers = @($activeFails | Where-Object { $_.PSObject.Properties['waiverExpired'] -and $_.waiverExpired }).Count
            critical       = @($activeFails | Where-Object { $_.severity -eq 'Critical' }).Count
            high           = @($activeFails | Where-Object { $_.severity -eq 'High' }).Count
            caGaps         = @($caGaps | Where-Object { $_.status -eq 'GAP' }).Count
        }
        classified  = $classified.ToArray()
        caMatrix    = $caGaps.ToArray()
        findings    = $resolvedFindings
    }
}
