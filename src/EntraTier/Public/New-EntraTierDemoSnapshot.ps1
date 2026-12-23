function New-EntraTierDemoSnapshot {
    <#
    .SYNOPSIS
        Generates a realistic Microsoft Entra ID Enterprise Access Model (EAM) snapshot for offline demos, testing, and CI.
    .PARAMETER Hardened
        Returns a cleanly tiered, PIM-backed, CA-covered snapshot useful for demonstrating role-assignment drift and remediation.
    #>
    [CmdletBinding()]
    param([switch]$Hardened)

    if ($Hardened) {
        return [pscustomobject]@{
            tenantId   = '77777777-8888-9999-aaaa-bbbbbbbbbbbb'
            tenantName = 'Contoso Labs (Demo)'
            source     = 'EntraTier-Demo-Hardened'
            collectedAt = (Get-Date).ToUniversalTime().ToString('o')
            roleAssignments = @(
                [pscustomobject]@{ id = 'ra-01'; principal = 'bg1@contoso.onmicrosoft.com'; principalType = 'User'; roleName = 'Global Administrator'; isSynced = $false; isPermanent = $true; hasPhishingResistantMfa = $true; isEmergency = $true }
                [pscustomobject]@{ id = 'ra-02'; principal = 'alice.t0@contoso.onmicrosoft.com'; principalType = 'User'; roleName = 'Privileged Role Administrator'; isSynced = $false; isPermanent = $false; hasPhishingResistantMfa = $true; isEmergency = $false }
                [pscustomobject]@{ id = 'ra-03'; principal = 'bob.t1@contoso.com'; principalType = 'User'; roleName = 'Exchange Administrator'; isSynced = $false; isPermanent = $false; hasPhishingResistantMfa = $true; isEmergency = $false }
                [pscustomobject]@{ id = 'ra-04'; principal = 'helpdesk-sg'; principalType = 'Group'; roleName = 'Helpdesk Administrator'; isSynced = $false; isPermanent = $false; hasPhishingResistantMfa = $true; isEmergency = $false }
            )
            appPermissions = @(
                [pscustomobject]@{ id = 'ap-01'; appName = 'Audit-Exporter'; permission = 'AuditLog.Read.All'; ownersCount = 2; usesFederatedCred = $true }
            )
            caCoverageMatrix = @(
                [pscustomobject]@{ identityType = 'Admin';    app = 'AllCloudApps'; client = 'Browser';  location = 'Untrusted'; control = 'AuthStrength' }
                [pscustomobject]@{ identityType = 'Member';   app = 'Office365';    client = 'Browser';  location = 'Untrusted'; control = 'MFA' }
                [pscustomobject]@{ identityType = 'Member';   app = 'Office365';    client = 'Legacy';   location = 'Untrusted'; control = 'Block' }
                [pscustomobject]@{ identityType = 'Guest';    app = 'SharePoint';   client = 'Browser';  location = 'Untrusted'; control = 'MFA' }
                [pscustomobject]@{ identityType = 'Workload'; app = 'MSGraph';      client = 'AppOnly';  location = 'Untrusted'; control = 'LocationBlock' }
            )
        }
    }

    return [pscustomobject]@{
        tenantId   = '77777777-8888-9999-aaaa-bbbbbbbbbbbb'
        tenantName = 'Contoso Labs (Demo)'
        source     = 'EntraTier-Demo-Baseline'
        collectedAt = (Get-Date).ToUniversalTime().ToString('o')
        roleAssignments = @(
            [pscustomobject]@{ id = 'ra-01'; principal = 'bg1@contoso.onmicrosoft.com'; principalType = 'User'; roleName = 'Global Administrator'; isSynced = $false; isPermanent = $true; hasPhishingResistantMfa = $true; isEmergency = $true }
            [pscustomobject]@{ id = 'ra-02'; principal = 'alice.corp@contoso.com'; principalType = 'User'; roleName = 'Global Administrator'; isSynced = $true; isPermanent = $true; hasPhishingResistantMfa = $false; isEmergency = $false }
            [pscustomobject]@{ id = 'ra-03'; principal = 'carol.app@contoso.com'; principalType = 'User'; roleName = 'Application Administrator'; isSynced = $false; isPermanent = $true; hasPhishingResistantMfa = $false; isEmergency = $false }
            [pscustomobject]@{ id = 'ra-04'; principal = 'bob.t1@contoso.com'; principalType = 'User'; roleName = 'Exchange Administrator'; isSynced = $true; isPermanent = $true; hasPhishingResistantMfa = $true; isEmergency = $false }
            [pscustomobject]@{ id = 'ra-05'; principal = 'helpdesk-sg'; principalType = 'Group'; roleName = 'Helpdesk Administrator'; isSynced = $false; isPermanent = $false; hasPhishingResistantMfa = $true; isEmergency = $false }
        )
        appPermissions = @(
            [pscustomobject]@{ id = 'ap-01'; appName = 'Legacy-HR-Sync'; permission = 'RoleManagement.ReadWrite.Directory'; ownersCount = 0; usesFederatedCred = $false }
            [pscustomobject]@{ id = 'ap-02'; appName = 'Provisioner-CI'; permission = 'Directory.ReadWrite.All'; ownersCount = 1; usesFederatedCred = $false }
            [pscustomobject]@{ id = 'ap-03'; appName = 'Mail-Digest'; permission = 'Mail.Read'; ownersCount = 2; usesFederatedCred = $true }
            [pscustomobject]@{ id = 'ap-04'; appName = 'Audit-Exporter'; permission = 'AuditLog.Read.All'; ownersCount = 2; usesFederatedCred = $true }
        )
        caCoverageMatrix = @(
            [pscustomobject]@{ identityType = 'Admin';    app = 'AllCloudApps'; client = 'Browser'; location = 'Untrusted'; control = 'MFA' }
            [pscustomobject]@{ identityType = 'Member';   app = 'Office365';    client = 'Browser'; location = 'Untrusted'; control = 'MFA' }
            [pscustomobject]@{ identityType = 'Member';   app = 'Office365';    client = 'Legacy';  location = 'Untrusted'; control = 'None' }
            [pscustomobject]@{ identityType = 'Guest';    app = 'SharePoint';   client = 'Browser'; location = 'Untrusted'; control = 'None' }
            [pscustomobject]@{ identityType = 'Workload'; app = 'MSGraph';      client = 'AppOnly'; location = 'Untrusted'; control = 'None' }
        )
    }
}
