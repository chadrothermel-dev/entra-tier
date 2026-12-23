function Compare-EntraTierSnapshot {
    <#
    .SYNOPSIS
        Watches actual tenant role & Microsoft Graph app permission assignments for drift (additions/removals), beyond just Microsoft's role catalog.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$BaselineAssessment,

        [Parameter(Mandatory)]
        [pscustomobject]$CurrentAssessment
    )

    $bKeys = @{}
    foreach ($c in @($BaselineAssessment.classified)) {
        $bKeys["$($c.kind)|$($c.principal)|$($c.asset)"] = $c
    }
    $cKeys = @{}
    foreach ($c in @($CurrentAssessment.classified)) {
        $cKeys["$($c.kind)|$($c.principal)|$($c.asset)"] = $c
    }

    $events = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $cKeys.Keys) {
        if (-not $bKeys.ContainsKey($k)) {
            $item = $cKeys[$k]
            $events.Add([pscustomobject]@{
                changeType = 'ADDED'
                tier       = $item.tier
                kind       = $item.kind
                principal  = $item.principal
                asset      = $item.asset
            })
        }
    }
    foreach ($k in $bKeys.Keys) {
        if (-not $cKeys.ContainsKey($k)) {
            $item = $bKeys[$k]
            $events.Add([pscustomobject]@{
                changeType = 'REMOVED'
                tier       = $item.tier
                kind       = $item.kind
                principal  = $item.principal
                asset      = $item.asset
            })
        }
    }

    return [pscustomobject]@{
        baselineScore = $BaselineAssessment.eamScore
        currentScore  = $CurrentAssessment.eamScore
        scoreDelta    = $CurrentAssessment.eamScore - $BaselineAssessment.eamScore
        addedCount    = @($events | Where-Object { $_.changeType -eq 'ADDED' }).Count
        removedCount  = @($events | Where-Object { $_.changeType -eq 'REMOVED' }).Count
        events        = $events.ToArray()
    }
}
