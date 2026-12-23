function ConvertTo-TierHtmlEncoded {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function Get-TierSeverityRank {
    param([string]$Severity)
    switch ($Severity) {
        'Critical' { return 4 }
        'High'     { return 3 }
        'Medium'   { return 2 }
        'Low'      { return 1 }
        default    { return 0 }
    }
}

function Protect-TierText {
    param([AllowNull()][string]$Text)
    if (-not $Text) { return $Text }
    $emailRegex = [regex]'(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b'
    $Text = $emailRegex.Replace($Text, {
        param($m)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $b = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($m.Value.ToLowerInvariant()))
        "id-$(([System.BitConverter]::ToString($b) -replace '-','').Substring(0,6).ToLowerInvariant())@redacted.local"
    })
    $guidRegex = [regex]'(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b'
    $Text = $guidRegex.Replace($Text, {
        param($m)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $b = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($m.Value.ToLowerInvariant()))
        "00000000-0000-0000-0000-$(([System.BitConverter]::ToString($b) -replace '-','').Substring(0,12).ToLowerInvariant())"
    })
    return $Text
}

function Resolve-TierWaivers {
    param(
        [object[]]$Findings,
        [AllowNull()][object[]]$Waivers,
        [datetime]$ReferenceDate = (Get-Date).ToUniversalTime()
    )
    if (-not $Findings) { return @() }
    if (-not $Waivers) { return @($Findings) }

    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $Findings) {
        $match = $null
        $expired = $false
        foreach ($w in $Waivers) {
            if ($w.ruleId -ne $f.ruleId) { continue }
            if ($w.resourceId -ne '*' -and $w.resourceId -ne $f.resourceId) { continue }
            $match = $w
            if ($w.PSObject.Properties['expiresOn'] -and $w.expiresOn) {
                if ([datetime]::Parse([string]$w.expiresOn).ToUniversalTime() -lt $ReferenceDate) {
                    $expired = $true
                }
            }
            break
        }
        $copy = [pscustomobject]@{}
        foreach ($p in $f.PSObject.Properties) { $copy | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value }
        if ($match -and -not $expired) {
            $copy.status = 'Waived'
            $copy | Add-Member -NotePropertyName 'waiverOwner' -NotePropertyValue $match.owner -Force
            $copy | Add-Member -NotePropertyName 'waiverReason' -NotePropertyValue $match.reason -Force
            $copy | Add-Member -NotePropertyName 'waiverExpiresOn' -NotePropertyValue $match.expiresOn -Force
        }
        elseif ($match -and $expired) {
            $copy | Add-Member -NotePropertyName 'waiverExpired' -NotePropertyValue $true -Force
            $copy | Add-Member -NotePropertyName 'waiverOwner' -NotePropertyValue $match.owner -Force
            $copy | Add-Member -NotePropertyName 'waiverExpiresOn' -NotePropertyValue $match.expiresOn -Force
        }
        $out.Add($copy)
    }
    return $out.ToArray()
}
