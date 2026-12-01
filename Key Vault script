<#
.SYNOPSIS
  Export Key Vault secret created / rotated / expiry dates across one or more subscriptions.

.DESCRIPTION
  READ-ONLY. Lists secret metadata only - secret values are never read.
  Interactive menu at start: enter subscription IDs/names, select from a list, or scan all.
  Output: one CSV with all secrets + a *_skipped.csv with vaults that could not be read (and why).

.NOTES
  Requires: Az.Accounts, Az.KeyVault
  RBAC vaults: Key Vault Reader | Access-policy vaults: Secrets "List" | Firewall vaults: allowed network
.EXAMPLE
  .\Export-KVSecretRotation.ps1                                   # interactive menu
  .\Export-KVSecretRotation.ps1 -Subscription "Sub-A","<sub-id>"  # skip menu
#>
param(
    [string[]]$Subscription,
    [int]$WarnDays = 30,
    [string]$OutFile = ".\kv-secret-rotation_$(Get-Date -Format yyyyMMdd_HHmm).csv"
)

$ErrorActionPreference = 'Stop'

if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }

$allSubs = @(Get-AzSubscription | Where-Object State -eq 'Enabled' | Sort-Object Name)
if (-not $allSubs) { throw "No enabled subscriptions visible to this account." }

# Match each input against subscription ID or name
function Resolve-Subs([string[]]$Inputs) {
    foreach ($i in $Inputs) {
        $t = $i.Trim()
        if (-not $t) { continue }
        $m = @($allSubs | Where-Object { $_.Id -eq $t -or $_.Name -eq $t })
        if     ($m.Count -eq 0) { Write-Warning "Not found: '$t'" }
        elseif ($m.Count -gt 1) { Write-Warning "Name '$t' matches $($m.Count) subscriptions - use the ID instead" }
        else                    { $m[0] }
    }
}

# ---------- Subscription selection ----------
if ($Subscription) {
    $targets = @(Resolve-Subs $Subscription)
}
else {
    Write-Host "`nSelect the subscription(s) to scan:" -ForegroundColor Cyan
    Write-Host "  1) Enter subscription ID(s) or name(s) (comma-separated)"
    Write-Host "  2) List available subscriptions and select by number"
    Write-Host "  3) All subscriptions ($($allSubs.Count))"

    switch ((Read-Host "Enter option (1/2/3)").Trim()) {
        '1' {
            $targets = @(Resolve-Subs ((Read-Host "Subscription ID(s) or name(s)") -split ','))
        }
        '2' {
            for ($n = 0; $n -lt $allSubs.Count; $n++) {
                Write-Host ("{0,3}) {1}  [{2}]" -f ($n + 1), $allSubs[$n].Name, $allSubs[$n].Id)
            }
            $picks = (Read-Host "Enter number(s), e.g. 1,3,5") -split ',' |
                     ForEach-Object { $_.Trim() } | Where-Object { $_ }
            $targets = @(foreach ($p in $picks) {
                if ($p -match '^\d+$' -and [int]$p -ge 1 -and [int]$p -le $allSubs.Count) { $allSubs[[int]$p - 1] }
                else { Write-Warning "Invalid number: $p" }
            })
        }
        '3'     { $targets = $allSubs }
        default { throw "Invalid option. Please choose 1, 2 or 3." }
    }
}

$targets = @($targets | Sort-Object Id -Unique)
if (-not $targets) { throw "No valid subscription selected." }

Write-Host "`nSelected ($($targets.Count)):" -ForegroundColor Cyan
$targets | ForEach-Object { Write-Host "  - $($_.Name)  [$($_.Id)]" }
if ((Read-Host "Proceed with the scan? (Y/N)").Trim() -notmatch '^[Yy]') { Write-Host "Operation cancelled by user."; return }

# ---------- Export ----------
$nowUtc  = (Get-Date).ToUniversalTime()
$skipped = [System.Collections.Generic.List[object]]::new()

$results = foreach ($sub in $targets) {
    Write-Host "`n>> $($sub.Name)" -ForegroundColor Cyan
    Set-AzContext -SubscriptionId $sub.Id -TenantId $sub.TenantId | Out-Null

    try { $vaults = @(Get-AzKeyVault) }
    catch { Write-Warning "Could not list vaults in $($sub.Name): $($_.Exception.Message)"; continue }
    Write-Host "   $($vaults.Count) vault(s)"

    foreach ($kv in $vaults) {
        try {
            $secrets = Get-AzKeyVaultSecret -VaultName $kv.VaultName
        }
        catch {
            $msg = $_.Exception.Message
            $reason = if     ($msg -match 'Client address is not authorized')      { 'Firewall/network' }
                      elseif ($msg -match 'does not have secrets list permission') { 'Access policy - no List' }
                      elseif ($msg -match 'readMetadata')                          { 'RBAC - no Key Vault Reader' }
                      else                                                         { 'Other' }
            Write-Warning "Skipping $($kv.VaultName): $reason"
            $skipped.Add([pscustomobject]@{
                SubscriptionName = $sub.Name
                SubscriptionId   = $sub.Id
                VaultName        = $kv.VaultName
                ResourceGroup    = $kv.ResourceGroupName
                Reason           = $reason
                Error            = ($msg -replace '\s+', ' ')
            })
            continue
        }

        foreach ($s in $secrets) {
            # Versions sorted newest first: [0] = last rotation, [-1] = original creation
            $versions = @(Get-AzKeyVaultSecret -VaultName $kv.VaultName -Name $s.Name -IncludeVersions |
                          Sort-Object Created -Descending)

            $daysToExpiry = if ($s.Expires) { [math]::Floor(($s.Expires - $nowUtc).TotalDays) } else { $null }
            $status = if     (-not $s.Expires)           { 'NoExpiry' }
                      elseif ($daysToExpiry -lt 0)        { 'Expired' }
                      elseif ($daysToExpiry -le $WarnDays) { "Expiring<${WarnDays}d" }
                      else                                { 'OK' }

            [pscustomobject]@{
                SubscriptionName   = $sub.Name
                SubscriptionId     = $sub.Id
                VaultName          = $kv.VaultName
                ResourceGroup      = $kv.ResourceGroupName
                SecretName         = $s.Name
                Enabled            = $s.Enabled
                ContentType        = $s.ContentType
                CreatedUtc         = $versions[-1].Created
                LastRotatedUtc     = if ($versions.Count -gt 1) { $versions[0].Created } else { $null }  # Empty = never rotated
                PreviousRotatedUtc = if ($versions.Count -gt 2) { $versions[1].Created } else { $null }
                VersionCount       = $versions.Count
                DaysSinceRotation  = [math]::Floor(($nowUtc - $versions[0].Created).TotalDays)
                ExpiresUtc         = $s.Expires
                DaysToExpiry       = $daysToExpiry
                Status             = $status
            }
        }
    }
}

# ---------- Output ----------
$results = @($results)
Write-Host ""
if ($results.Count) {
    $results | Sort-Object Status, DaysToExpiry | Export-Csv -Path $OutFile -NoTypeInformation
    Write-Host "Exported $($results.Count) secrets -> $OutFile" -ForegroundColor Green
    $results | Group-Object Status | Select-Object Name, Count | Format-Table -AutoSize
}
else {
    Write-Host "No secrets exported." -ForegroundColor Yellow
}

if ($skipped.Count) {
    $skippedFile = $OutFile -replace '\.csv$', '_skipped.csv'
    $skipped | Export-Csv -Path $skippedFile -NoTypeInformation
    Write-Host "Skipped $($skipped.Count) vault(s) -> $skippedFile" -ForegroundColor Yellow
    $skipped | Group-Object Reason | Select-Object Name, Count | Format-Table -AutoSize
}
