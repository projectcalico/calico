# DO NOT MERGE: simulate the CNI's delete/recreate gap by removing Calico_ep.
$ErrorActionPreference = 'Continue'
Import-Module HostNetworkingService -ErrorAction SilentlyContinue
$eps = @(Get-HnsEndpoint -ErrorAction SilentlyContinue | Where-Object Name -EQ 'Calico_ep')
if ($eps.Count -gt 0) {
    foreach ($ep in $eps) {
        Write-Host "Removing Calico_ep $($ep.ID) ip=$($ep.IPAddress) remote=$($ep.IsRemoteEndpoint)"
        $ep | Remove-HnsEndpoint
    }
} else {
    Write-Host "Get-HnsEndpoint found no Calico_ep; falling back to hnsdiag"
    $out = hnsdiag list endpoints
    $out | ForEach-Object { Write-Host $_ }
    $id = $null
    foreach ($line in $out) {
        if ($line -match '([0-9a-fA-F-]{36})') { $id = $Matches[1] }
        if ($line -match 'Calico_ep' -and $id) { Write-Host "hnsdiag delete endpoints $id"; hnsdiag delete endpoints $id; break }
    }
}
Write-Host "Endpoints after removal:"
hnsdiag list endpoints
