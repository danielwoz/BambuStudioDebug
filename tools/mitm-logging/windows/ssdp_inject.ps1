# ssdp_inject.ps1 - replay printer SSDP NOTIFY packets (captured on the LAN by
# ssdp_sniff.py) to the local plugin discovery listener. The winbuild VM sits
# behind NAT and receives no LAN multicast, so discovery packets are relayed.
# Input: one base64-encoded packet per line.
param([Parameter(Mandatory = $true)][string]$Packets, [int]$Rounds = 8,
      [int]$IntervalMs = 2000, [int]$DelayMs = 9000, [int]$Port = 2021,
      [string[]]$Targets = @('239.255.255.250', '127.0.0.1'))
$Targets = @($Targets | ForEach-Object { $_ -split "," } | Where-Object { $_ })
Start-Sleep -Milliseconds $DelayMs
$pk = Get-Content -LiteralPath $Packets | Where-Object { $_ } | ForEach-Object { ,([Convert]::FromBase64String($_)) }
$u = New-Object System.Net.Sockets.UdpClient
for ($i = 0; $i -lt $Rounds; $i++) {
    foreach ($t in $Targets) {
        foreach ($b in $pk) { [void]$u.Send($b, $b.Length, $t, $Port) }
    }
    Start-Sleep -Milliseconds $IntervalMs
}
$u.Close()
Write-Output ("INJECTED rounds=" + $Rounds + " packets=" + $pk.Count)
