# win_http_env.ps1 - set up or tear down the api.bambulab.com capture redirect
# on the Windows VM for runner-driven (non-GUI) captures.
#
#   -Mode setup    : hosts api.bambulab.com -> 127.0.0.2, netsh portproxy
#                    127.0.0.2:443 -> 127.0.0.1:<Port> (SSH reverse tunnel to the
#                    Linux capture_proxy.py), capture CA into the LocalMachine Root store.
#   -Mode teardown : remove the hosts block, the portproxy rule and every
#                    "OBN Wire Capture CA" certificate from the LocalMachine Root store.
#   -Mode status   : print what is currently installed.
#
# Must run elevated. Teardown is idempotent and does not depend on setup state.
param(
    [Parameter(Mandatory = $true)][ValidateSet('setup', 'teardown', 'status')][string]$Mode,
    [string]$CaCert = '',
    [int]$Port = 9443
)
$ErrorActionPreference = 'Stop'
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$caSubject = 'CN=OBN Wire Capture CA'
$blockRe = "(?ms)^# BEGIN obn-wire-capture\r?\n.*?^# END obn-wire-capture\r?\n?"

function Remove-Hosts {
    $orig = [System.IO.File]::ReadAllText($hostsPath)
    $body = [regex]::Replace($orig, $blockRe, '')
    if ($body -ne $orig) { [System.IO.File]::WriteAllText($hostsPath, $body) }
    & ipconfig.exe /flushdns | Out-Null
}
function Remove-Proxy {
    & netsh.exe interface portproxy delete v4tov4 listenaddress=127.0.0.2 listenport=443 2>$null | Out-Null
}
# LocalMachine only: CurrentUser Root changes raise a confirmation dialog that
# a non-interactive SSH session cannot answer.
function Remove-CAs {
    foreach ($loc in 'LocalMachine') {
        $st = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList 'Root', $loc
        $st.Open('ReadWrite')
        foreach ($c in @($st.Certificates | Where-Object { $_.Subject -eq $caSubject })) { $st.Remove($c) }
        $st.Close()
    }
}
function Show-Status {
    $h = [System.IO.File]::ReadAllText($hostsPath)
    $hosts = [regex]::IsMatch($h, $blockRe)
    $pp = (& netsh.exe interface portproxy show v4tov4 | Select-String '127.0.0.2') -ne $null
    $cas = 0
    foreach ($loc in 'LocalMachine', 'CurrentUser') {
        $cas += @(Get-ChildItem ("Cert:\" + $loc + "\Root") | Where-Object { $_.Subject -eq $caSubject }).Count
    }
    Write-Output ("STATUS hosts_block=" + $hosts + " portproxy=" + $pp + " capture_cas=" + $cas)
}

switch ($Mode) {
    'setup' {
        try {
            Remove-Hosts; Remove-Proxy; Remove-CAs
            $orig = [System.IO.File]::ReadAllText($hostsPath)
            $block = "# BEGIN obn-wire-capture`r`n127.0.0.2 api.bambulab.com`r`n# END obn-wire-capture`r`n"
            [System.IO.File]::WriteAllText($hostsPath, $orig + $block)
            & ipconfig.exe /flushdns | Out-Null
            $out = & netsh.exe interface portproxy add v4tov4 listenaddress=127.0.0.2 listenport=443 connectaddress=127.0.0.1 connectport=$Port 2>&1
            if ($LASTEXITCODE -ne 0) { throw ('portproxy: ' + ($out -join ' ')) }
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $CaCert
            foreach ($loc in 'LocalMachine') {
                $st = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList 'Root', $loc
                $st.Open('ReadWrite'); $st.Add($cert); $st.Close()
            }
            Show-Status
        } catch {
            Write-Output ('SETUP-FAILED ' + $_.Exception.Message)
            Remove-Hosts; Remove-Proxy; Remove-CAs
            exit 1
        }
    }
    'teardown' { Remove-Hosts; Remove-Proxy; Remove-CAs; Show-Status }
    'status' { Show-Status }
}
