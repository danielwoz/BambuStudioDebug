# win_capture.ps1 - Windows-side setup for an api.bambulab.com capture.
#
# Run in an elevated interactive session on the Windows VM. It:
#   1. points api.bambulab.com at 127.0.0.2 (hosts file);
#   2. maps 127.0.0.2:443 to 127.0.0.1:<Port> with netsh portproxy (the Linux
#      capture proxy arrives here through an SSH reverse tunnel);
#   3. trusts the capture CA in the Windows Root stores;
#   4. launches BambuStudioDebug with an optional isolated --datadir;
#   5. stops it after -Seconds and restores hosts/portproxy/CAs in finally.
#
# It never reads or prints the capture proxy log: that stays on the Linux side.
param(
    [Parameter(Mandatory = $true)][string]$Studio,
    [string]$Datadir = '',
    [string]$CaCert = '',
    [int]$Port = 9443,
    [string]$OutDir = 'W:\w\capture\out',
    [int]$Seconds = 45
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$logPath = Join-Path $OutDir 'capture.log'
$script:ok = $false
$script:proc = $null
$script:hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$script:hostsOrig = $null
$script:thumb = $null
$script:proxyAdded = $false
$script:storeMachine = $false
$script:storeUser = $false
$script:certObj = $null

function Log([string]$m) {
    $line = (Get-Date).ToUniversalTime().ToString('o') + ' ' + $m
    Add-Content -Path $logPath -Value $line
    Write-Host $line
}

function Is-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal -ArgumentList $id
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-CaptureHosts {
    $script:hostsOrig = [System.IO.File]::ReadAllText($script:hostsPath)
    $body = [regex]::Replace($script:hostsOrig, "(?ms)^# BEGIN obn-wire-capture\r?\n.*?^# END obn-wire-capture\r?\n?", "")
    $block = "# BEGIN obn-wire-capture`r`n127.0.0.2 api.bambulab.com`r`n# END obn-wire-capture`r`n"
    [System.IO.File]::WriteAllText($script:hostsPath, $body + $block)
    & ipconfig.exe /flushdns | Out-Null
    Log 'hosts: api.bambulab.com -> 127.0.0.2'
}

function Remove-CaptureHosts {
    if ($script:hostsOrig -ne $null) {
        try {
            [System.IO.File]::WriteAllText($script:hostsPath, $script:hostsOrig)
            & ipconfig.exe /flushdns | Out-Null
            Log 'hosts restored'
        } catch {
            Log ('hosts restore failed: ' + $_.Exception.Message)
        }
        $script:hostsOrig = $null
    }
}

function Set-CapturePortProxy {
    & netsh.exe interface portproxy delete v4tov4 listenaddress=127.0.0.2 listenport=443 2>$null | Out-Null
    $out = & netsh.exe interface portproxy add v4tov4 listenaddress=127.0.0.2 listenport=443 connectaddress=127.0.0.1 connectport=$Port 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ('netsh portproxy failed: ' + ($out -join ' '))
    }
    $script:proxyAdded = $true
    Log ('portproxy: 127.0.0.2:443 -> 127.0.0.1:' + $Port)
}

function Remove-CapturePortProxy {
    if ($script:proxyAdded) {
        & netsh.exe interface portproxy delete v4tov4 listenaddress=127.0.0.2 listenport=443 2>$null | Out-Null
        Log 'portproxy removed'
        $script:proxyAdded = $false
    }
}

function Set-CaptureCA([string]$path) {
    if (-not $path) { throw 'CaCert is required' }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw ('CA cert missing: ' + $path) }
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $path
    $script:certObj = $cert
    $script:thumb = $cert.Thumbprint
    & certutil.exe -addstore -f Root $path | Out-Null
    $script:storeMachine = ($LASTEXITCODE -eq 0)
    try {
        $us = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList 'Root', 'CurrentUser'
        $us.Open('ReadWrite')
        $us.Add($cert)
        $us.Close()
        $script:storeUser = $true
    } catch {
        $script:storeUser = $false
    }
    Log ('CA installed thumb=' + $script:thumb + ' machine=' + $script:storeMachine + ' user=' + $script:storeUser)
    if (-not ($script:storeMachine -or $script:storeUser)) {
        throw 'certutil failed to install the capture CA'
    }
}

function Remove-CaptureCA {
    if ($script:thumb) {
        if ($script:storeMachine) { & certutil.exe -delstore Root $script:thumb 2>$null | Out-Null }
        if ($script:storeUser -and $script:certObj -ne $null) {
            try {
                $us = New-Object System.Security.Cryptography.X509Certificates.X509Store -ArgumentList 'Root', 'CurrentUser'
                $us.Open('ReadWrite')
                $us.Remove($script:certObj)
                $us.Close()
            } catch {}
        }
        Log ('CA removed thumb=' + $script:thumb)
        $script:thumb = $null
        $script:storeMachine = $false
        $script:storeUser = $false
        $script:certObj = $null
    }
}

try {
    Log ('mode admin=' + (Is-Admin) + ' port=' + $Port + ' studio=' + $Studio)
    if (-not (Is-Admin)) { throw 'win_capture.ps1 must run elevated (Administrator)' }
    if (-not (Test-Path -LiteralPath $Studio -PathType Leaf)) { throw ('Studio binary missing: ' + $Studio) }
    if ($Datadir) {
        $plugin = Join-Path $Datadir 'plugins\bambu_networking.dll'
        Log ('datadir=' + $Datadir + ' plugin_present=' + (Test-Path -LiteralPath $plugin -PathType Leaf))
    }

    Set-CaptureHosts
    Set-CapturePortProxy
    Set-CaptureCA $CaCert

    $argList = @()
    if ($Datadir) { $argList += @('--datadir', $Datadir) }
    Log ('launching ' + $Studio + ' args=' + ($argList -join ' '))
    $studioDir = Split-Path -Parent $Studio
    if ($argList.Count -gt 0) {
        $script:proc = Start-Process -FilePath $Studio -ArgumentList $argList -WorkingDirectory $studioDir -PassThru
    } else {
        $script:proc = Start-Process -FilePath $Studio -WorkingDirectory $studioDir -PassThru
    }
    Log ('studio pid=' + $script:proc.Id)
    if ($script:proc.WaitForExit($Seconds * 1000)) {
        Log ('studio exited code=' + $script:proc.ExitCode)
    } else {
        & taskkill.exe /PID $script:proc.Id /T /F 2>$null | Out-Null
        Log ('studio stopped after ' + $Seconds + ' s')
    }
    $script:proc = $null
    $script:ok = $true
} catch {
    Log ('ERROR: ' + $_.Exception.Message)
} finally {
    if ($script:proc -ne $null) {
        try { & taskkill.exe /PID $script:proc.Id /T /F 2>$null | Out-Null } catch {}
        $script:proc = $null
    }
    Remove-CapturePortProxy
    Remove-CaptureHosts
    Remove-CaptureCA
}

if ($script:ok) { Log 'CAPTURE-DONE ok'; exit 0 }
Log 'CAPTURE-DONE failed'
exit 1
