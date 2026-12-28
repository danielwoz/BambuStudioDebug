# ui_agent.ps1 - runs in the interactive console session (scheduled task /it) and
# executes PowerShell command files dropped into <Root>\cmd by the Linux driver,
# one at a time in name order, dot-sourced so state ($studio, ...) persists.
# Output of each command goes to <Root>\out\<name>.txt. Exits when <Root>\stop exists.
param([string]$Root = 'W:\w\official\ui')
$ErrorActionPreference = 'Continue'
Import-Module (Join-Path $Root 'UIA.psm1') -Force -DisableNameChecking
$cmd = Join-Path $Root 'cmd'
$out = Join-Path $Root 'out'
New-Item -ItemType Directory -Force -Path $cmd, $out | Out-Null
$sid = [Diagnostics.Process]::GetCurrentProcess().SessionId
Add-Content -Path (Join-Path $out 'agent.log') -Value ("agent started " + (Get-Date -Format o) + " session=" + $sid)
while (-not (Test-Path (Join-Path $Root 'stop'))) {
    foreach ($f in (Get-ChildItem -Path $cmd -Filter '*.ps1' | Sort-Object Name)) {
        $name = $f.BaseName
        $r = try { . $f.FullName 2>&1 | Out-String -Width 400 } catch { 'ERROR: ' + $_.Exception.Message }
        Set-Content -Path (Join-Path $out ($name + '.txt')) -Value $r -Encoding UTF8
        Remove-Item -LiteralPath $f.FullName -Force
    }
    Start-Sleep -Milliseconds 250
}
Add-Content -Path (Join-Path $out 'agent.log') -Value ("agent stopped " + (Get-Date -Format o))
