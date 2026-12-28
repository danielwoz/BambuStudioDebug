#!/usr/bin/env bash
# Windows capture orchestrator for BambuStudioDebug on the winbuild VM.
#
#   tools/mitm-logging/windows/capture_windows.sh [--studio PATH] [--datadir PATH]
#       [--plugin-dir DIR] [--port 9443] [--seconds 45] [--out DIR]
#       [--no-ensure-session] [--flow-args ...]
#
# It starts a TLS-terminating capture proxy on this Linux host, opens an SSH
# reverse tunnel from the Windows VM to it, installs the capture CA and hosts
# redirect on the VM (via win_capture.ps1 in the interactive session), launches
# BambuStudioDebug, and stops everything again. The resulting NDJSON log is on
# the Linux side under --out (default mitm-captures/windows).
#
# Requires the homelab winbuild CLI/credentials environment; override with
# WINBUILD_HOST, WINBUILD_KEY, WINBUILD_KNOWN_HOSTS, WINBUILD_PW_FILE.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"

NS="${WINBUILD_NS:-winbuild}"
VM="${WINBUILD_VM:-winbuild}"
RUN_USER="${WINBUILD_USER:-builder}"
KEY="${WINBUILD_KEY:-/mnt/cephfs/ssd/homelab/.credentials/winbuild/id_ed25519}"
KNOWN_HOSTS="${WINBUILD_KNOWN_HOSTS:-/mnt/cephfs/ssd/homelab/k8s/winbuild.known_hosts}"
PW_FILE="${WINBUILD_PW_FILE:-/mnt/cephfs/ssd/homelab/.credentials/winbuild/builder-password}"

STUDIO='W:\w\s\BambuStudioDebug\build\src\RelWithDebInfo\bambu-studio.exe'
DATADIR=''
PLUGIN_DIR=''
PORT="${WIN_CAPTURE_PORT:-9443}"
SECONDS_WAIT="${WIN_CAPTURE_SECONDS:-45}"
OUT="${WIN_CAPTURE_OUT:-$REPO_ROOT/mitm-captures/windows}"
LOG_NAME="${WIN_CAPTURE_LOG:-http_all.jsonl}"
ENSURE_SESSION=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --studio) STUDIO="$2"; shift 2 ;;
    --datadir) DATADIR="$2"; shift 2 ;;
    --plugin-dir) PLUGIN_DIR="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --seconds) SECONDS_WAIT="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --log) LOG_NAME="$2"; shift 2 ;;
    --no-ensure-session) ENSURE_SESSION=0; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \?//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ "$STUDIO" == *\\* ]] || STUDIO="W:\\$STUDIO"
[[ -z "$PLUGIN_DIR" || -d "$PLUGIN_DIR" ]] || { echo "plugin dir missing: $PLUGIN_DIR" >&2; exit 2; }
if [[ -n "$PLUGIN_DIR" && -z "$DATADIR" ]]; then DATADIR='W:\w\capture\datadir'; fi

SCRATCH="$(mktemp -d)"
PROXY_PID='' TUNNEL_PID=''
cleanup() {
  [[ -z "$TUNNEL_PID" ]] || kill "$TUNNEL_PID" 2>/dev/null || true
  [[ -z "$PROXY_PID" ]] || kill "$PROXY_PID" 2>/dev/null || true
  rm -rf "$SCRATCH"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

log() { printf '[capture-win] %s\n' "$*"; }
die() { printf '[capture-win] ERROR: %s\n' "$*" >&2; exit "${2:-1}"; }

HOST="${WINBUILD_HOST:-}"
if [[ -z "$HOST" ]]; then
  HOST=$(kubectl -n "$NS" get vmi "$VM" -o jsonpath='{.status.interfaces[0].ipAddress}' 2>/dev/null || true)
fi
[[ -n "$HOST" ]] || die 'cannot find winbuild VM IP' 3
[[ -f "$KEY" ]] || die "SSH key missing: $KEY" 3
[[ -f "$KNOWN_HOSTS" ]] || die "known_hosts missing: $KNOWN_HOSTS" 3

SSH=(ssh -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o HostKeyAlias=winbuild -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS")
SCP=(scp -q -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o HostKeyAlias=winbuild -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS")
gssh() { "${SSH[@]}" "$RUN_USER@$HOST" "$@"; }

session_active() {
  local out
  out=$(gssh 'qwinsta' 2>/dev/null) || return 1
  printf '%s\n' "$out" | grep -Eq 'console +'"$RUN_USER"' +[0-9]+ +Active'
}

ensure_session() {
  if session_active; then return 0; fi
  [[ "$ENSURE_SESSION" == 1 ]] || die 'no interactive desktop session and --no-ensure-session set' 3
  [[ -f "$PW_FILE" ]] || die "no console session and password file missing: $PW_FILE" 3
  log 'no interactive session; writing autologon and rebooting the VM'
  python3 -I - "$PW_FILE" > "$SCRATCH/autologon.ps1" <<'PY'
import sys
pw = open(sys.argv[1]).read().strip().replace("'", "''")
print("""$ErrorActionPreference = 'Stop'
$w = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'
Set-ItemProperty -Path $w -Name AutoAdminLogon -Value '1' -Type String
Set-ItemProperty -Path $w -Name DefaultDomainName -Value '.' -Type String
Set-ItemProperty -Path $w -Name DefaultUserName -Value '%s' -Type String
Set-ItemProperty -Path $w -Name DefaultPassword -Value '%s' -Type String
Remove-ItemProperty -Path $w -Name AutoLogonCount -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $PSCommandPath -Force
""" % ('builder', pw))
PY
  gssh 'if not exist C:\winbuild\tmp mkdir C:\winbuild\tmp' >/dev/null 2>&1 || true
  "${SCP[@]}" "$SCRATCH/autologon.ps1" "$RUN_USER@$HOST:C:/winbuild/tmp/autologon.ps1"
  gssh 'powershell -NoProfile -ExecutionPolicy Bypass -File C:/winbuild/tmp/autologon.ps1' >/dev/null
  gssh 'shutdown /r /t 5 /f' >/dev/null 2>&1 || true
  local i
  for i in $(seq 1 100); do
    sleep 5
    session_active && { log 'interactive session ready'; return 0; }
  done
  die 'no console session 8 minutes after reboot' 3
}

ps_encoded() {
  python3 -I - "$1" <<'PY'
import base64, sys
print(base64.b64encode(sys.argv[1].encode('utf-16le')).decode())
PY
}

ensure_session

mkdir -p "$OUT"
chmod 700 "$OUT"
CERT_DIR="$OUT/certs"
log 'generating capture CA and api.bambulab.com leaf certificate'
"$HERE/make_capture_cert.sh" "$CERT_DIR" >/dev/null
LOG_PATH="$OUT/$LOG_NAME"

log "starting capture proxy on 127.0.0.1:$PORT"
python3 -I "$HERE/capture_proxy.py" \
  --port "$PORT" --cert "$CERT_DIR/leaf.crt" --key "$CERT_DIR/leaf.key" \
  --out "$LOG_PATH" >"$OUT/capture_proxy.log" 2>&1 &
PROXY_PID=$!
# Wait until the local listener is up (connection succeeds or listener exists).
python3 -I - "$PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(100):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            sys.exit(0)
    except OSError:
        time.sleep(0.1)
print(f"proxy not listening on port {port}", file=sys.stderr)
sys.exit(1)
PY
log "opening SSH reverse tunnel: VM 127.0.0.1:$PORT -> Linux proxy"
"${SSH[@]}" -N -T -o ExitOnForwardFailure=yes \
  -R "127.0.0.1:$PORT:127.0.0.1:$PORT" "$RUN_USER@$HOST" >"$OUT/ssh_tunnel.log" 2>&1 &
TUNNEL_PID=$!
sleep 2
kill -0 "$TUNNEL_PID" 2>/dev/null || die "reverse SSH tunnel exited: $(tail -2 "$OUT/ssh_tunnel.log" 2>/dev/null)" 4

log 'uploading capture script and CA to the VM'
gssh 'if not exist W:\w\capture\files mkdir W:\w\capture\files' >/dev/null
gssh 'if not exist W:\w\capture\out mkdir W:\w\capture\out' >/dev/null
gssh 'if exist W:\w\capture\out\capture.log del /q W:\w\capture\out\capture.log' >/dev/null 2>&1 || true
"${SCP[@]}" "$CERT_DIR/ca.cer" "$HERE/win_capture.ps1" "$RUN_USER@$HOST:W:/w/capture/files/"

DATADIR_SLASH=''
if [[ -n "$DATADIR" ]]; then DATADIR_SLASH=${DATADIR//\\//}; fi

if [[ -n "$PLUGIN_DIR" ]]; then
  PLUGIN_WIN="${DATADIR}\\plugins"
  PLUGIN_SLASH="$DATADIR_SLASH/plugins"
  log "uploading plugin DLLs from $PLUGIN_DIR into $PLUGIN_WIN"
  gssh "if not exist \"$PLUGIN_WIN\" mkdir \"$PLUGIN_WIN\"" >/dev/null
  "${SCP[@]}" -r "$PLUGIN_DIR"/. "$RUN_USER@$HOST:$PLUGIN_SLASH/"
fi

if [[ -n "$DATADIR" ]]; then
  # First launch in an empty datadir would treat the missing config as an old
  # app version and delete plugins/ before loading them; seed a minimal,
  # checksummed config with the current app version and ignore_module_cert.
  APP_KEY=$(sed -n 's/^set(SLIC3R_APP_KEY "\([^"]*\)")/\1/p' "$REPO_ROOT/version.inc" | head -1)
  APP_VER=$(sed -n 's/^set(SLIC3R_VERSION "\([^"]*\)")/\1/p' "$REPO_ROOT/version.inc" | head -1)
  APP_KEY=${APP_KEY:-BambuStudio}
  APP_VER=${APP_VER:-02.09.02.65}
  CONF_NAME="${APP_KEY}.conf"
  CONF_WIN="${DATADIR}\\${CONF_NAME}"
  EXISTS=$(gssh "if exist \"$CONF_WIN\" (echo EXISTS) else (echo MISSING)" 2>/dev/null | tr -d '\r' | tail -1 || true)
  if [[ "$EXISTS" == MISSING ]]; then
    python3 -I - "$APP_VER" > "$SCRATCH/$CONF_NAME" <<'PYCONF'
import hashlib, json, sys
j = {"app": {"ignore_module_cert": True, "version": sys.argv[1]}}
s = json.dumps(j, indent=4)
md5 = hashlib.md5(s.encode()).hexdigest().upper()
print(s)
print("# MD5 checksum " + md5)
PYCONF
    gssh "if not exist \"$DATADIR\" mkdir \"$DATADIR\"" >/dev/null 2>&1 || true
    "${SCP[@]}" "$SCRATCH/$CONF_NAME" "$RUN_USER@$HOST:$DATADIR_SLASH/$CONF_NAME"
    log "seeded $CONF_WIN (version=$APP_VER ignore_module_cert=true)"
  else
    log "using existing $CONF_WIN"
  fi
fi

# Wrapper batch avoids quoting the PowerShell arguments inside schtasks /tr.
EXTRA_DATADIR=''
if [[ -n "$DATADIR" ]]; then EXTRA_DATADIR=" -Datadir \"$DATADIR\""; fi
cat > "$SCRATCH/run_capture.cmd" <<EOF
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "W:\\w\\capture\\files\\win_capture.ps1" -Studio "$STUDIO" -Port $PORT -CaCert "W:\\w\\capture\\files\\ca.cer" -OutDir "W:\\w\\capture\\out" -Seconds $SECONDS_WAIT$EXTRA_DATADIR
exit /b %ERRORLEVEL%
EOF
"${SCP[@]}" "$SCRATCH/run_capture.cmd" "$RUN_USER@$HOST:W:/w/capture/files/"

log 'starting capture in the interactive desktop session'
PS_ENC=$(ps_encoded "schtasks /delete /tn WinbuildCapture /f 2>\$null | Out-Null; schtasks /create /tn WinbuildCapture /tr 'cmd.exe /c W:\\w\\capture\\files\\run_capture.cmd' /sc once /st 00:00 /it /f /rl highest | Out-Null; schtasks /run /tn WinbuildCapture | Out-Null; Write-Output 'task started'")
gssh "powershell -NoProfile -EncodedCommand $PS_ENC" 2>/dev/null | tail -1 || true

deadline=$((SECONDS + SECONDS_WAIT + 90))
done_marker=''
while (( SECONDS < deadline )); do
  sleep 5
  marker=$(gssh 'findstr /c:"CAPTURE-DONE" W:\w\capture\out\capture.log 2>nul' 2>/dev/null | tr -d '\r' || true)
  if [[ -n "$marker" ]]; then done_marker="$marker"; break; fi
done
gssh 'schtasks /delete /tn WinbuildCapture /f' >/dev/null 2>&1 || true
"${SCP[@]}" "$RUN_USER@$HOST:W:/w/capture/out/capture.log" "$OUT/vm_capture.log" 2>/dev/null || true
if [[ -n "$DATADIR" ]]; then "${SCP[@]}" -r "$RUN_USER@$HOST:W:/w/capture/datadir/log" "$OUT/vm_datadir_log" 2>/dev/null || true; fi
if [[ -z "$done_marker" ]]; then
  die "capture did not finish within $((SECONDS_WAIT + 90)) s; see $OUT/vm_capture.log" 5
fi
log "VM capture result: $done_marker"

# Stop tunnel/proxy before summarizing.
kill "$TUNNEL_PID" 2>/dev/null || true; TUNNEL_PID=''
kill "$PROXY_PID" 2>/dev/null || true; PROXY_PID=''
sleep 1

lines=0
[[ -f "$LOG_PATH" ]] && lines=$(grep -c '"method"' "$LOG_PATH" 2>/dev/null || true)
tls_err=0
[[ -f "$LOG_PATH" ]] && tls_err=$(grep -c 'tls_accept\|upstream_error' "$LOG_PATH" 2>/dev/null || true)
log "wire log: $LOG_PATH ($lines HTTP record(s), $tls_err error record(s))"
log "VM log:  $OUT/vm_capture.log"
log "next: python3 \"$REPO_ROOT/tools/mitm-logging/import_flow.py\" \"$LOG_PATH\" --flow <flow> --model <model> --os windows -o flow.json"
if (( lines == 0 )); then
  log 'no HTTP records captured; inspect vm_capture.log and capture_proxy.log (TLS trust/redirect or no traffic)'
fi
