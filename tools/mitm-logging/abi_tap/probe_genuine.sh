#!/usr/bin/env bash
# Validate the ABI tap against the REAL genuine plugin without BambuStudio:
# drive a genuine bambu_network_* call and capture it, then import to a fixture.
#
# Default command is a READ-ONLY pushall (safe). See the SAFETY note in
# probe_genuine.cpp. Keep the obn_send_command stop kill-switch handy.
#
# Usage:
#   probe_genuine.sh <dev_id> <ip> <access_code> [genuine.so] [command_json]
#
# The genuine plugin and slicer cert directory can be overridden with
# BAMBU_CERT_DIR / BAMBU_CERT_FILE; by default version.inc and
# resources/cert/slicer_base64.cer are read from the bundle or repo root.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"

SLICER_VER=""
if [[ -f "$REPO_ROOT/version.inc" ]]; then
  SLICER_VER="$(sed -n 's/^set(SLIC3R_VERSION "\([^"]*\)").*/\1/p' "$REPO_ROOT/version.inc" 2>/dev/null | head -1 || true)"
fi
APP_PREFIX="${BAMBU_EXPECTED_PLUGIN_PREFIX:-${SLICER_VER:0:8}}"

find_default_plugin() {
  local prefix="$1" dir
  if [[ -n "$prefix" ]]; then
    for dir in "$HOME/.cache/bambu_extract_d/plugins/${prefix}"*/; do
      [[ -f "${dir}libbambu_networking.so" ]] && { printf '%s\n' "${dir}libbambu_networking.so"; return 0; }
    done
    return 0
  fi
  for dir in "$HOME/.cache/bambu_extract_d/plugins/"*/; do
    [[ -f "${dir}libbambu_networking.so" ]] && printf '%s\n' "${dir}libbambu_networking.so"
  done | sort -V | tail -1
}

DEV="${1:?dev_id}"; IP="${2:?ip}"; CODE="${3:?access_code}"
SO="${4:-$(find_default_plugin "$APP_PREFIX")}"
CMD="${5:-{\"pushing\":{\"sequence_id\":\"0\",\"command\":\"pushall\"}}}"

if [[ -z "$SO" || ! -f "$SO" ]]; then
  echo "[probe] ERROR: genuine plugin not found (version prefix ${APP_PREFIX:-any}); install it under $HOME/.cache/bambu_extract_d/plugins/ or pass its path as the 4th argument" >&2
  exit 1
fi

CERT_DIR="${BAMBU_CERT_DIR:-$REPO_ROOT/resources/cert}"
CERT_FILE="${BAMBU_CERT_FILE:-slicer_base64.cer}"
if [[ ! -f "$CERT_DIR/$CERT_FILE" ]]; then
  echo "[probe] ERROR: cert file not found: $CERT_DIR/$CERT_FILE (set BAMBU_CERT_DIR to a BambuStudio resources/cert directory)" >&2
  exit 1
fi

WORK="$(mktemp -d /tmp/abi_probe.XXXXXX)"
LOG="$WORK/abi_capture.jsonl"
g++ -shared -fPIC -O2 -std=c++17 -o "$WORK/abi_tap.so" "$HERE/abi_tap.cpp" -ldl
g++ -O2 -DNDEBUG -std=c++17 -o "$WORK/probe" "$HERE/probe_genuine.cpp" -ldl
mkdir -p "$WORK/cfg"

echo "[probe] driving GENUINE plugin ($SO) -> printer $IP; command: $CMD"
set +e
ABI_TAP_LOG="$LOG" LD_PRELOAD="$WORK/abi_tap.so" \
  BAMBU_CERT_DIR="$CERT_DIR" BAMBU_CERT_FILE="$CERT_FILE" \
  BAMBU_EXPECTED_PLUGIN_PREFIX="$APP_PREFIX" \
  timeout 45 "$WORK/probe" "$SO" "$WORK/cfg" "$DEV" "$IP" "$CODE" "$CMD" 2>&1 \
  | grep -viE 'open bamboo'
probe_rc=${PIPESTATUS[0]}
set -e

echo "[probe] captured ABI records:"
cat "$LOG" 2>/dev/null || true
echo "[probe] log at $LOG"
exit "$probe_rc"
