#!/usr/bin/env bash
# Build + run the ABI-tap smoke test (no GUI / no login). Proves interposition,
# arg unpacking, and forwarding. If a genuine plugin path is given (or a
# version-matched cache plugin exists) it also probes the real module's
# get_version through the tap.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
WORK="$(mktemp -d /tmp/abi_tap_smoke.XXXXXX)"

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

GENUINE="${1:-$(find_default_plugin "$APP_PREFIX")}"
if [[ -z "$GENUINE" ]]; then
  GENUINE="$(find_default_plugin "")"
fi

echo "[smoke] building tap, stub, test"
g++ -shared -fPIC -O2 -std=c++17 -o "$WORK/abi_tap.so"     "$HERE/abi_tap.cpp"     -ldl
g++ -shared -fPIC -O2 -std=c++17 -o "$WORK/stub_plugin.so" "$HERE/stub_plugin.cpp"
g++ -O2 -std=c++17 -I"$HERE" -o "$WORK/smoke_test"         "$HERE/smoke_test.cpp"  -ldl

export ABI_TAP_LOG="$WORK/abi_tap.jsonl"
export STUB_RECORD="$WORK/stub_record.txt"
: > "$ABI_TAP_LOG"; : > "$STUB_RECORD"

GEN_ARG=""
if [[ -n "$GENUINE" && -f "$GENUINE" ]]; then
  GEN_ARG="$GENUINE"
  echo "[smoke] genuine plugin: $GENUINE"
else
  echo "[smoke] no genuine plugin (Part B skipped)"
fi

echo "[smoke] running with LD_PRELOAD=abi_tap.so"
LD_PRELOAD="$WORK/abi_tap.so" "$WORK/smoke_test" "$WORK/stub_plugin.so" $GEN_ARG || true

echo
echo "=== tap log ($ABI_TAP_LOG) ==="
cat "$ABI_TAP_LOG"
echo "=== stub received (forwarding fidelity) ==="
cat "$STUB_RECORD"

echo
echo "[smoke] artifacts in $WORK"
