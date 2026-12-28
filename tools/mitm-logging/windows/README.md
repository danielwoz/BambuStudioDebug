# Windows capture path

Captures the genuine Bambu Windows network plugin's `api.bambulab.com` REST
traffic from BambuStudioDebug running on the Windows build VM (`winbuild`), in
the same wire-log schema as the Linux `wire_addon.py` path.

## Layout

- `capture_proxy.py` — Linux-side TLS-terminating proxy. Listens on
  `127.0.0.1:<port>`, accepts TLS with a capture leaf certificate, forwards
  HTTP/1.1 to `api.bambulab.com`, and appends wire-compatible NDJSON records.
- `make_capture_cert.sh` — creates the capture CA and the
  `api.bambulab.com` leaf certificate in a private runtime directory.
- `win_capture.ps1` — Windows-side script. Runs elevated in the interactive
  desktop session; maps `api.bambulab.com` to `127.0.0.2`, forwards
  `127.0.0.2:443` to the VM loopback tunnel port with `netsh portproxy`,
  trusts the capture CA, launches BambuStudioDebug with an optional isolated
  `--datadir`, stops it after `-Seconds`, and restores hosts/portproxy/CA.
- `capture_windows.sh` — Linux-side orchestrator. Ensures an interactive
  session, starts the proxy and an SSH reverse tunnel, uploads the CA/script
  and optional plugin DLLs, runs `win_capture.ps1` as a scheduled task with
  highest privileges, and collects the logs.

## Usage

1. Build BambuStudioDebug on the Windows VM and place the genuine Windows
  plugin DLLs in an isolated datadir's `plugins` directory (or pass
  `--plugin-dir`). The plugin package is the public OTA zip, e.g.
  `https://public-cdn.bblmw.com/upgrade/studio/plugins/02.09.02.50/8c6a3bef27/win_02.09.02.50.zip`.
2. Run from the Linux host with the `winbuild` credentials environment:

```bash
tools/mitm-logging/windows/capture_windows.sh \
  --studio 'W:\w\s\BambuStudioDebug\build\src\RelWithDebInfo\bambu-studio.exe' \
  --plugin-dir /path/to/win_02.09.02.50/extracted \
  --seconds 120
```

The first launch in an empty datadir copies the bundled preset profiles (about
a minute on the VM); use `--seconds 120` for that run. Later runs with the same
datadir reach the plugin quickly and `--seconds 45` is enough.

Before the first launch the orchestrator seeds a minimal checksummed
`BambuStudio.conf` in the isolated datadir with `version` equal to `version.inc`
and `ignore_module_cert = true`. Without the matching version, Studio treats
the new datadir as an old app version and deletes `plugins/` at startup; on the
VM, letting Studio validate the signed plugin DLL through WinTrust also stalled
startup, while skipping it let the plugin load and make its cloud request.

The first captured Windows flow is the genuine plugin's startup app-cert status
request, imported with:

```bash
python3 tools/mitm-logging/import_flow.py mitm-captures/windows/http_all.jsonl \
  --flow app_cert_status --model account --channel cloud --os windows \
  -o flow.json
```

Outputs land under `mitm-captures/windows/` (gitignored):
- `http_all.jsonl` — captured wire records; `vm_capture.log` — Windows
  setup/launch/cleanup log; `capture_proxy.log`, `ssh_tunnel.log` — proxy/tunnel
  diagnostics; `certs/` — capture CA/leaf key material (never commit).

Import a flow with the existing importer, marking the OS explicitly:

```bash
python3 tools/mitm-logging/import_flow.py mitm-captures/windows/http_all.jsonl \
  --flow <flow> --model <model> --os windows -o <fixture>/flow.json
```

Slot Windows fixtures under `tests/wire-fixtures/windows/...` in OBN. Note the
current OBN `wire_compliance_test` target is POSIX-only
(`if(OBN_BUILD_TESTS AND NOT WIN32)`); until the harness itself is ported to
Windows, Windows fixtures are capture/evidence artifacts rather than ctest
targets.

## Building BambuStudioDebug on winbuild

Two Windows-build fixes were needed in `build_win.bat`: VS Build Tools detection
(`vswhere -products *`) and using Strawberry Perl's `pkg-config.bat` instead of
the extensionless script CMake cannot launch. The FFmpeg prebuilt deps package
also ships `libav*.pc`/`libsw*.pc` with `prefix=./dist`; in the VM deps tree those
files were rewritten to `prefix=${pcfiledir}/../..` so `PkgConfig::LIBAV`
resolves. The build output lands at
`W:\w\s\BambuStudioDebug\build\src\RelWithDebInfo\bambu-studio.exe`.
CMake's multi-config DLL copy lands in `build\src\Release`; copy those 34
runtime DLLs beside `bambu-studio.exe` in `RelWithDebInfo` or the launcher exits
with `-1` (`BambuStudio.dll was not loaded`).

## Security

Raw captures contain live headers/tokens; never commit `mitm-captures/` or the
generated CA/leaf keys. `win_capture.ps1` restores the hosts file, removes its
portproxy rule and deletes the installed capture CA in a `finally` block.

## Runner-driven captures (no Studio GUI)

- `win_runner/` — MSVC port of OBN `tools/plugin_runner` for the genuine
  `bambu_networking.dll` (`build.cmd`, `/MD`, `ABI_VERSION=0x020902`).
  `compat/` maps `dlopen`/`dlsym` to `LoadLibraryExW`/`GetProcAddress` and
  supplies the few POSIX helpers the runner uses. Windows Studio headers are the
  default (`--os-type windows`, `--os-version` = host major.minor.build,
  `--language en-US`). `--abi-log PATH` writes abi_tap-schema NDJSON of the
  host->plugin calls and plugin->host reports (`win_tap.hpp`). `--action
  send_seq --seq-json F ...` publishes commands in order and waits for the
  reply carrying each `sequence_id`. Fast exit uses `TerminateProcess` so the
  plugin's teardown cannot lose logs.
- `win_tutk_probe/` — `tools/tutk_probe` against `BambuSource.dll`
  (UTF-16 logger, `WSAStartup` before LAN tunnels).
- `winrun.py` — runs one runner action over SSH in a fresh VM run directory,
  copies `runner.jsonl`/`abi.jsonl` back and removes the directory; printer
  credentials only travel in a per-run `.cmd`/URL file deleted with it.
- `win_http_suite.py` + `win_http_env.ps1` — capture proxy, reverse tunnel,
  hosts/portproxy/LocalMachine Root CA setup, runner actions, teardown with a
  status check.
- `ssdp_inject.ps1` — relays printer NOTIFY packets (from `ssdp_sniff.py`) to
  the VM's UDP 2021 listener; the VM is NATed and receives no LAN multicast.
- `build_windows_fixtures.py` — splits `send_seq` sessions per command and
  produces `windows/<ver>/<channel>/<model>/<flow>/flow.json` via
  `import_flow.py --os windows`, plus anonymized evidence flows.

## UI-driven captures with stock signed Bambu Studio

The genuine plugin only signs `print.*` commands (and the cloud only mints
camera URLs) when the host process and `BambuStudio.dll` are Bambu-signed, so
those flows are recorded by driving official Bambu Studio through its UI:

- `ui/ui_agent.ps1` + `ui/agent.cmd` — command loop running in the console
  session (scheduled task `/it`); `ui/ui.py` drops PowerShell snippets into it
  and fetches screenshots (private scratch only — they can show account data).
  `ui/UIA.psm1` is the shared UI Automation helper module.
- `lan_watch.py` — read-only LAN report watcher per printer (state changes,
  `dry_status` from AMS info bits 4..7, command replies with their echoed
  fields); the raw payload log carries access codes and stays private.
- `capture_env.py` — long-lived api.bambulab.com capture (proxy + tunnel +
  `win_http_env.ps1`) for a UI session, torn down on `<out>/stop`.
- `build_ui_evidence.py` — evidence fixtures from the watcher, the wire log and
  the UI click marks.

The portable official zip has no `mesa\opengl32.dll`; on a VM without OpenGL
3.2 Studio crashes in the setup wizard until the installer's Mesa DLL is placed
in `<install>\mesa\`. A login can be pre-seeded by running the runner's
`change_user` with `--data-dir` pointing at Studio's datadir (the plugin
persists the session there); delete that datadir afterwards.
