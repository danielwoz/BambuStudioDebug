#!/usr/bin/env python3
"""Capture the genuine Windows plugin's api.bambulab.com requests for
runner-driven actions (no Studio GUI).

Linux side: capture CA + leaf (make_capture_cert.sh), capture_proxy.py on
127.0.0.1:<port>, SSH reverse tunnel to the VM's 127.0.0.1:<port>.
VM side: win_http_env.ps1 setup (hosts + portproxy + LocalMachine Root CA),
win_runner.exe actions, then win_http_env.ps1 teardown in `finally` with a
status check that must report nothing installed.

With --session LOCAL_JSON the Studio change_user envelope is staged in a
private VM directory for the duration of the run (winrun.stage_session) and
removed afterwards; every action then runs logged in.

camera_<PRINTER> actions mint a camera URL through the cloud (connect_server,
add_subscribe, get_camera_url) and immediately open it with win_tutk_probe;
the raw URL only exists inside the VM run directory, which is deleted.

Usage: win_http_suite.py <raw-dir> [action ...] [--session FILE]
"""
import argparse
import json
import os
import subprocess
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from winrun import WinRun, KEY, KNOWN_HOSTS, VM_ROOT  # noqa: E402

VM_FILES = r"W:\w\capture\files"
VM_PLUGINS = r"W:\w\capture\datadir\plugins"
VM_PROBE = r"W:\w\capture\win_tutk_probe\win_tutk_probe.exe"
FW = {"H2S": "01.03.00.00", "H2D": "01.04.20.00", "A1": "01.05.00.00"}


def action_table(wr):
    h2s = wr.p["H2S"]["real_dev_id"]
    return {
        "update_cert": (["update_cert"], None),
        "auth_probe": (["auth_probe"], None),
        "http_probe": (["http_probe", "--task-id", "1114566547"], None),
        "mw_probe": (["mw_probe", "--task-id", "1114566547", "--instance-id", "390100",
                      "--design-id", "478834"], None),
        "filament_probe": (["filament_probe", "--fil-read-only", "--slot-dev-id", h2s,
                            "--slot-ams-sn", "", "--soft-match-dev-id", h2s,
                            "--soft-match-ams-sn", ""], None),
        "device_region": (["device_region", "--device-region-device-id", h2s,
                           "--device-region-client-type", "slicer"], None),
        "minors_decisions": (["minors_decisions"], None),
        "child_registration_key": (["child_registration_key"], None),
        "query_bind": (["query_bind", "--dev-id", h2s], None),
    }


def run_camera(wr, printer, extra_common, a):  # a.launcher honoured below
    tag = "camera_" + printer.lower()
    vdir = VM_ROOT + "\\runs\\" + tag
    code, local = wr.run(tag, "camera_url", printer=printer, with_code=False, launcher=a.launcher,
                         extra=["--camera-dev-ver", FW[printer], "--camera-url-out",
                                vdir + "\\cam.url", "--camera-settle-s", str(a.camera_settle)]
                         + extra_common, timeout=300, keep_dir=True)
    try:
        r = wr.ssh(f'if exist "{vdir}\\cam.url" (echo HAVE_URL) else (echo NO_URL)')
        probe_out = ""
        if "HAVE_URL" in r.stdout:
            p = wr.p[printer]
            cmd = (f'cd /d {VM_PLUGINS} && {VM_PROBE} --lib {VM_PLUGINS}\\BambuSource.dll '
                   f'--url-file "{vdir}\\cam.url" --seconds 8 --device {p["real_dev_id"]} '
                   f'--net-ver 02.09.02.50 --dev-ver {FW[printer]} '
                   f'--cli-id 00000000-0000-4000-8000-000000000000 --cli-ver 02.09.02.65 '
                   f'& echo PROBE_EXIT=%errorlevel%')
            pr = wr.ssh(cmd, timeout=120)
            probe_out = "\n".join(l for l in (pr.stdout + pr.stderr).splitlines()
                                  if "url=" not in l)
            for s in (p["real_dev_id"], str(p["lan_access_code"])):
                probe_out = probe_out.replace(s, "<redacted>")
        with open(os.path.join(local, "probe.txt"), "w") as fo:
            fo.write(probe_out)
    finally:
        wr.ssh(f'rmdir /s /q "{vdir}"', timeout=60)
    return code, local


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("raw_dir")
    ap.add_argument("actions", nargs="*")
    ap.add_argument("--port", type=int, default=9443)
    ap.add_argument("--session", default="", help="local change_user envelope to stage")
    ap.add_argument("--camera-settle", type=int, default=20)
    ap.add_argument("--launcher", action="store_true", help="host the runner via the signed official launcher")
    ap.add_argument("--obn-conf", default="",
                    help="obn.conf written into each run's data dir (OBN plugin builds)")
    a = ap.parse_args()
    conf_files = ()
    if a.obn_conf:
        with open(a.obn_conf) as fi:
            conf_files = (("dd\\obn.conf", fi.read()),)

    os.makedirs(a.raw_dir, mode=0o700, exist_ok=True)
    wr = WinRun(a.raw_dir)
    table = action_table(wr)
    actions = a.actions or list(table)
    certs = os.path.join(a.raw_dir, "certs")
    subprocess.run([os.path.join(HERE, "make_capture_cert.sh"), certs], check=True,
                   stdout=subprocess.DEVNULL)
    wire = os.path.join(a.raw_dir, "http_all.jsonl")
    proxy = subprocess.Popen(
        [sys.executable, "-I", os.path.join(HERE, "capture_proxy.py"), "--port", str(a.port),
         "--cert", os.path.join(certs, "leaf.crt"), "--key", os.path.join(certs, "leaf.key"),
         "--out", wire],
        stdout=open(os.path.join(a.raw_dir, "capture_proxy.log"), "w"), stderr=subprocess.STDOUT)
    tunnel = None
    session_vm = None
    try:
        time.sleep(1.0)
        tunnel = subprocess.Popen(
            ["ssh", "-i", KEY, "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o",
             "HostKeyAlias=winbuild", "-o", "ExitOnForwardFailure=yes", "-N", "-T",
             "-R", f"127.0.0.1:{a.port}:127.0.0.1:{a.port}", f"builder@{wr.ip}"],
            stdout=subprocess.DEVNULL, stderr=open(os.path.join(a.raw_dir, "ssh_tunnel.log"), "w"))
        time.sleep(2.0)
        if tunnel.poll() is not None:
            raise SystemExit("reverse tunnel failed")
        wr.ssh(f'if not exist {VM_FILES} mkdir {VM_FILES}')
        wr.scp_to(os.path.join(certs, "ca.cer"), VM_FILES + r"\capture_ca.cer")
        wr.scp_to(os.path.join(HERE, "win_http_env.ps1"), VM_FILES + r"\win_http_env.ps1")
        r = wr.ssh(f"powershell -NoProfile -ExecutionPolicy Bypass -File {VM_FILES}\\win_http_env.ps1 "
                   f"-Mode setup -CaCert {VM_FILES}\\capture_ca.cer -Port {a.port}")
        print("setup:", r.stdout.strip())
        if "SETUP-FAILED" in r.stdout or r.returncode != 0:
            raise SystemExit("VM setup failed")
        if a.session:
            session_vm = wr.stage_session(a.session)
        for name in actions:
            common = ["--x-bbl-device-id", str(uuid.uuid4())]
            if session_vm:
                common += ["--user-info", "@" + session_vm]
            n_before = sum(1 for _ in open(wire)) if os.path.exists(wire) else 0
            if name.startswith("camera_"):
                code, local = run_camera(wr, name.split("_", 1)[1].upper(), common, a)
            else:
                args, printer = table[name]
                code, local = wr.run("http_" + name, args[0], printer=printer,
                                     extra=list(args[1:]) + common, timeout=240, launcher=a.launcher,
                                     secret_files=conf_files)
            time.sleep(1.0)
            n_after = sum(1 for _ in open(wire)) if os.path.exists(wire) else 0
            with open(os.path.join(local, "wire_range.txt"), "w") as fo:
                fo.write(f"{n_before} {n_after}\n")
            print(name, "exit", code, "wire records", n_after - n_before, flush=True)
    finally:
        # Each cleanup step runs on its own so one failure cannot skip the rest.
        for step in ("teardown", "session", "ca", "tunnel", "proxy"):
            try:
                if step == "teardown":
                    r = wr.ssh(f"powershell -NoProfile -ExecutionPolicy Bypass -File "
                               f"{VM_FILES}\\win_http_env.ps1 -Mode teardown")
                    print("teardown:", r.stdout.strip())
                elif step == "session" and session_vm:
                    for attempt in range(5):
                        try:
                            print("session removed from VM:", wr.unstage_session(session_vm))
                            break
                        except Exception as e:  # retry transient SSH failures
                            print("unstage retry", attempt, e)
                            time.sleep(5)
                    else:
                        print("WARNING: session still on VM:", session_vm)
                elif step == "ca":
                    wr.ssh(f'del /q {VM_FILES}\\capture_ca.cer')
                elif step == "tunnel" and tunnel:
                    tunnel.terminate()
                elif step == "proxy":
                    proxy.terminate()
                    proxy.wait(timeout=10)
            except Exception as e:
                print("cleanup step", step, "failed:", e)

if __name__ == "__main__":
    main()
