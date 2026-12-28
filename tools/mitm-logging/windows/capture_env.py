#!/usr/bin/env python3
"""Long-lived api.bambulab.com capture for UI-driven sessions.

Starts capture_proxy.py + the SSH reverse tunnel, applies win_http_env.ps1
setup on the VM (hosts, portproxy, LocalMachine Root CA) and keeps them up
until <out>/stop exists; then tears the VM side down and prints the status
check. Teardown also runs on SIGTERM/SIGINT.

Usage: capture_env.py <out-dir> [--port 9443]
"""
import argparse
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from winrun import WinRun, KEY, KNOWN_HOSTS  # noqa: E402

VM_FILES = r"W:\w\capture\files"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--port", type=int, default=9443)
    a = ap.parse_args()
    os.makedirs(a.out, mode=0o700, exist_ok=True)
    wr = WinRun(a.out)
    certs = os.path.join(a.out, "certs")
    subprocess.run([os.path.join(HERE, "make_capture_cert.sh"), certs], check=True,
                   stdout=subprocess.DEVNULL)
    proxy = subprocess.Popen(
        [sys.executable, "-I", os.path.join(HERE, "capture_proxy.py"), "--port", str(a.port),
         "--cert", os.path.join(certs, "leaf.crt"), "--key", os.path.join(certs, "leaf.key"),
         "--out", os.path.join(a.out, "http_all.jsonl")],
        stdout=open(os.path.join(a.out, "capture_proxy.log"), "w"), stderr=subprocess.STDOUT)
    tunnel = None
    stopping = {"flag": False}

    def _sig(*_):
        stopping["flag"] = True
    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    try:
        time.sleep(1)
        tunnel = subprocess.Popen(
            ["ssh", "-i", KEY, "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "HostKeyAlias=winbuild",
             "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30", "-N", "-T",
             "-R", f"127.0.0.1:{a.port}:127.0.0.1:{a.port}", f"builder@{wr.ip}"],
            stdout=subprocess.DEVNULL, stderr=open(os.path.join(a.out, "ssh_tunnel.log"), "w"))
        time.sleep(2)
        wr.ssh(f"if not exist {VM_FILES} mkdir {VM_FILES}")
        wr.scp_to(os.path.join(certs, "ca.cer"), VM_FILES + r"\capture_ca.cer")
        wr.scp_to(os.path.join(HERE, "win_http_env.ps1"), VM_FILES + r"\win_http_env.ps1")
        r = wr.ssh(f"powershell -NoProfile -ExecutionPolicy Bypass -File {VM_FILES}\\win_http_env.ps1 "
                   f"-Mode setup -CaCert {VM_FILES}\\capture_ca.cer -Port {a.port}")
        print("setup:", r.stdout.strip(), flush=True)
        while not stopping["flag"] and not os.path.exists(os.path.join(a.out, "stop")):
            if tunnel.poll() is not None:  # keep the reverse tunnel up
                tunnel = subprocess.Popen(
                    ["ssh", "-i", KEY, "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "HostKeyAlias=winbuild",
                     "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30", "-N", "-T",
                     "-R", f"127.0.0.1:{a.port}:127.0.0.1:{a.port}", f"builder@{wr.ip}"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                print("tunnel restarted", flush=True)
            time.sleep(2)
    finally:
        for step in ("teardown", "ca", "tunnel", "proxy"):
            try:
                if step == "teardown":
                    r = wr.ssh(f"powershell -NoProfile -ExecutionPolicy Bypass -File "
                               f"{VM_FILES}\\win_http_env.ps1 -Mode teardown")
                    print("teardown:", r.stdout.strip(), flush=True)
                elif step == "ca":
                    wr.ssh(f"del /q {VM_FILES}\\capture_ca.cer")
                elif step == "tunnel" and tunnel:
                    tunnel.terminate()
                elif step == "proxy":
                    proxy.terminate()
                    proxy.wait(timeout=10)
            except Exception as e:
                print("cleanup", step, "failed:", e, flush=True)


if __name__ == "__main__":
    main()
