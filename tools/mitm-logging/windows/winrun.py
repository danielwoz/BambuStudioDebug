#!/usr/bin/env python3
"""Run the Windows plugin runner (win_runner.exe) on the winbuild VM over SSH.

Each run gets its own VM directory W:\\w\\capture\\runs\\<tag> with a fresh
data dir, the runner's event log (runner.jsonl) and the abi_tap-compatible
host ABI log (abi.jsonl). Both logs are copied back to <raw-dir>/<tag>/ and the
VM run directory is removed afterwards.

Printer identity (serial, LAN IP, access code) is read from printers.yaml and
passed only on the runner command line; it is never written to a file here.

Usage (as a module):
    from winrun import WinRun
    wr = WinRun(raw_dir)
    wr.run("h2s_pushall", "none", printer="H2S", extra=["--timeout", "8"])
"""
import json
import os
import shlex
import subprocess
import sys
import time

import yaml

PRINTERS_YAML = "/mnt/cephfs-fast-ssd/ssd/Bambu/BambuBridge/printers.yaml"
KEY = "/mnt/cephfs/ssd/homelab/.credentials/winbuild/id_ed25519"
KNOWN_HOSTS = "/mnt/cephfs/ssd/homelab/k8s/winbuild.known_hosts"

VM_ROOT = r"W:\w\capture"
VM_RUNNER = VM_ROOT + r"\win_runner\win_runner.exe"
# Signed official launcher whose dir holds our runner as BambuStudio.dll,
# so the process main module is Bambu-signed (host-signature gate).
VM_LAUNCHER = r"W:\w\official\runner\bambu-studio.exe"
# WINRUN_PLUGIN selects another plugin DLL (e.g. an OBN build) on the VM.
VM_PLUGIN = os.environ.get("WINRUN_PLUGIN") or VM_ROOT + r"\datadir\plugins\bambu_networking.dll"
VM_CERT = r"W:\w\s\BambuStudioDebug\resources\cert\slicer_base64.cer"


def vm_ip():
    ip = os.environ.get("VMIP")
    if ip:
        return ip
    return subprocess.check_output(
        ["kubectl", "-n", "winbuild", "get", "vmi", "winbuild", "-o",
         "jsonpath={.status.interfaces[0].ipAddress}"], text=True).strip()


def printers():
    return yaml.safe_load(open(PRINTERS_YAML))["printers"]


class WinRun:
    def __init__(self, raw_dir, ip=None):
        self.raw_dir = raw_dir
        os.makedirs(raw_dir, mode=0o700, exist_ok=True)
        self.ip = ip or vm_ip()
        self.p = printers()

    def ssh_args(self):
        return ["ssh", "-i", KEY, "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
                "-o", "HostKeyAlias=winbuild", "-o", "ConnectTimeout=15",
                "-o", "ServerAliveInterval=30", f"builder@{self.ip}"]

    def ssh(self, cmd, timeout=600, check=False):
        r = subprocess.run(self.ssh_args() + [cmd], capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        if check and r.returncode != 0:
            raise RuntimeError(f"ssh failed rc={r.returncode}: {r.stderr[-400:]}")
        return r

    def scp_from(self, remote, local):
        return subprocess.run(
            ["scp", "-q", "-i", KEY, "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
             "-o", "HostKeyAlias=winbuild", f"builder@{self.ip}:" + remote.replace("\\", "/"), local],
            capture_output=True, text=True)

    def scp_to(self, local, remote):
        for attempt in range(3):
            r = subprocess.run(
                ["scp", "-q", "-i", KEY, "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
                 "-o", "HostKeyAlias=winbuild", local,
                 f"builder@{self.ip}:" + remote.replace("\\", "/")],
                capture_output=True, text=True)
            if r.returncode == 0:
                return r
            time.sleep(3)
        raise RuntimeError(f"scp to {remote} failed: {r.stderr[-300:]}")

    def _scp_to_once(self, local, remote):
        return subprocess.run(
            ["scp", "-q", "-i", KEY, "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
             "-o", "HostKeyAlias=winbuild", local, f"builder@{self.ip}:" + remote.replace("\\", "/")],
            capture_output=True, text=True, check=True)

    def stage_session(self, local_path):
        """Copy a change_user session file into a fresh VM directory readable
        only by the SSH user. Returns the VM path; pair with unstage_session."""
        d = VM_ROOT + "\\priv_" + os.urandom(6).hex()
        self.ssh(f'mkdir "{d}" && icacls "{d}" /inheritance:r /grant:r "%USERNAME%":(OI)(CI)F', check=True)
        self.scp_to(local_path, d + "\\session.json")
        return d + "\\session.json"

    def unstage_session(self, vm_path):
        d = vm_path.rsplit("\\", 1)[0]
        self.ssh(f'del /f /q "{vm_path}" & rmdir /s /q "{d}"')
        r = self.ssh(f'if exist "{d}" (echo STILL_THERE) else (echo GONE)')
        if "GONE" not in r.stdout:
            raise RuntimeError("session directory still present on the VM: " + d)
        return True

    def printer_args(self, name, with_code=True):
        pr = self.p[name]
        a = ["--dev-id", pr["real_dev_id"], "--dev-ip", pr["lan_ip"]]
        if with_code:
            a += ["--access-code", str(pr["lan_access_code"])]
        return a

    def run(self, tag, action, printer=None, extra=(), timeout=300, data_dir=None,
            env=None, with_code=True, client_name="BambuStudio", secret_files=(),
            keep_dir=False, launcher=False):
        """Run one action; returns (exit_code, local_dir)."""
        vdir = VM_ROOT + "\\runs\\" + tag
        dd = data_dir or (vdir + "\\dd")
        args = [VM_LAUNCHER if launcher else VM_RUNNER, "--plugin-path", VM_PLUGIN, "--action", action,
                "--data-dir", dd, "--cert-file", VM_CERT,
                "--client-name", client_name, "--client-version", "02.09.02.65",
                "--country", "US",
                "--log-out", vdir + "\\runner.jsonl", "--abi-log", vdir + "\\abi.jsonl"]
        if printer:
            args += self.printer_args(printer, with_code)
        args += list(extra)
        lines = ["@echo off", "setlocal EnableDelayedExpansion"]
        lines += [f"set {k}={v}" for k, v in (env or {}).items()]
        lines.append(" ".join(_q(a) for a in args)
                     + f' > "{vdir}\\stdout.txt" 2> "{vdir}\\stderr.txt"')
        lines.append("echo RUNNER_EXIT=!errorlevel!")
        # The .cmd carries the LAN access code: written 0600 locally, removed
        # right after upload, and deleted on the VM with the run directory.
        local_cmd = os.path.join(self.raw_dir, f".{tag}.cmd")
        fd = os.open(local_cmd, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fo:
            fo.write("\r\n".join(lines) + "\r\n")
        self.ssh(f'(if exist "{vdir}" rmdir /s /q "{vdir}") & mkdir "{dd}"', timeout=60)
        try:
            self.scp_to(local_cmd, vdir + "\\run.cmd")
            # (name, content) pairs written into the run directory, e.g. a
            # bambu:/// URL carrying the access code; removed with the run dir.
            for name, content in secret_files:
                lp = os.path.join(self.raw_dir, f".{tag}.{name}")
                fd = os.open(lp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fo:
                    fo.write(content)
                try:
                    self.scp_to(lp, vdir + "\\" + name)
                finally:
                    os.unlink(lp)
        finally:
            if os.path.exists(local_cmd):
                os.unlink(local_cmd)
        t0 = time.time()
        try:
            r = self.ssh(f'"{vdir}\\run.cmd"', timeout=timeout)
            out = r.stdout
        except subprocess.TimeoutExpired:
            self.ssh("taskkill /f /im win_runner.exe", timeout=60)
            out = "RUNNER_EXIT=timeout"
        code = None
        for line in out.splitlines():
            if line.startswith("RUNNER_EXIT="):
                v = line.split("=", 1)[1].strip()
                code = int(v) if v.lstrip("-").isdigit() else v
        local = os.path.join(self.raw_dir, tag)
        os.makedirs(local, mode=0o700, exist_ok=True)
        for f in ("runner.jsonl", "abi.jsonl", "stderr.txt"):
            self.scp_from(vdir + "\\" + f, os.path.join(local, f))
        with open(os.path.join(local, "run.json"), "w") as fo:
            json.dump({"tag": tag, "action": action, "printer": printer,
                       "exit": code, "seconds": round(time.time() - t0, 1),
                       "extra": [x for x in extra]}, fo, indent=1)
        if keep_dir:
            pass
        elif data_dir is None:
            self.ssh(f'rmdir /s /q "{vdir}"', timeout=60)
        else:
            self.ssh(f'del /q "{vdir}\\*.jsonl" "{vdir}\\*.txt" "{vdir}\\run.cmd"', timeout=60)
        return code, local


def _q(a):
    a = str(a)
    if a == "" or any(c in a for c in ' "&|<>^'):
        return '"' + a.replace('"', '\\"') + '"'
    return a


def events(local, kind=None):
    path = os.path.join(local, "runner.jsonl")
    out = []
    if not os.path.exists(path):
        return out
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if kind is None or j.get("_kind") == kind:
            out.append(j)
    return out


if __name__ == "__main__":
    # winrun.py <raw_dir> <tag> <action> [printer|-] [extra args...]
    raw, tag, action = sys.argv[1:4]
    printer = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] != "-" else None
    code, local = WinRun(raw).run(tag, action, printer, sys.argv[5:])
    print("exit", code, local)
