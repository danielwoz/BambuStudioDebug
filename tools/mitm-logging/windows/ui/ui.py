#!/usr/bin/env python3
"""Linux-side driver for ui_agent.ps1: send a PowerShell snippet to the console
session, wait for its output, and fetch screenshots (kept in the private scratch
directory only; screenshots can show serials or account data and are never
archived)."""
import os
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from winrun import WinRun  # noqa: E402

ROOT = r"W:\w\official\ui"


class UI:
    def __init__(self, local_dir):
        self.local = local_dir
        os.makedirs(local_dir, mode=0o700, exist_ok=True)
        self.wr = WinRun(local_dir)
        self.n = 0

    def run(self, ps, timeout=60, name=None):
        self.n += 1
        name = name or f"c{int(time.time())}_{self.n:04d}"
        lp = os.path.join(self.local, f".{name}.ps1")
        with open(lp, "w", encoding="utf-8-sig") as f:
            f.write(ps)
        try:
            self.wr.scp_to(lp, ROOT + r"\stage" + "\\" + name + ".ps1")
        finally:
            os.unlink(lp)
        self.wr.ssh(f'move /y "{ROOT}\\stage\\{name}.ps1" "{ROOT}\\cmd\\{name}.ps1" >nul')
        out = ROOT + r"\out" + "\\" + name + ".txt"
        deadline = time.time() + timeout
        while time.time() < deadline:
            r = self.wr.ssh(f'if exist "{out}" (type "{out}" & del /q "{out}") else (echo __PENDING__)')
            if "__PENDING__" not in r.stdout:
                return r.stdout.lstrip("\ufeff")
            time.sleep(1)
        return "__TIMEOUT__"

    def shot(self, label="s"):
        self.n += 1
        name = f"{label}_{self.n:04d}.png"
        vm = ROOT + r"\shots" + "\\" + name
        self.run(f"Save-WinbuildScreenshot -Path '{vm}' | Out-Null; 'ok'", timeout=30)
        lp = os.path.join(self.local, name)
        self.wr.scp_from(vm, lp)
        self.wr.ssh(f'del /q "{vm}"')
        return lp
