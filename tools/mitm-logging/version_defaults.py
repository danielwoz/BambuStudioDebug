#!/usr/bin/env python3
"""Default slicer/network-plugin versions for importers and packaged tools.

The values come from the tree the tooling runs in (a checkout, graft branch, or
release bundle): versions.json when present, otherwise version.inc and
src/slic3r/Utils/bambu_networking.hpp.
"""
import json
import re
from pathlib import Path

FALLBACK_NET_VER = "02.09.02.50"
FALLBACK_SLICER_VER = "02.09.02.65"


def bundle_root() -> Path:
    return Path(__file__).resolve().parents[2]


def detect_defaults(root=None):
    root = Path(root) if root is not None else bundle_root()

    meta = root / "versions.json"
    if meta.is_file():
        try:
            data = json.loads(meta.read_text())
            net_ver = str(data.get("network_plugin_version") or "")
            slicer_ver = str(data.get("slicer_client_version") or "")
            if net_ver and slicer_ver:
                return net_ver, slicer_ver
        except (OSError, ValueError):
            pass

    slicer_ver = FALLBACK_SLICER_VER
    version_inc = root / "version.inc"
    if version_inc.is_file():
        match = re.search(r'set\(SLIC3R_VERSION\s+"([^"]+)"\)', version_inc.read_text(errors="ignore"))
        if match:
            slicer_ver = match.group(1)

    net_ver = FALLBACK_NET_VER
    header = root / "src/slic3r/Utils/bambu_networking.hpp"
    agent_version = None
    if header.is_file():
        match = re.search(r'#define\s+BAMBU_NETWORK_AGENT_VERSION\s+"([^"]+)"', header.read_text(errors="ignore"))
        if match:
            agent_version = match.group(1)

    prefix = slicer_ver[:8]
    if agent_version:
        if agent_version[:8] == prefix:
            net_ver = agent_version
        else:
            suffix = agent_version.rsplit(".", 1)[-1]
            net_ver = f"{prefix}.{suffix}" if suffix.isdigit() else f"{prefix}.00"
    elif prefix and net_ver[:8] != prefix:
        net_ver = f"{prefix}.00"

    return net_ver, slicer_ver


if __name__ == "__main__":
    net_ver, slicer_ver = detect_defaults()
    print(json.dumps({"network_plugin_version": net_ver, "slicer_client_version": slicer_ver}, indent=2))
