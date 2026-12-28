#!/usr/bin/env python3
"""Read-only LAN MQTT report watcher for UI-driven captures.

Subscribes to device/<serial>/report on a printer's LAN broker (:8883, user
bblp + access code from printers.yaml), sends one pushall so the printer
publishes a full status, and records:

  <out>/<model>.raw.tsv      every report payload (ms, payload)  -- raw, keep private
  <out>/<model>.state.jsonl  one line per change of the tracked state:
       gcode_state, mc_print_stage, stg_cur, layer_num, mc_percent, print_error,
       nozzle/bed temperature and targets, subtask_name, gcode_file,
       per-AMS dry_status (info bits 4..7), dry_time, dry_setting, lights

The watcher never publishes anything except the pushall status request. It
reconnects on errors and exits when <out>/stop exists or after --seconds.

Usage: lan_watch.py --model H2S --out DIR [--seconds 7200]
"""
import argparse
import json
import os
import select
import socket
import ssl
import struct
import time

import yaml

YAML = "/mnt/cephfs-fast-ssd/ssd/Bambu/BambuBridge/printers.yaml"
DRY = {0: "Off", 1: "Checking", 2: "Drying", 3: "Cooling", 4: "Stopping", 5: "Error",
       6: "CannotStopHeatOutofControl", 7: "PrdTesting"}


def enc_len(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        out.append(b | 0x80 if n else b)
        if not n:
            return bytes(out)


def enc_str(s):
    b = s.encode()
    return struct.pack("!H", len(b)) + b


def packet(ptype, body):
    return bytes([ptype]) + enc_len(len(body)) + body


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf.extend(chunk)
    return bytes(buf)


def read_packet(sock):
    hdr = recv_exact(sock, 1)
    mult, rem = 1, 0
    while True:
        b = recv_exact(sock, 1)[0]
        rem += (b & 127) * mult
        if not b & 128:
            break
        mult *= 128
    return hdr[0], (recv_exact(sock, rem) if rem else b"")


def merge(a, b):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            merge(a[k], v)
        else:
            a[k] = v


def tracked(st):
    out = {k: st.get(k) for k in ("gcode_state", "mc_print_stage", "stg_cur", "layer_num",
                                   "total_layer_num", "mc_percent", "print_error",
                                   "nozzle_temper", "nozzle_target_temper", "bed_temper",
                                   "bed_target_temper", "subtask_name", "gcode_file")}
    # temperatures change constantly; track them to 1 degree
    for k in ("nozzle_temper", "bed_temper"):
        if isinstance(out.get(k), (int, float)):
            out[k] = round(out[k])
    ext = (st.get("device") or {}).get("extruder", {}).get("info") if isinstance(st.get("device"), dict) else None
    if isinstance(ext, list):
        out["extruders"] = [{"id": e.get("id"), "temp": e.get("temp"), "target": e.get("htar") if "htar" in e else None}
                            for e in ext if isinstance(e, dict)]
    ams = st.get("ams")
    if isinstance(ams, dict) and isinstance(ams.get("ams"), list):
        rows = []
        for a in ams["ams"]:
            info = a.get("info")
            try:
                ds = (int(info, 16) >> 4) & 0xF
            except (TypeError, ValueError):
                ds = None
            rows.append({"id": a.get("id"), "dry_status": DRY.get(ds, ds), "dry_time": a.get("dry_time"),
                         "dry_setting": a.get("dry_setting")})
        out["ams"] = rows
    lr = st.get("lights_report")
    if isinstance(lr, list):
        out["lights"] = {x.get("node"): x.get("mode") for x in lr if isinstance(x, dict)}
    return out


def session(c, model, out_dir, deadline, stop):
    dev, ip, pw = c["real_dev_id"], c["lan_ip"], str(c["lan_access_code"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection((ip, 8883), timeout=10), server_hostname=dev)
    s.settimeout(5)
    s.sendall(packet(0x10, b"\x00\x04MQTT\x04\xc2\x00\x3c" + enc_str("lan-watch-" + os.urandom(3).hex())
                     + enc_str("bblp") + enc_str(pw)))
    t, _ = read_packet(s)
    if t & 0xF0 != 0x20:
        raise RuntimeError("no connack")
    s.sendall(packet(0x82, b"\x00\x01" + enc_str(f"device/{dev}/report") + b"\x00"))
    pushall = json.dumps({"pushing": {"sequence_id": "0", "command": "pushall", "version": 1, "push_target": 1}})
    topic = f"device/{dev}/request"
    s.sendall(packet(0x30, enc_str(topic) + pushall.encode()))
    st, last, last_ping = {}, None, time.time()
    raw = open(os.path.join(out_dir, f"{model}.raw.tsv"), "a", encoding="utf-8")
    state = open(os.path.join(out_dir, f"{model}.state.jsonl"), "a", encoding="utf-8")
    try:
        while time.time() < deadline and not os.path.exists(stop):
            r, _, _ = select.select([s], [], [], 1.0)
            if not r:
                if time.time() - last_ping > 30:
                    s.sendall(packet(0xC0, b""))
                    last_ping = time.time()
                continue
            t, b = read_packet(s)
            if t & 0xF0 != 0x30 or not b:
                continue
            tl = struct.unpack("!H", b[:2])[0]
            payload = b[2 + tl:].decode("utf-8", "replace")
            ms = int(time.time() * 1000)
            raw.write(f"{ms}\t{payload}\n")
            raw.flush()
            try:
                m = json.loads(payload)
            except ValueError:
                continue
            p = m.get("print") if isinstance(m, dict) else None
            if isinstance(p, dict) and p.get("command") == "push_status":
                merge(st, p)
                cur = tracked(st)
                if cur != last:
                    state.write(json.dumps({"ts_ms": ms, **cur}) + "\n")
                    state.flush()
                    last = cur
            elif isinstance(m, dict):
                # command replies (print/system/info) as one-line events
                for k, v in m.items():
                    if isinstance(v, dict) and v.get("command") not in (None, "push_status"):
                        state.write(json.dumps({"ts_ms": ms, "reply": k, "command": v.get("command"),
                                                "sequence_id": v.get("sequence_id"),
                                                "result": v.get("result"), "reason": v.get("reason")}) + "\n")
                        state.flush()
    finally:
        raw.close()
        state.close()
        s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seconds", type=float, default=7200)
    a = ap.parse_args()
    os.makedirs(a.out, mode=0o700, exist_ok=True)
    c = yaml.safe_load(open(YAML))["printers"][a.model]
    stop = os.path.join(a.out, "stop")
    deadline = time.time() + a.seconds
    while time.time() < deadline and not os.path.exists(stop):
        try:
            session(c, a.model, a.out, deadline, stop)
        except Exception as e:  # reconnect after transient errors
            with open(os.path.join(a.out, f"{a.model}.state.jsonl"), "a") as f:
                f.write(json.dumps({"ts_ms": int(time.time() * 1000), "watcher_error": type(e).__name__}) + "\n")
            time.sleep(3)


if __name__ == "__main__":
    main()
