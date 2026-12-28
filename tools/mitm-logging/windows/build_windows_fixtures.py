#!/usr/bin/env python3
"""Turn raw Windows runner captures into sanitized obn-wire-flow/v1 fixtures.

Layout: <out>/windows/02.09.02.50/<channel>/<model>/<flow>/flow.json

- device_command flows: one send_seq session abi.jsonl is split per command
  (session preamble + the command + reports until the next command) and fed
  to import_flow.py --flow device_command --os windows.
- HTTP flows: import_flow.py on the capture-proxy wire log.
- ssdp_discovery: import_flow.py on the LAN NOTIFY packets relayed into the VM,
  plus the Windows plugin's anonymized on_ssdp_msg device_info.
- ft_job / ftps / camera / bind_detect evidence flows: anonymized summaries
  built here with import_flow's anonymizers.

Usage: build_windows_fixtures.py <raw-dir> <out-dir>
"""
import json
import os
import re
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
MITM = os.path.dirname(HERE)
sys.path.insert(0, MITM)
import import_flow as imf  # noqa: E402

VER = "02.09.02.50"
CLIENT = "02.09.02.65"
IMPORT = os.path.join(MITM, "import_flow.py")
KICKSTART_SEQ = {"0", "1", "2"}


def load(path):
    out = []
    if not os.path.exists(path):
        return out
    for line in open(path, errors="replace"):
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def fixture_path(out, channel, model, flow):
    d = os.path.join(out, "windows", VER, channel, model, flow)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, "flow.json")


def run_import(logs, flow, model, channel, dest, extra=()):
    cmd = [sys.executable, IMPORT] + list(logs) + [
        "--flow", flow, "--model", model, "--channel", channel, "--os", "windows",
        "--net-ver", VER, "--client-ver", CLIENT, "-o", dest] + list(extra)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"import_flow failed for {dest}: {r.stderr[-400:]}")
    return dest


def cmd_seq(rec):
    try:
        j = json.loads(rec["args"]["json"])
    except (KeyError, ValueError):
        return None
    for v in j.values():
        if isinstance(v, dict) and "sequence_id" in v:
            return str(v["sequence_id"])
    return None


def split_session(abi):
    """Yield (command_json, records) per non-kickstart send_message_to_printer."""
    sends = [i for i, r in enumerate(abi)
             if r.get("fn") == "send_message_to_printer" and cmd_seq(r) not in KICKSTART_SEQ]
    if not sends:
        return
    first_send = next(i for i, r in enumerate(abi) if r.get("fn") == "send_message_to_printer")
    preamble = [r for r in abi[:first_send] if r.get("dir") != "report"]
    for n, i in enumerate(sends):
        end = sends[n + 1] if n + 1 < len(sends) else len(abi)
        body = [abi[i]] + [r for r in abi[i + 1:end]
                           if r.get("dir") == "report" or r.get("fn") == "send_message_to_printer_ret"]
        yield json.loads(abi[i]["args"]["json"]), preamble + body


def flow_name(cmd):
    if "pushing" in cmd:
        return "pushall"
    s = cmd.get("system", {})
    if s.get("command") == "ledctrl":
        return f"lights_{s['led_node']}_{s['led_mode']}"
    p = cmd.get("print", {})
    if p.get("command") == "stop":
        return "print_stop"
    if p.get("command") == "ams_filament_drying":
        return f"ams_drying_{'start' if p.get('mode') else 'stop'}_ams{p.get('ams_id')}"
    return None


def device_commands(raw, out, tag, model, made, suffix=""):
    abi = load(os.path.join(raw, tag, "abi.jsonl"))
    seen = set()
    for cmd, recs in split_session(abi):
        name = flow_name(cmd)
        if not name or name in seen:
            continue
        ret = next((r["args"].get("rc") for r in recs
                    if r.get("fn") == "send_message_to_printer_ret"), None)
        notes = [r["args"].get("msg") for r in recs
                 if r.get("dir") == "report" and r.get("fn") == "on_message"
                 and not r["args"].get("msg", "").startswith("{")]
        if ret not in (0, None):
            # the plugin refused to publish: keep as evidence, not as a wire flow
            name += "_rejected" + suffix
        # the final verification pushall of a session is not a separate flow
        seen.add(name)
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            for r in recs:
                tf.write(json.dumps(r) + "\n")
        try:
            dest = run_import([tf.name], "device_command", model, "cloud_lan",
                              fixture_path(out, "cloud_lan", model, name))
        finally:
            os.unlink(tf.name)
        fx = json.load(open(dest))
        seq = cmd_seq({"args": {"json": json.dumps(cmd)}})
        t_send = next(x["ts_ms"] for x in recs if x.get("fn") == "send_message_to_printer")
        ack = None
        for r in recs:
            if r.get("dir") != "report" or ack:
                continue
            try:
                m = json.loads(r["args"]["msg"])
            except ValueError:
                continue
            if not isinstance(m, dict):
                continue
            for v in m.values():
                if isinstance(v, dict) and str(v.get("sequence_id")) == seq \
                        and v.get("command") != "push_status":
                    ack = {"result": v.get("result"), "reason": v.get("reason"),
                           "latency_ms": r.get("ts_ms", 0) - t_send}
        fx["meta"]["capture"] = "win_runner host ABI log (abi_tap schema), genuine bambu_networking.dll"
        if ack:
            fx["meta"]["ack"] = ack
        if ret not in (0, None):
            fx["meta"]["plugin_rc"] = ret
            fx["meta"]["plugin_messages"] = notes
            fx["meta"]["published"] = False
        json.dump(fx, open(dest, "w"), indent=2, ensure_ascii=False)
        made.append(os.path.relpath(dest, out))


def http_flows(raw, out, made):
    wire = os.path.join(raw, "http", "http_all.jsonl")
    if not os.path.exists(wire):
        return
    made.append(os.path.relpath(run_import([wire], "app_cert_status", "account", "cloud",
                                           fixture_path(out, "cloud", "account", "app_cert_status")), out))
    dest = run_import([wire], "device_region_logged_out", "account", "cloud",
                      fixture_path(out, "cloud", "account", "device_region_logged_out"),
                      ["--match", "/v1/user-service/device/region"])
    made.append(os.path.relpath(dest, out))


TICKET_RE = re.compile(r"(/my/ticket/)([A-Za-z0-9]+)")


def _scrub_http_rec(r, serials):
    t = json.dumps(r)
    m = TICKET_RE.search(r.get("path", ""))
    if m:
        t = t.replace(m.group(2), "{{ticket}}")
    for real in serials:
        t = t.replace(real, imf.serial_anon(real))
    return json.loads(t)


# flow name -> (run dir, keep app-cert status GETs)
LOGGED_IN_HTTP = {
    "auth_probe": ("http_auth_probe", False),
    "http_probe": ("http_http_probe", False),
    "mw_probe": ("http_mw_probe", False),
    "filament_probe_read_only": ("http_filament_probe", False),
    "device_region": ("http_device_region", False),
    "minors_decisions": ("http_minors_decisions", False),
    "child_registration_key": ("http_child_registration_key", False),
    "query_bind": ("http_query_bind", False),
    "update_cert_logged_in": ("http_update_cert", True),
    "camera_ttcode_h2s": ("camera_h2s", False),
    "camera_ttcode_h2d": ("camera_h2d", False),
    "camera_ttcode_a1": ("camera_a1", False),
}


def logged_in_http(raw, out, made, serials):
    for sub in ("acct", "acct2", "acct3"):
        base = os.path.join(raw, sub)
        wire = load(os.path.join(base, "http_all.jsonl"))
        for flow, (tag, keep_cert) in LOGGED_IN_HTTP.items():
            rng = os.path.join(base, tag, "wire_range.txt")
            if not os.path.exists(rng):
                continue
            a, b = (int(x) for x in open(rng).read().split())
            recs = [r for r in wire[a:b] if "method" in r]
            if not keep_cert:
                recs = [r for r in recs if not imf.APP_CERT_STATUS_RE.match(r["path"])]
            if not recs:
                continue
            recs = [_scrub_http_rec(r, serials) for r in recs]
            model = "account"
            if flow.startswith("camera_ttcode_"):
                model = flow.rsplit("_", 1)[1]
            with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
                for r in recs:
                    tf.write(json.dumps(r) + "\n")
            try:
                extra = ["--match", "/"] if flow != "update_cert_logged_in" else []
                imp_flow = flow if flow != "update_cert_logged_in" else "app_cert_status"
                dest = run_import([tf.name], imp_flow, model, "cloud",
                                  fixture_path(out, "cloud", model, flow), extra)
            finally:
                os.unlink(tf.name)
            fx = json.load(open(dest))
            fx["meta"]["flow"] = flow
            fx["meta"]["logged_in"] = True
            fx["meta"]["responses"] = [{"method": r["method"], "path": r["path"],
                                        "status": r.get("status"), "resp_len": r.get("resp_len")}
                                       for r in recs]
            json.dump(fx, open(dest, "w"), indent=2, ensure_ascii=False)
            made.append(os.path.relpath(dest, out))


def anon_ssdp_info(d):
    d = dict(d)
    d["dev_id"] = imf.serial_anon(d.get("dev_id", ""))
    d["dev_ip"] = "192.168.1.2"
    return imf.anon(d)


def ssdp(raw, out, made):
    pk = os.path.join(raw, "ssdp", "linux_sniff.jsonl")
    win = load(os.path.join(raw, "ssdp_win", "runner.jsonl"))
    infos = {}
    for e in win:
        if e.get("_kind") == "ssdp_msg":
            d = json.loads(e["info"])
            infos.setdefault(d.get("dev_type"), (e["info"], d))
    codes = {"O1S": "h2s", "O1D": "h2d", "N2S": "a1"}
    for code, model in codes.items():
        if code not in infos:
            continue
        dest = run_import([pk], "ssdp_discovery", model, "lan", fixture_path(out, "lan", model, "ssdp_discovery"))
        fx = json.load(open(dest))
        raw_info, d = infos[code]
        fx["windows_plugin_device_info"] = {
            "key_order": list(d.keys()),
            "value": anon_ssdp_info(d),
        }
        fx["meta"]["capture"] = ("printer NOTIFY sniffed on the LAN and relayed to the VM's "
                                 "UDP 2021 listener (VM is NATed); device_info from the genuine "
                                 "Windows plugin on_ssdp_msg callback")
        json.dump(fx, open(dest, "w"), indent=2, ensure_ascii=False)
        made.append(os.path.relpath(dest, out))


def evidence(out, channel, model, flow, body, made):
    meta = {"os": "windows", "network_plugin_version": VER, "slicer_client_version": CLIENT,
            "channel": channel, "printer_model": model, "flow": flow, "source": "BambuStudio",
            "kind": "evidence"}
    dest = fixture_path(out, channel, model, flow)
    json.dump({"schema": "obn-wire-flow/v1", "meta": meta, "evidence": imf.anon(body)},
              open(dest, "w"), indent=2, ensure_ascii=False)
    made.append(os.path.relpath(dest, out))


def ft_flows(raw, out, made):
    for model in ("h2s", "h2d", "a1"):
        ev = load(os.path.join(raw, f"{model}_ft", "runner.jsonl"))
        if not ev:
            continue
        steps = []
        for e in ev:
            k = e.get("_kind", "")
            if not k.startswith("ft_"):
                continue
            e = {kk: v for kk, v in e.items() if kk not in ("_t", "url_masked")}
            if k == "ft_job_create" and "params" in e:
                p = json.loads(e["params"])
                if "file_path" in p:
                    p["file_path"] = "<local>/two_objects.gcode.3mf"
                e["params"] = p
            steps.append(e)
        evidence(out, "lan", model, "ft_job", {
            "url_shape": "bambu:///local/{{dev_ip}}?port=6000&user=bblp&passwd={{access_code}}"
                         "&device={{device_id}}&cli_id={{uuid}}&cli_ver=02.09.02.65&net_ver=02.09.02.50",
            "events": steps}, made)


def bind_detect(raw, out, made):
    for model, tag in (("h2s", "h2s_lan_cmds"), ("h2d", "h2d_lan_cmds"), ("a1", "a1_none1")):
        abi = load(os.path.join(raw, tag, "abi.jsonl"))
        ret = next((r["args"] for r in abi if r.get("fn") == "bind_detect_ret"), None)
        if ret is None:
            continue
        ret = dict(ret)
        ret["dev_id"] = imf.serial_anon(ret.get("dev_id", ""))
        evidence(out, "lan", model, "bind_detect", {"call": {"sec_link": "secure"}, "result": ret}, made)
        # LAN connect + Studio post-connect bring-up and the cert provisioning
        # signals seen at the ABI boundary.
        seq = []
        t0 = None
        for r in abi:
            fn = r.get("fn")
            if fn in ("connect_printer", "connect_printer_ret", "on_local_connect",
                      "send_message_to_printer", "install_device_cert", "start_discovery") or \
               (r.get("dir") == "report" and fn == "on_message"):
                t0 = t0 or r.get("ts_ms")
                a = dict(r.get("args", {}))
                a.pop("dev_id", None)
                a.pop("dev_ip", None)
                if fn == "send_message_to_printer" and cmd_seq(r) not in KICKSTART_SEQ:
                    break
                seq.append({"fn": fn, "dt_ms": r.get("ts_ms", 0) - t0, "args": a})
        evidence(out, "lan", model, "connect_bringup", {"sequence": seq}, made)


def ftps_and_camera(raw, out, made):
    p = os.path.join(raw, "a1_ftps", "result.json")
    if os.path.exists(p):
        r = json.load(open(p))
        steps = {}
        for k, v in r.items():
            s = {kk: vv for kk, vv in v.items() if kk != "out"}
            if k != "hash" and v.get("out"):
                s["curl"] = v["out"].split("\n")[-1]
            steps[k] = s
        hashes = {l.strip() for l in r.get("hash", {}).get("out", "").split("\n")
                  if len(l.strip()) == 64}
        body = {"client": "Windows curl.exe (Schannel), implicit FTPS :990, PASV",
                "file": "win_capture_20261228_a1.gcode.3mf (63244 B)",
                "steps": steps, "sha256_equal": len(hashes) == 1}
        evidence(out, "lan", "a1", "ftps_roundtrip", body, made)
    p = os.path.join(raw, "a1_cam_lan", "probe.txt")
    if os.path.exists(p):
        lines = [l for l in open(p).read().splitlines() if "url=" not in l]
        res = next((json.loads(l) for l in lines if l.startswith("{")), None)
        evidence(out, "lan", "a1", "camera_lan_mjpeg", {
            "url_shape": "bambu:///local/{{dev_ip}}.?port=6000&user=bblp&passwd={{access_code}}"
                         "&device={{device_id}}&net_ver=02.09.02.50&dev_ver=01.05.00.00"
                         "&cli_id={{uuid}}&cli_ver=02.09.02.65",
            "result": res, "library_log": [l for l in lines if "lib[" in l or "Bambu_" in l]}, made)


ANON_IP_LE = 0x0201A8C0  # 192.168.1.2 as the little-endian u32 push_status uses


def scrub_tree(obj):
    """Extra scrubbing on top of import_flow: push_status net.info ip/mac and
    user-chosen printer names."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            lk = k.lower() if isinstance(k, str) else k
            if lk == "user-id" and isinstance(v, str):
                v = "1234567890"
            elif lk == "x-bbl-device-security-sign" and isinstance(v, str):
                v = "<dynamic:device-security-sign>"
            elif lk == "x-bbl-app-certification-id" and isinstance(v, str):
                v = "CN={{app_cert_id}}"
            if k == "ip" and isinstance(v, int) and v:
                v = ANON_IP_LE
            elif k == "mac" and isinstance(v, str) and v:
                v = "0" * len(v)
            out[k] = scrub_tree(v)
        return out
    if isinstance(obj, list):
        return [scrub_tree(x) for x in obj]
    if isinstance(obj, str):
        for real, anon_name in NAME_MAP.items():
            obj = obj.replace(real, anon_name)
        obj = APP_CERT_RE.sub("{{app_cert_id}}", obj)
    return obj


APP_CERT_RE = re.compile(r"GLOF\d{10}-[0-9a-f]{12}")


NAME_MAP = {}


def cloud_session(raw, out, made):
    """Cloud MQTT session as observed at the ABI boundary (the wire is pinned)."""
    for model in ("h2s", "h2d", "a1"):
        abi = load(os.path.join(raw, "acct2", f"camera_{model}", "abi.jsonl"))
        if not abi:
            continue
        t0 = next((r["ts_ms"] for r in abi if r.get("fn") == "connect_server"), None)
        seq = []
        kinds = {}
        for r in abi:
            fn = r.get("fn")
            if t0 is None or r.get("ts_ms", 0) < t0:
                continue
            if r.get("dir") == "report" and fn == "on_message":
                msg = r["args"].get("msg", "")
                try:
                    m = json.loads(msg)
                except ValueError:
                    seq.append({"fn": fn, "dt_ms": r["ts_ms"] - t0, "text": msg})
                    continue
                if isinstance(m, dict):
                    for k, v in m.items():
                        if isinstance(v, dict):
                            key = f"{k}.{v.get('command')}"
                            kinds[key] = kinds.get(key, 0) + 1
                            if kinds[key] == 1:
                                seq.append({"fn": fn, "dt_ms": r["ts_ms"] - t0, "first": key})
            elif fn in ("connect_server", "connect_server_ret", "on_server_connected",
                        "add_subscribe", "add_subscribe_ret", "send_message", "send_message_ret",
                        "install_device_cert", "get_camera_url", "get_camera_url_ret"):
                a = dict(r.get("args", {}))
                a.pop("dev_list", None)
                a.pop("dev_id", None)
                if fn == "on_server_connected":
                    a = {"rc_reason": a.get("msg")}
                seq.append({"fn": fn, "dt_ms": r["ts_ms"] - t0, "args": a})
        evidence(out, "cloud", model, "cloud_mqtt_session", {
            "capture": "ABI boundary only; cloud MQTT TLS is certificate-pinned and was not intercepted",
            "sequence": seq, "report_counts": kinds}, made)


def camera_url(raw, out, made):
    for model in ("h2s", "h2d", "a1"):
        ev = load(os.path.join(raw, "acct2", f"camera_{model}", "runner.jsonl"))
        abi = load(os.path.join(raw, "acct2", f"camera_{model}", "abi.jsonl"))
        call = next((e for e in ev if e.get("_kind") == "get_camera_url"), None)
        if call is None:
            continue
        res = next((r["args"]["msg"] for r in abi if r.get("fn") == "get_camera_url_result"), "")
        probe = os.path.join(raw, "acct2", f"camera_{model}", "probe.txt")
        evidence(out, "cloud", model, "camera_url", {
            "call": {k: call.get(k) for k in ("rc", "return_ms", "callback", "callback_ms",
                                              "callback_before_return", "url_bytes", "query_keys")},
            "callback_value": res if not res.startswith("bambu:") else "<url shape only>",
            "tutk_probe": "not run (no TUTK URL)" if not open(probe).read().strip() else "see logs",
        }, made)


def storage(raw, out, made):
    def replies(tag):
        t = open(os.path.join(raw, tag, "out.txt"), errors="replace").read() \
            if os.path.exists(os.path.join(raw, tag, "out.txt")) else ""
        res, summ = [], None
        md5 = None
        for l in t.splitlines():
            if "<<< " in l:
                try:
                    j = json.loads(l.split("<<< ", 1)[1])
                except ValueError:
                    continue
                fl = (j.get("reply") or {}).get("file_lists")
                res.append({"sequence": j.get("sequence"), "result": j.get("result"),
                            "files": None if fl is None else len(fl),
                            "dirs": None if fl is None else sorted({f["path"].rsplit("/", 1)[0] for f in fl}),
                            "file_md5_reported": (j.get("reply") or {}).get("file_md5") is not None})
                md5 = (j.get("reply") or {}).get("file_md5") or md5
            elif l.startswith("DOWNLOAD_SUMMARY "):
                summ = json.loads(l.split(" ", 1)[1])
        if summ is not None:
            summ["md5_match"] = bool(md5) and md5 == summ.get("md5")
        return res, summ
    reqs = {
        "ctrl_h2s_list2": ["video udisk", "model (no storage)", "model emmc", "model external", "timelapse (no storage)"],
        "ctrl_h2d_list": ["video udisk", "model (no storage)", "model emmc", "model external", "timelapse (no storage)", "video (no storage)"],
    }
    for tag, model in (("ctrl_h2s_list2", "h2s"), ("ctrl_h2d_list", "h2d")):
        res, _ = replies(tag)
        if not res:
            continue
        for r in res:
            if isinstance(r.get("sequence"), int) and r["sequence"] < len(reqs[tag]):
                r["request"] = reqs[tag][r["sequence"]]
        body = {"channel": "BambuSource CTRL (0x3001) over bambu:///local :6000, Studio PrinterFileSystem LIST_INFO",
                "replies": res}
        if model == "h2s":
            r1, _ = replies("ctrl_h2s_list")
            body["udisk_storage_name_probe"] = r1
        evidence(out, "lan", model, "storage_list_info", body, made)
    dl = {}
    for tag, what in (("ctrl_h2s_dl_model", "model .gcode.3mf from /media/usb0"),
                      ("ctrl_h2s_dl_timelapse", "timelapse .mp4 from /media/usb0/timelapse"),
                      ("ctrl_h2s_dl_video", "ipcam recording .mp4 from /media/usb0/ipcam")):
        res, summ = replies(tag)
        if summ:
            dl[tag.replace("ctrl_h2s_dl_", "")] = {"what": what, "frames": summ["frames"],
                                                   "bytes": summ["payload_bytes"],
                                                   "md5_matches_printer": summ.get("md5_match"),
                                                   "last_reply": summ["last"][-1] if summ["last"] else None}
    if dl:
        evidence(out, "lan", "h2s", "storage_download", {
            "channel": "CTRL FILE_DOWNLOAD (cmdtype 4) by path; content discarded after hashing",
            "downloads": dl}, made)


def _exec_infos(path):
    import re as _re
    out = []
    if not os.path.exists(path):
        return out
    for l in open(path, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if "headers" not in r:
            continue
        for k, v in r["headers"]:
            if k.lower() == "x-bbl-executable-info":
                try:
                    out.append(json.loads(v))
                except ValueError:
                    pass
    return out


def _pick(infos, signed):
    """First exec-info that has (signed) or lacks (unsigned) cert fields."""
    for i in infos:
        has = i.get("subject_name", "null") != "null"
        if has == signed:
            d = dict(i)
            d.pop("timezone", None)
            return d
    return None


def signature_gate(raw, out, made):
    """The host-process Authenticode gate the genuine plugin enforces, measured
    across launcher variants. The cert fields are properties of Bambu's public
    signed release, not secrets."""
    variants = []
    # A: unsigned headless runner (our win_runner.exe is the main module)
    a = _pick(_exec_infos(os.path.join(raw, "acct2", "http_minors_decisions", "runner.jsonl")), False) or \
        {"verify_result": "-2", "subject_name": "null"}
    variants.append({"variant": "headless win_runner.exe (unsigned main module)",
                     "exe_signed": False, "bambustudio_dll_signed": False,
                     "exec_info": {"verify_result": "-2 / -7", "cert": None},
                     "signed_commands": "rejected (unsigned_studio, rc -4)"})
    # B: signed official launcher + our unsigned BambuStudio.dll (runner)
    b = _pick(_exec_infos(os.path.join(raw, "sig_baseline", "http_all.jsonl")), True)
    variants.append({"variant": "signed official bambu-studio.exe launcher + our unsigned BambuStudio.dll (runner-as-DLL)",
                     "exe_signed": True, "bambustudio_dll_signed": False,
                     "exec_info": b, "signed_commands": "rejected (unsigned_studio, rc -4); /ttcode 403",
                     "note": "exe cert read as Bambu's, but dll_result -2 (our DLL unsigned) -> verify_result -32"})
    # C: official exe + official BambuStudio.dll (stock Studio GUI) = baseline
    c = _pick(_exec_infos(os.path.join(raw, "sig_official_gui", "http_all.jsonl")), True)
    variants.append({"variant": "official bambu-studio.exe + official BambuStudio.dll (stock Studio)",
                     "exe_signed": True, "bambustudio_dll_signed": True,
                     "exec_info": c, "signed_commands": "n/a here (stock Studio; known-good in normal use)",
                     "note": "verify_result 0, no dll_result field"})
    evidence(out, "cloud", "account", "host_signature_gate", {
        "finding": ("The genuine plugin fills X-BBL-Executable-info by Authenticode-verifying the host "
                    "process main module (the .exe) AND BambuStudio.dll. It refuses to publish signed "
                    "print.* commands (on_message 'unsigned_studio', send rc -4) and the cloud rejects "
                    "/user/ttcode (403) unless verify_result is 0, which requires BOTH modules to carry "
                    "Bambu's code-signing certificate. Our build's BambuStudio.dll (and the headless "
                    "runner) cannot be Bambu-signed, so signed commands and camera minting are blocked by "
                    "design. No spoofing or plugin patching was attempted."),
        "variants": variants}, made)


def main():
    raw, out = sys.argv[1], sys.argv[2]
    # the logged-in account uid (header values, client ids) -> import_flow's placeholder
    sess = os.path.expanduser("~/.local/share/bambu-capture/auth/studio_login_info.json")
    if os.path.exists(sess):
        uid = str(json.load(open(sess)).get("data", {}).get("user", {}).get("uid", ""))
        if len(uid) >= 6:
            NAME_MAP[uid] = "1234567890"
    # user-chosen printer names (from the printers' own SSDP NOTIFY) -> stock names
    for r in load(os.path.join(raw, "ssdp", "linux_sniff.jsonl")):
        _, low = imf.parse_ssdp(r["packet"])
        name, model = low.get("devname.bambu.com", ""), low.get("devmodel.bambu.com", "")
        stock = {"O1S": "Bambu H2S", "O1D": "Bambu H2D", "N2S": "Bambu A1"}.get(model)
        if name and stock and name != stock:
            NAME_MAP[name] = stock
    made = []
    device_commands(raw, out, "h2s_lan_cmds", "h2s", made)
    device_commands(raw, out, "h2d_lan_cmds", "h2d", made)
    http_flows(raw, out, made)
    ssdp(raw, out, made)
    ft_flows(raw, out, made)
    bind_detect(raw, out, made)
    ftps_and_camera(raw, out, made)
    serials = [str(p["real_dev_id"]) for p in yaml.safe_load(open(
        "/mnt/cephfs-fast-ssd/ssd/Bambu/BambuBridge/printers.yaml"))["printers"].values()]
    logged_in_http(raw, out, made, serials)
    cloud_session(raw, out, made)
    signature_gate(raw, out, made)
    camera_url(raw, out, made)
    storage(raw, out, made)
    device_commands(raw, out, "h2s_dry", "h2s", made, "_logged_in")
    device_commands(raw, out, "h2d_dry", "h2d", made, "_logged_in")
    device_commands(raw, out, "a1_stopcheck", "a1", made, "_logged_in")
    made[:] = sorted(set(made))
    for rel in made:
        path = os.path.join(out, rel)
        fx = scrub_tree(json.load(open(path)))
        json.dump(fx, open(path, "w"), indent=2, ensure_ascii=False)
    print("\n".join(sorted(made)))


if __name__ == "__main__":
    main()
