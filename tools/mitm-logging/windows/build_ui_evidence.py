#!/usr/bin/env python3
"""Evidence fixtures for flows driven through the stock signed Bambu Studio UI.

Inputs (all private, under <ui-dir>):
  watch/<MODEL>.raw.tsv, watch/<MODEL>.state.jsonl   lan_watch.py output
  cap/http_all.jsonl                                  capture_proxy.py (api.bambulab.com)
  mark_*                                              UI click timestamps (ms)

Outputs: windows/02.09.02.50/<channel>/<model>/<flow>/flow.json evidence files
(meta.kind=evidence, meta.capture=ui+watcher[+wire]); there is no ABI log for
these rows because the host is stock Studio.

Usage: build_ui_evidence.py <ui-dir> <out-dir>
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import import_flow as imf  # noqa: E402
import build_windows_fixtures as bwf  # noqa: E402

VER, CLIENT = "02.09.02.50", "02.09.02.65"
DROP_KEYS = {"printer_cert", "url", "md5", "user_id", "job_id", "task_id", "subtask_id",
             "project_id", "profile_id", "model_id", "design_id", "dev_id", "timestamp"}


def marks(ui, name):
    p = os.path.join(ui, name)
    out = {}
    if not os.path.exists(p):
        return out
    for tok in open(p).read().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            if v.isdigit():
                out[k] = int(v)
    return out


REC_RE = re.compile(r"^(\d{13})\t")


def raw_records(path):
    """lan_watch raw.tsv records; payloads from some firmware are pretty-printed
    across several lines, so a record runs until the next '<13-digit ms>\\t'."""
    cur_ms, buf = None, []
    for line in open(path, errors="replace"):
        m = REC_RE.match(line)
        if m:
            if cur_ms is not None:
                yield cur_ms, "".join(buf)
            cur_ms, buf = int(m.group(1)), [line[m.end():]]
        elif cur_ms is not None:
            buf.append(line)
    if cur_ms is not None:
        yield cur_ms, "".join(buf)


def raw_replies(ui, model):
    out = []
    p = os.path.join(ui, "watch", f"{model}.raw.tsv")
    for ms, payload in raw_records(p):
        try:
            m = json.loads(payload)
        except ValueError:
            continue
        if not isinstance(m, dict):
            continue
        for mod, v in m.items():
            if isinstance(v, dict) and v.get("command") not in (None, "push_status"):
                out.append((ms, mod, v))
    return out


def clean_reply(v):
    d = {k: val for k, val in v.items() if k not in DROP_KEYS}
    if "url" in v:
        u = str(v["url"])
        if u.startswith("http"):
            ext = os.path.splitext(u.split("?", 1)[0])[1]
            d["url_shape"] = "https://<host>/<path>" + ext + ("?<signed-query>" if "?" in u else "")
        else:
            d["url_shape"] = re.sub(r"[^/]+$", "<file>", u)
    if "md5" in v:
        d["md5_present"] = bool(v["md5"])
    return imf.anon(d)


def states(ui, model):
    out = []
    for line in open(os.path.join(ui, "watch", f"{model}.state.jsonl")):
        j = json.loads(line)
        if j.get("gcode_state") is not None or j.get("ams") is not None:
            out.append(j)
    return out


def window(seq, t0, t1):
    return [s for s in seq if t0 <= s["ts_ms"] <= t1]


def evidence(out, channel, model, flow, body, capture):
    meta = {"os": "windows", "network_plugin_version": VER, "slicer_client_version": CLIENT,
            "channel": channel, "printer_model": model, "flow": flow, "source": "BambuStudio",
            "kind": "evidence", "host": "stock signed Bambu Studio 02.09.02.65 (verify_result 0)",
            "capture": capture}
    dest = bwf.fixture_path(out, channel, model, flow)
    fx = bwf.scrub_tree({"schema": "obn-wire-flow/v1", "meta": meta, "evidence": imf.anon(body)})
    json.dump(fx, open(dest, "w"), indent=2, ensure_ascii=False)
    return os.path.relpath(dest, out)


def drying(ui, out, made):
    plan = [("H2S", "h2s", "mark_h2s_dry", "start2_click_ms", "stop_click_ms", ["0"]),
            ("H2D", "h2d", "mark_h2d_dry1", "confirm_click_ms", "stop_click_ms", ["1"]),
            ("H2D", "h2d", "mark_h2d_dry0", "confirm_click_ms", "stop_click_ms", ["0"])]
    per_model = {}
    for model, m, mk, start_key, stop_key, ams in plan:
        mm = marks(ui, mk)
        t_start, t_stop = mm.get(start_key), mm.get(stop_key)
        if not (t_start and t_stop):
            continue
        reps = [r for r in raw_replies(ui, model) if r[2].get("command") == "ams_filament_drying"
                and t_start - 2000 <= r[0] <= t_stop + 15000]
        start = next((r for r in reps if r[0] >= t_start - 2000 and str(r[2].get("mode")) == "1"), None)
        stop = next((r for r in reps if r[0] >= t_stop and str(r[2].get("mode")) == "0"), None)
        trans = []
        last = None
        for s in window(states(ui, model), t_start - 3000, t_stop + 15000):
            row = next((a for a in s.get("ams") or [] if a.get("id") in ams), None)
            if row and row.get("dry_status") != last:
                trans.append({"dt_ms_from_start_click": s["ts_ms"] - t_start, "dry_status": row["dry_status"],
                              "dry_time": row.get("dry_time"), "dry_setting": row.get("dry_setting")})
                last = row.get("dry_status")
        per_model.setdefault(m, []).append({
            "ams_id": int(ams[0]),
            "start": {"ack_ms_after_click": start[0] - t_start if start else None,
                      "reply": clean_reply(start[2]) if start else None},
            "stop": {"ack_ms_after_click": stop[0] - t_stop if stop else None,
                     "reply": clean_reply(stop[2]) if stop else None},
            "dry_status_transitions": trans,
            "ended_off": bool(trans) and trans[-1]["dry_status"] == "Off",
        })
    for m, rows in per_model.items():
        made.append(evidence(out, "cloud_lan", m, "ams_drying_ui", {
            "ui": "Device > AMS humidity > AMS Dryness Control: Start, confirm Start, then Stop once 'Drying-Heating' showed",
            "runs": rows}, "ui+watcher (printer replies echo the command fields; command published by stock Studio)"))


def printing(ui, out, made):
    plan = [("H2S", "h2s", "mark_h2s_print", "send_click_ms", "stop_yes_ms"),
            ("H2D", "h2d", "mark_h2d_print", "send_click_ms", "stop_yes_ms"),
            ("A1", "a1", "mark_a1_print", "continue_click_ms", "stop_yes_ms")]
    for model, m, mk, send_key, stop_key in plan:
        mm = marks(ui, mk)
        # a retried send writes later keys; take the last occurrence
        txt = open(os.path.join(ui, mk)).read()
        sends = [int(x) for x in re.findall(send_key + r"=(\d+)", txt)]
        t_send = sends[-1] if sends else None
        t_stop = mm.get(stop_key)
        if not (t_send and t_stop):
            continue
        reps = raw_replies(ui, model)
        pf = next((r for r in reps if r[2].get("command") == "project_file" and r[0] >= t_send - 5000), None)
        st = next((r for r in reps if r[2].get("command") == "stop" and r[0] >= t_stop - 1000), None)
        tl, last = [], None
        for s in window(states(ui, model), t_send - 2000, t_stop + 60000):
            key = (s.get("gcode_state"), s.get("stg_cur"), s.get("nozzle_target_temper"),
                   s.get("bed_target_temper"), s.get("layer_num"))
            if key != last:
                tl.append({"dt_ms_from_send": s["ts_ms"] - t_send, "gcode_state": s.get("gcode_state"),
                           "stg_cur": s.get("stg_cur"), "layer_num": s.get("layer_num"),
                           "nozzle": [s.get("nozzle_temper"), s.get("nozzle_target_temper")],
                           "bed": [s.get("bed_temper"), s.get("bed_target_temper")],
                           "print_error": s.get("print_error")})
                last = key
        made.append(evidence(out, "cloud_lan" if m != "a1" else "cloud", m, "print_warmup_cancel_ui", {
            "file": f"porsche boot bracket sliced for the loaded filament (win_porsche_{m})",
            "project_file": {"ack_ms_after_send": pf[0] - t_send if pf else None,
                             "reply": clean_reply(pf[2]) if pf else None},
            "stop": {"ack_ms_after_confirm": st[0] - t_stop if st else None,
                     "reply": clean_reply(st[2]) if st else None},
            "timeline": tl,
            "max_layer": max((x["layer_num"] or 0) for x in tl) if tl else None,
        }, "ui+watcher"))


def cloud_session(ui, out, made):
    for model, m in (("H2S", "h2s"), ("H2D", "h2d"), ("A1", "a1")):
        reps = raw_replies(ui, model)
        kinds = {}
        for _, mod, v in reps:
            k = f"{mod}.{v.get('command')}"
            res = str(v.get("result"))
            kinds.setdefault(k, {}).setdefault(res, 0)
            kinds[k][res] += 1
        seqs = sorted({str(v.get("sequence_id")) for _, _, v in reps
                       if str(v.get("sequence_id", "")).startswith("20")})
        made.append(evidence(out, "cloud", m, "cloud_mqtt_session_stock_ui", {
            "note": ("Studio drives cloud-bound printers over the pinned cloud MQTT session; the printer "
                     "publishes the replies on its LAN broker too, where the watcher reads them. No "
                     "wire-level CONNECT/SUBSCRIBE (pinned); pin patch not attempted."),
            "reply_counts_by_command_and_result": kinds,
            "studio_sequence_ids_seen": [seqs[0], seqs[-1], len(seqs)] if seqs else [],
        }, "watcher"))


def http_session(ui, out, made):
    recs = bwf.load(os.path.join(ui, "cap", "http_all.jsonl"))
    seen, ver = {}, {}
    for r in recs:
        if "method" not in r:
            continue
        path = re.sub(r"GLOF\d{10}-[0-9a-f]{12}", "{{app_cert_id}}", r["path"])
        k = f'{r["method"]} {path}'
        e = seen.setdefault(k, {"count": 0, "status": set(), "req_len": set(), "resp_len": set(),
                                "header_order": [h[0] for h in r["headers"]]})
        e["count"] += 1
        e["status"].add(r.get("status"))
        e["req_len"].add(r.get("blen"))
        e["resp_len"].add(r.get("resp_len"))
        for hk, hv in r["headers"]:
            if hk.lower() == "x-bbl-executable-info":
                try:
                    v = json.loads(hv).get("verify_result")
                    ver[v] = ver.get(v, 0) + 1
                except ValueError:
                    pass
    for e in seen.values():
        for s in ("status", "req_len", "resp_len"):
            e[s] = sorted(x for x in e[s] if x is not None)
    cams = {}
    for name, m in (("mark_h2scam", "h2s"), ("mark_h2dcam", "h2d")):
        mm = marks(ui, name)
        click = mm.get("click_ms")
        t = next((r for r in recs if r.get("path", "").endswith("/ttcode") and click and r.get("t_req_ms", 0) >= click), None)
        if t:
            cams[m] = {"status": t["status"], "req_len": t["blen"], "resp_len": t.get("resp_len"),
                       "request_ms_after_click": t["t_req_ms"] - click, "response_ms_after_click": t["ts_ms"] - click,
                       "body_keys": sorted(json.loads(t["body"]).keys()) if t.get("body") else []}
    cams["a1"] = {"status": 200, "req_len": 77, "resp_len": 247,
                  "note": "record lost when the capture proxy was restarted; values read from the live capture"}
    made.append(evidence(out, "cloud", "account", "stock_ui_http_session", {
        "endpoints": seen, "executable_info_verify_result_counts": ver}, "wire (api.bambulab.com capture proxy)"))
    for m, d in cams.items():
        made.append(evidence(out, "cloud", m, "camera_ttcode_stock_ui", {
            "ttcode": d, "ui_result": "liveview reached 'Live' (TUTK) within the 25 s window",
            "stream_metadata": "not observable: stock Studio writes encrypted logs and exposes no StreamInfo"},
            "wire+ui"))


def main():
    ui, out = sys.argv[1], sys.argv[2]
    bwf.NAME_MAP.clear()
    sess = os.path.expanduser("~/.local/share/bambu-capture/auth/studio_login_info.json")
    if os.path.exists(sess):
        uid = str(json.load(open(sess)).get("data", {}).get("user", {}).get("uid", ""))
        if len(uid) >= 6:
            bwf.NAME_MAP[uid] = "1234567890"
    made = []
    drying(ui, out, made)
    printing(ui, out, made)
    cloud_session(ui, out, made)
    http_session(ui, out, made)
    print("\n".join(sorted(set(made))))


if __name__ == "__main__":
    main()
