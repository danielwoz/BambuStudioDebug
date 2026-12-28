// Host-side ABI recorder for the Windows plugin runner.
//
// Wraps the plugin entry points the runner calls and the inbound message
// callbacks it registers, and appends one NDJSON record per call/report in the
// same schema as tools/mitm-logging/abi_tap (Linux LD_PRELOAD tap):
//
//   {"proto":"abi","fn":"send_message_to_printer","ts":<s>,"ts_ms":<ms>,"args":{...}}
//   {"proto":"abi","dir":"report","fn":"on_local_message","ts":..,"args":{"dev_id","msg"}}
//
// so import_flow.py consumes Windows captures unchanged. Secrets in command and
// report JSON are scrubbed with the same key list as abi_tap; PrintParams
// passwords are never logged.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <regex>
#include <algorithm>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "plugin_loader.hpp"

namespace win_tap {

using tjson = nlohmann::json;

inline std::mutex& mu() { static std::mutex m; return m; }
inline std::ofstream& out() { static std::ofstream f; return f; }

inline void open_log(const std::string& path)
{
    std::lock_guard<std::mutex> lk(mu());
    out().open(path, std::ios::binary | std::ios::app);
}

inline void flush()
{
    std::lock_guard<std::mutex> lk(mu());
    if (out().is_open()) out().flush();
}

inline std::string scrub(const std::string& v)
{
    static const std::regex kv(
        "(\"(?:access[_]?token|refresh[_]?token|token|password|passwd|"
        "access[_]?code|secret|auth|bearer|uid|user[_]?id)\"\\s*:\\s*\")[^\"]*(\")",
        std::regex::icase);
    std::string o = std::regex_replace(v, kv, "$1<redacted>$2");
    static const std::regex bearer("Bearer\\s+[A-Za-z0-9._\\-]+", std::regex::icase);
    return std::regex_replace(o, bearer, "Bearer <redacted>");
}

inline void write(tjson rec)
{
    if (!out().is_open()) return;
    using namespace std::chrono;
    auto now = system_clock::now().time_since_epoch();
    rec["ts"] = (long long)duration_cast<seconds>(now).count();
    rec["ts_ms"] = (long long)duration_cast<milliseconds>(now).count();
    std::string line = rec.dump(-1, ' ', false, tjson::error_handler_t::replace);
    std::lock_guard<std::mutex> lk(mu());
    out() << line << '\n';
    out().flush();
}

inline void emit(const char* fn, tjson args)
{
    tjson r;
    r["proto"] = "abi";
    r["fn"] = fn;
    r["args"] = std::move(args);
    write(std::move(r));
}

inline void emit_ret(const char* fn, long long rc, tjson extra = tjson::object())
{
    extra["rc"] = rc;
    emit((std::string(fn) + "_ret").c_str(), std::move(extra));
}

inline void emit_report(const char* fn, const std::string& dev_id, const std::string& msg)
{
    tjson r;
    r["proto"] = "abi";
    r["dir"] = "report";
    r["fn"] = fn;
    r["args"] = { {"dev_id", dev_id}, {"msg", scrub(msg)} };
    write(std::move(r));
}

inline tjson pp_json(const BBL::PrintParams& p)
{
    tjson o;
    o["dev_id"] = p.dev_id; o["task_name"] = p.task_name; o["project_name"] = p.project_name;
    o["preset_name"] = p.preset_name; o["filename"] = p.filename;
    o["config_filename"] = p.config_filename; o["plate_index"] = p.plate_index;
    o["ftp_folder"] = p.ftp_folder; o["ftp_file"] = p.ftp_file; o["ftp_file_md5"] = p.ftp_file_md5;
    o["nozzle_mapping"] = p.nozzle_mapping; o["ams_mapping"] = p.ams_mapping;
    o["ams_mapping2"] = p.ams_mapping2; o["ams_mapping_info"] = p.ams_mapping_info;
    o["nozzles_info"] = p.nozzles_info; o["connection_type"] = p.connection_type;
    o["comments"] = p.comments; o["origin_profile_id"] = p.origin_profile_id;
    o["stl_design_id"] = p.stl_design_id; o["origin_model_id"] = p.origin_model_id;
    o["print_type"] = p.print_type; o["dst_file"] = p.dst_file; o["dev_name"] = p.dev_name;
    o["dev_ip"] = p.dev_ip; o["use_ssl_for_ftp"] = p.use_ssl_for_ftp;
    o["use_ssl_for_mqtt"] = p.use_ssl_for_mqtt; o["username"] = p.username;
    o["password"] = "<redacted>";
    o["task_bed_leveling"] = p.task_bed_leveling; o["task_flow_cali"] = p.task_flow_cali;
    o["task_vibration_cali"] = p.task_vibration_cali; o["task_layer_inspect"] = p.task_layer_inspect;
    o["task_record_timelapse"] = p.task_record_timelapse;
    o["task_timelapse_use_internal"] = p.task_timelapse_use_internal;
    o["task_use_ams"] = p.task_use_ams; o["task_bed_type"] = p.task_bed_type;
    o["extra_options"] = p.extra_options; o["auto_bed_leveling"] = p.auto_bed_leveling;
    o["auto_flow_cali"] = p.auto_flow_cali; o["auto_offset_cali"] = p.auto_offset_cali;
    o["extruder_cali_manual_mode"] = p.extruder_cali_manual_mode;
    o["task_ext_change_assist"] = p.task_ext_change_assist; o["try_emmc_print"] = p.try_emmc_print;
    o["svc_context"] = p.svc_context; o["slicer_uid"] = p.slicer_uid;
    o["queue_plate_id"] = p.queue_plate_id;
    return o;
}

// Studio's wxGetOsVersion() string on Windows: major.minor.build.
inline std::string windows_os_version()
{
    using RtlGetVersionFn = LONG (WINAPI*)(PRTL_OSVERSIONINFOW);
    RTL_OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof vi;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto fn = nt ? reinterpret_cast<RtlGetVersionFn>(GetProcAddress(nt, "RtlGetVersion")) : nullptr;
    if (!fn || fn(&vi) != 0) return "10.0.0";
    return std::to_string(vi.dwMajorVersion) + "." + std::to_string(vi.dwMinorVersion) + "." +
           std::to_string(vi.dwBuildNumber);
}

namespace pr = obn::plugin_runner;

struct Real {
    pr::func_create_agent create_agent = nullptr;
    pr::func_set_config_dir set_config_dir = nullptr;
    pr::func_change_user change_user = nullptr;
    pr::func_connect_printer connect_printer = nullptr;
    pr::func_disconnect_printer disconnect_printer = nullptr;
    pr::func_send_message send_message = nullptr;
    pr::func_send_message_to_printer send_message_to_printer = nullptr;
    pr::func_start_print start_print = nullptr;
    pr::func_start_local_print start_local_print = nullptr;
    pr::func_start_local_print_with_record start_local_print_with_record = nullptr;
    pr::func_start_send_gcode_to_sdcard start_send_gcode_to_sdcard = nullptr;
    pr::func_install_device_cert install_device_cert = nullptr;
    pr::func_bind_detect bind_detect = nullptr;
    pr::func_start_discovery start_discovery = nullptr;
    pr::func_set_on_message_fn set_on_message_fn = nullptr;
    pr::func_set_on_local_message_fn set_on_local_message_fn = nullptr;
    pr::func_set_on_user_message_fn set_on_user_message_fn = nullptr;
    pr::func_set_on_ssdp_msg_fn set_on_ssdp_msg_fn = nullptr;
    pr::func_set_on_local_connect_fn set_on_local_connect_fn = nullptr;
    pr::func_connect_server connect_server = nullptr;
    pr::func_add_subscribe add_subscribe = nullptr;
    pr::func_set_on_server_connected_fn set_on_server_connected_fn = nullptr;
    pr::func_get_camera_url get_camera_url = nullptr;
};
inline Real& real() { static Real r; return r; }

inline void* t_create_agent(std::string log_dir)
{
    emit("create_agent", { {"log_dir", log_dir} });
    return real().create_agent(log_dir);
}
inline int t_set_config_dir(void* a, std::string d)
{
    emit("set_config_dir", { {"config_dir", d} });
    return real().set_config_dir(a, d);
}
inline int t_change_user(void* a, std::string u)
{
    emit("change_user", { {"user_info_bytes", u.size()} });
    int rc = real().change_user(a, u);
    emit_ret("change_user", rc);
    return rc;
}
inline int t_connect_printer(void* a, std::string dev, std::string ip, std::string user,
                             std::string pass, bool ssl)
{
    emit("connect_printer", { {"dev_id", dev}, {"dev_ip", ip}, {"username", user},
                              {"password", "<redacted>"}, {"use_ssl", ssl} });
    int rc = real().connect_printer(a, dev, ip, user, pass, ssl);
    emit_ret("connect_printer", rc);
    return rc;
}
inline int t_disconnect_printer(void* a)
{
    emit("disconnect_printer", tjson::object());
    return real().disconnect_printer(a);
}
inline int t_send_message(void* a, std::string dev, std::string js, int qos, int flag)
{
    emit("send_message", { {"dev_id", dev}, {"json", scrub(js)}, {"qos", qos}, {"flag", flag} });
    int rc = real().send_message(a, dev, js, qos, flag);
    emit_ret("send_message", rc);
    return rc;
}
inline int t_send_message_to_printer(void* a, std::string dev, std::string js, int qos, int flag)
{
    emit("send_message_to_printer",
         { {"dev_id", dev}, {"json", scrub(js)}, {"qos", qos}, {"flag", flag} });
    int rc = real().send_message_to_printer(a, dev, js, qos, flag);
    emit_ret("send_message_to_printer", rc);
    return rc;
}
inline int t_start_print(void* a, BBL::PrintParams p, BBL::OnUpdateStatusFn u,
                         BBL::WasCancelledFn c, BBL::OnWaitFn w)
{
    emit("start_print", { {"params", pp_json(p)} });
    int rc = real().start_print(a, p, u, c, w);
    emit_ret("start_print", rc);
    return rc;
}
inline int t_start_local_print(void* a, BBL::PrintParams p, BBL::OnUpdateStatusFn u,
                               BBL::WasCancelledFn c)
{
    emit("start_local_print", { {"params", pp_json(p)} });
    int rc = real().start_local_print(a, p, u, c);
    emit_ret("start_local_print", rc);
    return rc;
}
inline int t_start_local_print_with_record(void* a, BBL::PrintParams p, BBL::OnUpdateStatusFn u,
                                           BBL::WasCancelledFn c, BBL::OnWaitFn w)
{
    emit("start_local_print_with_record", { {"params", pp_json(p)} });
    int rc = real().start_local_print_with_record(a, p, u, c, w);
    emit_ret("start_local_print_with_record", rc);
    return rc;
}
inline int t_start_send_gcode_to_sdcard(void* a, BBL::PrintParams p, BBL::OnUpdateStatusFn u,
                                        BBL::WasCancelledFn c, BBL::OnWaitFn w)
{
    emit("start_send_gcode_to_sdcard", { {"params", pp_json(p)} });
    int rc = real().start_send_gcode_to_sdcard(a, p, u, c, w);
    emit_ret("start_send_gcode_to_sdcard", rc);
    return rc;
}
inline void t_install_device_cert(void* a, std::string dev, bool lan_only)
{
    emit("install_device_cert", { {"dev_id", dev}, {"lan_only", lan_only} });
    real().install_device_cert(a, dev, lan_only);
}
inline int t_bind_detect(void* a, std::string ip, std::string sec, BBL::detectResult& d)
{
    emit("bind_detect", { {"dev_ip", ip}, {"sec_link", sec} });
    auto t0 = std::chrono::steady_clock::now();
    int rc = real().bind_detect(a, ip, sec, d);
    emit_ret("bind_detect", rc, {
        {"ms", std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0).count()},
        {"dev_id", d.dev_id}, {"model_id", d.model_id}, {"version", d.version},
        {"bind_state", d.bind_state}, {"connect_type", d.connect_type},
        {"command", d.command}, {"result_msg", d.result_msg}, {"dev_name", d.dev_name} });
    return rc;
}
inline bool t_start_discovery(void* a, bool start, bool sending)
{
    emit("start_discovery", { {"start", start}, {"sending", sending} });
    return real().start_discovery(a, start, sending);
}
inline int t_set_on_message_fn(void* a, BBL::OnMessageFn fn)
{
    emit("set_on_message_fn", { {"wrapped", true} });
    return real().set_on_message_fn(a, [fn](std::string d, std::string m) {
        emit_report("on_message", d, m);
        if (fn) fn(d, m);
    });
}
inline int t_set_on_local_message_fn(void* a, BBL::OnMessageFn fn)
{
    emit("set_on_local_message_fn", { {"wrapped", true} });
    return real().set_on_local_message_fn(a, [fn](std::string d, std::string m) {
        emit_report("on_local_message", d, m);
        if (fn) fn(d, m);
    });
}
inline int t_set_on_user_message_fn(void* a, BBL::OnMessageFn fn)
{
    emit("set_on_user_message_fn", { {"wrapped", true} });
    return real().set_on_user_message_fn(a, [fn](std::string d, std::string m) {
        emit_report("on_user_message", d, m);
        if (fn) fn(d, m);
    });
}
inline int t_set_on_ssdp_msg_fn(void* a, BBL::OnMsgArrivedFn fn)
{
    emit("set_on_ssdp_msg_fn", { {"wrapped", true} });
    return real().set_on_ssdp_msg_fn(a, [fn](std::string info) {
        emit_report("on_ssdp_msg", "", info);
        if (fn) fn(info);
    });
}
inline int t_set_on_local_connect_fn(void* a, BBL::OnLocalConnectedFn fn)
{
    emit("set_on_local_connect_fn", { {"wrapped", true} });
    return real().set_on_local_connect_fn(a, [fn](int st, std::string d, std::string m) {
        emit_report("on_local_connect", d, std::to_string(st) + ":" + m);
        if (fn) fn(st, d, m);
    });
}

inline int t_connect_server(void* a)
{
    emit("connect_server", tjson::object());
    int rc = real().connect_server(a);
    emit_ret("connect_server", rc);
    return rc;
}
inline int t_add_subscribe(void* a, std::vector<std::string> devs)
{
    emit("add_subscribe", { {"dev_list", devs} });
    int rc = real().add_subscribe(a, devs);
    emit_ret("add_subscribe", rc);
    return rc;
}
inline int t_set_on_server_connected_fn(void* a, BBL::OnServerConnectedFn fn)
{
    emit("set_on_server_connected_fn", { {"wrapped", true} });
    return real().set_on_server_connected_fn(a, [fn](int rc, int reason) {
        emit_report("on_server_connected", "", std::to_string(rc) + ":" + std::to_string(reason));
        if (fn) fn(rc, reason);
    });
}
// Camera URLs carry TUTK credentials: only the scheme, the query keys and
// the length are recorded.
inline std::string url_shape(const std::string& u)
{
    std::string out = u.substr(0, u.find('?'));
    auto q = u.find('?');
    if (q == std::string::npos) return out;
    out += "?";
    std::string rest = u.substr(q + 1);
    size_t pos = 0;
    bool first = true;
    while (pos <= rest.size()) {
        size_t amp = rest.find('&', pos);
        std::string kv = rest.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
        if (!first) out += "&";
        first = false;
        size_t eq = kv.find('=');
        out += kv.substr(0, eq);
        if (eq != std::string::npos) out += "=<" + std::to_string(kv.size() - eq - 1) + ">";
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return out;
}
inline int t_get_camera_url(void* a, std::string dev, std::function<void(std::string)> cb)
{
    emit("get_camera_url", { {"dev_key_parts", std::count(dev.begin(), dev.end(), '|') + 1} });
    int rc = real().get_camera_url(a, dev, [cb](std::string url) {
        emit_report("get_camera_url_result", "", url_shape(url));
        if (cb) cb(url);
    });
    emit_ret("get_camera_url", rc);
    return rc;
}

// Swap the runner's function pointers for the recording wrappers. Only active
// when an ABI log was opened, so the default behaviour is untouched.
inline void install(pr::PluginExports& ex)
{
    if (!out().is_open()) return;
    emit("get_version", { {"version", ex.version} });
    Real& r = real();
#define WIN_TAP_WRAP(name) \
    if (ex.name) { r.name = ex.name; ex.name = &t_##name; }
    WIN_TAP_WRAP(create_agent)
    WIN_TAP_WRAP(set_config_dir)
    WIN_TAP_WRAP(change_user)
    WIN_TAP_WRAP(connect_printer)
    WIN_TAP_WRAP(disconnect_printer)
    WIN_TAP_WRAP(send_message)
    WIN_TAP_WRAP(send_message_to_printer)
    WIN_TAP_WRAP(start_print)
    WIN_TAP_WRAP(start_local_print)
    WIN_TAP_WRAP(start_local_print_with_record)
    WIN_TAP_WRAP(start_send_gcode_to_sdcard)
    WIN_TAP_WRAP(install_device_cert)
    WIN_TAP_WRAP(bind_detect)
    WIN_TAP_WRAP(start_discovery)
    WIN_TAP_WRAP(set_on_message_fn)
    WIN_TAP_WRAP(set_on_local_message_fn)
    WIN_TAP_WRAP(set_on_user_message_fn)
    WIN_TAP_WRAP(set_on_ssdp_msg_fn)
    WIN_TAP_WRAP(set_on_local_connect_fn)
    WIN_TAP_WRAP(connect_server)
    WIN_TAP_WRAP(add_subscribe)
    WIN_TAP_WRAP(set_on_server_connected_fn)
    WIN_TAP_WRAP(get_camera_url)
#undef WIN_TAP_WRAP
}

} // namespace win_tap
