// The Windows runner always loads a local genuine bambu_networking.dll
// (--plugin-path); CDN download is not provided.
#ifndef OBN_PLUGIN_RUNNER_PLUGIN_DOWNLOADER_HPP
#define OBN_PLUGIN_RUNNER_PLUGIN_DOWNLOADER_HPP

#include <string>

namespace obn::plugin_runner {

struct DownloadResult {
    bool        ok = false;
    std::string so_path;
    std::string version;
    std::string error_message;
    int         http_status = 0;
};

inline DownloadResult fetch_plugin(const std::string&, const std::string&, bool = false)
{
    DownloadResult r;
    r.error_message = "plugin download is not supported by the Windows runner; pass --plugin-path";
    return r;
}

} // namespace obn::plugin_runner

#endif
