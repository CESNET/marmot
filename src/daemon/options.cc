#include "daemon/options.h"

#include <stdlib.h>  // NOLINT(modernize-deprecated-headers): realpath is not in <cstdlib>.

#include <cerrno>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace marmot {

namespace {

/// Returns @p path as an absolute path of an existing directory, or why it is not one.
std::expected<std::string, std::string> existingDirectory(std::string_view option,
                                                          const std::string& path) {
    const std::unique_ptr<char, decltype(&free)> resolved(realpath(path.c_str(), nullptr), &free);
    if (resolved == nullptr) {
        std::string why(option);
        why += " ";
        why += path;
        why += ": ";
        why += std::strerror(errno);
        return std::unexpected(std::move(why));
    }
    return std::string(resolved.get());
}

/// Returns @p path if it is absolute, else why it is not.
std::expected<std::string, std::string> absolutePath(std::string_view option,
                                                     const std::string& path) {
    if (path.empty() || path.front() != '/') {
        std::string why(option);
        why += " needs an absolute path, not '";
        why += path;
        why += "'";
        return std::unexpected(std::move(why));
    }
    return path;
}

}  // namespace

std::expected<DaemonOptions, std::string> parseOptions(const std::vector<std::string_view>& args) {
    DaemonOptions options;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string_view name = args[i];
        if (name == "--help" || name == "-h") {
            options.help = true;
            continue;
        }
        if (name == "--log-stderr") {
            options.log_stderr = true;
            continue;
        }
        const bool known = name == "--ubus-socket" || name == "--uci-confdir" ||
                           name == "--state-dir" || name == "--run-dir" || name == "--plugin-dir";
        if (!known) {
            return std::unexpected("unknown option " + std::string(name));
        }
        if (i + 1 >= args.size()) {
            return std::unexpected(std::string(name) + " needs a value");
        }
        const std::string value(args[++i]);
        if (name == "--ubus-socket") {
            options.ubus_socket = value;
            continue;
        }
        std::expected<std::string, std::string> path =
            name == "--uci-confdir" ? existingDirectory(name, value) : absolutePath(name, value);
        if (!path) {
            return std::unexpected(std::move(path.error()));
        }
        if (name == "--uci-confdir") {
            options.uci_confdir = *path;
        } else if (name == "--state-dir") {
            options.state_dir = *path;
        } else if (name == "--run-dir") {
            options.run_dir = *path;
        } else {
            options.plugin_dir = *path;
        }
    }
    return options;
}

std::string usageText() {
    return "Usage: marmotd [options]\n"
           "  --ubus-socket PATH   socket of ubusd (default: the one of libubus)\n"
           "  --uci-confdir DIR    directory of the UCI packages (default /etc/config)\n"
           "  --state-dir DIR      directory of the state files (default: option storage)\n"
           "  --run-dir DIR        directory of the time sync marker (default /var/run/marmot)\n"
           "  --plugin-dir DIR     directory of the plugins (default /usr/lib/marmot/modules)\n"
           "  --log-stderr         log to stderr as well as to the system log\n"
           "  -h, --help           print this text\n";
}

}  // namespace marmot
