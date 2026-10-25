#pragma once

#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace marmot {

/// The command line of marmotd.
struct DaemonOptions {
    /// The socket of ubusd. Empty means the default socket of libubus.
    std::string ubus_socket;
    /// The directory of the UCI packages, always an absolute path.
    std::string uci_confdir = "/etc/config";
    /// The directory of the state files, which replaces the `storage` option of the
    /// configuration. Absolute.
    std::optional<std::string> state_dir;
    /// The directory of the marker of the time sync (the hotplug script of ntpd creates it).
    std::string run_dir = "/var/run/marmot";
    /// The directory that the plugins are loaded from.
    std::string plugin_dir = "/usr/lib/marmot/modules";
    /// Whether the log goes to stderr as well.
    bool log_stderr = false;
    /// Whether to print the usage and exit.
    bool help = false;
};

/// Parses the arguments after the program name, or returns what is wrong with them.
///
/// `--uci-confdir` must name a directory that exists, and it is made absolute. The other
/// directories must be absolute paths already.
std::expected<DaemonOptions, std::string> parseOptions(const std::vector<std::string_view>& args);

/// Returns the text of `--help`.
std::string usageText();

}  // namespace marmot
