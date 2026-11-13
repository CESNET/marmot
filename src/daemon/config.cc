#include "daemon/config.h"

#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/options.h"
#include "core/tuning.h"
#include "modules/sinks/notifier.h"
#include "openwrt/file.h"
#include "openwrt/uci.h"

namespace marmot {

namespace {

constexpr uint64_t kMinBudgetBytes = uint64_t{64} * 1024;  ///< Smallest budget of a state file.
/// From here the device limit is higher. A router with 256 MB reports 240 to 250 MB as MemTotal,
/// because the kernel keeps some back, so the threshold lies below that.
constexpr uint64_t kBigMemoryBytes = uint64_t{192} * 1024 * 1024;
constexpr size_t kSmallDeviceLimit = 500;                  ///< Default limit below kBigMemoryBytes.
constexpr size_t kBigDeviceLimit = 1000;                   ///< Default limit from kBigMemoryBytes.
constexpr uint64_t kBytesPerDevice = uint64_t{32} * 1024;  ///< Memory that a device may cost.

constexpr uint64_t kNoMaximum = UINT64_MAX;  ///< For a number option that has no upper bound.
/// The most that a size option in KiB may be, so that its value in bytes fits in 64 bits.
constexpr uint64_t kMaxKib = UINT64_MAX / 1024;

/// Parses a whole string as an unsigned decimal number.
std::optional<uint64_t> parseUint(std::string_view text) {
    uint64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc() || end != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

/// Tells whether @p name is made of letters, digits and the characters in @p extra.
bool isPlainName(std::string_view name, const char* extra) {
    return !name.empty() && std::ranges::all_of(name, [&](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               std::string_view(extra).find(c) != std::string_view::npos;
    });
}

/// Loads a package. A package that is not there (only ENOENT counts) gives null, any other
/// failure gives the reason.
std::expected<std::unique_ptr<UciPackage>, std::string> loadPackage(const std::string& confdir,
                                                                    const std::string& name) {
    const std::string path = confdir + "/" + name;
    struct stat info{};
    if (stat(path.c_str(), &info) != 0) {
        if (errno == ENOENT) {
            return nullptr;
        }
        return std::unexpected("cannot read " + path + ": " +
                               std::error_code(errno, std::generic_category()).message());
    }
    return UciPackage::load(confdir, name);
}

/// Returns the options of @p section.
Options optionsOf(const UciSection& section) {
    Options options;
    for (const std::string_view name : section.optionNames()) {
        const auto values = section.list(name);
        options[std::string(name)] = std::vector<std::string>(values.begin(), values.end());
    }
    return options;
}

/// Returns the value of @p result. An invalid option is a warning that starts with @p prefix, and
/// it counts as absent, so the default stays.
template <typename T>
std::optional<T> valueOf(const OptionResult<T>& result, Config& config,
                         const std::string& prefix = "") {
    if (!result) {
        config.warnings.push_back(prefix + result.error() + ", ignored");
        return std::nullopt;
    }
    return *result;
}

/// Reads a number option from @p minimum to @p maximum, into @p target.
void readNumber(const Options& options, std::string_view name, uint64_t minimum, uint64_t maximum,
                std::optional<uint64_t>& target, Config& config) {
    if (const auto value = valueOf(numberOption(options, name, minimum, maximum), config)) {
        target = value;
    }
}

/// Reads a number option from @p minimum to @p maximum, into @p target, which keeps its default.
void readNumber(const Options& options, std::string_view name, uint64_t minimum, uint64_t maximum,
                size_t& target, Config& config) {
    std::optional<uint64_t> value;
    readNumber(options, name, minimum, maximum, value, config);
    if (value) {
        target = static_cast<size_t>(*value);
    }
}

/// Reads a number option from @p minimum to @p maximum, in multiples of @p unit, into @p target.
void readDuration(const Options& options, std::string_view name, uint64_t minimum, uint64_t maximum,
                  Duration unit, Duration& target, Config& config) {
    std::optional<uint64_t> count;
    readNumber(options, name, minimum, maximum, count, config);
    if (count) {
        target = unit * static_cast<int64_t>(*count);
    }
}

/// Reads the advanced options of the `marmot` section.
void readAdvanced(const Options& options, Config& config) {
    using std::chrono::hours;
    using std::chrono::minutes;
    using std::chrono::seconds;
    readDuration(options, "offline_after_min", 2, 1440, minutes{1}, config.offline_after, config);
    readDuration(options, "forget_after_days", 1, 3650, hours{24}, config.forget_after, config);
    readDuration(options, "snapshot_interval_min", 15, 10080, minutes{1}, config.snapshot_interval,
                 config);
    readDuration(options, "important_snapshot_interval_min", 1, 1440, minutes{1},
                 config.important_snapshot_interval, config);
    readDuration(options, "flap_window_min", 0, 60, minutes{1}, config.flap_window, config);
    readNumber(options, "max_alerts", 100, 10000, config.max_alerts, config);
    readNumber(options, "max_annotations", 1, kNoMaximum, config.max_annotations, config);
    readNumber(options, "max_ignore_rules", 1, AlertManager::kMaxIgnoreRules,
               config.max_ignore_rules, config);
    readDuration(options, "mount_wait_s", 0, 3600, seconds{1}, config.mount_wait, config);
    if (config.important_snapshot_interval > config.snapshot_interval) {
        config.warnings.emplace_back(
            "option important_snapshot_interval_min is above the snapshot interval, lowered to it");
        config.important_snapshot_interval = config.snapshot_interval;
    }
}

/// Reads the `marmot` section.
void readMain(const UciSection& section, Config& config) {
    const Options options = optionsOf(section);
    if (const auto storage = valueOf(textOption(options, "storage"), config)) {
        if (!storage->empty() && storage->front() == '/') {
            config.storage = *storage;
        } else {
            config.warnings.emplace_back("option storage must be an absolute path, ignored");
        }
    }
    if (const auto found = options.find("network");
        found != options.end() && !found->second.empty()) {
        config.networks.clear();
        for (const std::string& network : found->second) {
            if (network.size() > kMaxTextBytes) {
                // Such a name never matches an interface, which the Inventory refuses.
                config.warnings.emplace_back("network name longer than " +
                                             std::to_string(kMaxTextBytes) + " bytes ignored");
            } else if (isPlainName(network, "_.-")) {
                config.networks.push_back(network);
            } else {
                config.warnings.emplace_back("network name '" + network + "' ignored");
            }
        }
    }
    if (const auto wan = valueOf(textOption(options, "wan_interface"), config)) {
        if (wan->size() > kMaxTextBytes) {
            config.warnings.emplace_back("option wan_interface longer than " +
                                         std::to_string(kMaxTextBytes) + " bytes, ignored");
        } else if (isPlainName(*wan, "_")) {
            config.wan_interface = *wan;
        } else {
            config.warnings.emplace_back("option wan_interface must be a network name, ignored");
        }
    }
    readDuration(options, "hold_min", 1, 1440, std::chrono::minutes{1}, config.hold, config);
    readNumber(options, "max_devices", 2, kNoMaximum, config.max_devices, config);
    readNumber(options, "inventory_max_kib", 64, kMaxKib, config.inventory_max_kib, config);
    readNumber(options, "alerts_max_kib", 64, kMaxKib, config.alerts_max_kib, config);
    readAdvanced(options, config);
}

/// Reads a `module` section, which has to be named, because the name is the module.
void readModule(const UciSection& section, Config& config) {
    const std::string name(section.name());
    if (section.anonymous()) {
        config.warnings.emplace_back("a module section needs a name, an anonymous one is ignored");
        return;
    }
    Options options = optionsOf(section);
    const bool enabled =
        valueOf(flagOption(options, "enabled"), config, "module " + name + ": ").value_or(true);
    options.erase("enabled");
    config.modules.push_back(
        ModuleSetting{.name = name, .enabled = enabled, .options = std::move(options)});
}

/// Reads a `notifier` section, which has to be named, because the name is the channel. Besides
/// the options that every channel has, the options are the ones of its type, which checks them
/// when the channels are configured.
void readNotifier(const UciSection& section, Config& config) {
    if (section.anonymous()) {
        config.warnings.emplace_back(
            "a notifier section needs a name, an anonymous one is ignored");
        return;
    }
    const std::string name(section.name());
    const std::string prefix = "notifier " + name + ": ";
    Options options = optionsOf(section);
    const auto type = textOption(options, "type");
    if (!type) {
        config.warnings.push_back(prefix + type.error() + ", ignored");
        return;
    }
    if (!*type || (*type)->empty()) {
        config.warnings.push_back(prefix + "option type is required, ignored");
        return;
    }
    ChannelConfig channel{
        .name = name,
        .type = **type,
        .enabled = valueOf(flagOption(options, "enabled"), config, prefix).value_or(true),
        .min_severity = Severity::kInfo,
        .detail_level = DetailLevel::kFull,
        .options = {}};
    if (const auto severity = valueOf(textOption(options, "min_severity"), config, prefix)) {
        if (const auto value = severityFromName(*severity)) {
            channel.min_severity = *value;
        } else {
            config.warnings.push_back(prefix +
                                      "option min_severity must be info, warning or critical, "
                                      "ignored");
        }
    }
    if (const auto level = valueOf(textOption(options, "detail_level"), config, prefix)) {
        if (*level == "full" || *level == "minimal") {
            channel.detail_level = *level == "full" ? DetailLevel::kFull : DetailLevel::kMinimal;
        } else {
            config.warnings.push_back(prefix +
                                      "option detail_level must be full or minimal, ignored");
        }
    }
    for (const char* own : {"type", "enabled", "min_severity", "detail_level"}) {
        options.erase(own);
    }
    channel.options = std::move(options);
    config.notifiers.push_back(std::move(channel));
}

/// Keeps a section of another type for the modules that read it. It has to be named, because the
/// name identifies it among those of its type.
void readForeign(const UciSection& section, Config& config) {
    const std::string type(section.type());
    if (section.anonymous()) {
        config.warnings.emplace_back("an anonymous " + type + " section is ignored");
        return;
    }
    config.sections[type].push_back(
        ConfigSection{.name = std::string(section.name()), .options = optionsOf(section)});
}

/// Reads the package `marmot`. Returns why it cannot be loaded, or an empty text.
std::string readMarmot(const std::string& confdir, Config& config) {
    const auto package = loadPackage(confdir, "marmot");
    if (!package) {
        return package.error();
    }
    if (!*package) {
        return "";
    }
    bool main_seen = false;
    for (const UciSection& section : (*package)->sections()) {
        if (section.type() == "main") {
            if (main_seen) {
                config.warnings.emplace_back("a second main section ignored");
            } else {
                main_seen = true;
                readMain(section, config);
            }
        } else if (section.type() == "module") {
            readModule(section, config);
        } else if (section.type() == "notifier") {
            readNotifier(section, config);
        } else {
            readForeign(section, config);
        }
    }
    return "";
}

/// Reads the mount points that the system mounts at boot.
void readFstab(const std::string& confdir, Config& config) {
    const auto package = loadPackage(confdir, "fstab");
    if (!package) {
        config.warnings.emplace_back(package.error() + ", the defaults are used");
        return;
    }
    if (!*package) {
        return;
    }
    for (const UciSection& section : (*package)->sections("mount")) {
        const Options options = optionsOf(section);
        // A mount that is switched off is not mounted at boot, so it is not waited for. A value
        // that is not a flag counts as on.
        const auto target = textOption(options, "target").value_or(std::nullopt);
        const auto enabled = flagOption(options, "enabled").value_or(std::nullopt);
        if (target && !target->empty() && target->front() == '/' && enabled.value_or(true)) {
            config.fstab_targets.push_back(*target);
        }
    }
}

/// Reads the number of kilobytes after @p key in a /proc file, in bytes.
std::optional<uint64_t> readKilobytes(const std::string& path, std::string_view key) {
    const auto content = readFile(path, kMaxSmallFileBytes);
    if (!content) {
        return std::nullopt;
    }
    std::string_view remaining = *content;
    while (!remaining.empty()) {
        const size_t end = remaining.find('\n');
        const std::string_view line = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        if (!line.starts_with(key) || line.size() <= key.size() || line[key.size()] != ':') {
            continue;
        }
        std::string_view rest = line.substr(key.size() + 1);
        rest.remove_prefix(std::min(rest.find_first_not_of(" \t"), rest.size()));
        const size_t digits = rest.find_first_not_of("0123456789");
        const auto value = parseUint(rest.substr(0, digits));
        if (value && *value <= UINT64_MAX / 1024) {
            return *value * 1024;
        }
        return std::nullopt;
    }
    return std::nullopt;
}

}  // namespace

LoadedConfig loadConfig(const std::string& confdir) {
    LoadedConfig loaded;
    loaded.error = readMarmot(confdir, loaded.config);
    readFstab(confdir, loaded.config);
    return loaded;
}

std::optional<uint64_t> readMemTotalBytes(const std::string& path) {
    return readKilobytes(path, "MemTotal");
}

std::optional<uint64_t> readRssBytes(const std::string& path) {
    return readKilobytes(path, "VmRSS");
}

Tuning tuningOf(const Config& config) {
    return Tuning{.offline_after = config.offline_after,
                  .forget_after = config.forget_after,
                  .flap_window = config.flap_window};
}

void keepRestartOnly(const Config& running, Config& next) {
    if (next.max_alerts != running.max_alerts) {
        next.warnings.emplace_back("option max_alerts changed, it applies after a restart");
        next.max_alerts = running.max_alerts;
    }
    if (next.mount_wait != running.mount_wait) {
        next.warnings.emplace_back("option mount_wait_s changed, it applies after a restart");
        next.mount_wait = running.mount_wait;
    }
}

size_t deviceLimit(std::optional<uint64_t> requested, uint64_t mem_total_bytes,
                   std::string& warning) {
    warning.clear();
    const size_t fallback = mem_total_bytes < kBigMemoryBytes ? kSmallDeviceLimit : kBigDeviceLimit;
    if (!requested) {
        return fallback;
    }
    const uint64_t most = mem_total_bytes / kBytesPerDevice;
    if (mem_total_bytes != 0 && *requested > most) {
        warning = "max_devices " + std::to_string(*requested) + " is more than the memory holds, " +
                  std::to_string(most) + " is used";
        return static_cast<size_t>(std::max<uint64_t>(most, 2));
    }
    return static_cast<size_t>(*requested);
}

size_t annotationLimit(std::optional<uint64_t> requested, size_t device_limit,
                       std::string& warning) {
    warning.clear();
    const size_t most = device_limit / 2;
    if (requested && *requested > most) {
        warning = "max_annotations " + std::to_string(*requested) +
                  " is more than half of the device limit, " + std::to_string(most) + " is used";
        return most;
    }
    return requested ? static_cast<size_t>(*requested) : most;
}

size_t restoreAnnotationLimit(uint64_t mem_total_bytes, size_t device_limit) {
    const uint64_t devices = mem_total_bytes == 0 ? std::max(kBigDeviceLimit, device_limit)
                                                  : mem_total_bytes / kBytesPerDevice;
    return static_cast<size_t>(std::max<uint64_t>(devices, 2) / 2);
}

uint64_t inventoryBudgetBytes(std::optional<uint64_t> override_kib, uint64_t fs_total_bytes) {
    if (override_kib) {
        return *override_kib * 1024;
    }
    return std::max(fs_total_bytes / 20, kMinBudgetBytes);
}

uint64_t alertsBudgetBytes(std::optional<uint64_t> override_kib, uint64_t fs_total_bytes) {
    if (override_kib) {
        return *override_kib * 1024;
    }
    return std::max(fs_total_bytes / 40, kMinBudgetBytes);
}

}  // namespace marmot
