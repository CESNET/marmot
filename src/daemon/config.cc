#include "daemon/config.h"

#include <sys/stat.h>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "daemon/jsonl.h"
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

/// Parses a whole string as an unsigned decimal number.
std::optional<uint64_t> parseUint(std::string_view text) {
    uint64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc() || end != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

/// Parses the boolean spellings of UCI.
std::optional<bool> parseBool(std::string_view text) {
    if (text == "1" || text == "true" || text == "yes" || text == "on" || text == "enabled") {
        return true;
    }
    if (text == "0" || text == "false" || text == "no" || text == "off" || text == "disabled") {
        return false;
    }
    return std::nullopt;
}

/// Tells whether @p name is made of letters, digits and the characters in @p extra.
bool isPlainName(std::string_view name, const char* extra) {
    return !name.empty() && std::ranges::all_of(name, [&](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               std::string_view(extra).find(c) != std::string_view::npos;
    });
}

/// Tells whether the file @p path exists.
bool exists(const std::string& path) {
    struct stat info{};
    return stat(path.c_str(), &info) == 0;
}

/// Loads a package, or returns null and adds a warning if it is damaged. A package that is not
/// there gives null without a warning.
std::unique_ptr<UciPackage> loadPackage(const std::string& confdir, const std::string& name,
                                        Config& config) {
    if (!exists(confdir + "/" + name)) {
        return nullptr;
    }
    auto package = UciPackage::load(confdir, name);
    if (!package) {
        config.warnings.emplace_back(package.error() + ", the defaults are used");
        return nullptr;
    }
    return std::move(*package);
}

/// Reads a number option that must be at least @p minimum, into @p target.
void readNumber(const UciSection& section, std::string_view option, uint64_t minimum,
                std::optional<uint64_t>& target, Config& config) {
    const auto text = section.option(option);
    if (!text) {
        return;
    }
    const auto value = parseUint(*text);
    if (!value || *value < minimum) {
        config.warnings.emplace_back("option " + std::string(option) +
                                     " must be a number of at least " + std::to_string(minimum) +
                                     ", ignored");
        return;
    }
    target = value;
}

/// Reads the `marmot` section.
void readMain(const UciSection& section, Config& config) {
    if (const auto storage = section.option("storage")) {
        if (!storage->empty() && storage->front() == '/') {
            config.storage = *storage;
        } else {
            config.warnings.emplace_back("option storage must be an absolute path, ignored");
        }
    }
    if (!section.list("network").empty()) {
        config.networks.clear();
        for (const std::string_view network : section.list("network")) {
            if (isPlainName(network, "_.-")) {
                config.networks.emplace_back(network);
            } else {
                config.warnings.emplace_back("network name '" + std::string(network) + "' ignored");
            }
        }
    }
    if (const auto sensitivity = section.option("sensitivity")) {
        if (*sensitivity == "low") {
            config.sensitivity = Sensitivity::kLow;
        } else if (*sensitivity == "medium") {
            config.sensitivity = Sensitivity::kMedium;
        } else if (*sensitivity == "high") {
            config.sensitivity = Sensitivity::kHigh;
        } else {
            config.warnings.emplace_back("option sensitivity must be low, medium or high, ignored");
        }
    }
    readNumber(section, "max_devices", 1, config.max_devices, config);
    readNumber(section, "inventory_max_kib", 64, config.inventory_max_kib, config);
    readNumber(section, "alerts_max_kib", 64, config.alerts_max_kib, config);
    if (const auto done = section.option("setup_done")) {
        const auto value = parseBool(*done);
        if (value) {
            config.setup_done = *value;
        } else {
            config.warnings.emplace_back("option setup_done must be 0 or 1, ignored");
        }
    }
}

/// Reads a `module` section, which has to be named, because the name is the module.
void readModule(const UciSection& section, Config& config) {
    const std::string name(section.name());
    if (section.anonymous()) {
        config.warnings.emplace_back("a module section needs a name, an anonymous one is ignored");
        return;
    }
    ModuleSetting module{.name = name, .enabled = true, .options = {}};
    if (const auto enabled = section.option("enabled")) {
        const auto value = parseBool(*enabled);
        if (value) {
            module.enabled = *value;
        } else {
            config.warnings.emplace_back("module " + name +
                                         ": option enabled must be 0 or 1, ignored");
        }
    }
    for (const std::string_view option : section.optionNames()) {
        if (option != "enabled") {
            const auto values = section.list(option);
            module.options[std::string(option)] =
                std::vector<std::string>(values.begin(), values.end());
        }
    }
    config.modules.push_back(std::move(module));
}

/// Reads the package `marmot`.
void readMarmot(const std::string& confdir, Config& config) {
    const auto package = loadPackage(confdir, "marmot", config);
    if (!package) {
        return;
    }
    bool main_seen = false;
    for (const UciSection& section : package->sections()) {
        if (section.type() == "main") {
            if (main_seen) {
                config.warnings.emplace_back("a second main section ignored");
            } else {
                main_seen = true;
                readMain(section, config);
            }
        } else if (section.type() == "module") {
            readModule(section, config);
        }
    }
}

/// Records which credentials exist. Only the section names are read, never an option.
void readSecrets(const std::string& confdir, Config& config) {
    const auto package = loadPackage(confdir, "marmot_secrets", config);
    if (!package) {
        return;
    }
    for (const UciSection& section : package->sections()) {
        if (section.anonymous()) {
            config.warnings.emplace_back("a section of marmot_secrets without a name ignored");
        } else {
            config.credentials.emplace(section.name());
        }
    }
}

/// Reads the mount points that the system mounts at boot.
void readFstab(const std::string& confdir, Config& config) {
    const auto package = loadPackage(confdir, "fstab", config);
    if (!package) {
        return;
    }
    for (const UciSection& section : package->sections("mount")) {
        const auto target = section.option("target");
        const auto enabled = section.option("enabled").and_then(parseBool);
        // A mount that is switched off is not mounted at boot, so it is not waited for.
        if (target && !target->empty() && target->front() == '/' && enabled.value_or(true)) {
            config.fstab_targets.emplace_back(*target);
        }
    }
}

/// Reads the number of kilobytes after @p key in a /proc file, in bytes.
std::optional<uint64_t> readKilobytes(const std::string& path, std::string_view key) {
    const auto content = readFile(path);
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

Config loadConfig(const std::string& confdir) {
    Config config;
    readMarmot(confdir, config);
    readSecrets(confdir, config);
    readFstab(confdir, config);
    return config;
}

std::optional<uint64_t> readMemTotalBytes(const std::string& path) {
    return readKilobytes(path, "MemTotal");
}

std::optional<uint64_t> readRssBytes(const std::string& path) {
    return readKilobytes(path, "VmRSS");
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
        return static_cast<size_t>(std::max<uint64_t>(most, 1));
    }
    return static_cast<size_t>(*requested);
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
