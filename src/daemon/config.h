#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/module.h"
#include "core/tuning.h"
#include "daemon/persistence.h"
#include "modules/sinks/notifier.h"

namespace marmot {

/// The settings of one module from a `module` section.
struct ModuleSetting {
    std::string name;     ///< The section name, which is the module name.
    bool enabled = true;  ///< Whether the module runs.
    Options options;      ///< All other options by name.
};

/// The configuration of marmotd, read from the UCI packages `marmot` (the section `config main
/// 'main'`, the `module` sections and the `notifier` sections, and the sections of other types).
///
/// The `main` section is found by its type, so it may be anonymous, and the first one counts. A
/// name is required where it identifies a module, a channel or a target, so an anonymous section
/// of a type other than `main` is ignored with a warning.
///
/// Every field has a default, so a missing or damaged file still gives a usable configuration.
/// Whatever was ignored is reported in @c warnings, which the `status` call shows.
struct Config {
    /// Default directory of the state files.
    static constexpr const char* kDefaultStorage = "/etc/marmot";

    std::string storage = kDefaultStorage;        ///< Directory of the state files.
    std::vector<std::string> networks = {"lan"};  ///< Monitored networks.
    /// Default time that a condition must hold or clear in the analyzers.
    Duration hold = ModuleConfig{}.default_hold;
    /// The logical network that is the WAN.
    std::string wan_interface = ModuleConfig{}.wan_interface;
    std::optional<uint64_t> max_devices;        ///< Override of the device limit.
    std::optional<uint64_t> inventory_max_kib;  ///< Override of the inventory file budget.
    std::optional<uint64_t> alerts_max_kib;     ///< Override of the alerts file budget.
    /// Advanced: time unseen until a device is offline.
    Duration offline_after = Tuning{}.offline_after;
    /// Advanced: time unseen until it is forgotten.
    Duration forget_after = Tuning{}.forget_after;
    /// Advanced: time between snapshots.
    Duration snapshot_interval = PersistenceConfig{}.snapshot_interval;
    /// Advanced: time between snapshots after changes, at most the snapshot interval.
    Duration important_snapshot_interval = PersistenceConfig{}.important_interval;
    /// Advanced: hold of an alert resolution.
    Duration flap_window = Tuning{}.flap_window;
    size_t max_alerts = Core::kDefaultMaxAlerts;  ///< Advanced: size of the alert history.
    std::optional<uint64_t> max_annotations;      ///< Advanced: limit of the annotations.
    /// Advanced: limit of the ignore rules.
    size_t max_ignore_rules = AlertManager::kDefaultIgnoreRules;
    /// Advanced: wait for the storage to be mounted.
    Duration mount_wait = PersistenceConfig{}.mount_wait;
    std::vector<ModuleSetting> modules;  ///< The `module` sections, in file order.
    /// The `notifier` sections, in file order. Their options are not checked here, the Notifier
    /// does that. They may hold credentials, which never leave the daemon.
    std::vector<ChannelConfig> notifiers;
    /// The sections of every type but `main`, `module` and `notifier`, grouped by type and in file
    /// order. The modules claim their types, see Module::sectionTypes(), and the daemon warns about
    /// the types that nobody claims. They may hold credentials, which never leave the daemon.
    std::map<std::string, std::vector<ConfigSection>> sections;
    std::vector<std::string> fstab_targets;  ///< Mount points from the `fstab` package.
    std::vector<std::string> warnings;       ///< What was ignored and why.
};

/// The result of loadConfig().
struct LoadedConfig {
    /// What was read. When @ref error is set, the defaults and the mount points of `fstab`, which
    /// is read on its own so that the wait for the storage still knows what to wait for.
    Config config;
    /// Why the package `marmot` cannot be loaded, empty when it can. Has no option values.
    std::string error;
};

/// Reads the configuration from the UCI directory @p confdir.
///
/// A missing `marmot` is not an error and gives the defaults, so deleting it and reloading resets
/// the settings. One that is damaged or cannot be read (libuci rejects a whole file for one syntax
/// error) is an error, so that the caller can keep what it runs. A bad option or section is
/// skipped with a warning. A damaged `fstab` is a warning, with no mount points.
LoadedConfig loadConfig(const std::string& confdir);

/// Returns the tuning of the core from the options of @p config.
Tuning tuningOf(const Config& config);

/// Keeps the options that apply only after a restart at the values of @p running.
///
/// For each of them that differs in @p next, a warning is added to @p next and the running
/// value is kept, so the configuration in use does not claim what the daemon does not do.
void keepRestartOnly(const Config& running, Config& next);

/// Returns the device limit: the default for the memory, or @p requested clamped to a size that
/// the memory can hold.
///
/// The default is 500 below 192 MiB of memory and 1000 from there (a router with 256 MB reports
/// less than 256 MB). A request above MemTotal / 32 KiB is
/// lowered to that, and @p warning says so. An unknown memory size (0) clamps nothing.
size_t deviceLimit(std::optional<uint64_t> requested, uint64_t mem_total_bytes,
                   std::string& warning);

/// Returns the limit of the annotations for a device limit of @p device_limit: @p requested, or
/// half of the device limit if there is none. A request above half of it is lowered to that, and
/// @p warning says so.
size_t annotationLimit(std::optional<uint64_t> requested, size_t device_limit,
                       std::string& warning);

/// Returns how many annotations a load restores: half of the largest device limit that
/// @p mem_total_bytes allows, so that lowering the limits never drops loaded annotations. An
/// unknown memory size (0) allows no telling, so it gives half of the larger of the default
/// device limit for big memories and @p device_limit. Then the restore limit follows the device
/// limit, so lowering max_devices below 1000 can lower it, because the live limit is not bounded
/// by the memory either.
size_t restoreAnnotationLimit(uint64_t mem_total_bytes, size_t device_limit);

/// Returns the byte budget of `inventory.jsonl`: @p override_kib, else 5 % of the filesystem,
/// but at least 64 KiB.
uint64_t inventoryBudgetBytes(std::optional<uint64_t> override_kib, uint64_t fs_total_bytes);

/// Returns the byte budget of `alerts.jsonl`: @p override_kib, else 2.5 % of the filesystem, but
/// at least 64 KiB.
uint64_t alertsBudgetBytes(std::optional<uint64_t> override_kib, uint64_t fs_total_bytes);

/// Reads MemTotal from a file in the format of /proc/meminfo, in bytes.
std::optional<uint64_t> readMemTotalBytes(const std::string& path = "/proc/meminfo");

/// Reads VmRSS from a file in the format of /proc/self/status, in bytes.
std::optional<uint64_t> readRssBytes(const std::string& path = "/proc/self/status");

}  // namespace marmot
