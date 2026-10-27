#include "daemon/daemon.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/random_id.h"
#include "core/subject.h"
#include "core/tuning.h"
#include "daemon/api.h"
#include "daemon/config.h"
#include "daemon/log.h"
#include "daemon/module_manager.h"
#include "daemon/options.h"
#include "daemon/persistence.h"
#include "daemon/status.h"
#include "daemon/time_sync.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"

#ifndef MARMOT_VERSION
#define MARMOT_VERSION "unknown"
#endif

namespace marmot {

namespace {

/// Returns the limits of the Inventory for @p config and adds a warning to it for each one that
/// was lowered.
Limits limitsFor(Config& config) {
    const uint64_t memory = readMemTotalBytes().value_or(0);
    std::string warning;
    Limits limits;
    limits.max_devices = deviceLimit(config.max_devices, memory, warning);
    if (!warning.empty()) {
        config.warnings.push_back(std::move(warning));
    }
    limits.max_annotations = annotationLimit(config.max_annotations, limits.max_devices, warning);
    if (!warning.empty()) {
        config.warnings.push_back(std::move(warning));
    }
    limits.restore_annotations = restoreAnnotationLimit(memory, limits.max_devices);
    return limits;
}

/// Returns the networks of @p config as the Inventory wants them.
std::vector<NetworkName> networksOf(const Config& config) {
    std::vector<NetworkName> networks;
    networks.reserve(config.networks.size());
    std::ranges::transform(config.networks, std::back_inserter(networks),
                           [](const std::string& name) { return NetworkName{.name = name}; });
    return networks;
}

/// Returns the size of the alert history for @p config.
size_t maxAlertsOf(const Config& config) {
    return static_cast<size_t>(config.max_alerts.value_or(Core::kDefaultMaxAlerts));
}

/// Returns the settings of the persistence.
PersistenceConfig persistenceConfig(const DaemonOptions& options, const Config& config) {
    const PersistenceConfig defaults;
    return PersistenceConfig{
        .dir = options.state_dir.value_or(config.storage),
        .fstab_targets = config.fstab_targets,
        .inventory_max_kib = config.inventory_max_kib,
        .alerts_max_kib = config.alerts_max_kib,
        .max_alerts = maxAlertsOf(config),
        .snapshot_interval = config.snapshot_interval.value_or(defaults.snapshot_interval),
        .important_interval =
            config.important_snapshot_interval.value_or(defaults.important_interval),
        .mount_wait = config.mount_wait.value_or(defaults.mount_wait)};
}

/// Gives the tuning and the limit of the ignore rules of @p config to the parts of the Core.
void applyTuning(Core& core, const Config& config) {
    const Tuning tuning = tuningOf(config);
    core.inventory.setTuning(tuning);
    core.alerts.setTuning(tuning);
    core.alerts.setMaxIgnoreRules(
        static_cast<size_t>(config.max_ignore_rules.value_or(AlertManager::kDefaultIgnoreRules)));
}

}  // namespace

Daemon::Daemon(DaemonOptions options)
    : options_(std::move(options)),
      config_(loadConfig(options_.uci_confdir)),
      limits_(limitsFor(config_)),
      marker_(options_.run_dir + "/time-synced"),
      clock_([this] { return marker_.exists(); }),
      core_(
          clock_, timers_, limits_, [this](const Alert&) { persistence_.importantChange(); },
          randomId, maxAlertsOf(config_)),
      persistence_(core_, clock_, timers_, persistenceConfig(options_, config_)),
      device_added_(core_.bus.subscribe<DeviceAdded>(
          [this](const DeviceAdded&) { persistence_.importantChange(); })),
      modules_(core_, timers_, clock_),
      wall_time_(core_, timers_, clock_, marker_, persistence_) {
    core_.inventory.setMonitoredNetworks(networksOf(config_));
    applyTuning(core_, config_);
}

void Daemon::start() {
    start_timer_ = timers_.create([this] { begin(); });
    start_timer_->start(Duration::zero());
}

void Daemon::begin() {
    logInfo("starting, state in " + options_.state_dir.value_or(config_.storage));
    auto connection = UbusConnection::connect(options_.ubus_socket);
    if (!connection) {
        fail(connection.error());
        return;
    }
    connection_ = std::move(*connection);
    auto api = MarmotApi::create(
        *connection_, ApiServices{.core = core_,
                                  .persistence = persistence_,
                                  .clock = clock_,
                                  .status = [this](BlobBuilder& out) { fillStatus(out); },
                                  .reload = [this] { return reload(); }});
    if (!api) {
        fail(api.error());
        return;
    }
    api_ = std::move(*api);
    persistence_.start([this] { onStorageReady(); });
}

void Daemon::onStorageReady() {
    if (!persistence_.storageAvailable()) {
        logWarning("storage unavailable, running without persistence");
    }
    modules_.addBuiltIns();
    modules_.loadPlugins(options_.plugin_dir);
    persistence_.resolveOrphans(modules_.alertTypes(config_.modules));
    modules_.apply(config_.modules);
    wall_time_.start();

    logInfo("started");
}

void Daemon::fail(const std::string& message) {
    logError(message);
    exit_code_ = 1;
    Uloop::stop();
}

std::vector<std::string> Daemon::reload() {
    Config next = loadConfig(options_.uci_confdir);
    applyConfig(next);
    std::vector<std::string> warnings = next.warnings;
    config_ = std::move(next);
    logInfo("configuration reloaded, " + std::to_string(warnings.size()) + " warnings");
    return warnings;
}

void Daemon::applyConfig(Config& next) {
    limits_ = limitsFor(next);
    if (!options_.state_dir && next.storage != config_.storage) {
        next.warnings.emplace_back("option storage changed, it applies after a restart");
    }
    // The state is never touched: a lower limit only keeps new devices out, and the files
    // keep their directory until the next start.
    next.storage = config_.storage;
    keepRestartOnly(config_, next);
    core_.inventory.setLimits(limits_);
    core_.inventory.setMonitoredNetworks(networksOf(next));
    applyTuning(core_, next);
    persistence_.setBudgets(next.inventory_max_kib, next.alerts_max_kib);
    const PersistenceConfig settings = persistenceConfig(options_, next);
    persistence_.setIntervals(settings.snapshot_interval, settings.important_interval);
    modules_.apply(next.modules);
    resolveAlertsOfOtherTypes(core_.alerts, modules_.alertTypes(next.modules));
}

void Daemon::fillStatus(BlobBuilder& out) {
    const ManagerStatus modules = modules_.status();
    const std::string dir = options_.state_dir.value_or(config_.storage);
    const StatusInput input{.version = MARMOT_VERSION,
                            .core = core_,
                            .config = config_,
                            .persistence = persistence_.health(),
                            .modules = modules,
                            .time = wall_time_.state(),
                            .time_warning = wall_time_.warning(),
                            .device_limit = limits_.max_devices,
                            .annotation_limit = limits_.max_annotations,
                            .rss_bytes = readRssBytes(),
                            .storage_dir = dir};
    toBlob(input, clock_, out);
}

void Daemon::shutdown() {
    api_.reset();
    connection_.reset();
    modules_.stop();
    persistence_.flush();
    logInfo("stopped");
}

}  // namespace marmot
