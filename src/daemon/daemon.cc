#include "daemon/daemon.h"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/random_id.h"
#include "core/subject.h"
#include "core/tuning.h"
#include "daemon/api.h"
#include "daemon/builtin_modules.h"
#include "daemon/config.h"
#include "daemon/log.h"
#include "daemon/module_manager.h"
#include "daemon/options.h"
#include "daemon/persistence.h"
#include "daemon/status.h"
#include "daemon/time_sync.h"
#include "modules/sinks/notification.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"

#ifndef MARMOT_VERSION
#define MARMOT_VERSION "unknown"
#endif

namespace marmot {

namespace {

/// Returns the host name of the router, or a placeholder if it cannot be read.
std::string hostName() {
    std::array<char, 256> name{};
    if (gethostname(name.data(), name.size() - 1) != 0 || name[0] == '\0') {
        return "router";
    }
    return name.data();
}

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

/// Returns the settings of the persistence.
PersistenceConfig persistenceConfig(const DaemonOptions& options, const Config& config) {
    return PersistenceConfig{.dir = options.state_dir.value_or(config.storage),
                             .fstab_targets = config.fstab_targets,
                             .inventory_max_kib = config.inventory_max_kib,
                             .alerts_max_kib = config.alerts_max_kib,
                             .snapshot_interval = config.snapshot_interval,
                             .important_interval = config.important_snapshot_interval,
                             .mount_wait = config.mount_wait};
}

/// Gives the tuning and the limit of the ignore rules of @p config to the parts of the Core.
void applyTuning(Core& core, const Config& config) {
    const Tuning tuning = tuningOf(config);
    core.inventory.setTuning(tuning);
    core.alerts.setTuning(tuning);
    core.alerts.setMaxIgnoreRules(config.max_ignore_rules);
}

/// Loads the configuration at the start. One that cannot be loaded gives the defaults and a
/// warning.
Config startConfig(const std::string& confdir) {
    LoadedConfig loaded = loadConfig(confdir);
    if (!loaded.error.empty()) {
        loaded.config.warnings.insert(loaded.config.warnings.begin(),
                                      loaded.error + ", the defaults are used");
    }
    return std::move(loaded.config);
}

}  // namespace

Daemon::Daemon(DaemonOptions options)
    : options_(std::move(options)),
      config_(startConfig(options_.uci_confdir)),
      limits_(limitsFor(config_)),
      router_(hostName()),
      notifier_(
          clock_, timers_, http_,
          [](int priority, const std::string& line) { logMessage(priority, line); },
          [this] { return core_.mute && core_.mute->holds(clock_.wallNow()); }),
      core_(
          clock_, timers_, limits_,
          [this](const Alert& alert, AlertEvent event) {
              persistence_.importantChange();
              notifier_.send(makeNotification(alert, event, core_, clock_, router_));
          },
          randomId, config_.max_alerts),
      persistence_(core_, clock_, timers_, persistenceConfig(options_, config_)),
      device_added_(core_.bus.subscribe<DeviceAdded>(
          [this](const DeviceAdded&) { persistence_.importantChange(); })),
      modules_(core_, timers_, clock_, &notifier_),
      time_sync_(core_, clock_, SyncMarker(options_.run_dir + "/time-synced"), persistence_) {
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
        *connection_,
        ApiServices{.core = core_,
                    .persistence = persistence_,
                    .clock = clock_,
                    .status = [this](BlobBuilder& out) { fillStatus(out); },
                    .reload = [this] { return reload(); },
                    .test_notification =
                        [this](const std::string& channel) {
                            return notifier_.test(channel,
                                                  makeTestNotification(core_, clock_, router_));
                        },
                    .discard_notifications = [this] { notifier_.discard(); },
                    .module = [this](std::string_view name) { return modules_.running(name); },
                    .modules = [this] { return modules_.runningModules(); }});
    if (!api) {
        fail(api.error());
        return;
    }
    api_ = std::move(*api);
    // Before the load, so that a sync during the mount wait is seen.
    time_sync_.start();
    persistence_.start([this] { onStorageReady(); });
}

void Daemon::onStorageReady() {
    if (!persistence_.storageAvailable()) {
        logWarning("storage unavailable, running without persistence");
    }
    for (std::unique_ptr<Module>& module : builtInModules(*connection_)) {
        modules_.add(std::move(module));
    }
    modules_.loadPlugins(options_.plugin_dir);
    // Right after the plugins added their channel types. A reload during the wait for the
    // storage left the notifiers to this call, with the configuration of then.
    modules_loaded_ = true;
    std::ranges::move(notifier_.configure(config_.notifiers), std::back_inserter(config_.warnings));
    persistence_.resolveOrphans(modules_.alertTypes(config_.modules));
    warnUnclaimed(config_);
    applyModules(config_);

    logInfo("started");
}

void Daemon::applyModules(const Config& config) {
    const auto provide = [this](const std::set<Input>& provided) {
        for (const Input input : kAllInputs) {
            core_.setInputAvailable(input, provided.contains(input));
        }
    };
    provide(modules_.inputs(config.modules));
    modules_.apply(config, options_.uci_confdir);
    provide(modules_.runningInputs());
}

void Daemon::warnUnclaimed(Config& config) const {
    const std::set<std::string> claimed = modules_.sectionTypes();
    for (const auto& [type, sections] : config.sections) {
        if (!claimed.contains(type)) {
            config.warnings.push_back("section type " + type +
                                      " is not read by any module, ignored");
        }
    }
}

void Daemon::fail(const std::string& message) {
    logError(message);
    exit_code_ = 1;
    Uloop::stop();
}

ReloadResult Daemon::reload() {
    LoadedConfig loaded = loadConfig(options_.uci_confdir);
    if (!loaded.error.empty()) {
        load_error_ = loaded.error + ", the running configuration is kept";
        logWarning(load_error_);
        return ReloadResult{.accepted = false, .warnings = {load_error_}};
    }
    load_error_.clear();
    Config& next = loaded.config;
    applyConfig(next);
    ReloadResult result{.accepted = true, .warnings = next.warnings};
    config_ = std::move(next);
    logInfo("configuration reloaded, " + std::to_string(result.warnings.size()) + " warnings");
    return result;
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
    // Before the storage is ready no module is registered yet, and onStorageReady() applies the
    // configuration of then. An input released now would stay released without a transition, so
    // the restored alerts from it would not be closed.
    if (modules_loaded_) {
        applyModules(next);
        warnUnclaimed(next);
        std::ranges::move(notifier_.configure(next.notifiers), std::back_inserter(next.warnings));
    }
    // Nothing can close the alerts of a module that is no longer enabled, so they are closed as
    // untracked.
    const auto types = modules_.alertTypes(next.modules);
    core_.alerts.resolveUntracked([&](const Alert& alert) { return !types.contains(alert.type); });
}

void Daemon::fillStatus(BlobBuilder& out) {
    const ManagerStatus modules = modules_.status();
    const std::vector<ChannelStatus> channels = notifier_.status();
    const std::vector<std::string> channel_types = notifier_.typeNames();
    const std::string dir = options_.state_dir.value_or(config_.storage);
    const StatusInput input{.version = MARMOT_VERSION,
                            .core = core_,
                            .config = config_,
                            .load_error = load_error_,
                            .persistence = persistence_.health(),
                            .modules = modules,
                            .channels = channels,
                            .channel_types = channel_types,
                            .time = time_sync_.state(),
                            .time_warning = time_sync_.warning(),
                            .device_limit = limits_.max_devices,
                            .annotation_limit = limits_.max_annotations,
                            .rss_bytes = readRssBytes(),
                            .storage_dir = dir};
    toBlob(input, clock_, out);
}

void Daemon::shutdown() {
    // The loop ended, so calls to the object go unanswered until ubusd drops it.
    api_.reset();
    // The modules may have calls pending on the connection.
    modules_.stop();
    connection_.reset();
    persistence_.flush();
    logInfo("stopped");
}

}  // namespace marmot
