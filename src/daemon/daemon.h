#pragma once

#include <memory>
#include <string>
#include <vector>

#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/timer.h"
#include "daemon/api.h"
#include "daemon/config.h"
#include "daemon/module_manager.h"
#include "daemon/options.h"
#include "daemon/persistence.h"
#include "daemon/time_sync.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"
#include "openwrt/http_helper.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"

namespace marmot {

/// marmotd: the Core with its persistence, the modules, the wall time and the `marmot` ubus
/// object, wired together.
///
/// A Uloop must exist before the daemon and outlive it. Nothing happens in the constructor.
/// start() schedules the start-up on the loop, so that waiting for the storage and the loading
/// run on timers and a signal during them is not lost. The order is: the configuration, the
/// ubus object (so that the status shows the wait for the storage, reads return what there is and
/// writes fail with `storage unavailable`), the time sync, the storage with the wait for its mount
/// point, the load, the cleanup of the alerts that no module can close, and the modules.
class Daemon {
  public:
    /// Reads the configuration and builds the parts, which do not run yet.
    explicit Daemon(DaemonOptions options);

    Daemon(const Daemon&) = delete;
    Daemon& operator=(const Daemon&) = delete;
    ~Daemon() = default;

    /// Schedules the start-up on the loop.
    void start();

    /// Takes the ubus object down, stops the modules and writes the state. Call it once, after
    /// the loop ended.
    void shutdown();

    /// Returns the exit code: 0, or 1 if the start-up failed.
    int exitCode() const { return exit_code_; }

  private:
    /// The first step on the loop: serves the ubus object, then starts the persistence.
    void begin();
    /// The storage is decided and loaded: cleans up and starts the modules.
    void onStorageReady();
    /// Reads the configuration again and applies it. One that cannot be loaded is not applied.
    ReloadResult reload();
    /// Fills the reply of the `status` call.
    void fillStatus(BlobBuilder& out);
    /// Applies the settings of @p next that a reload can change.
    void applyConfig(Config& next);
    /// Starts, reloads and stops the modules for @p config and sets which inputs are provided.
    ///
    /// The inputs of the enabled modules are available before the modules are applied, so that an
    /// input that nobody provides is released before the rules start or reload, and the inputs
    /// of the modules that run are the ones available afterwards, so that a module that failed to
    /// start provides nothing. It is not done at the shutdown, open alerts carry over a restart.
    void applyModules(const Config& config);
    /// Adds a warning to @p config for each section type that no loaded module claims.
    void warnUnclaimed(Config& config) const;
    /// Ends the loop with a failure.
    void fail(const std::string& message);

    DaemonOptions options_;  ///< The command line.
    Config config_;          ///< The configuration in use.
    /// Why the last reload was rejected, empty after one that was accepted. Apart from config_,
    /// so that repeated failures do not add up in its warnings.
    std::string load_error_;
    Limits limits_;             ///< The effective limits of the inventory.
    SystemClock clock_;         ///< Time.
    UloopTimerFactory timers_;  ///< The timers of everything below.
    std::string router_;        ///< The host name, which the notifications carry.
    /// Before the Core, whose alerts it is handed, so that it outlives them.
    /// Sends the webhooks, from the daemon started again. /proc/self/exe is the running program
    /// even after an upgrade replaced the file.
    HelperHttpClient http_{"/proc/self/exe"};
    Notifier notifier_;          ///< Sends the alerts to the channels.
    Core core_;                  ///< The state.
    Persistence persistence_;    ///< Loads and writes the state.
    Subscription device_added_;  ///< Asks for a snapshot when a device is new.
    /// The connection and the object come before the modules, which may use ubus later and so
    /// have to be destroyed before the connection.
    std::unique_ptr<UbusConnection> connection_;  ///< The connection to ubusd.
    std::unique_ptr<MarmotApi> api_;              ///< The `marmot` object.
    /// Declared after what the modules use, so that it is destroyed before it.
    ModuleManager modules_;
    TimeSync time_sync_;                  ///< Tells the Core when the time is usable.
    std::unique_ptr<Timer> start_timer_;  ///< Runs begin() on the loop.
    /// Whether the modules and the plugins were loaded. Until then the channels are not
    /// configured, because the types of the plugins are added when they load, and the sections
    /// that the modules claim are not known.
    bool modules_loaded_ = false;
    int exit_code_ = 0;  ///< What main() returns.
};

}  // namespace marmot
