#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/series.h"
#include "core/timer.h"

namespace marmot {

/// The settings of a module from its `module` section of the configuration.
struct ModuleConfig {
    /// The options by name. A plain option has one value, a list has several.
    std::map<std::string, std::vector<std::string>> options;
    /// How long an analyzer lets a condition hold or clear unless an option says otherwise.
    Duration default_hold = std::chrono::minutes{15};
    /// The logical network that is the WAN, the option `wan_interface` of the configuration.
    std::string wan_interface = "wan";
    /// The directory of the UCI packages, for a module that reads or writes another package.
    std::string confdir = "/etc/config";
};

/// What a module may use while it runs. It outlives the module's running time.
///
/// A module drops its timers and event subscriptions in stop() or at the latest in its
/// destructor. They hold code of the module, which for a plugin is unloaded after the module.
///
/// It stays small on purpose and grows with what the first sources need.
struct Context {
    Core& core;            ///< Where a module reports what it observes.
    TimerFactory& timers;  ///< Creates the timers of the module.
    const Clock& clock;    ///< Time for the observations.
    ModuleConfig config;   ///< The settings at start, reload() brings changes.
};

/// Where a module stands.
enum class ModuleState : uint8_t {
    kStopped,  ///< Not running, either not started yet or stopped.
    kRunning,  ///< Running.
    kError,    ///< It could not start, or it stopped on an error.
};

/// What a module tells about itself for the `status` call.
struct ModuleStatus {
    ModuleState state = ModuleState::kStopped;  ///< Where it stands.
    std::optional<TimePoint> last_data;         ///< When it last delivered data.
    std::string message;                        ///< The error or warning that applies, if any.
    std::map<std::string, uint64_t> counters;   ///< Counters worth showing, by name.
};

/// A source of observations or a consumer of alerts, switched on and off by the configuration.
///
/// Plugins implement it too. All calls come from the main loop, and none may block.
class Module {
  public:
    // Passed by pointer (copying would slice).
    Module(const Module&) = delete;
    Module& operator=(const Module&) = delete;
    virtual ~Module();

    /// Returns the name, which is the name of its configuration section.
    virtual std::string_view name() const = 0;

    /// Starts the module, or returns why it cannot. The context outlives the module's run.
    virtual std::expected<void, std::string> start(Context& context) = 0;

    /// Applies new settings to a running module.
    virtual void reload(const ModuleConfig& config) = 0;

    /// Stops the module and releases its timers. It may be started again.
    virtual void stop() = 0;

    /// Returns the current status.
    virtual ModuleStatus status() const = 0;

    /// Returns the alert types that the module raises, so that alerts of other types can be
    /// told apart as orphans of a module that is gone.
    virtual std::vector<AlertType> alertTypes() const = 0;

    /// Returns the ids of the measurement series that the module keeps, none by default.
    virtual std::vector<std::string> seriesIds() const { return {}; }

    /// Returns the series @p id, or nullptr if the module has none of that id.
    ///
    /// The series stays valid until the module stops, and the caller uses it at once.
    virtual const Series* series(std::string_view id) const {
        static_cast<void>(id);
        return nullptr;
    }

  protected:
    Module() = default;
};

}  // namespace marmot
