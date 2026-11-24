#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/input.h"
#include "core/options.h"
#include "core/series.h"
#include "core/timer.h"

namespace marmot {

class BlobBuilder;

/// A section of the configuration that a module reads, such as an `snmp_target`.
struct ConfigSection {
    std::string name;  ///< The section name, which identifies it among those of its type.
    Options options;   ///< All its options.
};

/// The settings of a module from its `module` section of the configuration.
struct ModuleConfig {
    Options options;  ///< The options of the `module` section.
    /// The sections of the types that the module claims in sectionTypes(), grouped by type and in
    /// file order. A claimed type that has no section is absent.
    // NOLINTNEXTLINE(readability-redundant-member-init): for -Wmissing-field-initializers.
    std::map<std::string, std::vector<ConfigSection>> sections = {};
    /// How long an analyzer lets a condition hold or clear unless an option says otherwise.
    Duration default_hold = std::chrono::minutes{15};
    /// The logical network that is the WAN, the option `wan_interface` of the configuration.
    std::string wan_interface = "wan";
    /// The directory of the UCI packages, for a module that reads or writes another package than
    /// `marmot`, which the daemon reads once.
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

/// Where a module stands, which the ModuleManager decides from what it did and what it reports.
enum class ModuleState : uint8_t {
    kStopped,  ///< Not running, either not started yet or stopped.
    kRunning,  ///< Running.
    kError,    ///< It could not start, or it runs but reports that it failed.
};

/// What a module tells about itself for the `status` call.
struct ModuleStatus {
    bool failed = false;                       ///< It runs but cannot do its job.
    std::optional<TimePoint> last_data;        ///< When it last delivered data.
    std::string message;                       ///< The error or warning that applies, if any.
    std::map<std::string, uint64_t> counters;  ///< Counters worth showing, by name.
};

/// Receives the id and the series of one measurement series of a module.
using SeriesVisitor = std::function<void(std::string_view id, const Series& series)>;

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

    /// Applies new settings to a running module, does nothing by default.
    virtual void reload(const ModuleConfig& config) { static_cast<void>(config); }

    /// Stops the module and releases its timers. It may be started again.
    virtual void stop() = 0;

    /// Returns the current status.
    virtual ModuleStatus status() const = 0;

    /// Returns the types of the configuration sections that the module reads, none by default.
    ///
    /// A fixed declaration. It is called before start() and for a module that is switched off,
    /// so that the types of such a module are not reported as unread.
    virtual std::vector<std::string> sectionTypes() const { return {}; }

    /// Returns the alert types that the module raises, none by default, so that alerts of other
    /// types can be told apart as orphans of a module that is gone.
    virtual std::vector<AlertType> alertTypes() const { return {}; }

    /// Returns the inputs that the module provides while it runs, none by default.
    ///
    /// A fixed declaration, like alertTypes(). It is called also for a module that is switched
    /// off, which is how the daemon tells that nobody provides an input.
    virtual std::vector<Input> inputs() const { return {}; }

    /// Calls @p visit with the id and the series of each measurement series that the module
    /// keeps, none by default. The series stay valid until the module stops.
    virtual void forEachSeries(const SeriesVisitor& visit) const { static_cast<void>(visit); }

    /// Returns the series @p id, or nullptr if the module has none of that id.
    ///
    /// The series stays valid until the module stops, and the caller uses it at once.
    virtual const Series* series(std::string_view id) const {
        static_cast<void>(id);
        return nullptr;
    }

    /// Adds members of its own to the reply of the `device` call for @p mac, a light summary that
    /// every reply of a device carries. Details that are too large for it go to deviceQuery().
    ///
    /// The reply has a table of the module, named like it, open. The tables of the modules are
    /// inside the table `modules`, so the members of a module cannot collide with those of the
    /// core or of another module. It is called from the main loop for a device that the Inventory
    /// knows, and does nothing by default. Only a reference of the builder is used here, so the
    /// core does not link the OpenWrt wrappers.
    virtual void deviceDetail(const MacAddr& mac, BlobBuilder& reply) const {
        static_cast<void>(mac);
        static_cast<void>(reply);
    }

    /// Answers the call `module_device` for the device @p mac with the members of @p reply.
    ///
    /// Unlike deviceDetail(), which adds a light summary to every `device` reply, this is a
    /// separate call that a client makes when it wants details that are too large for that
    /// summary. The reply is empty and open at the top level. It is called from the main loop for
    /// a device that the Inventory knows, and does nothing by default.
    ///
    /// The call can be made with the read access of the dashboard, so the reply must not contain
    /// credentials or other secrets.
    virtual void deviceQuery(const MacAddr& mac, BlobBuilder& reply) const {
        static_cast<void>(mac);
        static_cast<void>(reply);
    }

  protected:
    Module() = default;
};

}  // namespace marmot
