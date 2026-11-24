#pragma once

#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/input.h"
#include "core/module.h"
#include "core/plugin.h"
#include "core/timer.h"
#include "daemon/config.h"
#include "modules/sinks/channel.h"
#include "openwrt/dynamic_library.h"

namespace marmot {

class Notifier;

/// What the status shows about one module.
struct ModuleReport {
    std::string name;                           ///< The module name.
    bool enabled = true;                        ///< Whether the configuration enables it.
    ModuleState state = ModuleState::kStopped;  ///< Where it stands.
    ModuleStatus status;  ///< What it reports, with its start error if it failed to start.
};

/// What the status shows about the modules.
struct ManagerStatus {
    std::vector<std::string> errors;    ///< Plugins that were refused, modules registered twice.
    std::vector<ModuleReport> modules;  ///< Every registered module, in registration order.
};

/// Owns the modules, built-in and from plugins, and runs the ones that the configuration enables.
/// It also owns the channel types of the plugins, adds them to the Notifier when it loads a plugin
/// and removes them in its destructor, before the plugin is unloaded.
///
/// A module without a section in the configuration is enabled with its defaults. A module that
/// fails to start is reported in the status, and the next apply() tries it again.
///
/// The modules hold references to the Core, the timer factory and the clock, and the destructor
/// stops them, so those must outlive the manager. The same holds for the Notifier. The daemon
/// declares the manager after them.
class ModuleManager {
  public:
    /// Creates a manager whose modules work on @p core. @p notifier gets the channel types of the
    /// plugins and must outlive the manager. Without one, no channel type is created.
    ModuleManager(Core& core, TimerFactory& timers, const Clock& clock,
                  Notifier* notifier = nullptr);

    ModuleManager(const ModuleManager&) = delete;
    ModuleManager& operator=(const ModuleManager&) = delete;

    /// Stops the modules, removes the channel types from the Notifier, destroys them and unloads
    /// the plugins.
    ~ModuleManager();

    /// Registers @p module. A name that is registered already is refused and reported in the
    /// status.
    void add(std::unique_ptr<Module> module);

    /// Loads the plugins `*.so` from @p dir, in name order.
    ///
    /// A directory that does not exist is no error. A file that cannot be loaded, has no entry or
    /// has another API version is refused and reported in the status. So is a channel type that
    /// cannot be created or whose name is taken.
    void loadPlugins(const std::string& dir);

    /// Returns the alert types of the modules that @p settings enable.
    ///
    /// For the orphan cleanup at the start and the cleanup on a reload.
    std::set<AlertType> alertTypes(const std::vector<ModuleSetting>& settings) const;

    /// Returns the inputs of the modules that @p settings enable.
    ///
    /// For setting the availability of the inputs before apply().
    std::set<Input> inputs(const std::vector<ModuleSetting>& settings) const;

    /// Returns the inputs of the modules that run, so not those of a module that failed to start.
    ///
    /// For setting the availability of the inputs after apply().
    std::set<Input> runningInputs() const;

    /// Returns the section types that the loaded modules claim, enabled or not.
    std::set<std::string> sectionTypes() const;

    /// Starts the modules that @p config enables, hands the settings to the running ones and
    /// stops the ones that it disables.
    ///
    /// The first call starts, later calls are the reload. Every module gets its options, the
    /// sections of the types that it claims, the default hold, the WAN and the UCI directory
    /// @p confdir in its ModuleConfig.
    void apply(const Config& config, const std::string& confdir = ModuleConfig{}.confdir);

    /// Stops all running modules.
    void stop();

    /// Returns the status of all modules.
    ManagerStatus status() const;

    /// Returns the running module called @p name, or nullptr if there is none.
    const Module* running(std::string_view name) const;

    /// Returns all running modules in registration order.
    std::vector<const Module*> runningModules() const;

  private:
    /// Creates the channel types of @p info, which came from the plugin @p file, and adds them to
    /// the Notifier. Does nothing without one.
    void addChannelTypes(const PluginInfo& info, const std::string& file);

    /// A registered module with what the manager knows about it.
    struct Entry {
        /// Registers @p instance, which gets a context on the manager's core.
        Entry(std::unique_ptr<Module> instance, Context ctx)
            : module(std::move(instance)), context(std::move(ctx)) {}

        std::unique_ptr<Module> module;  ///< The module.
        Context context;                 ///< What the module runs with.
        bool enabled = true;             ///< Whether the last settings enable it.
        bool running = false;            ///< Whether start() succeeded and stop() did not follow.
        std::string error;               ///< Why the last start() failed, empty if it did not.
    };

    Core& core_;            ///< Where the modules report to.
    TimerFactory& timers_;  ///< Creates the timers of the modules.
    const Clock& clock_;    ///< Time for the modules.
    Notifier* notifier_;    ///< Where the channel types of the plugins are added, may be null.
    /// The plugins. Declared before the types and the entries, so that they are unloaded last.
    std::vector<std::unique_ptr<DynamicLibrary>> libraries_;
    /// The channel types that the Notifier took. Declared before the entries, so that they are
    /// destroyed after the modules.
    std::vector<std::unique_ptr<ChannelType>> channel_types_;
    std::vector<std::unique_ptr<Entry>> entries_;  ///< The modules in registration order.
    std::vector<std::string> errors_;              ///< What was refused.
};

}  // namespace marmot
