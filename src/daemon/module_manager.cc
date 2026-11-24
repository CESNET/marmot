#include "daemon/module_manager.h"

#include <dirent.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <memory>
#include <optional>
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
#include "modules/sinks/notifier.h"
#include "openwrt/dynamic_library.h"

namespace marmot {

namespace {

/// The name of the entry function of a plugin.
constexpr const char* kEntryName = "marmot_plugin_entry";

/// Returns the setting of the module @p name, or nullptr if the configuration has none.
const ModuleSetting* settingOf(const std::vector<ModuleSetting>& settings, std::string_view name) {
    const auto it = std::ranges::find(settings, name, &ModuleSetting::name);
    return it == settings.end() ? nullptr : &*it;
}

/// Returns whether the settings enable the module: without a section it is enabled.
bool enabledBy(const std::vector<ModuleSetting>& settings, std::string_view name) {
    const ModuleSetting* setting = settingOf(settings, name);
    return setting == nullptr || setting->enabled;
}

/// Returns the settings of @p module from @p config, its options (none without a section) and
/// the sections of the types that it claims, with the UCI directory @p confdir.
ModuleConfig configOf(const Config& config, const Module& module, const std::string& confdir) {
    const ModuleSetting* setting = settingOf(config.modules, module.name());
    ModuleConfig result{.options = setting == nullptr ? Options{} : setting->options,
                        .sections = {},
                        .default_hold = config.hold,
                        .wan_interface = config.wan_interface,
                        .confdir = confdir};
    for (const std::string& type : module.sectionTypes()) {
        if (const auto found = config.sections.find(type); found != config.sections.end()) {
            result.sections[type] = found->second;
        }
    }
    return result;
}

/// Returns the message about the plugin @p file, with the reason @p why.
std::string pluginError(const std::string& file, std::string_view why) {
    std::string text = "plugin ";
    text += file;
    text += ": ";
    text += why;
    return text;
}

/// Returns the names of the `*.so` files in @p dir sorted, or std::nullopt if it cannot be read.
std::optional<std::vector<std::string>> sharedObjectsIn(const std::string& dir) {
    DIR* handle = opendir(dir.c_str());
    if (handle == nullptr) {
        return std::nullopt;
    }
    std::vector<std::string> names;
    while (const dirent* entry = readdir(handle)) {
        const std::string_view name = entry->d_name;
        if (name.size() > 3 && name.ends_with(".so")) {
            names.emplace_back(name);
        }
    }
    closedir(handle);
    std::ranges::sort(names);
    return names;
}

}  // namespace

ModuleManager::ModuleManager(Core& core, TimerFactory& timers, const Clock& clock,
                             Notifier* notifier)
    : core_(core), timers_(timers), clock_(clock), notifier_(notifier) {}

ModuleManager::~ModuleManager() {
    // While the notifications still work, so that a module may send a last alert.
    stop();
    // Destroys the channels of each type, with their deliveries, before the type itself goes.
    for (const auto& type : channel_types_) {
        notifier_->removeType(type->name());
    }
}

void ModuleManager::add(std::unique_ptr<Module> module) {
    const std::string name(module->name());
    if (std::ranges::any_of(entries_, [&](const std::unique_ptr<Entry>& entry) {
            return entry->module->name() == name;
        })) {
        errors_.push_back("module " + name + " is registered twice, the first one is used");
        return;
    }
    entries_.push_back(std::make_unique<Entry>(
        std::move(module),
        Context{.core = core_, .timers = timers_, .clock = clock_, .config = ModuleConfig{}}));
}

void ModuleManager::addChannelTypes(const PluginInfo& info, const std::string& file) {
    if (notifier_ == nullptr) {
        return;
    }
    for (size_t i = 0; i < info.channel_type_count; ++i) {
        auto type = info.channel_types[i](clock_);
        if (!type) {
            errors_.push_back(pluginError(file, "a channel type could not be created"));
        } else if (notifier_->addType(*type)) {
            channel_types_.push_back(std::move(type));
        } else {
            std::string why = "channel type ";
            why += type->name();
            why += " exists already";
            errors_.push_back(pluginError(file, why));
        }
    }
}

void ModuleManager::loadPlugins(const std::string& dir) {
    const auto files = sharedObjectsIn(dir);
    if (!files) {
        if (errno != ENOENT) {
            errors_.push_back("cannot read the plugin directory " + dir + ": ");
            errors_.back() += std::strerror(errno);
        }
        return;
    }
    for (const std::string& file : *files) {
        std::string path = dir;
        path += "/";
        path += file;
        auto library = DynamicLibrary::open(path);
        if (!library) {
            errors_.push_back(pluginError(file, library.error()));
            continue;
        }
        const auto entry = (*library)->function<const PluginInfo*()>(kEntryName);
        if (!entry) {
            errors_.push_back(pluginError(file, entry.error()));
            continue;
        }
        const PluginInfo* info = (*entry)();
        if (info == nullptr) {
            errors_.push_back(pluginError(file, "the entry returned nothing"));
            continue;
        }
        // Nothing but the version is read before it is known to match.
        if (info->api_version != kPluginApiVersion) {
            std::string why = "API version ";
            why += std::to_string(info->api_version);
            why += ", marmotd has ";
            why += std::to_string(kPluginApiVersion);
            errors_.push_back(pluginError(file, why));
            continue;
        }
        for (size_t i = 0; i < info->factory_count; ++i) {
            if (auto module = info->factories[i]()) {
                add(std::move(module));
            } else {
                errors_.push_back(pluginError(file, "a module could not be created"));
            }
        }
        addChannelTypes(*info, file);
        libraries_.push_back(std::move(*library));
    }
}

std::set<AlertType> ModuleManager::alertTypes(const std::vector<ModuleSetting>& settings) const {
    std::set<AlertType> types;
    for (const auto& entry : entries_) {
        if (enabledBy(settings, entry->module->name())) {
            const std::vector<AlertType> own = entry->module->alertTypes();
            types.insert(own.begin(), own.end());
        }
    }
    return types;
}

std::set<Input> ModuleManager::inputs(const std::vector<ModuleSetting>& settings) const {
    std::set<Input> result;
    for (const auto& entry : entries_) {
        if (enabledBy(settings, entry->module->name())) {
            const std::vector<Input> own = entry->module->inputs();
            result.insert(own.begin(), own.end());
        }
    }
    return result;
}

std::set<Input> ModuleManager::runningInputs() const {
    std::set<Input> result;
    for (const auto& entry : entries_) {
        if (entry->running) {
            const std::vector<Input> own = entry->module->inputs();
            result.insert(own.begin(), own.end());
        }
    }
    return result;
}

std::set<std::string> ModuleManager::sectionTypes() const {
    std::set<std::string> types;
    for (const auto& entry : entries_) {
        const std::vector<std::string> own = entry->module->sectionTypes();
        types.insert(own.begin(), own.end());
    }
    return types;
}

void ModuleManager::apply(const Config& config, const std::string& confdir) {
    for (const auto& entry : entries_) {
        entry->enabled = enabledBy(config.modules, entry->module->name());
        entry->context.config = configOf(config, *entry->module, confdir);
        if (!entry->enabled) {
            if (entry->running) {
                entry->module->stop();
                entry->running = false;
            }
            entry->error.clear();
        } else if (entry->running) {
            entry->module->reload(entry->context.config);
        } else {
            auto started = entry->module->start(entry->context);
            entry->running = started.has_value();
            entry->error = started ? "" : started.error();
        }
    }
}

void ModuleManager::stop() {
    for (const auto& entry : entries_) {
        if (entry->running) {
            entry->module->stop();
            entry->running = false;
        }
    }
}

ManagerStatus ModuleManager::status() const {
    ManagerStatus result{.errors = errors_, .modules = {}};
    for (const auto& entry : entries_) {
        ModuleReport report{.name = std::string(entry->module->name()),
                            .enabled = entry->enabled,
                            .state = ModuleState::kStopped,
                            .status = entry->module->status()};
        if (!entry->error.empty()) {
            report.state = ModuleState::kError;
            report.status.message = entry->error;
        } else if (entry->running) {
            report.state = report.status.failed ? ModuleState::kError : ModuleState::kRunning;
        }
        result.modules.push_back(std::move(report));
    }
    return result;
}

const Module* ModuleManager::running(std::string_view name) const {
    const auto found = std::ranges::find_if(entries_, [name](const std::unique_ptr<Entry>& entry) {
        return entry->running && entry->module->name() == name;
    });
    return found == entries_.end() ? nullptr : (*found)->module.get();
}

std::vector<const Module*> ModuleManager::runningModules() const {
    std::vector<const Module*> result;
    for (const auto& entry : entries_) {
        if (entry->running) {
            result.push_back(entry->module.get());
        }
    }
    return result;
}

}  // namespace marmot
