// A plugin that does what a real one does: it reports to the core of the process that loaded it.

#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/plugin.h"
#include "core/subject.h"

namespace marmot {
namespace {

/// A module that annotates a device and fires an alert when it starts, through the Context.
class ProbeModule final : public Module {
  public:
    std::string_view name() const override { return "plugin_probe"; }

    std::expected<void, std::string> start(Context& context) override {
        const MacAddr mac{.bytes = {0x02, 0xAA, 0, 0, 0, 1}};
        context.core.inventory.annotate(
            mac, UserAnnotation{.name = "from the plugin", .important = false, .description = ""});
        context.core.alerts.fire(AlertType::kScan, mac, "plugin", "", {});
        running_ = true;
        return {};
    }

    void reload(const ModuleConfig& config) override { options_ = config.options.size(); }

    void stop() override { running_ = false; }

    ModuleStatus status() const override {
        return ModuleStatus{.state = running_ ? ModuleState::kRunning : ModuleState::kStopped,
                            .last_data = std::nullopt,
                            .message = "",
                            .counters = {{"options", options_}}};
    }

    std::vector<AlertType> alertTypes() const override { return {AlertType::kScan}; }

  private:
    bool running_ = false;  ///< Between start() and stop().
    size_t options_ = 0;    ///< The number of options of the last reload.
};

/// Creates the module of this plugin.
std::unique_ptr<Module> createProbe() { return std::make_unique<ProbeModule>(); }

constexpr std::array<ModuleFactory, 1> kFactories = {&createProbe};

constexpr PluginInfo kInfo{.api_version = kPluginApiVersion,
                           .factory_count = kFactories.size(),
                           .factories = kFactories.data()};

}  // namespace
}  // namespace marmot

MARMOT_DEFINE_PLUGIN(marmot::kInfo)
