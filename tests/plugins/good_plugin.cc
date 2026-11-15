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
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/plugin.h"
#include "core/subject.h"
#include "modules/sinks/channel.h"
#include "modules/sinks/notification.h"
#include "tests/plugins/probe_events.h"

namespace marmot {
namespace {

/// A delivery that never ends on its own and tells when it is destroyed.
class ProbeDelivery final : public Delivery {
  public:
    ProbeDelivery() = default;
    ProbeDelivery(const ProbeDelivery&) = delete;
    ProbeDelivery& operator=(const ProbeDelivery&) = delete;
    ~ProbeDelivery() override { test::probeEvent("delivery destroyed"); }
};

/// A channel type that tells what happens to it, to show the order of events at a teardown.
class ProbeType final : public ChannelType {
  public:
    ProbeType() = default;
    ProbeType(const ProbeType&) = delete;
    ProbeType& operator=(const ProbeType&) = delete;
    ~ProbeType() override { test::probeEvent("type destroyed"); }

    std::string_view name() const override { return "probe"; }

    std::expected<void, std::string> check(const ChannelOptions& /*options*/) const override {
        return {};
    }

    std::string render(const ChannelOptions& /*options*/,
                       const Notification& notification) override {
        test::probeEvent("render " + notification.summary);
        return notification.summary;
    }

    std::unique_ptr<Delivery> deliver(const ChannelOptions& /*options*/,
                                      const std::string& /*message*/,
                                      Callback /*callback*/) override {
        return std::make_unique<ProbeDelivery>();
    }
};

/// A module that annotates a device and fires an alert when it starts, through the Context, and
/// another one when it stops.
class ProbeModule final : public Module {
  public:
    std::string_view name() const override { return "plugin_probe"; }

    std::expected<void, std::string> start(Context& context) override {
        context.core.inventory.annotate(
            kMac, UserAnnotation{.name = "from the plugin", .important = false, .description = ""});
        context.core.alerts.fire(AlertType::kScan, kMac, "plugin", "", {});
        core_ = &context.core;
        running_ = true;
        return {};
    }

    void reload(const ModuleConfig& config) override { options_ = config.options.size(); }

    void stop() override {
        if (running_) {
            core_->alerts.fire(AlertType::kScan, kMac, "stop", "stopping", {});
        }
        running_ = false;
    }

    ModuleStatus status() const override {
        return ModuleStatus{.state = running_ ? ModuleState::kRunning : ModuleState::kStopped,
                            .last_data = std::nullopt,
                            .message = "",
                            .counters = {{"options", options_}}};
    }

    std::vector<AlertType> alertTypes() const override { return {AlertType::kScan}; }

  private:
    static constexpr MacAddr kMac{.bytes = {0x02, 0xAA, 0, 0, 0, 1}};  ///< The device it uses.

    Core* core_ = nullptr;  ///< Where the alerts go, set by start().
    bool running_ = false;  ///< Between start() and stop().
    size_t options_ = 0;    ///< The number of options of the last reload.
};

/// Creates the module of this plugin.
std::unique_ptr<Module> createProbe() { return std::make_unique<ProbeModule>(); }

/// Creates the channel type of this plugin.
std::unique_ptr<ChannelType> createProbeType(const Clock& /*clock*/) {
    return std::make_unique<ProbeType>();
}

constexpr std::array<ModuleFactory, 1> kFactories = {&createProbe};
constexpr std::array<ChannelTypeFactory, 1> kChannelTypes = {&createProbeType};

constexpr PluginInfo kInfo{.api_version = kPluginApiVersion,
                           .factory_count = kFactories.size(),
                           .factories = kFactories.data(),
                           .channel_type_count = kChannelTypes.size(),
                           .channel_types = kChannelTypes.data()};

}  // namespace
}  // namespace marmot

MARMOT_DEFINE_PLUGIN(marmot::kInfo)
