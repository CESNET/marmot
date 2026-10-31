#pragma once

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/module.h"

namespace marmot::flows {

/// Learns open ports, SSH banners and mDNS names from the flows that ipfixprobe exports.
class FlowsModule final : public Module {
  public:
    /// Returns the name of the module and of its configuration section.
    std::string_view name() const override { return "flows"; }

    /// Starts the module, or returns why it cannot.
    std::expected<void, std::string> start(Context& context) override;

    /// Applies the new settings.
    void reload(const ModuleConfig& config) override;

    /// Stops the module.
    void stop() override;

    /// Returns the state and the counters.
    ModuleStatus status() const override;

    /// Returns no alert types, the module raises no alerts.
    std::vector<AlertType> alertTypes() const override { return {}; }

  private:
    ModuleState state_ = ModuleState::kStopped;  ///< Between start() and stop().
};

}  // namespace marmot::flows
