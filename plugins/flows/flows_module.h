#pragma once

#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/module.h"
#include "flows/flow_pump.h"
#include "flows/flow_reader.h"

namespace marmot::flows {

/// Learns open ports, SSH banners and mDNS names from the flows that ipfixprobe exports.
class FlowsModule final : public Module {
  public:
    /// The interface that ipfixprobe writes to, see the profile that the module sets up.
    static constexpr std::string_view kDefaultInterface = "u:marmot-flows";

    /// Reads from @p ifc_spec, a libtrap interface. Tests pass a file or a socket of their own.
    explicit FlowsModule(std::string ifc_spec = std::string(kDefaultInterface))
        : ifc_spec_(std::move(ifc_spec)) {}

    /// Returns the name of the module and of its configuration section.
    std::string_view name() const override { return "flows"; }

    /// Starts the module, or returns why it cannot.
    std::expected<void, std::string> start(Context& context) override;

    /// Applies the new settings.
    void reload(const ModuleConfig& config) override;

    /// Stops the module.
    void stop() override;

    /// Returns the state, when flows were last processed and the counters.
    ModuleStatus status() const override;

    /// Returns no alert types, the module raises no alerts.
    std::vector<AlertType> alertTypes() const override { return {}; }

  private:
    std::string ifc_spec_;                       ///< The interface to read.
    ModuleState state_ = ModuleState::kStopped;  ///< Between start() and stop().
    std::string start_error_;                    ///< Why start() failed, empty if it did not.
    std::optional<TimePoint> last_data_;         ///< When the last flows were processed.
    std::unique_ptr<FlowReader> reader_;         ///< Reads on a thread, destroyed after pump_.
    std::unique_ptr<FlowPump> pump_;             ///< Passes the flows to the Inventory.
};

}  // namespace marmot::flows
