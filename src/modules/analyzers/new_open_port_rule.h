#pragma once

#include <chrono>
#include <cstdint>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/module.h"
#include "core/option_reader.h"

namespace marmot {

/// The rule `new_open_port` of `inventory_rules`: a TCP port opened on a device that is not new.
///
/// The services of the first hours of a device are the ones it runs, and a later one is news.
/// The rule has the enable flag `new_open_port_enabled` (default 1). `service_learning_h`
/// (default 24, from 1 to 720) is how long after the first service of a device the services that
/// open are learned without an alert.
class NewOpenPortRule final {
  public:
    static constexpr AlertType kType = AlertType::kNewOpenPort;  ///< The type the rule raises.

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    NewOpenPortRule(Context& context, ModuleStatus& status);

    // The subscription captures the address.
    NewOpenPortRule(const NewOpenPortRule&) = delete;
    NewOpenPortRule& operator=(const NewOpenPortRule&) = delete;
    NewOpenPortRule(NewOpenPortRule&&) = delete;
    NewOpenPortRule& operator=(NewOpenPortRule&&) = delete;
    ~NewOpenPortRule() = default;

    /// Reads the options of the rule from @p options. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config);

  private:
    /// Raises the alert for the TCP port @p port that opened on the device @p mac, unless the
    /// device is still learning its services.
    void onServiceOpened(const MacAddr& mac, uint16_t port);

    Context& context_;      ///< Where the rule reads and reports.
    ModuleStatus& status_;  ///< The status of the module, where the rule counts.
    bool enabled_ = true;   ///< Option `new_open_port_enabled`.
    Duration learning_ = std::chrono::hours{24};  ///< Option `service_learning_h`.
    Subscription service_opened_;                 ///< The subscription to ServiceOpened.
};

}  // namespace marmot
