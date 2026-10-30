#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

/// The analyzer `resource_rules`: alerts about how loaded the router is.
///
/// Each rule reads the SystemSample of the source `system` and alerts when its level stays
/// crossed for the hold time, and reports the settled level on every sample. The alerts are about
/// the router itself.
/// - `cpu_high`: the CPU load is at `cpu_percent` (default 95, from 1 to 100) or more.
/// - `ram_high`: the memory in use is at `ram_percent` (default 90, from 1 to 100) or more.
/// - `temperature_high`: the highest temperature is at `temperature_c` (default 95, from 1 to
///   150) degrees Celsius or more. A router without sensors gives no temperature.
/// - `storage_low`: the free space of the flash is under `flash_free_percent` (default 5, from 1
///   to 99) of its size.
///
/// Each rule has an enable flag in the module options (`cpu_enabled`, `ram_enabled`,
/// `temperature_enabled`, `storage_enabled`, default 1) and a hold time in minutes
/// (`cpu_hold_min`, `ram_hold_min`, `temperature_hold_min`, `storage_hold_min`, default: the hold
/// time of the configuration). A disabled rule resolves what it reported.
class ResourceRules final : public Module {
  public:
    std::string_view name() const override { return "resource_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kCpuHigh, AlertType::kRamHigh, AlertType::kTemperatureHigh,
                AlertType::kStorageLow};
    }

  private:
    /// The longest time between two samples of a rule except the flash, three polls of the source
    /// `system` (every 10 seconds).
    static constexpr Duration kMaxSampleGap = 3 * std::chrono::seconds{10};
    /// The same for the flash, which the source `system` reads with every sixth poll (every 60
    /// seconds).
    static constexpr Duration kMaxFlashGap = 3 * std::chrono::seconds{60};

    /// One rule.
    struct Rule {
        /// Creates the rule that raises @p alert_type from samples at most @p gap apart.
        Rule(AlertType alert_type, Duration gap)
            : type(alert_type), max_gap(gap), sustained(Duration{}, gap) {}

        AlertType type;          ///< The alert it raises.
        Duration max_gap;        ///< The longest time between two samples.
        bool enabled = true;     ///< The enable flag.
        uint64_t threshold = 0;  ///< The level, in the unit of the rule.
        Sustained sustained;     ///< Holds the raw level.
    };

    /// Reads the options of every rule and resolves what the disabled ones reported.
    void applyConfig(const ModuleConfig& config);
    /// Handles the readings of one poll.
    void onSample(const SystemSample& sample);
    /// Takes the raw level of @p rule and reports its settled level, if it has one.
    void evaluate(Rule& rule, bool raw, const std::string& summary, const std::string& value);

    Context* context_ = nullptr;                    ///< Set while running.
    Subscription sample_;                           ///< The subscription to SystemSample.
    Rule cpu_{AlertType::kCpuHigh, kMaxSampleGap};  ///< Rule `cpu_high`.
    Rule ram_{AlertType::kRamHigh, kMaxSampleGap};  ///< Rule `ram_high`.
    Rule temperature_{AlertType::kTemperatureHigh, kMaxSampleGap};  ///< Rule `temperature_high`.
    Rule storage_{AlertType::kStorageLow, kMaxFlashGap};            ///< Rule `storage_low`.
    ModuleStatus status_;                                           ///< What status() returns.
};

}  // namespace marmot
