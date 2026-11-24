#include "modules/analyzers/resource_rules.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/rule.h"
#include "modules/analyzers/rule_module.h"
#include "modules/analyzers/sustained.h"
#include "modules/analyzers/utils.h"

namespace marmot {

namespace {

/// The longest time between two samples of a rule except the flash, three polls of the source
/// `system` (every 10 seconds).
constexpr Duration kMaxSampleGap = 3 * std::chrono::seconds{10};
/// The same for the flash, which the source `system` reads with every sixth poll (every 60
/// seconds).
constexpr Duration kMaxFlashGap = 3 * std::chrono::seconds{60};

/// What tells the rules of `resource_rules` apart.
struct ResourceSpec {
    AlertType type;              ///< The alert the rule raises.
    std::string_view enabled;    ///< The name of the enable flag.
    std::string_view hold;       ///< The name of the hold time in minutes.
    std::string_view threshold;  ///< The name of the threshold.
    uint64_t maximum;            ///< The highest threshold.
    uint64_t fallback;           ///< The threshold if the option is not set.
    Duration max_gap;            ///< The longest time between two samples.
    bool below;                  ///< Alerts under the threshold, not at or over it.
    /// Returns the value of the rule in @p sample, empty if the sample does not carry it.
    std::optional<double> (*value)(const SystemSample& sample);
    std::string_view before;  ///< The summary up to the value.
    std::string_view after;   ///< The summary after the value.
};

/// One threshold rule of `resource_rules`, described by a ResourceSpec.
///
/// A loaded open alert is reported or resolved from the first settled level of its rule.
class ResourceRule final : public Rule {
  public:
    /// Subscribes to SystemSample and InputReleased. @p spec must outlive the rule.
    ResourceRule(Context& context, ModuleStatus& status, const ResourceSpec& spec)
        : Rule(context, status), spec_(spec), sustained_(Duration{}, spec.max_gap) {
        sample_ = context.core.bus.subscribe<SystemSample>(
            [this](const SystemSample& sample) { onSample(sample); });
        input_released_ = context.core.bus.subscribe<InputReleased>(
            [this](const InputReleased& released) { onInputReleased(released); });
    }

    /// Reads the flag, the threshold and the hold of the rule from @p options, and resolves what
    /// the rule reported if it is disabled. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& /*config*/) override {
        enabled_ = options.flag(spec_.enabled, true);
        threshold_ = options.number(spec_.threshold, 1, spec_.maximum, spec_.fallback);
        hold_ = options.hold(spec_.hold);
        sustained_.setHold(hold_);
        if (!enabled_) {
            resolveOpen(context().core.alerts, spec_.type);
            sustained_ = Sustained(hold_, spec_.max_gap);
        }
    }

  private:
    /// Forgets the level and the hold if the system samples were released, so that the first
    /// fresh sample starts a hold.
    void onInputReleased(const InputReleased& released) {
        if (released.input == Input::kSystemSamples) {
            sustained_ = Sustained(hold_, spec_.max_gap);
        }
    }

    /// Takes the raw level of @p sample and reports the settled level, if the rule has one.
    void onSample(const SystemSample& sample) {
        const std::optional<double> value = spec_.value(sample);
        if (!enabled_ || !value) {
            return;
        }
        const auto threshold = static_cast<double>(threshold_);
        const bool raw = spec_.below ? *value < threshold : *value >= threshold;
        const std::optional<bool> changed =
            sustained_.update(raw, std::nullopt, context().clock.monotonicNow());
        const std::optional<bool> level = sustained_.level();
        if (!level) {
            return;
        }
        // The settled level is reported on every sample, so that an ignore rule that is added or
        // removed takes effect without waiting for the next change.
        context().core.alerts.set(
            spec_.type, std::monostate{}, "", *level,
            std::string(spec_.before).append(whole(*value)).append(spec_.after),
            {{"value", whole(*value)}, {"threshold", std::to_string(threshold_)}});
        if (changed == true) {
            countAlert(context().clock.monotonicNow());
        }
    }

    const ResourceSpec& spec_;     ///< What the rule is.
    bool enabled_ = true;          ///< The enable flag.
    uint64_t threshold_ = 0;       ///< The level, in the unit of the rule.
    Duration hold_{};              ///< The hold time.
    Sustained sustained_;          ///< Holds the raw level.
    Subscription sample_;          ///< The subscription to SystemSample.
    Subscription input_released_;  ///< The subscription to InputReleased.
};

/// The rule `cpu_high`.
constexpr ResourceSpec kCpuHigh{
    .type = AlertType::kCpuHigh,
    .enabled = "cpu_high_enabled",
    .hold = "cpu_high_hold_min",
    .threshold = "cpu_percent",
    .maximum = 100,
    .fallback = 95,
    .max_gap = kMaxSampleGap,
    .below = false,
    .value = [](const SystemSample& sample) { return sample.cpu_percent; },
    .before = "CPU load is ",
    .after = " %"};

/// The rule `ram_high`.
constexpr ResourceSpec kRamHigh{
    .type = AlertType::kRamHigh,
    .enabled = "ram_high_enabled",
    .hold = "ram_high_hold_min",
    .threshold = "ram_percent",
    .maximum = 100,
    .fallback = 90,
    .max_gap = kMaxSampleGap,
    .below = false,
    .value = [](const SystemSample& sample) { return sample.mem_percent; },
    .before = "Memory in use is ",
    .after = " %"};

/// The rule `temperature_high`.
constexpr ResourceSpec kTemperatureHigh{
    .type = AlertType::kTemperatureHigh,
    .enabled = "temperature_high_enabled",
    .hold = "temperature_high_hold_min",
    .threshold = "temperature_c",
    .maximum = 150,
    .fallback = 95,
    .max_gap = kMaxSampleGap,
    .below = false,
    .value = [](const SystemSample& sample) { return sample.temperature_c; },
    .before = "Temperature is ",
    .after = " C"};

/// The rule `storage_low`, whose value is the free share of the flash. A sample without a flash
/// or with a flash of size 0 carries none.
constexpr ResourceSpec kStorageLow{
    .type = AlertType::kStorageLow,
    .enabled = "storage_low_enabled",
    .hold = "storage_low_hold_min",
    .threshold = "flash_free_percent",
    .maximum = 99,
    .fallback = 5,
    .max_gap = kMaxFlashGap,
    .below = true,
    .value = [](const SystemSample& sample) -> std::optional<double> {
        if (!sample.flash || sample.flash->total_bytes == 0) {
            return std::nullopt;
        }
        return 100.0 * static_cast<double>(sample.flash->free_bytes) /
               static_cast<double>(sample.flash->total_bytes);
    },
    .before = "Free flash storage is ",
    .after = " %"};

/// Returns the entry of the rule that @p kSpec describes, with the type of the descriptor.
template <const ResourceSpec& kSpec>
constexpr RuleEntry resourceEntry() {
    return {kSpec.type, [](Context& context, ModuleStatus& status) -> std::unique_ptr<Rule> {
                return std::make_unique<ResourceRule>(context, status, kSpec);
            }};
}

/// The rules of the module, in the order of alertTypes().
constexpr std::array kRules = {resourceEntry<kCpuHigh>(), resourceEntry<kRamHigh>(),
                               resourceEntry<kTemperatureHigh>(), resourceEntry<kStorageLow>()};

}  // namespace

ResourceRules::ResourceRules() : RuleModule(kRules) {}

}  // namespace marmot
