#include "modules/analyzers/resource_rules.h"

#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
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
    int decimals;                ///< The decimals of a value in the summary.
    /// Returns the value of the rule in @p sample, rounded to the decimals of the summary, empty
    /// if the sample does not carry it.
    std::optional<double> (*value)(const SystemSample& sample);
    std::string_view before;  ///< The summary up to the threshold.
    std::string_view after;   ///< The unit, which follows every value of the summary.
};

/// Returns @p value rounded down to a whole number, empty if @p value is.
std::optional<double> wholeDown(std::optional<double> value) {
    if (!value) {
        return std::nullopt;
    }
    return std::floor(*value);
}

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
    /// the rule reported if it is disabled. A new threshold starts the hold again, the samples
    /// before it were judged by the old one. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& /*config*/) override {
        enabled_ = options.flag(spec_.enabled, true);
        const uint64_t threshold =
            options.number(spec_.threshold, 1, spec_.maximum, spec_.fallback);
        sustained_.setHold(options.hold(spec_.hold));
        if (threshold != threshold_) {
            threshold_ = threshold;
            sustained_.reset();
        }
        if (!enabled_) {
            resolveOpen(context().core.alerts, spec_.type);
            sustained_.reset();
        }
    }

  private:
    /// Forgets the level and the hold if the system samples were released, so that the first
    /// fresh sample starts a hold.
    void onInputReleased(const InputReleased& released) {
        if (released.input == Input::kSystemSamples) {
            sustained_.reset();
        }
    }

    /// Returns @p value as the summary shows it.
    std::string shown(double value) const { return std::format("{:.{}f}", value, spec_.decimals); }

    /// Takes the raw level of @p sample and reports the settled level, if the rule has one.
    void onSample(const SystemSample& sample) {
        const std::optional<double> value = spec_.value(sample);
        if (!enabled_ || !value) {
            return;
        }
        const auto threshold = static_cast<double>(threshold_);
        const bool raw = spec_.below ? *value < threshold : *value >= threshold;
        const std::optional<bool> changed =
            sustained_.update(raw, value, context().clock.monotonicNow());
        const std::optional<bool> level = sustained_.level();
        if (!level) {
            return;
        }
        // The text names the run that settled the level, not the current sample. The settled
        // level is reported on every sample, so that an ignore rule that is added or removed
        // takes effect without waiting for the next change.
        std::string summary;
        Details details;
        if (const auto& range = sustained_.range(); *level && range) {
            const Duration hold = sustained_.settledHold();
            summary = std::string(spec_.before)
                          .append(std::to_string(threshold_))
                          .append(spec_.after)
                          .append(" for ")
                          .append(holdText(hold))
                          .append(" (min. ")
                          .append(shown(range->min))
                          .append(spec_.after)
                          .append(", max. ")
                          .append(shown(range->max))
                          .append(spec_.after)
                          .append(")");
            details = {{"threshold", std::to_string(threshold_)},
                       {"hold_min", holdMinutes(hold)},
                       {"min", shown(range->min)},
                       {"max", shown(range->max)}};
        }
        context().core.alerts.set(spec_.type, std::monostate{}, "", *level, std::move(summary),
                                  std::move(details));
        if (changed == true) {
            countAlert(context().clock.monotonicNow());
        }
    }

    const ResourceSpec& spec_;     ///< What the rule is.
    bool enabled_ = true;          ///< The enable flag.
    uint64_t threshold_ = 0;       ///< The level, in the unit of the rule.
    Sustained sustained_;          ///< Holds the level and the range of the run.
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
    .decimals = 0,
    .value = [](const SystemSample& sample) { return wholeDown(sample.cpu_percent); },
    .before = "CPU load over ",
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
    .decimals = 0,
    .value = [](const SystemSample& sample) { return wholeDown(sample.mem_percent); },
    .before = "Memory use over ",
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
    .decimals = 0,
    .value = [](const SystemSample& sample) { return wholeDown(sample.temperature_c); },
    .before = "Temperature over ",
    .after = " C"};

/// The rule `storage_low`, whose value is the free share of the flash in percent, rounded to the
/// nearest tenth. A sample without a flash or with a flash of size 0 carries none.
constexpr ResourceSpec kStorageLow{
    .type = AlertType::kStorageLow,
    .enabled = "storage_low_enabled",
    .hold = "storage_low_hold_min",
    .threshold = "flash_free_percent",
    .maximum = 99,
    .fallback = 5,
    .max_gap = kMaxFlashGap,
    .below = true,
    .decimals = 1,
    .value = [](const SystemSample& sample) -> std::optional<double> {
        if (!sample.flash || sample.flash->total_bytes == 0) {
            return std::nullopt;
        }
        const double share = static_cast<double>(sample.flash->free_bytes) /
                             static_cast<double>(sample.flash->total_bytes);
        return std::round(share * 1000.0) / 10.0;
    },
    .before = "Free flash under ",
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
