#include "modules/analyzers/resource_rules.h"

#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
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

/// The value of a sample of a rule.
struct ResourceValue {
    double value;  ///< Compared with the threshold.
    /// The exact share of a value in tenths of a percent, the free and the total bytes, which
    /// the summary rounds up. Zero total for a value that is in whole units.
    uint64_t free_bytes = 0;
    uint64_t total_bytes = 0;  ///< See free_bytes.
};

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
    std::optional<ResourceValue> (*value)(const SystemSample& sample);
    std::string_view before;  ///< The summary up to the value.
    std::string_view after;   ///< The summary after the value, up to the hold time.
};

/// What made a rule qualify, the value of the sample as it is and the threshold it was over.
struct ResourceReading {
    ResourceValue value;  ///< The value of the sample, not rounded.
    uint64_t threshold;   ///< The threshold of the rule then.
};

/// Returns whether the value of @p a is lower than that of @p b.
bool lower(const ResourceValue& a, const ResourceValue& b) {
    if (a.total_bytes == 0 || b.total_bytes == 0) {
        return a.value < b.value;
    }
    // Cross-multiplied, the products of two 64-bit numbers do not overflow 128 bits.
    __extension__ using Wide = unsigned __int128;
    return static_cast<Wide>(a.free_bytes) * b.total_bytes <
           static_cast<Wide>(b.free_bytes) * a.total_bytes;
}

/// Returns the reading of the run with the lower value, which is the one that held the level at
/// or over the threshold. The earlier one stays if the values are equal.
ResourceReading lowest(const ResourceReading& kept, const ResourceReading& sample) {
    return lower(sample.value, kept.value) ? sample : kept;
}

/// Returns the reading of the run with the higher value, which is the one that held the level
/// under the threshold. The earlier one stays if the values are equal.
ResourceReading highest(const ResourceReading& kept, const ResourceReading& sample) {
    return lower(kept.value, sample.value) ? sample : kept;
}

/// Returns @p value as the summary shows it, so that its words stay true. A value in whole units
/// is rounded down, a share has one decimal and is rounded up.
std::string valueText(const ResourceValue& value) {
    if (value.total_bytes == 0) {
        return wholeDown(std::floor(value.value));
    }
    const uint64_t scaled = value.free_bytes * 1000;
    const uint64_t up = (scaled / value.total_bytes) + (scaled % value.total_bytes != 0 ? 1 : 0);
    return std::to_string(up / 10) + "." + std::to_string(up % 10);
}

/// Returns the value of a rule that counts in whole units, shown rounded down, empty if
/// @p value is.
std::optional<ResourceValue> plain(const std::optional<double>& value) {
    if (!value) {
        return std::nullopt;
    }
    return ResourceValue{.value = *value};
}

/// One threshold rule of `resource_rules`, described by a ResourceSpec.
///
/// A loaded open alert is reported or resolved from the first settled level of its rule.
class ResourceRule final : public Rule {
  public:
    /// Subscribes to SystemSample. @p spec must outlive the rule.
    ResourceRule(Context& context, ModuleStatus& status, const ResourceSpec& spec)
        : Rule(context, status),
          spec_(spec),
          sustained_(Duration{}, spec.max_gap, spec.below ? highest : lowest) {
        sample_ = context.core.bus.subscribe<SystemSample>(
            [this](const SystemSample& sample) { onSample(sample); });
    }

    /// Reads the flag, the threshold and the hold of the rule from @p options, and resolves what
    /// the rule reported if it is disabled. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& /*config*/) override {
        enabled_ = options.flag(spec_.enabled, true);
        threshold_ = options.number(spec_.threshold, 1, spec_.maximum, spec_.fallback);
        const Duration hold = options.hold(spec_.hold);
        sustained_.setHold(hold);
        if (!enabled_) {
            resolveOpen(context().core.alerts, spec_.type);
            sustained_.reset();
        }
    }

  private:
    /// Takes the raw level of @p sample and reports the settled level, if the rule has one.
    void onSample(const SystemSample& sample) {
        const std::optional<ResourceValue> value = spec_.value(sample);
        if (!enabled_ || !value) {
            return;
        }
        const auto threshold = static_cast<double>(threshold_);
        const bool raw = spec_.below ? value->value < threshold : value->value >= threshold;
        std::optional<ResourceReading> qualifying;
        if (raw) {
            qualifying = ResourceReading{.value = *value, .threshold = threshold_};
        }
        const std::optional<bool> changed =
            sustained_.update(qualifying, context().clock.monotonicNow());
        const std::optional<bool> level = sustained_.level();
        if (!level) {
            return;
        }
        // The text is the value that held the level through the run, not the current one.
        std::string summary;
        Details details;
        if (const auto& reading = sustained_.reading(); *level && reading) {
            const std::string shown = valueText(reading->value);
            const Duration hold = sustained_.settledHold();
            summary = std::string(spec_.before)
                          .append(shown)
                          .append(spec_.after)
                          .append(" for ")
                          .append(holdText(hold));
            details = {{"value", shown},
                       {"threshold", std::to_string(reading->threshold)},
                       {"hold_min", holdMinutes(hold)}};
        }
        // The settled level is reported on every sample, so that an ignore rule that is added or
        // removed takes effect without waiting for the next change.
        context().core.alerts.set(spec_.type, std::monostate{}, "", *level, std::move(summary),
                                  std::move(details));
        if (changed == true) {
            countAlert(context().clock.monotonicNow());
        }
    }

    const ResourceSpec& spec_;                     ///< What the rule is.
    bool enabled_ = true;                          ///< The enable flag.
    uint64_t threshold_ = 0;                       ///< The level, in the unit of the rule.
    SustainedReading<ResourceReading> sustained_;  ///< Holds the raw level and its reading.
    Subscription sample_;                          ///< The subscription to SystemSample.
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
    .value = [](const SystemSample& sample) { return plain(sample.cpu_percent); },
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
    .value = [](const SystemSample& sample) { return plain(sample.mem_percent); },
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
    .value = [](const SystemSample& sample) { return plain(sample.temperature_c); },
    .before = "Temperature over ",
    .after = " C"};

/// The rule `storage_low`, whose value is the free share of the flash in tenths of a percent.
/// It is compared rounded down and shown rounded up, so that "under" stays true. A sample
/// without a flash, with a flash of size 0 or one too large to count in tenths carries none.
constexpr ResourceSpec kStorageLow{
    .type = AlertType::kStorageLow,
    .enabled = "storage_low_enabled",
    .hold = "storage_low_hold_min",
    .threshold = "flash_free_percent",
    .maximum = 99,
    .fallback = 5,
    .max_gap = kMaxFlashGap,
    .below = true,
    .value = [](const SystemSample& sample) -> std::optional<ResourceValue> {
        if (!sample.flash || sample.flash->total_bytes == 0 ||
            sample.flash->free_bytes > UINT64_MAX / 1000) {
            return std::nullopt;
        }
        const uint64_t scaled = sample.flash->free_bytes * 1000;
        const uint64_t down = scaled / sample.flash->total_bytes;
        return ResourceValue{.value = static_cast<double>(down) / 10.0,
                             .free_bytes = sample.flash->free_bytes,
                             .total_bytes = sample.flash->total_bytes};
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
