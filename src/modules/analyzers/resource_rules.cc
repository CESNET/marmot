#include "modules/analyzers/resource_rules.h"

#include <cmath>
#include <cstdint>
#include <expected>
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
#include "core/module.h"
#include "modules/analyzers/open_alerts.h"
#include "modules/analyzers/option_reader.h"
#include "modules/analyzers/sustained.h"

namespace marmot {

namespace {

/// Returns @p value rounded to a whole number, as text.
std::string whole(double value) { return std::to_string(std::lround(value)); }

/// The options of a rule.
struct Spec {
    std::string_view prefix;     ///< The start of the names of the flag and the hold.
    std::string_view threshold;  ///< The name of the threshold.
    uint64_t maximum;            ///< The highest threshold.
    uint64_t fallback;           ///< The threshold if the option is not set.
};

}  // namespace

std::expected<void, std::string> ResourceRules::start(Context& context) {
    context_ = &context;
    status_ = ModuleStatus{};
    status_.state = ModuleState::kRunning;
    // A loaded open alert is reported or resolved from the first settled level of its rule.
    cpu_ = Rule{AlertType::kCpuHigh, kMaxSampleGap};
    ram_ = Rule{AlertType::kRamHigh, kMaxSampleGap};
    temperature_ = Rule{AlertType::kTemperatureHigh, kMaxSampleGap};
    storage_ = Rule{AlertType::kStorageLow, kMaxFlashGap};
    applyConfig(context.config);
    sample_ = context.core.bus.subscribe<SystemSample>(
        [this](const SystemSample& sample) { onSample(sample); });
    return {};
}

void ResourceRules::reload(const ModuleConfig& config) { applyConfig(config); }

void ResourceRules::stop() {
    sample_.reset();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus ResourceRules::status() const { return status_; }

void ResourceRules::applyConfig(const ModuleConfig& config) {
    OptionReader options(config);
    const auto read = [&](Rule& rule, const Spec& spec) {
        const std::string prefix(spec.prefix);
        rule.enabled = options.flag(prefix + "_enabled", true);
        rule.threshold = options.number(spec.threshold, 1, spec.maximum, spec.fallback);
        const Duration hold = options.hold(prefix + "_hold_min");
        rule.sustained.setHold(hold);
        if (!rule.enabled) {
            resolveOpen(context_->core.alerts, rule.type);
            rule.sustained = Sustained(hold, rule.max_gap);
        }
    };
    read(cpu_, Spec{.prefix = "cpu", .threshold = "cpu_percent", .maximum = 100, .fallback = 95});
    read(ram_, Spec{.prefix = "ram", .threshold = "ram_percent", .maximum = 100, .fallback = 90});
    read(
        temperature_,
        Spec{
            .prefix = "temperature", .threshold = "temperature_c", .maximum = 150, .fallback = 95});
    read(
        storage_,
        Spec{.prefix = "storage", .threshold = "flash_free_percent", .maximum = 99, .fallback = 5});
    status_.message = options.message();
}

void ResourceRules::evaluate(Rule& rule, bool raw, const std::string& summary,
                             const std::string& value) {
    const std::optional<bool> changed = rule.sustained.update(raw, context_->clock.monotonicNow());
    const std::optional<bool> level = rule.sustained.level();
    if (!level) {
        return;
    }
    // The settled level is reported on every sample, so that an ignore rule that is added or
    // removed takes effect without waiting for the next change.
    context_->core.alerts.set(rule.type, std::monostate{}, "", *level, summary,
                              {{"value", value}, {"threshold", std::to_string(rule.threshold)}});
    if (changed == true) {
        ++status_.counters["alerts"];
        status_.last_data = context_->clock.monotonicNow();
    }
}

void ResourceRules::onSample(const SystemSample& sample) {
    if (cpu_.enabled && sample.cpu_percent) {
        const double cpu = *sample.cpu_percent;
        evaluate(cpu_, cpu >= static_cast<double>(cpu_.threshold),
                 "CPU load is " + whole(cpu) + " %", whole(cpu));
    }
    if (ram_.enabled && sample.mem_percent) {
        const double mem = *sample.mem_percent;
        evaluate(ram_, mem >= static_cast<double>(ram_.threshold),
                 "Memory in use is " + whole(mem) + " %", whole(mem));
    }
    if (temperature_.enabled && sample.temperature_c) {
        const double celsius = *sample.temperature_c;
        evaluate(temperature_, celsius >= static_cast<double>(temperature_.threshold),
                 "Temperature is " + whole(celsius) + " C", whole(celsius));
    }
    if (storage_.enabled && sample.flash && sample.flash->total_bytes > 0) {
        const StorageSample& flash = *sample.flash;
        const double free_percent =
            100.0 * static_cast<double>(flash.free_bytes) / static_cast<double>(flash.total_bytes);
        evaluate(storage_, free_percent < static_cast<double>(storage_.threshold),
                 "The flash has " + whole(free_percent) + " % free", whole(free_percent));
    }
}

}  // namespace marmot
