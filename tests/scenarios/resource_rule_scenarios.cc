#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/module.h"
#include "core/subject.h"
#include "modules/analyzers/inventory_rules.h"
#include "modules/analyzers/resource_rules.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::minutes;
using std::chrono::seconds;

/// The `resource_rules` analyzer running on the Core of a scenario.
struct Rules {
    /// Starts the analyzer on the current Core of @p scenario, with the options @p options.
    explicit Rules(Scenario& scenario, ModuleConfig options = ModuleConfig{})
        : context{.core = *scenario.core,
                  .timers = scenario.timers,
                  .clock = scenario.clock,
                  .config = std::move(options)} {
        REQUIRE(analyzer.start(context).has_value());
    }

    Context context;         ///< What the analyzer runs with.
    ResourceRules analyzer;  ///< Under test.
};

/// Returns how many alerts of @p type are open.
size_t openCount(const Scenario& s, AlertType type) {
    size_t count = 0;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == type && isOpen(alert)) {
            ++count;
        }
    });
    return count;
}

/// Returns the alerts of @p type that were handed to the sinks.
std::vector<Alert> sent(const Scenario& s, AlertType type) {
    std::vector<Alert> found;
    for (const Alert& alert : s.notified) {
        if (alert.type == type) {
            found.push_back(alert);
        }
    }
    return found;
}

/// Publishes @p sample every 10 seconds for @p minutes_count minutes.
void poll(Scenario& s, const SystemSample& sample, int minutes_count) {
    for (int i = 0; i < minutes_count * 6; ++i) {
        s.core->bus.publish(sample);
        s.advance(seconds{10});
    }
}

/// Returns a sample with the CPU load @p percent.
SystemSample cpu(double percent) { return SystemSample{.cpu_percent = percent}; }

/// Returns a sample with the flash of 1000 bytes of which @p free_bytes are free.
SystemSample flash(uint64_t free_bytes) {
    return SystemSample{.flash = StorageSample{.total_bytes = 1000, .free_bytes = free_bytes}};
}

TEST_CASE("a CPU load over the threshold for the hold time alerts and a low one resolves",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, cpu(96), 14);
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    poll(s, cpu(96), 2);
    REQUIRE(openCount(s, AlertType::kCpuHigh) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kCpuHigh);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{std::monostate{}});
    CHECK(alerts[0].summary == "CPU load is 96 %");

    poll(s, cpu(50), 14);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
    poll(s, cpu(50), 2);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
}

TEST_CASE("a peak shorter than the hold time alerts nothing", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, cpu(10), 1);
    poll(s, cpu(99), 5);
    poll(s, cpu(10), 20);
    CHECK(s.notified.empty());
}

TEST_CASE("the memory and the temperature have their own thresholds", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, SystemSample{.mem_percent = 89, .temperature_c = 94.9}, 20);
    CHECK(s.notified.empty());
    poll(s, SystemSample{.mem_percent = 91, .temperature_c = 96.4}, 16);
    CHECK(openCount(s, AlertType::kRamHigh) == 1);
    CHECK(openCount(s, AlertType::kTemperatureHigh) == 1);
    CHECK(sent(s, AlertType::kTemperatureHigh)[0].summary == "Temperature is 96 C");
}

TEST_CASE("a sample without a value decides nothing about it", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, SystemSample{.mem_percent = 95, .temperature_c = 99}, 16);
    REQUIRE(openCount(s, AlertType::kTemperatureHigh) == 1);
    // No temperature in the next samples, so nothing resolves.
    poll(s, SystemSample{.mem_percent = 10}, 30);
    CHECK(openCount(s, AlertType::kTemperatureHigh) == 1);
    CHECK(openCount(s, AlertType::kRamHigh) == 0);
}

TEST_CASE("the flash alerts under the free share and only on samples that carry it",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    // The source reads the flash with every sixth poll, the samples in between carry none.
    const auto minutes_pass = [&](const SystemSample& with_flash, int count) {
        for (int i = 0; i < count; ++i) {
            s.core->bus.publish(with_flash);
            s.advance(seconds{10});
            for (int j = 0; j < 5; ++j) {
                s.core->bus.publish(cpu(1));
                s.advance(seconds{10});
            }
        }
    };
    minutes_pass(flash(50), 16);
    CHECK(openCount(s, AlertType::kStorageLow) == 0);
    minutes_pass(flash(49), 16);
    REQUIRE(openCount(s, AlertType::kStorageLow) == 1);
    CHECK(sent(s, AlertType::kStorageLow)[0].summary == "The flash has 5 % free");
    // Samples without the flash change nothing, however long they last.
    poll(s, cpu(1), 30);
    CHECK(openCount(s, AlertType::kStorageLow) == 1);
    minutes_pass(flash(500), 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kStorageLow) == 0);
}

TEST_CASE("a loaded alert is folded while the level lasts and resolved after", "[resource_rules]") {
    Scenario s;
    {
        Rules rules(s);
        poll(s, cpu(99), 16);
        REQUIRE(openCount(s, AlertType::kCpuHigh) == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s);
    poll(s, cpu(99), 16);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
    CHECK(s.notified.empty());
    poll(s, cpu(10), 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
}

TEST_CASE("a loaded alert is resolved by the first settled low level", "[resource_rules]") {
    Scenario s;
    {
        Rules rules(s);
        poll(s, cpu(99), 16);
    }

    s.restart();
    Rules rules(s);
    poll(s, cpu(10), 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
}

TEST_CASE("the thresholds and the holds are options", "[resource_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"cpu_percent", {"50"}}, {"cpu_hold_min", {"2"}}}});
    poll(s, cpu(60), 3);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
}

TEST_CASE("a disabled rule is silent and a reload resolves what it reported", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, cpu(99), 16);
    REQUIRE(openCount(s, AlertType::kCpuHigh) == 1);

    rules.analyzer.reload(
        ModuleConfig{.options = {{"cpu_enabled", {"0"}}, {"ram_percent", {"0"}}}});
    CHECK(rules.analyzer.status().message == "ignored options: ram_percent");
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    s.notified.clear();
    poll(s, cpu(99), 20);
    CHECK(s.notified.empty());

    // Enabled again, the rule starts afresh.
    rules.analyzer.reload(ModuleConfig{});
    poll(s, cpu(99), 16);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
}

TEST_CASE("a settled level is reported on every sample and follows the ignore rules",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, cpu(99), 16);
    REQUIRE(openCount(s, AlertType::kCpuHigh) == 1);
    poll(s, cpu(99), 5);
    CHECK(s.core->alerts.find(1)->count == 1);
    CHECK(s.core->alerts.find(1)->last == s.clock.monotonicNow() - seconds{10});

    const auto rule = s.core->alerts.addIgnore(AlertType::kCpuHigh, std::nullopt);
    REQUIRE(rule.has_value());
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    poll(s, cpu(99), 1);
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    // The deleted rule lets the next sample open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    poll(s, cpu(99), 1);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);

    // The load falls while a rule ignores the alert, so it does not come back.
    const auto again = s.core->alerts.addIgnore(AlertType::kCpuHigh, std::nullopt);
    REQUIRE(again.has_value());
    poll(s, cpu(10), 16);
    s.core->alerts.removeIgnore(again.value_or(0));
    poll(s, cpu(10), 2);
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
}

TEST_CASE("samples that stop in between do not add up to the hold time", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, cpu(99), 10);
    // The source failed for 5 minutes.
    s.advance(minutes{5});
    poll(s, cpu(99), 10);
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    poll(s, cpu(99), 6);
    REQUIRE(openCount(s, AlertType::kCpuHigh) == 1);

    // The recovery counts from the samples after the failure too, the alert stays meanwhile.
    poll(s, cpu(10), 10);
    s.advance(minutes{5});
    poll(s, cpu(10), 10);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
    CHECK_FALSE(s.core->alerts.find(1)->resolving_since.has_value());
    poll(s, cpu(10), 6);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
}

TEST_CASE("a rule on monotonic time runs before the wall time is usable and the lease rule waits",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    Context lease_context{
        .core = *s.core, .timers = s.timers, .clock = s.clock, .config = ModuleConfig{}};
    InventoryRules leases;
    REQUIRE(leases.start(lease_context).has_value());
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");

    // The address has no lease for much longer than the grace time, the CPU is high all along.
    const auto minutes_pass = [&](int count) {
        for (int i = 0; i < count; ++i) {
            poll(s, cpu(99), 1);
            s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
        }
    };
    minutes_pass(40);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
    CHECK(openCount(s, AlertType::kIpWithoutLease) == 0);

    // The grace time of the address counts from when the wall time is usable.
    s.core->onWallTimeUsable();
    minutes_pass(20);
    CHECK(openCount(s, AlertType::kIpWithoutLease) == 0);
    minutes_pass(12);
    CHECK(openCount(s, AlertType::kIpWithoutLease) == 1);
    leases.stop();
}

}  // namespace
}  // namespace marmot::test
