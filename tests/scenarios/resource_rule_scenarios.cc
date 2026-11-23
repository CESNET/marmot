#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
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
    poll(s, cpu(94), 20);
    CHECK(s.notified.empty());
    poll(s, cpu(96), 14);
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    poll(s, cpu(96), 2);
    REQUIRE(openCount(s, AlertType::kCpuHigh) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kCpuHigh);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{std::monostate{}});
    CHECK(alerts[0].summary == "CPU load over 96 % for 15 min");
    REQUIRE(alerts[0].details.size() == 3);
    CHECK(alerts[0].details[0].key == "value");
    CHECK(alerts[0].details[0].value == "96");
    CHECK(alerts[0].details[1].key == "threshold");
    CHECK(alerts[0].details[1].value == "95");
    CHECK(alerts[0].details[2].key == "hold_min");
    CHECK(alerts[0].details[2].value == "15");

    poll(s, cpu(50), 14);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
    poll(s, cpu(50), 2);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
}

TEST_CASE("the CPU load shows the lowest value of the run and a dip starts a new run",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    // A dip under the threshold before the level settles drops the low value before it.
    poll(s, cpu(96), 5);
    poll(s, cpu(50), 1);
    poll(s, cpu(99), 8);
    poll(s, cpu(98), 8);
    REQUIRE(sent(s, AlertType::kCpuHigh).size() == 1);
    CHECK(sent(s, AlertType::kCpuHigh)[0].summary == "CPU load over 98 % for 15 min");
}

TEST_CASE("the run keeps the threshold of the lowest value before it is rounded",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    // Both values show 98, but the lowest one qualified by the raised threshold.
    poll(s, cpu(98.9), 8);
    rules.analyzer.reload(ModuleConfig{.options = {{"cpu_percent", {"98"}}}});
    poll(s, cpu(98.1), 8);
    REQUIRE(sent(s, AlertType::kCpuHigh).size() == 1);
    const Alert alert = sent(s, AlertType::kCpuHigh)[0];
    CHECK(alert.summary == "CPU load over 98 % for 15 min");
    REQUIRE(alert.details.size() == 3);
    CHECK(alert.details[1].value == "98");
}

TEST_CASE("an alert that opens late shows the hold that the level settled with",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"cpu_high_hold_min", {"1"}}}});
    const auto rule = s.core->alerts.addIgnore(AlertType::kCpuHigh, std::nullopt);
    REQUIRE(rule.has_value());
    // The level settles at one minute and the hold is raised while the ignore rule holds.
    poll(s, cpu(99), 2);
    rules.analyzer.reload(ModuleConfig{.options = {{"cpu_high_hold_min", {"15"}}}});
    poll(s, cpu(99), 1);
    s.core->alerts.removeIgnore(rule.value_or(0));
    poll(s, cpu(99), 1);
    REQUIRE(sent(s, AlertType::kCpuHigh).size() == 1);
    const Alert alert = sent(s, AlertType::kCpuHigh)[0];
    CHECK(alert.summary == "CPU load over 99 % for 1 min");
    REQUIRE(alert.details.size() == 3);
    CHECK(alert.details[2].value == "1");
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
    CHECK(sent(s, AlertType::kRamHigh)[0].summary == "Memory use over 91 % for 15 min");
    CHECK(sent(s, AlertType::kTemperatureHigh)[0].summary == "Temperature over 96 C for 15 min");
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
    CHECK(sent(s, AlertType::kStorageLow)[0].summary == "Free flash under 4.9 % for 15 min");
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
    Rules rules(s,
                ModuleConfig{.options = {{"cpu_percent", {"50"}}, {"cpu_high_hold_min", {"2"}}}});
    poll(s, cpu(60), 3);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
}

TEST_CASE("a disabled rule is silent and a reload resolves what it reported", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, cpu(99), 16);
    REQUIRE(openCount(s, AlertType::kCpuHigh) == 1);

    rules.analyzer.reload(
        ModuleConfig{.options = {{"cpu_high_enabled", {"0"}}, {"ram_percent", {"0"}}}});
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

/// Returns a sample that is over the default threshold of every rule, the flash included.
SystemSample allHigh() {
    return SystemSample{.cpu_percent = 99,
                        .mem_percent = 95,
                        .temperature_c = 99,
                        .flash = StorageSample{.total_bytes = 1000, .free_bytes = 10}};
}

/// Returns a sample that is under the default threshold of every rule, the flash included.
SystemSample allLow() {
    return SystemSample{.cpu_percent = 10,
                        .mem_percent = 10,
                        .temperature_c = 10,
                        .flash = StorageSample{.total_bytes = 1000, .free_bytes = 500}};
}

/// The types of the four alerts, in the order of the rules.
constexpr std::array kTypes = {AlertType::kCpuHigh, AlertType::kRamHigh,
                               AlertType::kTemperatureHigh, AlertType::kStorageLow};

/// Returns how many of the four alerts are open.
size_t openTotal(const Scenario& s) {
    size_t count = 0;
    for (const AlertType type : kTypes) {
        count += openCount(s, type);
    }
    return count;
}

/// Returns the alerts counter of the analyzer.
uint64_t counted(const Rules& rules) { return rules.analyzer.status().counters["alerts"]; }

/// Checks that the analyzer counted @p count alerts, the last at @p at.
void expectCount(const Rules& rules, uint64_t count, TimePoint at) {
    CHECK(counted(rules) == count);
    CHECK(rules.analyzer.status().last_data == at);
}

TEST_CASE("a reload with the same options keeps a pending hold", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, allHigh(), 7);
    rules.analyzer.reload(ModuleConfig{});
    poll(s, allHigh(), 8);
    CHECK(openTotal(s) == 0);
    poll(s, allHigh(), 1);
    CHECK(openTotal(s) == 4);
    REQUIRE(s.notified.size() == 4);
    for (size_t i = 0; i < 4; ++i) {
        CHECK(s.notified[i].type == kTypes[i]);
    }
}

TEST_CASE("a changed hold applies to a pending level", "[resource_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"cpu_high_hold_min", {"20"}}}});
    poll(s, cpu(99), 5);
    rules.analyzer.reload(ModuleConfig{.options = {{"cpu_high_hold_min", {"10"}}}});
    poll(s, cpu(99), 5);
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    poll(s, cpu(99), 1);
    CHECK(openCount(s, AlertType::kCpuHigh) == 1);
}

/// Checks that @p type alerts on @p sample after @p hold_min minutes and not before.
void expectHold(Scenario& s, AlertType type, const SystemSample& sample, int hold_min) {
    poll(s, sample, hold_min);
    CHECK(openCount(s, type) == 0);
    poll(s, sample, 1);
    CHECK(openCount(s, type) == 1);
}

TEST_CASE("each rule reads its own options", "[resource_rules]") {
    Scenario s;
    // The values are exactly at the threshold, except for the flash, which is under it.
    SECTION("cpu_high") {
        Rules rules(
            s, ModuleConfig{.options = {{"cpu_percent", {"50"}}, {"cpu_high_hold_min", {"2"}}}});
        expectHold(s, AlertType::kCpuHigh, cpu(50), 2);
    }
    SECTION("ram_high") {
        Rules rules(
            s, ModuleConfig{.options = {{"ram_percent", {"50"}}, {"ram_high_hold_min", {"3"}}}});
        expectHold(s, AlertType::kRamHigh, SystemSample{.mem_percent = 50}, 3);
    }
    SECTION("temperature_high") {
        Rules rules(s, ModuleConfig{.options = {{"temperature_c", {"40"}},
                                                {"temperature_high_hold_min", {"4"}}}});
        expectHold(s, AlertType::kTemperatureHigh, SystemSample{.temperature_c = 40}, 4);
    }
    SECTION("storage_low") {
        Rules rules(s, ModuleConfig{.options = {{"flash_free_percent", {"20"}},
                                                {"storage_low_hold_min", {"5"}}}});
        expectHold(s, AlertType::kStorageLow, flash(190), 5);
    }
}

/// Checks that the flag @p flag switches off only the rule of @p type, and on again.
void expectSwitch(Scenario& s, Rules& rules, const std::string& flag, AlertType type) {
    poll(s, allHigh(), 16);
    REQUIRE(openTotal(s) == 4);
    rules.analyzer.reload(ModuleConfig{.options = {{flag, {"0"}}}});
    s.advance(minutes{6});
    CHECK(openCount(s, type) == 0);
    CHECK(openTotal(s) == 3);
    s.notified.clear();
    poll(s, allHigh(), 20);
    CHECK(openCount(s, type) == 0);
    CHECK(sent(s, type).empty());
    CHECK(openTotal(s) == 3);

    // Enabled again, the rule holds from the start.
    rules.analyzer.reload(ModuleConfig{});
    poll(s, allHigh(), 15);
    CHECK(openCount(s, type) == 0);
    poll(s, allHigh(), 1);
    CHECK(openCount(s, type) == 1);
}

TEST_CASE("each rule has its own switch", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    SECTION("cpu_high") { expectSwitch(s, rules, "cpu_high_enabled", AlertType::kCpuHigh); }
    SECTION("ram_high") { expectSwitch(s, rules, "ram_high_enabled", AlertType::kRamHigh); }
    SECTION("temperature_high") {
        expectSwitch(s, rules, "temperature_high_enabled", AlertType::kTemperatureHigh);
    }
    SECTION("storage_low") {
        expectSwitch(s, rules, "storage_low_enabled", AlertType::kStorageLow);
    }
}

TEST_CASE("a gap between the two maximum gaps restarts the frequent rules", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    const SystemSample sample{.cpu_percent = 99, .mem_percent = 95, .temperature_c = 99};
    poll(s, sample, 7);
    // Longer than the gap of these rules, shorter than the one of the flash.
    s.advance(minutes{2});
    poll(s, sample, 8);
    CHECK(openTotal(s) == 0);
    poll(s, sample, 7);
    CHECK(openTotal(s) == 0);
    poll(s, sample, 1);
    CHECK(openTotal(s) == 3);
}

TEST_CASE("a flash of zero size decides nothing", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, flash(10), 16);
    REQUIRE(openCount(s, AlertType::kStorageLow) == 1);
    const size_t notified = s.notified.size();
    poll(s, SystemSample{.flash = StorageSample{}}, 20);
    CHECK(openCount(s, AlertType::kStorageLow) == 1);
    CHECK_FALSE(s.core->alerts.find(1)->resolving_since.has_value());
    CHECK(s.notified.size() == notified);
    CHECK(counted(rules) == 1);
}

/// Checks that a rule of @p type whose level settled while an ignore rule held it opens the alert
/// with @p summary and the threshold @p threshold when the ignore rule goes, although the value
/// is @p low by then and the option @p option was set to @p edit in between.
void expectReopen(Scenario& s, AlertType type, const SystemSample& high, const SystemSample& low,
                  const std::pair<std::string, std::string>& edit, const std::string& summary,
                  const std::string& threshold) {
    Rules rules(s);
    const auto rule = s.core->alerts.addIgnore(type, std::nullopt);
    REQUIRE(rule.has_value());
    poll(s, high, 16);
    CHECK(openCount(s, type) == 0);

    // The value falls inside the hold and the threshold is changed.
    poll(s, low, 5);
    rules.analyzer.reload(ModuleConfig{.options = {{edit.first, {edit.second}}}});
    poll(s, low, 5);
    s.core->alerts.removeIgnore(rule.value_or(0));
    poll(s, low, 1);

    REQUIRE(openCount(s, type) == 1);
    const Alert alert = sent(s, type).empty() ? Alert{} : sent(s, type)[0];
    CHECK(alert.summary == summary);
    REQUIRE(alert.details.size() == 3);
    CHECK(alert.details[1].value == threshold);
}

TEST_CASE("an alert that opens after an ignore rule shows the last qualifying reading",
          "[resource_rules]") {
    Scenario s;
    SECTION("cpu_high") {
        expectReopen(s, AlertType::kCpuHigh, cpu(99), cpu(10), {"cpu_percent", "99"},
                     "CPU load over 99 % for 15 min", "95");
    }
    SECTION("ram_high") {
        expectReopen(s, AlertType::kRamHigh, SystemSample{.mem_percent = 95},
                     SystemSample{.mem_percent = 10}, {"ram_percent", "99"},
                     "Memory use over 95 % for 15 min", "90");
    }
    SECTION("temperature_high") {
        expectReopen(s, AlertType::kTemperatureHigh, SystemSample{.temperature_c = 99},
                     SystemSample{.temperature_c = 20}, {"temperature_c", "120"},
                     "Temperature over 99 C for 15 min", "95");
    }
    SECTION("storage_low") {
        expectReopen(s, AlertType::kStorageLow, flash(49), flash(500), {"flash_free_percent", "3"},
                     "Free flash under 4.9 % for 15 min", "5");
    }
}

TEST_CASE("a restart forgets the reading of a level that settled before", "[resource_rules]") {
    Scenario s;
    const auto rule = s.core->alerts.addIgnore(AlertType::kCpuHigh, std::nullopt);
    REQUIRE(rule.has_value());
    {
        Rules rules(s);
        poll(s, cpu(99), 16);
    }
    s.restart();
    Rules rules(s);
    poll(s, cpu(97), 16);
    CHECK(openCount(s, AlertType::kCpuHigh) == 0);
    s.core->alerts.removeIgnore(rule.value_or(0));
    poll(s, cpu(97), 1);
    REQUIRE(sent(s, AlertType::kCpuHigh).size() == 1);
    CHECK(sent(s, AlertType::kCpuHigh)[0].summary == "CPU load over 97 % for 15 min");
}

/// Returns a sample with a flash of 10000 bytes of which @p free_bytes are free.
SystemSample bigFlash(uint64_t free_bytes) {
    return SystemSample{.flash = StorageSample{.total_bytes = 10000, .free_bytes = free_bytes}};
}

TEST_CASE("the free flash qualifies rounded down and shows rounded up, under the threshold",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    // 5.00 % is not under the threshold of 5 %.
    poll(s, bigFlash(500), 16);
    CHECK(openCount(s, AlertType::kStorageLow) == 0);
    // 4.99 % is, and the highest of the run shows as under 5.0 %.
    poll(s, bigFlash(499), 16);
    REQUIRE(sent(s, AlertType::kStorageLow).size() == 1);
    CHECK(sent(s, AlertType::kStorageLow)[0].summary == "Free flash under 5.0 % for 15 min");
    CHECK(sent(s, AlertType::kStorageLow)[0].details[0].value == "5.0");
}

TEST_CASE("the free flash shows the highest share of the run", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    // 4.81 % shows under 4.9 %, and 4.2 % and 4.5 % before it do not lower it.
    poll(s, bigFlash(420), 5);
    poll(s, bigFlash(481), 5);
    poll(s, bigFlash(450), 6);
    REQUIRE(sent(s, AlertType::kStorageLow).size() == 1);
    CHECK(sent(s, AlertType::kStorageLow)[0].summary == "Free flash under 4.9 % for 15 min");
}

TEST_CASE("a flash too large to count in tenths decides nothing", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s,
         SystemSample{.flash = StorageSample{.total_bytes = UINT64_MAX,
                                             .free_bytes = UINT64_MAX / 1000 + 1}},
         20);
    CHECK(s.notified.empty());
}

TEST_CASE("the status message lists the ignored options in the order of the rules",
          "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    rules.analyzer.reload(ModuleConfig{.options = {{"storage_low_enabled", {"maybe"}},
                                                   {"temperature_high_hold_min", {"0"}},
                                                   {"ram_percent", {"0"}},
                                                   {"cpu_high_enabled", {"x"}}}});
    CHECK(rules.analyzer.status().message ==
          "ignored options: cpu_high_enabled, ram_percent, temperature_high_hold_min, "
          "storage_low_enabled");
}

/// Checks that the rule of @p type counts what it detected from @p high and not what it resolves
/// on @p low.
void expectCounts(Scenario& s, Rules& rules, AlertType type, const SystemSample& high,
                  const SystemSample& low) {
    poll(s, high, 15);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    const TimePoint at = s.clock.monotonicNow();
    poll(s, high, 1);
    REQUIRE(openCount(s, type) == 1);
    expectCount(rules, 1, at);

    // More samples, a reload with the same options and a resolution change nothing.
    poll(s, high, 3);
    rules.analyzer.reload(ModuleConfig{});
    poll(s, high, 1);
    expectCount(rules, 1, at);
    poll(s, low, 16);
    s.advance(minutes{6});
    REQUIRE(openCount(s, type) == 0);
    expectCount(rules, 1, at);
}

TEST_CASE("each rule counts what it detected", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    SECTION("cpu_high") { expectCounts(s, rules, AlertType::kCpuHigh, cpu(99), cpu(10)); }
    SECTION("ram_high") {
        expectCounts(s, rules, AlertType::kRamHigh, SystemSample{.mem_percent = 95},
                     SystemSample{.mem_percent = 10});
    }
    SECTION("temperature_high") {
        expectCounts(s, rules, AlertType::kTemperatureHigh, SystemSample{.temperature_c = 99},
                     SystemSample{.temperature_c = 10});
    }
    SECTION("storage_low") {
        expectCounts(s, rules, AlertType::kStorageLow, flash(10), flash(500));
    }
    SECTION("an alert that an ignore rule keeps closed") {
        REQUIRE(s.core->alerts.addIgnore(AlertType::kCpuHigh, std::nullopt).has_value());
        poll(s, cpu(99), 16);
        CHECK(openCount(s, AlertType::kCpuHigh) == 0);
        CHECK(counted(rules) == 1);
    }
}

TEST_CASE("a stopped analyzer that starts again works as a new one", "[resource_rules]") {
    Scenario s;
    Rules rules(s);
    poll(s, allHigh(), 16);
    REQUIRE(openTotal(s) == 4);
    REQUIRE(counted(rules) == 4);
    const std::optional<TimePoint> last = rules.analyzer.status().last_data;
    REQUIRE(last.has_value());
    const size_t notified = s.notified.size();

    // A stopped analyzer ignores the samples and leaves its alerts open.
    rules.analyzer.stop();
    CHECK(openTotal(s) == 4);
    poll(s, allLow(), 20);
    CHECK(openTotal(s) == 4);
    CHECK(s.notified.size() == notified);
    CHECK(counted(rules) == 4);
    CHECK(rules.analyzer.status().last_data == last);

    REQUIRE(rules.analyzer.start(rules.context).has_value());
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    // Each rule holds again from the first sample, then folds into its open alert and counts once.
    poll(s, allHigh(), 15);
    CHECK(counted(rules) == 0);
    poll(s, allHigh(), 1);
    CHECK(counted(rules) == 4);
    CHECK(openTotal(s) == 4);
    CHECK(s.notified.size() == notified);
}

}  // namespace
}  // namespace marmot::test
