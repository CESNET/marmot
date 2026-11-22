#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/subject.h"
#include "modules/analyzers/link_rules.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::minutes;

/// The `link_rules` analyzer running on the Core of a scenario.
struct Rules {
    /// Starts the analyzer on the current Core of @p scenario, with the options @p options.
    explicit Rules(Scenario& scenario, ModuleConfig options = ModuleConfig{})
        : context{.core = *scenario.core,
                  .timers = scenario.timers,
                  .clock = scenario.clock,
                  .config = std::move(options)} {
        REQUIRE(analyzer.start(context).has_value());
    }

    Context context;     ///< What the analyzer runs with.
    LinkRules analyzer;  ///< Under test.
};

constexpr LinkState kUp1000{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull};
constexpr LinkState kUp100{.carrier = true, .speed_mbps = 100, .duplex = Duplex::kFull};
constexpr LinkState kUp10{.carrier = true, .speed_mbps = 10, .duplex = Duplex::kFull};
constexpr LinkState kDown{.carrier = false, .speed_mbps = 0, .duplex = Duplex::kUnknown};

/// Reports the state of the router port @p name.
void report(Scenario& s, const char* name, const LinkState& link, const Counters64& counters = {}) {
    s.core->inventory.portState(routerPort(name), link, counters);
}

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

TEST_CASE("a port that loses its carrier alerts and one that returns resolves", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    CHECK(openCount(s, AlertType::kPortDown) == 0);

    report(s, "lan1", kDown);
    REQUIRE(openCount(s, AlertType::kPortDown) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kPortDown);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{routerPort("lan1")});
    CHECK(alerts[0].summary == "lan1 lost its link");

    report(s, "lan1", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
}

TEST_CASE("a port that was never connected does not alert", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan3", kDown);
    report(s, "lan3", kDown);
    CHECK(s.notified.empty());
}

TEST_CASE("a loaded port_down alert stays open until the port is seen up", "[link_rules]") {
    Scenario s;
    {
        Rules rules(s);
        report(s, "lan1", kUp1000);
        report(s, "lan1", kDown);
        REQUIRE(openCount(s, AlertType::kPortDown) == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s);
    report(s, "lan1", kDown);
    s.advance(minutes{10});
    CHECK(openCount(s, AlertType::kPortDown) == 1);
    CHECK(s.notified.empty());

    report(s, "lan1", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    CHECK(s.notified.size() == 1);
}

/// Disregards the open alert of @p type about @p port, as the API does.
void disregard(Scenario& s, AlertType type, const PortRef& port) {
    uint64_t id = 0;
    s.core->alerts.alerts().forEach([&](uint64_t key, const Alert& alert) {
        if (alert.type == type && alert.subject == Subject(port) && isOpen(alert)) {
            id = key;
        }
    });
    REQUIRE(s.core->alerts.disregard(id));
    s.core->bus.publish(AlertDisregarded{.type = type, .subject = port});
}

TEST_CASE("a speed other than the baseline opens an alert and the baseline speed resolves it",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    CHECK(s.notified.empty());
    report(s, "lan1", kDown);
    report(s, "lan1", kUp1000);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);

    report(s, "lan1", kDown);
    report(s, "lan1", kUp100);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kSpeedChanged);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "lan1 speed changed from 1000 Mbit/s to 100 Mbit/s");
    REQUIRE(alerts[0].details.size() == 3);
    CHECK(alerts[0].details[1].key == "speed");
    CHECK(alerts[0].details[1].value == "100");
    CHECK(alerts[0].details[2].key == "was");
    CHECK(alerts[0].details[2].value == "1000");

    // A renegotiation without a loss of the carrier counts too.
    report(s, "lan2", kUp1000);
    report(s, "lan2", kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 2);

    report(s, "lan1", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

TEST_CASE("a third speed stays part of the open incident", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kUp100);
    report(s, "lan1", kUp10);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
    CHECK(sent(s, AlertType::kSpeedChanged).size() == 1);
}

TEST_CASE("a report without a valid link neither moves the baseline nor resolves", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kUp100);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);

    report(s, "lan1", kDown);
    report(s, "lan1", LinkState{.carrier = true, .speed_mbps = 0, .duplex = Duplex::kUnknown});
    s.advance(minutes{10});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
    CHECK(sent(s, AlertType::kSpeedChanged).size() == 1);
    // The baseline is still 1000.
    report(s, "lan1", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
}

TEST_CASE("speed_changed is reported on every tick for a valid link and follows the ignore rules",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kUp100);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);

    const auto rule = s.core->alerts.addIgnore(AlertType::kSpeedChanged, routerPort("lan1"));
    REQUIRE(rule.has_value());
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    // The deleted rule lets the next tick open the alert for the lasting deviation.
    s.core->alerts.removeIgnore(rule.value_or(0));
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);

    // A link that is down is not compared, and the tick does not resolve.
    report(s, "lan1", kDown);
    s.advance(minutes{10});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

TEST_CASE("disregarding speed_changed accepts the speed and a change back alerts again",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kUp100);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);

    s.notified.clear();
    disregard(s, AlertType::kSpeedChanged, routerPort("lan1"));
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kDisregarded);
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);

    // The former speed is a deviation now.
    report(s, "lan1", kUp1000);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
    CHECK(sent(s, AlertType::kSpeedChanged).back().summary ==
          "lan1 speed changed from 100 Mbit/s to 1000 Mbit/s");
}

TEST_CASE(
    "disregarding speed_changed while the link is down lets the next valid report set the "
    "baseline",
    "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kUp100);
    report(s, "lan1", kDown);
    disregard(s, AlertType::kSpeedChanged, routerPort("lan1"));

    report(s, "lan1", kUp1000);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    report(s, "lan1", kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

TEST_CASE("disregarding speed_changed of one port leaves the alert of another open",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan2", kUp1000);
    report(s, "lan1", kUp100);
    report(s, "lan2", kUp100);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 2);

    disregard(s, AlertType::kSpeedChanged, routerPort("lan1"));
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);

    // The baseline of lan2 is unchanged, so its old speed resolves it.
    report(s, "lan2", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
}

TEST_CASE("disregarding speed_changed after a third speed accepts the third speed",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kUp100);
    report(s, "lan1", kUp10);
    disregard(s, AlertType::kSpeedChanged, routerPort("lan1"));
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);

    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    report(s, "lan1", kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

TEST_CASE("after a restart the baseline is the speed of an open alert", "[link_rules]") {
    Scenario s;
    {
        Rules rules(s);
        report(s, "lan1", kUp1000);
        report(s, "lan1", kUp100);
        REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);
    }

    s.restart();
    Rules rules(s);
    report(s, "lan1", kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
    report(s, "lan1", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
}

TEST_CASE("after a restart only a whole number above zero in `was` is a baseline", "[link_rules]") {
    struct Case {
        std::optional<std::string> was;  ///< The detail `was` of the open alert.
        size_t open;                     ///< The alerts open after lan1 reports 1000.
    };
    const std::vector<Case> cases = {
        {std::nullopt, 1}, {"1000junk", 1}, {"99999999999", 1}, {"0", 1}, {"1000", 0}};
    for (const auto& [was, open] : cases) {
        INFO(was.value_or("missing"));
        Scenario s;
        Alert alert;
        alert.id = 1;
        alert.type = AlertType::kSpeedChanged;
        alert.subject = routerPort("lan1");
        if (was) {
            alert.details.push_back({"was", *was});
        }
        REQUIRE(s.core->alerts.restore(alert));
        Rules rules(s);
        report(s, "lan1", kUp1000);
        s.advance(minutes{6});
        CHECK(openCount(s, AlertType::kSpeedChanged) == open);
    }
}

TEST_CASE("after a restart the baseline is the newest valid speed of the saved link log",
          "[link_rules]") {
    Scenario s;
    {
        Rules rules(s);
        report(s, "lan1", kUp1000);
        report(s, "lan1", kUp100);
        disregard(s, AlertType::kSpeedChanged, routerPort("lan1"));
        report(s, "lan1", kDown);
    }

    s.restart();
    Rules rules(s);
    report(s, "lan1", kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    report(s, "lan1", kUp1000);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

TEST_CASE("a speed that changed while the daemon was down alerts", "[link_rules]") {
    Scenario s;
    {
        Rules rules(s);
        report(s, "lan1", kUp1000);
        report(s, "lan1", kDown);
    }

    s.restart();
    Rules rules(s);
    report(s, "lan1", kUp100);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 1);
}

TEST_CASE("turning speed_changed off clears the baselines and resolves the alerts",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kUp100);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);

    rules.analyzer.reload(ModuleConfig{.options = {{"speed_changed_enabled", {"0"}}}});
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
    rules.analyzer.reload(ModuleConfig{});
    report(s, "lan1", kUp1000);
    CHECK(openCount(s, AlertType::kSpeedChanged) == 0);
}

TEST_CASE("a disregarded port_down stays closed until the port comes back and goes down again",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kDown);
    REQUIRE(openCount(s, AlertType::kPortDown) == 1);

    disregard(s, AlertType::kPortDown, routerPort("lan1"));
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    s.advance(minutes{5});
    CHECK(openCount(s, AlertType::kPortDown) == 0);

    s.notified.clear();
    report(s, "lan1", kUp1000);
    s.advance(minutes{6});
    CHECK(s.notified.empty());
    report(s, "lan1", kDown);
    CHECK(openCount(s, AlertType::kPortDown) == 1);
}

TEST_CASE("a disregarded port_down is not rebuilt by a restart", "[link_rules]") {
    Scenario s;
    {
        Rules rules(s);
        report(s, "lan1", kUp1000);
        report(s, "lan1", kDown);
        disregard(s, AlertType::kPortDown, routerPort("lan1"));
    }

    s.restart();
    Rules rules(s);
    report(s, "lan1", kDown);
    s.advance(minutes{5});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
}

/// Counters with @p errors errors in @p packets packets.
Counters64 counters(uint64_t errors, uint64_t packets) {
    return Counters64{.rx_bytes = 0,
                      .tx_bytes = 0,
                      .rx_packets = packets,
                      .tx_packets = 0,
                      .rx_errors = errors,
                      .tx_errors = 0};
}

/// Errors and packets.
struct Tally {
    uint64_t errors = 0;   ///< Errors.
    uint64_t packets = 0;  ///< Packets.
};

/// Reports the counters of lan1 every minute for @p count minutes, each minute adding
/// @p per_minute to the counters in @p total.
void steps(Scenario& s, int count, const Tally& per_minute, Tally& total) {
    for (int i = 0; i < count; ++i) {
        total.errors += per_minute.errors;
        total.packets += per_minute.packets;
        report(s, "lan1", kUp1000, counters(total.errors, total.packets));
        s.advance(minutes{1});
    }
}

TEST_CASE("errors on enough of the packets for the hold time alert and a clean link resolves",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    Tally total;
    steps(s, 3, Tally{.errors = 0, .packets = 1000}, total);
    steps(s, 14, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
    steps(s, 4, Tally{.errors = 20, .packets = 1000}, total);
    REQUIRE(openCount(s, AlertType::kErrorRate) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kErrorRate);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{routerPort("lan1")});
    CHECK(alerts[0].summary == "20 errors and 1000 packets on lan1 over 1 min");

    steps(s, 25, Tally{.errors = 0, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
}

TEST_CASE("few errors, a low share or a counter reset make no error rate", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    Tally total;
    // Under 10 errors a minute, however large the share.
    steps(s, 20, Tally{.errors = 9, .packets = 9}, total);
    // Over 10 errors but under 1 % of the packets.
    steps(s, 20, Tally{.errors = 10, .packets = 2000}, total);
    CHECK(sent(s, AlertType::kErrorRate).empty());

    // A counter that went back only sets the baseline.
    total = Tally{};
    steps(s, 20, Tally{.errors = 0, .packets = 1000}, total);
    CHECK(sent(s, AlertType::kErrorRate).empty());
}

/// Reports clean minutes, a jump of the errors in the counter epoch @p epoch, and bad minutes
/// after it. Returns how many error_rate alerts are open after them.
size_t openAfterJump(uint32_t epoch) {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"error_hold_min", {"3"}}}});
    Counters64 now = counters(0, 1000);
    for (int i = 0; i < 3; ++i) {
        report(s, "lan1", kUp1000, now);
        s.advance(minutes{1});
    }
    // The errors jump, which is the whole first minute of a new epoch or a minute of bad errors.
    now = counters(1000, 2000);
    now.epoch = epoch;
    report(s, "lan1", kUp1000, now);
    s.advance(minutes{1});
    for (int i = 0; i < 3; ++i) {
        now.rx_errors += 20;
        now.rx_packets += 1000;
        report(s, "lan1", kUp1000, now);
        s.advance(minutes{1});
    }
    return openCount(s, AlertType::kErrorRate);
}

TEST_CASE("a new counter epoch only sets the baseline", "[link_rules]") {
    // The same jump counts when the epoch stays, so the hold has run out by the end.
    CHECK(openAfterJump(0) == 1);
    CHECK(openAfterJump(1) == 0);
}

TEST_CASE("the error share and the hold are options", "[link_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"error_percent", {"50"}}, {"error_hold_min", {"2"}}}});
    Tally total;
    steps(s, 5, Tally{.errors = 20, .packets = 100}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
    steps(s, 5, Tally{.errors = 60, .packets = 100}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 1);

    s.notified.clear();
    rules.analyzer.reload(ModuleConfig{.options = {{"error_rate_enabled", {"0"}}}});
    // A disabled rule closes at once, not as a recovery.
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kUntracked);
}

/// Reports the counters of @p port every @p step for @p count observations, each adding
/// @p per_observation to the counters in @p total.
void observe(Scenario& s, const PortRef& port, int count, Duration step,
             const Tally& per_observation, Tally& total) {
    for (int i = 0; i < count; ++i) {
        total.errors += per_observation.errors;
        total.packets += per_observation.packets;
        s.core->inventory.portState(port, kUp1000, counters(total.errors, total.packets));
        s.advance(step);
    }
}

/// Returns the name that the summaries give @p port.
std::string nameOf(const PortRef& port) { return port.switch_id.empty() ? "lan1" : "sw1 lan1"; }

/// Checks that counters of @p port that come every two minutes make an error rate over 2 min.
void expectTwoMinutes(const PortRef& port) {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"error_hold_min", {"1"}}}});
    Tally total;
    observe(s, port, 4, minutes{2}, Tally{.errors = 20, .packets = 1000}, total);
    REQUIRE(openCount(s, AlertType::kErrorRate) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kErrorRate);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "20 errors and 1000 packets on " + nameOf(port) + " over 2 min");
    REQUIRE(alerts[0].details.back().key == "seconds");
    CHECK(alerts[0].details.back().value == "120");
}

TEST_CASE("the error rate says over how long the counters were counted", "[link_rules]") {
    SECTION("a port of the router") { expectTwoMinutes(routerPort("lan1")); }
    SECTION("a port of a switch") { expectTwoMinutes(switchPort("lan1")); }
}

TEST_CASE("an interval under a minute is shown in seconds", "[link_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"error_hold_min", {"1"}}}});
    Tally total;
    // The ticks come every minute from the start, the counters at 55, 100 and 155 seconds.
    s.advance(std::chrono::seconds{55});
    observe(s, routerPort("lan1"), 1, std::chrono::seconds{45},
            Tally{.errors = 20, .packets = 1000}, total);
    observe(s, routerPort("lan1"), 1, std::chrono::seconds{55},
            Tally{.errors = 20, .packets = 1000}, total);
    observe(s, routerPort("lan1"), 1, std::chrono::seconds{55},
            Tally{.errors = 20, .packets = 1000}, total);
    s.advance(std::chrono::seconds{30});
    const std::vector<Alert> alerts = sent(s, AlertType::kErrorRate);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "20 errors and 1000 packets on lan1 over 55 s");
    CHECK(alerts[0].details.back().value == "55");
}

TEST_CASE("an interval of a minute and a half is shown exactly", "[link_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"error_hold_min", {"1"}}}});
    Tally total;
    const Tally faulty{.errors = 20, .packets = 1000};
    // The counters come every 90 seconds, the ticks every minute.
    observe(s, routerPort("lan1"), 4, std::chrono::seconds{90}, faulty, total);
    const std::vector<Alert> alerts = sent(s, AlertType::kErrorRate);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "20 errors and 1000 packets on lan1 over 1 min 30 s");
    CHECK(alerts[0].details.back().value == "90");
}

TEST_CASE("error_rate reopens after an ignore rule with the last reading", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    Tally total;
    const auto rule = s.core->alerts.addIgnore(AlertType::kErrorRate, routerPort("lan1"));
    REQUIRE(rule.has_value());
    steps(s, 3, Tally{.errors = 0, .packets = 1000}, total);
    steps(s, 20, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);

    // The errors stop inside the hold and the share is raised.
    steps(s, 5, Tally{.errors = 0, .packets = 1000}, total);
    rules.analyzer.reload(ModuleConfig{.options = {{"error_percent", {"100"}}}});
    steps(s, 5, Tally{.errors = 0, .packets = 1000}, total);
    s.core->alerts.removeIgnore(rule.value_or(0));
    steps(s, 1, Tally{.errors = 0, .packets = 1000}, total);

    REQUIRE(openCount(s, AlertType::kErrorRate) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kErrorRate);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "20 errors and 1000 packets on lan1 over 1 min");
}

/// Checks that the reading of the port @p port from before the release of @p input is not the one
/// that an alert shows when it opens after it.
void expectFreshAfterRelease(const PortRef& port, Input input) {
    Scenario s;
    const auto rule = s.core->alerts.addIgnore(AlertType::kErrorRate, port);
    REQUIRE(rule.has_value());
    Rules rules(s, ModuleConfig{.options = {{"error_hold_min", {"1"}}}});
    Tally total;
    observe(s, port, 5, minutes{1}, Tally{.errors = 20, .packets = 1000}, total);
    // The release forgets the port with its level and its reading.
    s.core->bus.publish(InputReleased{.input = input});
    observe(s, port, 5, minutes{1}, Tally{.errors = 30, .packets = 1000}, total);
    s.core->alerts.removeIgnore(rule.value_or(0));
    observe(s, port, 1, minutes{1}, Tally{.errors = 0, .packets = 1000}, total);
    REQUIRE(sent(s, AlertType::kErrorRate).size() == 1);
    CHECK(sent(s, AlertType::kErrorRate)[0].summary ==
          "30 errors and 1000 packets on " + nameOf(port) + " over 1 min");
}

TEST_CASE("error_rate uses a fresh reading after a release of its input", "[link_rules]") {
    SECTION("a port of the router") {
        expectFreshAfterRelease(routerPort("lan1"), Input::kRouterLinks);
    }
    SECTION("a port of a switch") {
        expectFreshAfterRelease(switchPort("lan1"), Input::kSwitchLinks);
    }
}

/// Checks that after a restart the alert of @p port that an ignore rule held shows the counts
/// of the new run.
void expectFreshAfterRestart(const PortRef& port) {
    const ModuleConfig config{.options = {{"error_hold_min", {"1"}}}};
    Scenario s;
    const auto rule = s.core->alerts.addIgnore(AlertType::kErrorRate, port);
    REQUIRE(rule.has_value());
    {
        Rules rules(s, config);
        Tally total;
        observe(s, port, 5, minutes{1}, Tally{.errors = 20, .packets = 1000}, total);
    }
    s.restart();
    s.notified.clear();
    Rules rules(s, config);
    Tally restarted;
    observe(s, port, 5, minutes{1}, Tally{.errors = 40, .packets = 1000}, restarted);
    s.core->alerts.removeIgnore(rule.value_or(0));
    observe(s, port, 1, minutes{1}, Tally{.errors = 0, .packets = 1000}, restarted);
    REQUIRE(sent(s, AlertType::kErrorRate).size() == 1);
    CHECK(sent(s, AlertType::kErrorRate)[0].summary ==
          "40 errors and 1000 packets on " + nameOf(port) + " over 1 min");
}

TEST_CASE("error_rate uses a fresh reading after a restart", "[link_rules]") {
    SECTION("a port of the router") { expectFreshAfterRestart(routerPort("lan1")); }
    SECTION("a port of a switch") { expectFreshAfterRestart(switchPort("lan1")); }
}

TEST_CASE("a loaded error_rate alert is folded while the errors last and resolved after",
          "[link_rules]") {
    Scenario s;
    Tally total;
    {
        Rules rules(s);
        steps(s, 20, Tally{.errors = 20, .packets = 1000}, total);
        REQUIRE(openCount(s, AlertType::kErrorRate) == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s);
    steps(s, 20, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 1);
    CHECK(s.notified.empty());
    steps(s, 25, Tally{.errors = 0, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
}

TEST_CASE("an error_rate alert stays open while the counters are not refreshed", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    Tally total;
    steps(s, 20, Tally{.errors = 20, .packets = 1000}, total);
    REQUIRE(openCount(s, AlertType::kErrorRate) == 1);

    // The source stops, the ticks go on for longer than the hold.
    s.advance(minutes{40});
    CHECK(openCount(s, AlertType::kErrorRate) == 1);

    // The first fresh look only sets the baseline, then the full hold must pass.
    steps(s, 16, Tally{.errors = 0, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 1);
    // The hold is the whole delay, the flap window does not add to it.
    steps(s, 1, Tally{.errors = 0, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
}

TEST_CASE("a short gap between observations keeps the baseline, a long one drops it",
          "[link_rules]") {
    const ModuleConfig config{.options = {{"error_hold_min", {"1"}}}};
    const Tally healthy{.errors = 0, .packets = 1000};
    const Tally faulty{.errors = 20, .packets = 1000};
    {
        Scenario s;
        Rules rules(s, config);
        Tally total;
        steps(s, 4, healthy, total);
        // Two ticks without an observation, the third finds the errors of the whole gap.
        s.advance(minutes{2});
        steps(s, 2, faulty, total);
        CHECK(openCount(s, AlertType::kErrorRate) == 1);
    }
    {
        Scenario s;
        Rules rules(s, config);
        Tally total;
        steps(s, 4, healthy, total);
        // Four ticks without an observation, the first one after it only sets the baseline.
        s.advance(minutes{3});
        steps(s, 2, faulty, total);
        CHECK(openCount(s, AlertType::kErrorRate) == 0);
        steps(s, 1, faulty, total);
        CHECK(openCount(s, AlertType::kErrorRate) == 1);
    }
}

/// Reports the interface `wan` on the device `eth1`.
void wan(Scenario& s, bool up) {
    s.core->inventory.interfaceState(InterfaceState{
        .network = "wan", .device = "eth1", .up = up, .prefixes = {}, .members = {}});
}

TEST_CASE("a WAN that is down alerts, also at a start long after the boot, and an up WAN resolves",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    wan(s, false);
    REQUIRE(openCount(s, AlertType::kWanDown) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kWanDown);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{NetworkName{.name = "wan"}});

    wan(s, false);
    CHECK(s.core->alerts.alerts().size() == 1);
    wan(s, true);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
}

TEST_CASE("a short WAN outage alerts at once and resolves after the flap window", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    wan(s, true);
    s.advance(minutes{1});
    wan(s, false);
    REQUIRE(openCount(s, AlertType::kWanDown) == 1);
    CHECK(sent(s, AlertType::kWanDown).size() == 1);

    // The outage lasts 20 s, shorter than a poll of netifd.
    s.advance(std::chrono::seconds{20});
    wan(s, true);
    const TimePoint up = s.clock.monotonicNow();
    s.advance(minutes{4});
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    s.advance(minutes{2});
    REQUIRE(openCount(s, AlertType::kWanDown) == 0);
    const std::vector<Alert> alerts = sent(s, AlertType::kWanDown);
    REQUIRE(alerts.size() == 2);
    CHECK(alerts[1].resolved == up);
}

TEST_CASE("a WAN that drops again inside the flap window cancels the resolution", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    wan(s, false);
    s.advance(minutes{1});
    wan(s, true);
    s.advance(minutes{2});
    wan(s, false);
    s.advance(minutes{10});
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(sent(s, AlertType::kWanDown).size() == 1);
}

TEST_CASE("the WAN is the interface of the option, and a change resolves the old alert",
          "[link_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {}, .wan_interface = "wan2"});
    wan(s, false);
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    s.core->inventory.interfaceState(InterfaceState{
        .network = "wan2", .device = "eth2", .up = false, .prefixes = {}, .members = {}});
    REQUIRE(openCount(s, AlertType::kWanDown) == 1);
    CHECK(sent(s, AlertType::kWanDown)[0].subject == Subject{NetworkName{.name = "wan2"}});

    // The port of the WAN is left to wan_down.
    report(s, "eth2", kUp1000);
    report(s, "eth2", kDown);
    CHECK(openCount(s, AlertType::kPortDown) == 0);

    s.notified.clear();
    rules.analyzer.reload(ModuleConfig{.options = {}, .wan_interface = "wan"});
    // The alert of wan2 closes at once as untracked and wan, which is down, has its own.
    REQUIRE(s.notified.size() == 2);
    CHECK(s.notified[0].subject == Subject{NetworkName{.name = "wan2"}});
    CHECK(s.notified[0].closure == Closure::kUntracked);
    CHECK(s.notified[1].subject == Subject{NetworkName{.name = "wan"}});
    CHECK(openCount(s, AlertType::kWanDown) == 1);
}

TEST_CASE("a WAN whose device has no carrier is down while the interface is up", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "eth1", kUp1000);
    wan(s, true);
    CHECK(openCount(s, AlertType::kWanDown) == 0);

    report(s, "eth1", kDown);
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    report(s, "eth1", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
}

TEST_CASE("the loss of the carrier of the WAN device is one alert, of the WAN", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "eth1", kUp1000);
    wan(s, true);
    report(s, "eth1", kDown);
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a WAN device with an unknown link decides nothing", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    // The port is known from a restart, but has not reported yet.
    s.core->inventory.restorePort(Port(routerPort("eth1")));
    wan(s, true);
    CHECK(s.notified.empty());
}

TEST_CASE("without a wan interface the WAN rule decides nothing", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "eth1", kDown);
    CHECK(openCount(s, AlertType::kWanDown) == 0);
}

TEST_CASE("a loaded wan_down alert is resolved by the first report of an up WAN", "[link_rules]") {
    Scenario s;
    {
        Rules rules(s);
        wan(s, false);
        REQUIRE(openCount(s, AlertType::kWanDown) == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s);
    wan(s, true);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a device that moves between wired ports raises one alert", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan2", kUp1000);
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    CHECK(sent(s, AlertType::kDeviceMoved).empty());
    s.core->inventory.fdbEntry(mac(2), routerPort("lan2"));

    const std::vector<Alert> alerts = sent(s, AlertType::kDeviceMoved);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{mac(2)});
    CHECK(alerts[0].summary == "00:11:22:33:44:02 moved from lan1 to lan2");
}

TEST_CASE("a move to or from a Wi-Fi interface is not a wired move", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    s.core->inventory.wifiStation(
        mac(2),
        WifiStation{.ap_iface = "phy0-ap0", .ssid = "x", .signal_dbm = -50, .rate_kbps = 1});
    CHECK(sent(s, AlertType::kDeviceMoved).empty());
}

TEST_CASE("the rules can be disabled and bad options are reported", "[link_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"port_down_enabled", {"0"}},
                                            {"speed_changed_enabled", {"0"}},
                                            {"wan_down_enabled", {"0"}},
                                            {"device_moved_enabled", {"0"}},
                                            {"error_percent", {"0"}}}});
    CHECK(rules.analyzer.status().message == "ignored options: error_percent");
    report(s, "lan1", kUp1000);
    report(s, "lan2", kUp1000);
    report(s, "lan1", kDown);
    report(s, "lan1", kUp100);
    wan(s, false);
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    s.core->inventory.fdbEntry(mac(2), routerPort("lan2"));
    CHECK(s.notified.empty());
}

TEST_CASE("disabling port_down and wan_down resolves what was reported", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kDown);
    wan(s, false);
    REQUIRE(openCount(s, AlertType::kPortDown) == 1);
    REQUIRE(openCount(s, AlertType::kWanDown) == 1);

    rules.analyzer.reload(
        ModuleConfig{.options = {{"port_down_enabled", {"0"}}, {"wan_down_enabled", {"0"}}}});
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    CHECK(openCount(s, AlertType::kWanDown) == 0);
}

TEST_CASE("port_down is reported on every tick and follows the ignore rules", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    report(s, "lan1", kDown);
    REQUIRE(openCount(s, AlertType::kPortDown) == 1);
    s.advance(minutes{5});
    CHECK(s.core->alerts.find(1)->count == 1);
    CHECK(s.core->alerts.find(1)->last == s.clock.monotonicNow());

    const auto rule = s.core->alerts.addIgnore(AlertType::kPortDown, routerPort("lan1"));
    REQUIRE(rule.has_value());
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    // The deleted rule lets the next tick open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kPortDown) == 1);

    // The port comes back while a rule ignores the alert, so it does not return.
    const auto again = s.core->alerts.addIgnore(AlertType::kPortDown, routerPort("lan1"));
    REQUIRE(again.has_value());
    report(s, "lan1", kUp1000);
    s.core->alerts.removeIgnore(again.value_or(0));
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
}

TEST_CASE("error_rate is reported on every tick and follows the ignore rules", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    Tally total;
    steps(s, 3, Tally{.errors = 0, .packets = 1000}, total);
    steps(s, 20, Tally{.errors = 20, .packets = 1000}, total);
    REQUIRE(openCount(s, AlertType::kErrorRate) == 1);
    CHECK(s.core->alerts.find(1)->count == 1);

    const auto rule = s.core->alerts.addIgnore(AlertType::kErrorRate, routerPort("lan1"));
    REQUIRE(rule.has_value());
    steps(s, 3, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
    // The deleted rule lets the next tick open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    steps(s, 2, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 1);

    // The errors stop while a rule ignores the alert, so it does not return.
    const auto again = s.core->alerts.addIgnore(AlertType::kErrorRate, routerPort("lan1"));
    REQUIRE(again.has_value());
    steps(s, 25, Tally{.errors = 0, .packets = 1000}, total);
    s.core->alerts.removeIgnore(again.value_or(0));
    steps(s, 3, Tally{.errors = 0, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
}

TEST_CASE("wan_down is reported on every tick and follows the ignore rules", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    wan(s, false);
    REQUIRE(openCount(s, AlertType::kWanDown) == 1);
    s.advance(minutes{5});
    CHECK(s.core->alerts.find(1)->count == 1);
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    const Subject subject = NetworkName{.name = "wan"};
    const auto rule = s.core->alerts.addIgnore(AlertType::kWanDown, subject);
    REQUIRE(rule.has_value());
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    // The deleted rule lets the next tick open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    // The WAN comes back while a rule ignores the alert, so it does not return.
    const auto again = s.core->alerts.addIgnore(AlertType::kWanDown, subject);
    REQUIRE(again.has_value());
    wan(s, true);
    s.core->alerts.removeIgnore(again.value_or(0));
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
}

TEST_CASE("a port that is still down after a restart is reported again", "[link_rules]") {
    Scenario s;
    {
        Rules rules(s);
        report(s, "lan1", kUp1000);
        report(s, "lan1", kDown);
        REQUIRE(openCount(s, AlertType::kPortDown) == 1);
    }

    s.restart();
    report(s, "lan1", kDown);
    Rules rules(s);
    const auto rule = s.core->alerts.addIgnore(AlertType::kPortDown, routerPort("lan1"));
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    // The rule is deleted after the restart, the tick opens the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kPortDown) == 1);
}

TEST_CASE("a port that was down and becomes the WAN device is resolved by its link",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "eth1", kUp1000);
    report(s, "eth1", kDown);
    REQUIRE(openCount(s, AlertType::kPortDown) == 1);

    wan(s, true);
    report(s, "eth1", kUp1000);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
    // It is not reported again by the tick.
    s.advance(minutes{3});
    CHECK(openCount(s, AlertType::kPortDown) == 0);
}

/// Returns the alerts counter of the analyzer.
uint64_t counted(const Rules& rules) { return rules.analyzer.status().counters["alerts"]; }

/// Checks that the analyzer counted @p count alerts, the last at @p at, after more time, a reload
/// with the same options and more time.
void holdsCount(Scenario& s, Rules& rules, uint64_t count, TimePoint at) {
    s.advance(minutes{3});
    rules.analyzer.reload(ModuleConfig{});
    s.advance(minutes{1});
    CHECK(counted(rules) == count);
    CHECK(rules.analyzer.status().last_data == at);
}

TEST_CASE("a reload keeps the baseline of a speed that an ignore rule holds closed",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    const auto rule = s.core->alerts.addIgnore(AlertType::kSpeedChanged, routerPort("lan1"));
    REQUIRE(rule.has_value());
    report(s, "lan1", kUp100);
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 0);

    rules.analyzer.reload(ModuleConfig{});
    s.core->alerts.removeIgnore(rule.value_or(0));
    s.advance(minutes{1});
    REQUIRE(openCount(s, AlertType::kSpeedChanged) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kSpeedChanged);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "lan1 speed changed from 1000 Mbit/s to 100 Mbit/s");
    REQUIRE(alerts[0].details.size() == 3);
    CHECK(alerts[0].details[2].key == "was");
    CHECK(alerts[0].details[2].value == "1000");
}

TEST_CASE("a reload keeps the ports that are down", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    report(s, "lan1", kUp1000);
    const auto rule = s.core->alerts.addIgnore(AlertType::kPortDown, routerPort("lan1"));
    REQUIRE(rule.has_value());
    report(s, "lan1", kDown);
    REQUIRE(openCount(s, AlertType::kPortDown) == 0);

    rules.analyzer.reload(ModuleConfig{});
    s.core->alerts.removeIgnore(rule.value_or(0));
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kPortDown) == 1);
}

TEST_CASE("a reload with the same options keeps the start of a pending error rate",
          "[link_rules]") {
    Scenario s;
    Rules rules(s);
    Tally total;
    steps(s, 3, Tally{.errors = 0, .packets = 1000}, total);
    // The errors are first seen in the first of these minutes, the hold of 15 minutes ends in the
    // sixteenth.
    steps(s, 8, Tally{.errors = 20, .packets = 1000}, total);
    rules.analyzer.reload(ModuleConfig{});
    steps(s, 7, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
    steps(s, 1, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 1);
}

TEST_CASE("a reload keeps the WAN that is down and counts it once", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    wan(s, false);
    REQUIRE(counted(rules) == 1);

    rules.analyzer.reload(ModuleConfig{});
    CHECK(counted(rules) == 1);
    s.advance(minutes{2});
    CHECK(counted(rules) == 1);
}

TEST_CASE("a changed hold applies to an error rate that is pending", "[link_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{.options = {{"error_hold_min", {"15"}}}});
    Tally total;
    steps(s, 3, Tally{.errors = 0, .packets = 1000}, total);
    // The errors are first seen in the first of these minutes, so after five of them 5 minutes
    // are over of the new hold of 10.
    steps(s, 5, Tally{.errors = 20, .packets = 1000}, total);
    rules.analyzer.reload(ModuleConfig{.options = {{"error_hold_min", {"10"}}}});
    steps(s, 5, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 0);
    // Ten minutes after the start, and not after the reload.
    steps(s, 1, Tally{.errors = 20, .packets = 1000}, total);
    CHECK(openCount(s, AlertType::kErrorRate) == 1);
}

TEST_CASE("each rule counts what it detected", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());

    SECTION("port_down") {
        report(s, "lan1", kUp1000);
        s.advance(minutes{2});
        CHECK(counted(rules) == 0);
        report(s, "lan1", kDown);
        CHECK(counted(rules) == 1);
        const TimePoint at = s.clock.monotonicNow();
        CHECK(rules.analyzer.status().last_data == at);
        holdsCount(s, rules, 1, at);
    }

    SECTION("port_down that an ignore rule holds closed") {
        report(s, "lan1", kUp1000);
        const auto rule = s.core->alerts.addIgnore(AlertType::kPortDown, routerPort("lan1"));
        REQUIRE(rule.has_value());
        s.advance(minutes{2});
        report(s, "lan1", kDown);
        CHECK(openCount(s, AlertType::kPortDown) == 0);
        CHECK(counted(rules) == 1);
        const TimePoint at = s.clock.monotonicNow();
        CHECK(rules.analyzer.status().last_data == at);
        holdsCount(s, rules, 1, at);
    }

    SECTION("speed_changed") {
        report(s, "lan1", kUp1000);
        s.advance(minutes{2});
        CHECK(counted(rules) == 0);
        report(s, "lan1", kUp100);
        CHECK(counted(rules) == 1);
        const TimePoint at = s.clock.monotonicNow();
        CHECK(rules.analyzer.status().last_data == at);
        holdsCount(s, rules, 1, at);
    }

    SECTION("wan_down") {
        s.advance(minutes{2});
        wan(s, false);
        CHECK(counted(rules) == 1);
        const TimePoint at = s.clock.monotonicNow();
        CHECK(rules.analyzer.status().last_data == at);
        holdsCount(s, rules, 1, at);
    }

    SECTION("error_rate") {
        Tally total;
        steps(s, 3, Tally{.errors = 0, .packets = 1000}, total);
        steps(s, 15, Tally{.errors = 20, .packets = 1000}, total);
        CHECK(counted(rules) == 0);
        steps(s, 1, Tally{.errors = 20, .packets = 1000}, total);
        CHECK(counted(rules) == 1);
        const TimePoint at = s.clock.monotonicNow();
        CHECK(rules.analyzer.status().last_data == at);
        steps(s, 3, Tally{.errors = 20, .packets = 1000}, total);
        rules.analyzer.reload(ModuleConfig{});
        steps(s, 1, Tally{.errors = 20, .packets = 1000}, total);
        CHECK(counted(rules) == 1);
        CHECK(rules.analyzer.status().last_data == at);
    }

    SECTION("device_moved") {
        report(s, "lan1", kUp1000);
        report(s, "lan2", kUp1000);
        s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
        s.advance(minutes{2});
        CHECK(counted(rules) == 0);
        s.core->inventory.fdbEntry(mac(2), routerPort("lan2"));
        CHECK(counted(rules) == 1);
        const TimePoint at = s.clock.monotonicNow();
        CHECK(rules.analyzer.status().last_data == at);
        holdsCount(s, rules, 1, at);
    }
}

TEST_CASE("a stopped analyzer that starts again works as a new one", "[link_rules]") {
    Scenario s;
    Rules rules(s);
    // The Core has its own timer, so the count is relative. No alert is open, and the
    // AlertManager makes no timers anyway.
    const size_t running = s.timers.armed();
    report(s, "lan1", kUp1000);
    report(s, "lan2", kUp1000);
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    s.core->inventory.fdbEntry(mac(2), routerPort("lan2"));
    REQUIRE(counted(rules) == 1);

    rules.analyzer.stop();
    CHECK(s.timers.armed() == running - 1);
    REQUIRE(rules.analyzer.start(rules.context).has_value());
    CHECK(s.timers.armed() == running);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());

    // One event gives one alert and one count, so no subscription of the first run is left.
    s.core->inventory.fdbEntry(mac(3), routerPort("lan1"));
    s.core->inventory.fdbEntry(mac(3), routerPort("lan2"));
    CHECK(sent(s, AlertType::kDeviceMoved).size() == 2);
    CHECK(counted(rules) == 1);
    report(s, "lan1", kDown);
    CHECK(sent(s, AlertType::kPortDown).size() == 1);
    CHECK(counted(rules) == 2);
    s.advance(minutes{3});
    CHECK(s.timers.armed() == running);
}

TEST_CASE("a WAN that comes up after the boot alerts nothing", "[link_rules]") {
    Scenario s(100, minutes{1});
    Rules rules(s);
    wan(s, false);
    s.advance(minutes{1});
    wan(s, true);
    s.advance(minutes{10});
    CHECK(sent(s, AlertType::kWanDown).empty());
    CHECK(counted(rules) == 0);
}

TEST_CASE("a WAN that stays down after the boot alerts once when the grace is over",
          "[link_rules]") {
    Scenario s(100, minutes{1});
    Rules rules(s);
    wan(s, false);
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    CHECK(counted(rules) == 0);
    // The tick at 3 minutes of uptime.
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(counted(rules) == 1);
    s.advance(minutes{3});
    CHECK(sent(s, AlertType::kWanDown).size() == 1);
    CHECK(counted(rules) == 1);
}

TEST_CASE("a WAN that goes down after it was up alerts at once, also right after the boot",
          "[link_rules]") {
    Scenario s(100, minutes{1});
    Rules rules(s);
    wan(s, true);
    wan(s, false);
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(counted(rules) == 1);
}

TEST_CASE("a reload and a restart do not start the grace after the boot again", "[link_rules]") {
    Scenario s(100, minutes{1});
    Rules rules(s);
    wan(s, false);
    rules.analyzer.reload(ModuleConfig{});
    s.advance(minutes{1});
    rules.analyzer.stop();
    REQUIRE(rules.analyzer.start(rules.context).has_value());
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(counted(rules) == 1);
}

TEST_CASE("a loaded wan_down alert is resolved by a WAN that comes up after the boot",
          "[link_rules]") {
    Scenario s(100, minutes{1});
    s.core->alerts.set(AlertType::kWanDown, NetworkName{.name = "wan"}, "", true, "The WAN is down",
                       Details{});
    REQUIRE(openCount(s, AlertType::kWanDown) == 1);
    s.notified.clear();
    Rules rules(s);
    wan(s, false);
    s.advance(minutes{1});
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(s.notified.empty());
    wan(s, true);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    CHECK(sent(s, AlertType::kWanDown).size() == 1);
    CHECK(counted(rules) == 0);
}

TEST_CASE("a WAN whose state is unknown after the boot decides nothing", "[link_rules]") {
    Scenario s(100, minutes{1});
    Rules rules(s);
    s.advance(minutes{5});
    CHECK(openCount(s, AlertType::kWanDown) == 0);
    CHECK(counted(rules) == 0);
    // Reported down only after the grace, it alerts at once.
    wan(s, false);
    CHECK(openCount(s, AlertType::kWanDown) == 1);
    CHECK(counted(rules) == 1);
}

}  // namespace
}  // namespace marmot::test
