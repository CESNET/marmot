#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/subject.h"
#include "modules/analyzers/load_rules.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::minutes;

/// Bytes per second of a link of one megabit per second.
constexpr double kMbit = 125000;

/// The `load_rules` analyzer running on the Core of a scenario, with a WAN of 100 Mbit/s down and
/// 10 Mbit/s up unless the options say otherwise.
struct Rules {
    /// Starts the analyzer on the current Core of @p scenario, with the options @p options.
    explicit Rules(Scenario& scenario, ModuleConfig options = defaults())
        : context{.core = *scenario.core,
                  .timers = scenario.timers,
                  .clock = scenario.clock,
                  .config = std::move(options)} {
        REQUIRE(analyzer.start(context).has_value());
    }

    /// Returns the options that set the speeds of the WAN.
    static ModuleConfig defaults() {
        return ModuleConfig{
            .options = {{"wan_download_mbps", {"100"}}, {"wan_upload_mbps", {"10"}}}};
    }

    Context context;     ///< What the analyzer runs with.
    LoadRules analyzer;  ///< Under test.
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

/// Makes the Inventory know the devices 1 and 2.
void addDevices(Scenario& s) {
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
}

/// The rates of the two devices in Mbit/s, received and sent.
struct Load {
    double rx1 = 0;  ///< Device 1 received.
    double tx1 = 0;  ///< Device 1 sent.
    double rx2 = 0;  ///< Device 2 received.
    double tx2 = 0;  ///< Device 2 sent.
};

/// Publishes a TrafficSample of @p load every minute for @p minutes_count minutes.
void dumps(Scenario& s, const Load& load, int minutes_count) {
    for (int i = 0; i < minutes_count; ++i) {
        s.core->bus.publish(
            TrafficSample{.devices = {DeviceRate{.mac = mac(1),
                                                 .rx_bytes_per_s = load.rx1 * kMbit,
                                                 .tx_bytes_per_s = load.tx1 * kMbit},
                                      DeviceRate{.mac = mac(2),
                                                 .rx_bytes_per_s = load.rx2 * kMbit,
                                                 .tx_bytes_per_s = load.tx2 * kMbit}},
                          .seconds = 60});
        s.advance(minutes{1});
    }
}

TEST_CASE("a saturated direction alerts after the hold time and a quiet one resolves",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s);
    // The download is at 96 % of 100 Mbit/s, the upload far under.
    dumps(s, Load{.rx1 = 50, .tx1 = 1, .rx2 = 46}, 14);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    dumps(s, Load{.rx1 = 50, .tx1 = 1, .rx2 = 46}, 2);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kWanSaturated);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{NetworkName{.name = "wan"}});
    CHECK(alerts[0].key == "download");

    dumps(s, Load{.rx1 = 1}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

TEST_CASE("each direction is its own alert", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s);
    dumps(s, Load{.tx1 = 5, .rx2 = 1, .tx2 = 5}, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(sent(s, AlertType::kWanSaturated)[0].key == "upload");
}

TEST_CASE("without a speed nothing is evaluated", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{});
    dumps(s, Load{.rx1 = 5000, .tx1 = 5000}, 30);
    CHECK(s.notified.empty());

    // Only the direction with a speed is evaluated.
    rules.analyzer.reload(ModuleConfig{.options = {{"wan_upload_mbps", {"10"}}}});
    dumps(s, Load{.rx1 = 5000}, 30);
    CHECK(s.notified.empty());
    dumps(s, Load{.tx1 = 50}, 16);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);

    // Taking the speed away resolves what it reported.
    rules.analyzer.reload(ModuleConfig{});
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

TEST_CASE("a device with most of a saturated direction dominates", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s);
    // 96 Mbit/s of which the device 1 has 95 %.
    dumps(s, Load{.rx1 = 92, .rx2 = 4}, 16);
    REQUIRE(openCount(s, AlertType::kDeviceDominating) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kDeviceDominating);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{mac(1)});
    CHECK(alerts[0].summary.ends_with("uses 96 % of the WAN download"));

    // The same load shared evenly does not dominate any more.
    dumps(s, Load{.rx1 = 48, .rx2 = 48}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kDeviceDominating) == 0);
}

TEST_CASE("a big share of a light load or a small share of a heavy one does not dominate",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s);
    dumps(s, Load{.rx1 = 20, .rx2 = 1}, 30);
    dumps(s, Load{.rx1 = 50, .rx2 = 46}, 30);
    CHECK(openCount(s, AlertType::kDeviceDominating) == 0);
}

TEST_CASE("a loaded dominating alert is folded and then resolved", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s);
        dumps(s, Load{.rx1 = 92, .rx2 = 4}, 16);
        REQUIRE(openCount(s, AlertType::kDeviceDominating) == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s);
    dumps(s, Load{.rx1 = 92, .rx2 = 4}, 16);
    CHECK(openCount(s, AlertType::kDeviceDominating) == 1);
    CHECK(sent(s, AlertType::kDeviceDominating).empty());
    dumps(s, Load{.rx1 = 1}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kDeviceDominating) == 0);
}

TEST_CASE("a loaded dominating alert of a device that is not in the samples is resolved",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s);
        dumps(s, Load{.rx1 = 92, .rx2 = 4}, 16);
        REQUIRE(openCount(s, AlertType::kDeviceDominating) == 1);
    }

    s.restart();
    Rules rules(s);
    for (int i = 0; i < 16; ++i) {
        s.core->bus.publish(TrafficSample{
            .devices = {DeviceRate{.mac = mac(2), .rx_bytes_per_s = kMbit, .tx_bytes_per_s = 0}},
            .seconds = 60});
        s.advance(minutes{1});
    }
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kDeviceDominating) == 0);
}

TEST_CASE("a loaded saturation alert is resolved by the first quiet level", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s);
        dumps(s, Load{.rx1 = 50, .rx2 = 46}, 16);
        REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    }

    s.restart();
    Rules rules(s);
    dumps(s, Load{.rx1 = 1}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

TEST_CASE("a busy channel alerts per radio and a free one resolves", "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    for (int i = 0; i < 16 * 6; ++i) {
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = 91});
        s.core->bus.publish(RadioSample{.phy = "phy1", .busy_percent = 20});
        s.advance(std::chrono::seconds{10});
    }
    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kWifiChannelOverloaded);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{std::monostate{}});
    CHECK(alerts[0].key == "phy0");

    for (int i = 0; i < 16 * 6; ++i) {
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = 10});
        s.advance(std::chrono::seconds{10});
    }
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
}

TEST_CASE("a loaded channel alert is folded and then resolved", "[load_rules]") {
    Scenario s;
    {
        Rules rules(s, ModuleConfig{});
        for (int i = 0; i < 16 * 6; ++i) {
            s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = 99});
            s.advance(std::chrono::seconds{10});
        }
        REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s, ModuleConfig{});
    for (int i = 0; i < 16 * 6; ++i) {
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = 99});
        s.advance(std::chrono::seconds{10});
    }
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
    CHECK(s.notified.empty());
    for (int i = 0; i < 16 * 6; ++i) {
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = 5});
        s.advance(std::chrono::seconds{10});
    }
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
}

TEST_CASE("the thresholds and the holds are options", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"wan_download_mbps", {"100"}},
                                            {"wan_percent", {"50"}},
                                            {"wan_hold_min", {"2"}},
                                            {"device_dominating_enabled", {"0"}}}});
    dumps(s, Load{.rx1 = 30, .rx2 = 30}, 3);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(openCount(s, AlertType::kDeviceDominating) == 0);
}

TEST_CASE("disabled rules are silent, resolve on reload and bad options are reported",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s);
    dumps(s, Load{.rx1 = 92, .rx2 = 4}, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    REQUIRE(openCount(s, AlertType::kDeviceDominating) == 1);

    rules.analyzer.reload(ModuleConfig{.options = {{"wan_download_mbps", {"100"}},
                                                   {"wan_saturated_enabled", {"0"}},
                                                   {"device_dominating_enabled", {"0"}},
                                                   {"wifi_busy_percent", {"101"}}}});
    CHECK(rules.analyzer.status().message == "ignored options: wifi_busy_percent");
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    CHECK(openCount(s, AlertType::kDeviceDominating) == 0);
}

}  // namespace
}  // namespace marmot::test
