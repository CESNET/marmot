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

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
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

/// Returns the value of the detail @p key of @p alert, empty if it has none.
std::string detailOf(const Alert& alert, const std::string& key) {
    for (const Detail& detail : alert.details) {
        if (detail.key == key) {
            return detail.value;
        }
    }
    return "";
}

/// Makes the Inventory know the devices 1 and 2.
void addDevices(Scenario& s) {
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
}

/// The rate of the WAN in Mbit/s, received and sent.
struct Load {
    double rx = 0;  ///< The download.
    double tx = 0;  ///< The upload.
};

/// Publishes a WanSample of @p load every 10 seconds, as the dump of the links comes, for
/// @p minutes_count minutes.
void dumps(Scenario& s, const Load& load, int minutes_count) {
    for (int i = 0; i < minutes_count * 6; ++i) {
        s.core->bus.publish(
            WanSample{.rx_bytes_per_s = load.rx * kMbit, .tx_bytes_per_s = load.tx * kMbit});
        s.advance(std::chrono::seconds{10});
    }
}

TEST_CASE("a saturated direction alerts after the hold time and a quiet one resolves",
          "[load_rules]") {
    Scenario s;
    Rules rules(s);
    // The download is at 96 % of 100 Mbit/s, the upload far under.
    dumps(s, Load{.rx = 96, .tx = 1}, 14);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    dumps(s, Load{.rx = 96, .tx = 1}, 2);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kWanSaturated);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{NetworkName{.name = "wan"}});
    CHECK(alerts[0].key == "download");
    CHECK(alerts[0].summary == "WAN download over 96 % of 100 Mbit/s for 15 min");
    CHECK(detailOf(alerts[0], "percent") == "96");

    dumps(s, Load{.rx = 1}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

TEST_CASE("wan_saturated reopens after an ignore rule with the last reading and its speed",
          "[load_rules]") {
    Scenario s;
    Rules rules(s);
    const auto rule = s.core->alerts.addIgnore(AlertType::kWanSaturated, std::nullopt);
    REQUIRE(rule.has_value());
    dumps(s, Load{.rx = 96}, 16);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);

    // The load falls inside the hold and the speed of the WAN is edited.
    dumps(s, Load{.rx = 1}, 5);
    rules.analyzer.reload(
        ModuleConfig{.options = {{"wan_download_mbps", {"200"}}, {"wan_upload_mbps", {"10"}}}});
    dumps(s, Load{.rx = 1}, 5);
    s.core->alerts.removeIgnore(rule.value_or(0));
    dumps(s, Load{.rx = 1}, 1);

    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kWanSaturated);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "WAN download over 96 % of 100 Mbit/s for 15 min");
}

TEST_CASE("wan_saturated uses a fresh reading after the router links are released or a restart",
          "[load_rules]") {
    Scenario s;
    const auto rule = s.core->alerts.addIgnore(AlertType::kWanSaturated, std::nullopt);
    REQUIRE(rule.has_value());
    {
        Rules rules(s);
        dumps(s, Load{.rx = 96}, 16);
        // The level settled, the release forgets it and the reading, and a new hold starts.
        s.core->bus.publish(InputReleased{.input = Input::kRouterLinks});
        dumps(s, Load{.rx = 97}, 16);
        s.core->alerts.removeIgnore(rule.value_or(0));
        dumps(s, Load{.rx = 1}, 1);
        REQUIRE(sent(s, AlertType::kWanSaturated).size() == 1);
        CHECK(sent(s, AlertType::kWanSaturated)[0].summary ==
              "WAN download over 97 % of 100 Mbit/s for 15 min");
    }

    // After a restart the same holds for the alert that an ignore rule closed.
    const auto again = s.core->alerts.addIgnore(AlertType::kWanSaturated, std::nullopt);
    REQUIRE(again.has_value());
    s.core->alerts.resolveUntracked(
        [](const Alert& alert) { return alert.type == AlertType::kWanSaturated; });
    s.restart();
    s.notified.clear();
    Rules rules(s);
    dumps(s, Load{.rx = 98}, 16);
    s.core->alerts.removeIgnore(again.value_or(0));
    dumps(s, Load{.rx = 1}, 1);
    REQUIRE(sent(s, AlertType::kWanSaturated).size() == 1);
    CHECK(sent(s, AlertType::kWanSaturated)[0].summary ==
          "WAN download over 98 % of 100 Mbit/s for 15 min");
}

TEST_CASE("a saturated direction shows the lowest share of the run", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 99}, 5);
    dumps(s, Load{.rx = 96.9}, 5);
    dumps(s, Load{.rx = 98}, 6);
    const std::vector<Alert> alerts = sent(s, AlertType::kWanSaturated);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "WAN download over 96 % of 100 Mbit/s for 15 min");
    CHECK(detailOf(alerts[0], "percent") == "96");
    CHECK(detailOf(alerts[0], "speed") == "100");
    CHECK(detailOf(alerts[0], "hold_min") == "15");
}

TEST_CASE("each direction is its own alert", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 1, .tx = 10}, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(sent(s, AlertType::kWanSaturated)[0].key == "upload");
}

TEST_CASE("the traffic of the devices is not the load of the WAN", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    s.core->bus.publish(TrafficSample{
        .devices = {DeviceRate{.mac = mac(1), .rx_bytes_per_s = 500 * kMbit, .tx_bytes_per_s = 0}},
        .seconds = 60});
    s.advance(minutes{30});
    CHECK(s.notified.empty());
}

TEST_CASE("without a speed nothing is evaluated", "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    dumps(s, Load{.rx = 5000, .tx = 5000}, 30);
    CHECK(s.notified.empty());

    // Only the direction with a speed is evaluated.
    rules.analyzer.reload(ModuleConfig{.options = {{"wan_upload_mbps", {"10"}}}});
    dumps(s, Load{.rx = 5000}, 30);
    CHECK(s.notified.empty());
    dumps(s, Load{.tx = 50}, 16);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);

    // Taking the speed away resolves what it reported.
    rules.analyzer.reload(ModuleConfig{});
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

TEST_CASE("the alert is about the interface of wan_interface and a change resolves the old one",
          "[load_rules]") {
    Scenario s;
    Rules rules(s,
                ModuleConfig{.options = {{"wan_download_mbps", {"100"}}}, .wan_interface = "wan2"});
    dumps(s, Load{.rx = 96}, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(sent(s, AlertType::kWanSaturated)[0].subject == Subject{NetworkName{.name = "wan2"}});

    s.notified.clear();
    rules.analyzer.reload(
        ModuleConfig{.options = {{"wan_download_mbps", {"100"}}}, .wan_interface = "wan"});
    // The old alert closes at once, as one that is no longer monitored.
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kUntracked);
    // The new interface starts afresh and holds its own alert.
    dumps(s, Load{.rx = 96}, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(sent(s, AlertType::kWanSaturated).back().subject == Subject{NetworkName{.name = "wan"}});
}

TEST_CASE("a loaded saturation alert is folded and then resolved by the first quiet level",
          "[load_rules]") {
    Scenario s;
    {
        Rules rules(s);
        dumps(s, Load{.rx = 96}, 16);
        REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    }

    s.restart();
    s.notified.clear();
    {
        Rules rules(s);
        dumps(s, Load{.rx = 96}, 16);
        CHECK(openCount(s, AlertType::kWanSaturated) == 1);
        CHECK(s.notified.empty());
    }

    s.restart();
    Rules rules(s);
    dumps(s, Load{.rx = 1}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

/// Returns the options of the device traffic rule with a threshold of @p warning Mbit/s for the
/// download.
ModuleConfig downloadAt(const char* warning) {
    return ModuleConfig{.options = {{"device_download_warning_mbps", {warning}}}};
}

/// The rates of the devices 1 and 2 in Mbit/s.
struct DeviceLoad {
    double rx1 = 0;  ///< Device 1 received.
    double tx1 = 0;  ///< Device 1 sent.
    double rx2 = 0;  ///< Device 2 received.
};

/// Publishes a TrafficSample of @p load every minute for @p minutes_count minutes.
void traffic(Scenario& s, const DeviceLoad& load, int minutes_count) {
    for (int i = 0; i < minutes_count; ++i) {
        s.core->bus.publish(
            TrafficSample{.devices = {DeviceRate{.mac = mac(1),
                                                 .rx_bytes_per_s = load.rx1 * kMbit,
                                                 .tx_bytes_per_s = load.tx1 * kMbit},
                                      DeviceRate{.mac = mac(2),
                                                 .rx_bytes_per_s = load.rx2 * kMbit,
                                                 .tx_bytes_per_s = 0}},
                          .seconds = 60});
        s.advance(minutes{1});
    }
}

/// Returns the open alert of the device traffic rule, or an empty one.
Alert openTraffic(const Scenario& s) {
    Alert found;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == AlertType::kDeviceTraffic && isOpen(alert)) {
            found = alert;
        }
    });
    return found;
}

/// Returns the open alerts of the device traffic rule, as the names of their severities.
std::vector<std::string> openLevels(const Scenario& s) {
    std::vector<std::string> levels;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == AlertType::kDeviceTraffic && isOpen(alert)) {
            levels.emplace_back(severityName(alert.severity));
        }
    });
    return levels;
}

TEST_CASE("a device over a threshold alerts after the hold time with the severity of the level",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 14);
    CHECK(openLevels(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 2);
    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    const std::vector<Alert> alerts = sent(s, AlertType::kDeviceTraffic);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{mac(1)});
    CHECK(alerts[0].severity == Severity::kWarning);
    CHECK(alerts[0].summary.ends_with("downloading over 60 Mbit/s for 15 min"));
    REQUIRE(alerts[0].details.size() == 4);
    CHECK(alerts[0].details[0].value == "download");
    CHECK(alerts[0].details[2].value == "50");

    // Under the threshold again, the alert is resolved after the hold and the flap window.
    traffic(s, DeviceLoad{.rx1 = 1, .tx1 = 0}, 16);
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
}

TEST_CASE("the upload has its own thresholds", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_upload_critical_mbps", {"20"}}}});
    traffic(s, DeviceLoad{.rx1 = 500, .tx1 = 10}, 30);
    CHECK(openLevels(s).empty());
    traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 25}, 16);
    REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    const std::vector<Alert> alerts = sent(s, AlertType::kDeviceTraffic);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].severity == Severity::kCritical);
    CHECK(alerts[0].summary.ends_with("uploading over 25 Mbit/s for 15 min"));
}

/// The options of the three download levels at 10, 50 and 90 Mbit/s.
ModuleConfig threeLevels() {
    return ModuleConfig{.options = {{"device_download_info_mbps", {"10"}},
                                    {"device_download_warning_mbps", {"50"}},
                                    {"device_download_critical_mbps", {"90"}}}};
}

TEST_CASE("a rise through the levels changes one alert and never resolves it", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, threeLevels());
    traffic(s, DeviceLoad{.rx1 = 20, .tx1 = 0}, 16);
    REQUIRE(openLevels(s) == std::vector<std::string>{"info"});
    CHECK(sent(s, AlertType::kDeviceTraffic)[0].severity == Severity::kInfo);

    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
    traffic(s, DeviceLoad{.rx1 = 95, .tx1 = 0}, 16);

    REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    const Alert alert = openTraffic(s);
    CHECK(alert.key == "download");
    CHECK(alert.peak == Severity::kCritical);
    CHECK(alert.summary.ends_with("downloading over 95 Mbit/s for 15 min"));
    CHECK(s.core->alerts.alerts().size() == 1);
    // One opening and no resolution, the two rises are changes.
    CHECK(sent(s, AlertType::kDeviceTraffic).size() == 1);
    REQUIRE(s.changed.size() == 2);
    CHECK(s.changed[0].severity == Severity::kWarning);
    CHECK(s.changed[1].severity == Severity::kCritical);
    CHECK(s.changed[1].peak == Severity::kCritical);
}

TEST_CASE("a fall to a lower level changes the alert and keeps the peak", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, threeLevels());
    traffic(s, DeviceLoad{.rx1 = 95, .tx1 = 0}, 16);
    REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    s.changed.clear();

    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);

    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    REQUIRE(s.changed.size() == 1);
    CHECK(s.changed[0].severity == Severity::kWarning);
    CHECK(s.changed[0].peak == Severity::kCritical);
    CHECK(s.changed[0].summary.ends_with("downloading over 60 Mbit/s for 15 min"));
    CHECK(sent(s, AlertType::kDeviceTraffic).size() == 1);
}

TEST_CASE("a fall from the top below every level at once only resolves", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, threeLevels());
    traffic(s, DeviceLoad{.rx1 = 95, .tx1 = 0}, 16);
    REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    s.notified.clear();

    traffic(s, DeviceLoad{.rx1 = 1, .tx1 = 0}, 16);

    CHECK(openLevels(s).empty());
    CHECK(s.changed.empty());
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].resolved.has_value());
    CHECK(s.notified[0].closure == Closure::kRecovered);
    CHECK(s.notified[0].peak == Severity::kCritical);
}

TEST_CASE("a device that is not in the sample had no traffic", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
    REQUIRE(openLevels(s).size() == 1);

    for (int i = 0; i < 16; ++i) {
        s.core->bus.publish(TrafficSample{.devices = {}, .seconds = 60});
        s.advance(minutes{1});
    }
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
}

TEST_CASE("the annotation of a device replaces the global thresholds it sets", "[load_rules]") {
    Scenario s;
    addDevices(s);
    // The device 1 alerts from 10 Mbit/s download, the device 2 has the global 50.
    UserAnnotation note{.name = "", .watched = false, .description = ""};
    note.download_warning_mbps = 10;
    REQUIRE(s.core->inventory.annotate(mac(1), note));
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 20, .tx1 = 0, .rx2 = 20}, 16);
    REQUIRE(openLevels(s).size() == 1);
    CHECK(sent(s, AlertType::kDeviceTraffic)[0].subject == Subject{mac(1)});

    // A threshold that the annotation does not set falls back to the global one, and the device
    // 1 is not over its own level any more.
    UserAnnotation other{.name = "", .watched = false, .description = ""};
    other.upload_info_mbps = 5;
    REQUIRE(s.core->inventory.annotate(mac(2), other));
    traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 0, .rx2 = 60}, 16);
    s.advance(minutes{6});
    REQUIRE(openLevels(s).size() == 1);
    CHECK(openTraffic(s).subject == Subject{mac(2)});
}

TEST_CASE("the rule does nothing without a threshold and an ignore rule silences a device",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{});
    traffic(s, DeviceLoad{.rx1 = 10000, .tx1 = 10000}, 30);
    CHECK(s.notified.empty());

    rules.analyzer.reload(downloadAt("50"));
    s.core->alerts.addIgnore(AlertType::kDeviceTraffic, Subject{mac(1)});
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0, .rx2 = 60}, 16);
    REQUIRE(openLevels(s).size() == 1);
    CHECK(sent(s, AlertType::kDeviceTraffic)[0].subject == Subject{mac(2)});
}

TEST_CASE("the hold of the rule is an option", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_download_warning_mbps", {"50"}},
                                            {"device_traffic_hold_min", {"2"}}}});
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 3);
    CHECK(openLevels(s).size() == 1);
}

TEST_CASE("unsetting a threshold resolves the alert of its level", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
    REQUIRE(openLevels(s).size() == 1);

    rules.analyzer.reload(ModuleConfig{});
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
}

TEST_CASE("a loaded device traffic alert is folded and then resolved", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
        REQUIRE(openLevels(s).size() == 1);
    }

    s.restart();
    s.notified.clear();
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
        CHECK(openLevels(s).size() == 1);
        CHECK(s.notified.empty());
        CHECK(s.core->alerts.alerts().size() == 1);
    }

    s.restart();
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 1, .tx1 = 0}, 16);
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
}

TEST_CASE("after a restart a lower level that settles first does not resolve a higher alert",
          "[load_rules]") {
    const ModuleConfig config{.options = {{"device_download_info_mbps", {"10"}},
                                          {"device_download_warning_mbps", {"50"}}}};
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, config);
        traffic(s, DeviceLoad{.rx1 = 60}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    }

    s.restart();
    s.notified.clear();
    Rules rules(s, config);
    // The rate flickers across the warning threshold and stays above the info one.
    for (int i = 0; i < 10; ++i) {
        traffic(s, DeviceLoad{.rx1 = 60}, 1);
        traffic(s, DeviceLoad{.rx1 = 20}, 1);
    }
    CHECK(openLevels(s) == std::vector<std::string>{"warning"});
    CHECK(s.notified.empty());
}

TEST_CASE("after a restart a level that settled higher changes the loaded alert", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, threeLevels());
        traffic(s, DeviceLoad{.rx1 = 60}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    }

    s.restart();
    Rules rules(s, threeLevels());
    traffic(s, DeviceLoad{.rx1 = 95}, 16);

    CHECK(openLevels(s) == std::vector<std::string>{"critical"});
    CHECK(s.core->alerts.alerts().size() == 1);
    CHECK(s.notified.empty());
    CHECK(s.changed.size() == 1);
    CHECK(openTraffic(s).peak == Severity::kCritical);
}

TEST_CASE("after a restart a loaded critical alert changes to the warning level that settles",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, threeLevels());
        traffic(s, DeviceLoad{.rx1 = 95}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    }

    s.restart();
    Rules rules(s, threeLevels());
    traffic(s, DeviceLoad{.rx1 = 60}, 16);

    CHECK(openLevels(s) == std::vector<std::string>{"warning"});
    CHECK(s.notified.empty());
    REQUIRE(s.changed.size() == 1);
    CHECK(s.changed[0].severity == Severity::kWarning);
    CHECK(s.changed[0].peak == Severity::kCritical);
}

TEST_CASE("at most 256 devices are followed and an entry is dropped once all levels are off",
          "[load_rules]") {
    Scenario s;
    Rules rules(s, downloadAt("50"));
    // 300 devices over the threshold, of which the first 256 are followed.
    int first = 0;
    const auto publish = [&](double rx, int count) {
        TrafficSample sample{.devices = {}, .seconds = 60};
        for (int i = first; i < first + count; ++i) {
            const MacAddr device{.bytes = {0, 0, 0, 0, static_cast<uint8_t>(i / 256),
                                           static_cast<uint8_t>(i % 256)}};
            sample.devices.push_back(
                DeviceRate{.mac = device, .rx_bytes_per_s = rx * kMbit, .tx_bytes_per_s = 0});
        }
        for (int minute = 0; minute < 16; ++minute) {
            s.core->bus.publish(sample);
            s.advance(minutes{1});
        }
    };
    publish(60, 300);
    CHECK(openLevels(s).size() == 256);

    // The followed devices go quiet and are dropped, so a device that was left out is followed.
    publish(0, 256);
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
    first = 256;
    publish(60, 44);
    CHECK(openLevels(s).size() == 44);
}

TEST_CASE("a loaded alert of a device that is not in the samples is resolved", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
        REQUIRE(openLevels(s).size() == 1);
    }

    s.restart();
    Rules rules(s, downloadAt("50"));
    for (int i = 0; i < 16; ++i) {
        s.core->bus.publish(TrafficSample{.devices = {}, .seconds = 60});
        s.advance(minutes{1});
    }
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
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

/// Publishes a RadioSample of @p percent for phy0 every 10 seconds, for @p minutes_count minutes.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void radio(Scenario& s, double percent, int minutes_count) {
    for (int i = 0; i < minutes_count * 6; ++i) {
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = percent});
        s.advance(std::chrono::seconds{10});
    }
}

TEST_CASE("wifi_channel_overloaded reopens after an ignore rule with the last reading",
          "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    const auto rule = s.core->alerts.addIgnore(AlertType::kWifiChannelOverloaded, std::nullopt);
    REQUIRE(rule.has_value());
    radio(s, 97, 16);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);

    // The channel calms down inside the hold and the threshold is raised.
    radio(s, 10, 5);
    rules.analyzer.reload(ModuleConfig{.options = {{"wifi_busy_percent", {"100"}}}});
    radio(s, 10, 5);
    s.core->alerts.removeIgnore(rule.value_or(0));
    radio(s, 10, 1);

    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kWifiChannelOverloaded);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "Wi-Fi channel of phy0 busy over 97 % of the time for 15 min");
    CHECK(detailOf(alerts[0], "busy") == "97");
    CHECK(detailOf(alerts[0], "threshold") == "90");
}

TEST_CASE("a busy channel shows the lowest share of the run", "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    radio(s, 99, 5);
    radio(s, 92.5, 5);
    radio(s, 95, 6);
    const std::vector<Alert> alerts = sent(s, AlertType::kWifiChannelOverloaded);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "Wi-Fi channel of phy0 busy over 92 % of the time for 15 min");
    CHECK(detailOf(alerts[0], "busy") == "92");
    CHECK(detailOf(alerts[0], "hold_min") == "15");
}

TEST_CASE("wifi_channel_overloaded uses a fresh reading after a restart", "[load_rules]") {
    Scenario s;
    const auto rule = s.core->alerts.addIgnore(AlertType::kWifiChannelOverloaded, std::nullopt);
    REQUIRE(rule.has_value());
    {
        Rules rules(s, ModuleConfig{});
        radio(s, 99, 16);
    }
    s.restart();
    Rules rules(s, ModuleConfig{});
    radio(s, 94, 16);
    s.core->alerts.removeIgnore(rule.value_or(0));
    radio(s, 10, 1);
    const std::vector<Alert> alerts = sent(s, AlertType::kWifiChannelOverloaded);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary == "Wi-Fi channel of phy0 busy over 94 % of the time for 15 min");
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
    Rules rules(s, ModuleConfig{.options = {{"wan_download_mbps", {"100"}},
                                            {"wan_percent", {"50"}},
                                            {"wan_saturated_hold_min", {"2"}}}});
    dumps(s, Load{.rx = 60}, 3);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);
}

TEST_CASE("disabled rules are silent, resolve on reload and bad options are reported",
          "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 96}, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    s.notified.clear();

    rules.analyzer.reload(ModuleConfig{.options = {{"wan_download_mbps", {"100"}},
                                                   {"wan_saturated_enabled", {"0"}},
                                                   {"wifi_busy_percent", {"101"}}}});
    CHECK(rules.analyzer.status().message == "ignored options: wifi_busy_percent");
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kUntracked);
}

TEST_CASE("wan_saturated is reported on every dump and follows the ignore rules", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 96}, 16);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    dumps(s, Load{.rx = 96}, 5);
    CHECK(s.core->alerts.find(1)->count == 1);
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    const Subject subject = NetworkName{.name = "wan"};
    const auto rule = s.core->alerts.addIgnore(AlertType::kWanSaturated, subject);
    REQUIRE(rule.has_value());
    dumps(s, Load{.rx = 96}, 2);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    // The deleted rule lets the next dump open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    dumps(s, Load{.rx = 96}, 1);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    // The load falls while a rule ignores the alert, so it does not return.
    const auto again = s.core->alerts.addIgnore(AlertType::kWanSaturated, subject);
    REQUIRE(again.has_value());
    dumps(s, Load{.rx = 1}, 16);
    s.core->alerts.removeIgnore(again.value_or(0));
    dumps(s, Load{.rx = 1}, 2);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

TEST_CASE("device_traffic is reported on every sample and follows the ignore rules",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 16);
    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    traffic(s, DeviceLoad{.rx1 = 60}, 5);
    CHECK(openTraffic(s).count == 1);
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    traffic(s, DeviceLoad{.rx1 = 60}, 2);
    CHECK(openLevels(s).empty());
    // The deleted rule lets the next sample open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    CHECK(openLevels(s) == std::vector<std::string>{"warning"});
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    // The load falls while a rule ignores the alert, so it does not return.
    const auto again = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(again.has_value());
    traffic(s, DeviceLoad{.rx1 = 1}, 16);
    s.core->alerts.removeIgnore(again.value_or(0));
    traffic(s, DeviceLoad{.rx1 = 1}, 2);
    CHECK(openLevels(s).empty());
}

TEST_CASE("wifi_channel_overloaded is reported on every sample and follows the ignore rules",
          "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    const auto busy = [&](double percent, int count) {
        for (int i = 0; i < count * 6; ++i) {
            s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = percent});
            s.advance(std::chrono::seconds{10});
        }
    };
    busy(99, 16);
    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
    busy(99, 5);
    CHECK(s.core->alerts.find(1)->count == 1);

    const auto rule = s.core->alerts.addIgnore(AlertType::kWifiChannelOverloaded, std::nullopt);
    REQUIRE(rule.has_value());
    busy(99, 1);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    // The deleted rule lets the next sample open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    busy(99, 1);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 1);

    // The load falls while a rule ignores the alert, so it does not return.
    const auto again = s.core->alerts.addIgnore(AlertType::kWifiChannelOverloaded, std::nullopt);
    REQUIRE(again.has_value());
    busy(5, 16);
    s.core->alerts.removeIgnore(again.value_or(0));
    busy(5, 2);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
}

TEST_CASE("wan samples that stop in between do not add up to the hold time", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 96}, 10);
    s.advance(minutes{5});
    dumps(s, Load{.rx = 96}, 10);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    dumps(s, Load{.rx = 96}, 6);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);

    dumps(s, Load{.rx = 1}, 10);
    s.advance(minutes{5});
    dumps(s, Load{.rx = 1}, 10);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK_FALSE(s.core->alerts.find(1)->resolving_since.has_value());
    dumps(s, Load{.rx = 1}, 6);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
}

TEST_CASE("traffic samples that stop in between do not add up to the hold time", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 10);
    s.advance(minutes{5});
    traffic(s, DeviceLoad{.rx1 = 60}, 10);
    CHECK(openLevels(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60}, 6);
    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});

    traffic(s, DeviceLoad{.rx1 = 1}, 10);
    s.advance(minutes{5});
    traffic(s, DeviceLoad{.rx1 = 1}, 10);
    CHECK(openLevels(s) == std::vector<std::string>{"warning"});
    CHECK_FALSE(s.core->alerts.find(1)->resolving_since.has_value());
    traffic(s, DeviceLoad{.rx1 = 1}, 6);
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
}

TEST_CASE("radio samples that stop in between do not add up to the hold time", "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    const auto busy = [&](double percent, int count) {
        for (int i = 0; i < count * 6; ++i) {
            s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = percent});
            s.advance(std::chrono::seconds{10});
        }
    };
    busy(99, 10);
    s.advance(minutes{5});
    busy(99, 10);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    busy(99, 6);
    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 1);

    busy(5, 10);
    s.advance(minutes{5});
    busy(5, 10);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
    CHECK_FALSE(s.core->alerts.find(1)->resolving_since.has_value());
    busy(5, 6);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
}

/// The options of the Wi-Fi rule with a hold of @p hold minutes.
ModuleConfig wifiHold(const char* hold) {
    return ModuleConfig{.options = {{"wifi_channel_overloaded_hold_min", {hold}}}};
}

TEST_CASE("a reload with the same options keeps a pending hold of wan_saturated", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 96}, 7);
    rules.analyzer.reload(Rules::defaults());
    // The hold of 15 minutes ends with the first dump after minute 15, and not after the reload.
    dumps(s, Load{.rx = 96}, 8);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    dumps(s, Load{.rx = 96}, 1);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);
}

TEST_CASE("a reload with the same options keeps a pending hold of device_traffic", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    // No alert exists, so only the rule itself knows that it follows the device.
    traffic(s, DeviceLoad{.rx1 = 60}, 7);
    REQUIRE(openLevels(s).empty());
    rules.analyzer.reload(downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 8);
    CHECK(openLevels(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    CHECK(openLevels(s) == std::vector<std::string>{"warning"});
}

TEST_CASE("a reload with the same options keeps a pending hold of wifi_channel_overloaded",
          "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    radio(s, 95, 7);
    rules.analyzer.reload(ModuleConfig{});
    radio(s, 95, 8);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    radio(s, 95, 1);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
}

TEST_CASE("a changed hold applies to a channel that is pending", "[load_rules]") {
    Scenario s;
    Rules rules(s, wifiHold("10"));
    radio(s, 95, 4);
    rules.analyzer.reload(wifiHold("6"));
    // The channel is busy since the start, so the new hold of 6 minutes ends 2 minutes from now.
    radio(s, 95, 2);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    radio(s, 95, 1);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
}

TEST_CASE("disabling the channel rule resolves its alert and forgets the radios", "[load_rules]") {
    Scenario s;
    Rules rules(s, wifiHold("5"));
    radio(s, 95, 6);
    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 1);

    ModuleConfig off = wifiHold("5");
    off.options["wifi_channel_overloaded_enabled"] = {"0"};
    rules.analyzer.reload(off);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    radio(s, 95, 10);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);

    // A radio that was kept would still be settled and alert at once, a new one holds again.
    rules.analyzer.reload(wifiHold("5"));
    radio(s, 95, 4);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    radio(s, 95, 2);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
}

/// Returns the alerts counter of the analyzer.
uint64_t counted(const Rules& rules) { return rules.analyzer.status().counters["alerts"]; }

/// Checks that the analyzer counted @p count alerts, the last at @p at.
void expectCount(const Rules& rules, uint64_t count, TimePoint at) {
    CHECK(counted(rules) == count);
    CHECK(rules.analyzer.status().last_data == at);
}

TEST_CASE("wan_saturated counts what it detected", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 96}, 15);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    const TimePoint at = s.clock.monotonicNow();
    dumps(s, Load{.rx = 96}, 1);
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 1);
    expectCount(rules, 1, at);

    // More samples, a reload with the same options and a resolution change nothing.
    dumps(s, Load{.rx = 96}, 3);
    rules.analyzer.reload(Rules::defaults());
    dumps(s, Load{.rx = 96}, 1);
    expectCount(rules, 1, at);
    dumps(s, Load{.rx = 1}, 16);
    s.advance(minutes{6});
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 0);
    expectCount(rules, 1, at);
}

TEST_CASE("wifi_channel_overloaded counts what it detected", "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    radio(s, 95, 15);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    const TimePoint at = s.clock.monotonicNow();
    radio(s, 95, 1);
    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
    expectCount(rules, 1, at);

    radio(s, 95, 3);
    rules.analyzer.reload(ModuleConfig{});
    radio(s, 95, 1);
    expectCount(rules, 1, at);
    radio(s, 5, 16);
    s.advance(minutes{6});
    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    expectCount(rules, 1, at);
}

TEST_CASE("device_traffic counts a first level, a rise and a fall", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, threeLevels());
    traffic(s, DeviceLoad{.rx1 = 20}, 15);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    TimePoint at = s.clock.monotonicNow();
    traffic(s, DeviceLoad{.rx1 = 20}, 1);
    REQUIRE(openLevels(s) == std::vector<std::string>{"info"});
    expectCount(rules, 1, at);

    // More samples and a reload with the same options change nothing.
    traffic(s, DeviceLoad{.rx1 = 20}, 3);
    rules.analyzer.reload(threeLevels());
    traffic(s, DeviceLoad{.rx1 = 20}, 1);
    expectCount(rules, 1, at);

    // A rise to a higher level counts when the level settles.
    traffic(s, DeviceLoad{.rx1 = 60}, 15);
    expectCount(rules, 1, at);
    at = s.clock.monotonicNow();
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    expectCount(rules, 2, at);

    // So does a fall to a lower level that is not zero.
    traffic(s, DeviceLoad{.rx1 = 20}, 15);
    expectCount(rules, 2, at);
    at = s.clock.monotonicNow();
    traffic(s, DeviceLoad{.rx1 = 20}, 1);
    REQUIRE(openLevels(s) == std::vector<std::string>{"info"});
    expectCount(rules, 3, at);

    // A resolution does not count.
    traffic(s, DeviceLoad{.rx1 = 1}, 16);
    s.advance(minutes{6});
    REQUIRE(openLevels(s).empty());
    expectCount(rules, 3, at);
}

/// Publishes the samples of the three events for @p minutes_count minutes, over the thresholds of
/// the rules if @p over is true and far under them otherwise. The WAN and the radio come every 10
/// seconds and the traffic every minute.
void allLoads(Scenario& s, bool over, int minutes_count) {
    for (int i = 0; i < minutes_count * 6; ++i) {
        s.core->bus.publish(WanSample{.rx_bytes_per_s = (over ? 96 : 1) * kMbit});
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = over ? 95.0 : 10.0});
        if (i % 6 == 0) {
            s.core->bus.publish(TrafficSample{
                .devices = {DeviceRate{.mac = mac(1), .rx_bytes_per_s = (over ? 60 : 1) * kMbit}},
                .seconds = 60});
        }
        s.advance(std::chrono::seconds{10});
    }
}

TEST_CASE("a stopped analyzer that starts again works as a new one", "[load_rules]") {
    Scenario s;
    addDevices(s);
    ModuleConfig options = Rules::defaults();
    options.options["device_download_warning_mbps"] = {"50"};
    Rules rules(s, options);
    // The first run detects all three and resolves them again.
    allLoads(s, true, 16);
    REQUIRE(counted(rules) == 3);
    allLoads(s, false, 16);
    s.advance(minutes{6});
    REQUIRE(openCount(s, AlertType::kWanSaturated) == 0);
    REQUIRE(openCount(s, AlertType::kDeviceTraffic) == 0);
    REQUIRE(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    const std::optional<TimePoint> last = rules.analyzer.status().last_data;
    REQUIRE(last.has_value());
    const size_t notified = s.notified.size();

    // A stopped analyzer ignores the samples, so no handler of the first run is left.
    rules.analyzer.stop();
    allLoads(s, true, 20);
    CHECK(s.notified.size() == notified);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    CHECK(openCount(s, AlertType::kDeviceTraffic) == 0);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    CHECK(counted(rules) == 3);
    CHECK(rules.analyzer.status().last_data == last);

    REQUIRE(rules.analyzer.start(rules.context).has_value());
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    // Each rule holds again from the first sample, then alerts and counts once.
    allLoads(s, true, 15);
    CHECK(counted(rules) == 0);
    CHECK(s.notified.size() == notified);
    allLoads(s, true, 1);
    CHECK(counted(rules) == 3);
    CHECK(s.notified.size() == notified + 3);
    CHECK(openCount(s, AlertType::kWanSaturated) == 1);
    CHECK(openCount(s, AlertType::kDeviceTraffic) == 1);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 1);
}

/// Names the device 1 client1 and gives it the thresholds of 2, 5 and 10 Mbit/s in both
/// directions.
void annotateClient1(Scenario& s) {
    UserAnnotation note{.name = "client1", .watched = false, .description = ""};
    note.download_info_mbps = 2;
    note.download_warning_mbps = 5;
    note.download_critical_mbps = 10;
    note.upload_info_mbps = 2;
    note.upload_warning_mbps = 5;
    note.upload_critical_mbps = 10;
    REQUIRE(s.core->inventory.annotate(mac(1), note));
}

/// Returns the options of the device traffic rule that set its hold to @p hold_min minutes.
ModuleConfig deviceHold(const char* hold_min) {
    return ModuleConfig{.options = {{"device_traffic_hold_min", {hold_min}}}};
}

/// Publishes a TrafficSample of the device 1 with the upload of @p tx Mbit/s and no download at
/// the monotonic time @p start plus @p seconds.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void sampleAt(Scenario& s, TimePoint start, int seconds, double tx) {
    s.advance(start + std::chrono::seconds(seconds) - s.clock.monotonicNow());
    s.core->bus.publish(TrafficSample{
        .devices = {DeviceRate{.mac = mac(1), .rx_bytes_per_s = 0, .tx_bytes_per_s = tx * kMbit}},
        .seconds = 60});
}

/// Plays the upload samples 50, 91, 8.7, 6.0, 2.7, 0.3 and 0.3 Mbit/s of the device 1 at
/// 0, 60, 120, 178, 239, 299 and 359 seconds after the start, with the hold of 1 minute that the
/// rules get at 125 seconds instead of 15 minutes.
struct Replay {
    /// Plays the samples up to and including the one at @p seconds.
    void playTo(int seconds) {
        while (next < kSamples.size() && kSamples[next].first <= seconds) {
            const auto& [at, tx] = kSamples[next++];
            if (at == 178) {
                s.advance(start + std::chrono::seconds(125) - s.clock.monotonicNow());
                rules.analyzer.reload(deviceHold("1"));
            }
            sampleAt(s, start, at, tx);
        }
    }

    static constexpr std::array<std::pair<int, double>, 7> kSamples = {
        {{0, 50}, {60, 91}, {120, 8.7}, {178, 6.0}, {239, 2.7}, {299, 0.3}, {359, 0.3}}};

    Scenario& s;      ///< The scenario.
    Rules& rules;     ///< The analyzer.
    TimePoint start;  ///< The time of the first sample.
    size_t next = 0;  ///< The next sample.
};

TEST_CASE("a fresh incident reports its highest settled level and describes the reading",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    Rules rules(s, ModuleConfig{});
    Replay replay{.s = s, .rules = rules, .start = s.clock.monotonicNow()};

    replay.playTo(120);
    CHECK(s.notified.empty());

    // Warning opens on the 6 Mbit/s upload although critical is still undecided.
    replay.playTo(178);
    REQUIRE(s.notified.size() == 1);
    const Alert opened = s.notified[0];
    CHECK(opened.severity == Severity::kWarning);
    CHECK(opened.summary == "client1 uploading over 6 Mbit/s for 1 min");
    CHECK(opened.key == "upload");
    CHECK(detailOf(opened, "direction") == "upload");
    CHECK(detailOf(opened, "rate") == "6");
    CHECK(detailOf(opened, "threshold") == "5");
    CHECK(counted(rules) == 1);

    // Critical settles false and warning is still true.
    replay.playTo(239);
    CHECK(s.changed.empty());
    CHECK(openLevels(s) == std::vector<std::string>{"warning"});
    CHECK(counted(rules) == 1);

    // Warning settles false, info has the reading of 2.7 Mbit/s of 239 seconds.
    replay.playTo(299);
    REQUIRE(s.changed.size() == 1);
    CHECK(s.changed[0].id == opened.id);
    CHECK(s.changed[0].severity == Severity::kInfo);
    CHECK(s.changed[0].summary == "client1 uploading over 2 Mbit/s for 1 min");
    CHECK(detailOf(s.changed[0], "direction") == "upload");
    CHECK(detailOf(s.changed[0], "rate") == "2");
    CHECK(detailOf(s.changed[0], "hold_min") == "1");
    CHECK(detailOf(s.changed[0], "threshold") == "2");
    CHECK(counted(rules) == 2);

    replay.playTo(359);
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
    REQUIRE(s.notified.size() == 2);
    CHECK(s.notified[1].closure == Closure::kRecovered);
    CHECK(s.notified[1].id == opened.id);
    CHECK(s.notified[1].peak == Severity::kWarning);
    CHECK(s.core->alerts.alerts().size() == 1);
    CHECK(counted(rules) == 2);
}

TEST_CASE("a restored critical incident waits for its higher level and keeps the readings",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    {
        Rules rules(s, ModuleConfig{});
        traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 95}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    }
    s.restart();
    s.notified.clear();
    Rules rules(s, ModuleConfig{});
    const uint64_t id = openTraffic(s).id;
    Replay replay{.s = s, .rules = rules, .start = s.clock.monotonicNow()};

    // Info and warning settled at 178 seconds, but critical is undecided.
    replay.playTo(178);
    CHECK(openLevels(s) == std::vector<std::string>{"critical"});
    CHECK(s.changed.empty());
    CHECK(counted(rules) == 0);

    replay.playTo(239);
    REQUIRE(s.changed.size() == 1);
    CHECK(s.changed[0].severity == Severity::kWarning);
    CHECK(s.changed[0].summary == "client1 uploading over 6 Mbit/s for 1 min");
    CHECK(detailOf(s.changed[0], "threshold") == "5");
    CHECK(counted(rules) == 1);

    replay.playTo(299);
    REQUIRE(s.changed.size() == 2);
    CHECK(s.changed[1].severity == Severity::kInfo);
    CHECK(s.changed[1].summary == "client1 uploading over 2 Mbit/s for 1 min");
    CHECK(detailOf(s.changed[1], "threshold") == "2");
    CHECK(counted(rules) == 2);

    replay.playTo(359);
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].id == id);
    CHECK(s.notified[0].closure == Closure::kRecovered);
    CHECK(s.notified[0].peak == Severity::kCritical);
    CHECK(s.changed[0].id == id);
    CHECK(s.changed[1].id == id);
    CHECK(s.core->alerts.alerts().size() == 1);
}

TEST_CASE("a restored info alert rises to the warning that settles while critical is undecided",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    {
        Rules rules(s, ModuleConfig{});
        traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 3}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"info"});
    }
    s.restart();
    s.notified.clear();
    Rules rules(s, deviceHold("3"));
    const uint64_t id = openTraffic(s).id;
    const TimePoint start = s.clock.monotonicNow();
    // Around 7 Mbit/s with a spike over 10 Mbit/s every two minutes, so critical never settles.
    const std::array<double, 5> rates = {7, 7, 12, 7, 12};
    for (size_t i = 0; i < rates.size(); ++i) {
        sampleAt(s, start, static_cast<int>(i) * 60, rates[i]);
    }
    REQUIRE(s.changed.size() == 1);
    CHECK(s.changed[0].id == id);
    CHECK(s.changed[0].severity == Severity::kWarning);
    CHECK(s.changed[0].summary == "client1 uploading over 7 Mbit/s for 3 min");
    CHECK(detailOf(s.changed[0], "threshold") == "5");
    CHECK(counted(rules) == 1);
}

TEST_CASE("a restored alert that an ignore rule closed counts the levels that become reportable",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    {
        Rules rules(s, ModuleConfig{});
        traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 95}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    }
    s.restart();
    Rules rules(s, ModuleConfig{});
    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    s.notified.clear();
    Replay replay{.s = s, .rules = rules, .start = s.clock.monotonicNow()};

    // The closed alert protects nothing, so warning is counted when it settles.
    replay.playTo(178);
    CHECK(counted(rules) == 1);
    replay.playTo(239);
    CHECK(counted(rules) == 1);
    // Warning falls to info.
    replay.playTo(299);
    CHECK(counted(rules) == 2);
    CHECK(openLevels(s).empty());
    CHECK(s.notified.empty());
    CHECK(s.changed.empty());
}

TEST_CASE("a restored critical alert falls to info once critical settles, warning or not",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    {
        Rules rules(s, ModuleConfig{});
        traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 95}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    }
    s.restart();
    s.notified.clear();
    Rules rules(s, deviceHold("3"));
    const uint64_t id = openTraffic(s).id;
    const TimePoint start = s.clock.monotonicNow();
    // The upload alternates over and under the warning threshold, so warning never decides.
    const std::array<double, 7> rates = {3, 7, 3, 7, 3, 7, 3};
    for (size_t i = 0; i < rates.size(); ++i) {
        sampleAt(s, start, static_cast<int>(i) * 60, rates[i]);
    }
    REQUIRE(s.changed.size() == 1);
    CHECK(s.changed[0].id == id);
    CHECK(s.changed[0].severity == Severity::kInfo);
    CHECK(s.changed[0].summary == "client1 uploading over 3 Mbit/s for 3 min");
    CHECK(detailOf(s.changed[0], "threshold") == "2");
}

TEST_CASE("a restored alert that is closed no longer holds back a fresh warning", "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    {
        Rules rules(s, ModuleConfig{});
        traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 95}, 16);
        REQUIRE(openLevels(s) == std::vector<std::string>{"critical"});
    }
    s.restart();
    Rules rules(s, deviceHold("3"));
    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    s.notified.clear();
    const TimePoint start = s.clock.monotonicNow();
    // Warning settles at 180 seconds while spikes keep critical undecided.
    const std::array<double, 5> rates = {7, 7, 12, 7, 12};
    for (size_t i = 0; i < 4; ++i) {
        sampleAt(s, start, static_cast<int>(i) * 60, rates[i]);
    }
    CHECK(s.notified.empty());
    s.core->alerts.removeIgnore(rule.value_or(0));
    sampleAt(s, start, 240, rates[4]);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].severity == Severity::kWarning);
    CHECK(s.notified[0].summary == "client1 uploading over 7 Mbit/s for 3 min");
    CHECK(detailOf(s.notified[0], "threshold") == "5");
}

TEST_CASE("a level that rises step by step shows the lowest rate of each run", "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    Rules rules(s, deviceHold("2"));
    const TimePoint start = s.clock.monotonicNow();
    // Info starts at 3 Mbit/s, 13 Mbit/s settles it, and 6 Mbit/s settles warning later.
    sampleAt(s, start, 0, 3);
    sampleAt(s, start, 60, 13);
    CHECK(s.notified.empty());
    sampleAt(s, start, 120, 6);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].severity == Severity::kInfo);
    CHECK(s.notified[0].summary == "client1 uploading over 3 Mbit/s for 2 min");
    sampleAt(s, start, 180, 6);
    REQUIRE(s.changed.size() == 1);
    CHECK(s.changed[0].severity == Severity::kWarning);
    CHECK(s.changed[0].summary == "client1 uploading over 6 Mbit/s for 2 min");
    CHECK(detailOf(s.changed[0], "rate") == "6");
    CHECK(detailOf(s.changed[0], "threshold") == "5");
    CHECK(detailOf(s.changed[0], "hold_min") == "2");
    CHECK(counted(rules) == 2);
}

TEST_CASE("a sample under the threshold drops the low value of the run before it", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_upload_info_mbps", {"2"}},
                                            {"device_traffic_hold_min", {"2"}}}});
    const TimePoint start = s.clock.monotonicNow();
    sampleAt(s, start, 0, 2.5);
    sampleAt(s, start, 60, 1);
    sampleAt(s, start, 120, 9);
    sampleAt(s, start, 180, 9);
    CHECK(s.notified.empty());
    sampleAt(s, start, 240, 9);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].summary.ends_with("uploading over 9 Mbit/s for 2 min"));
}

TEST_CASE("the run goes on through a recovery that restarts while the level is true",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_upload_info_mbps", {"2"}},
                                            {"device_traffic_hold_min", {"2"}}}});
    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    const TimePoint start = s.clock.monotonicNow();
    sampleAt(s, start, 0, 8);
    sampleAt(s, start, 60, 8);
    sampleAt(s, start, 120, 8);
    // The recovery is pending and restarts at 3 Mbit/s, which is part of the run.
    sampleAt(s, start, 180, 1);
    sampleAt(s, start, 240, 3);
    s.core->alerts.removeIgnore(rule.value_or(0));
    sampleAt(s, start, 300, 1);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].summary.ends_with("uploading over 3 Mbit/s for 2 min"));
}

/// Publishes a TrafficSample of the device 1 every minute with each (download, upload) pair of
/// @p rates in Mbit/s.
void publishPairs(Scenario& s, const std::vector<std::pair<double, double>>& rates) {
    for (const auto& [rx, tx] : rates) {
        s.core->bus.publish(TrafficSample{
            .devices = {DeviceRate{
                .mac = mac(1), .rx_bytes_per_s = rx * kMbit, .tx_bytes_per_s = tx * kMbit}},
            .seconds = 60});
        s.advance(minutes{1});
    }
}

/// Returns the open alert of the device traffic rule with the key @p key, or an empty one.
Alert openDirection(const Scenario& s, const std::string& key) {
    Alert found;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == AlertType::kDeviceTraffic && alert.key == key && isOpen(alert)) {
            found = alert;
        }
    });
    return found;
}

TEST_CASE("both directions over their thresholds open two alerts with their own readings",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    Rules rules(s, deviceHold("2"));
    // The download is over the warning threshold of 5 and the upload over the critical one of 10.
    publishPairs(s, {{6, 12}, {6, 12}, {6, 12}});
    REQUIRE(s.notified.size() == 2);
    const Alert download = openDirection(s, "download");
    const Alert upload = openDirection(s, "upload");
    CHECK(download.severity == Severity::kWarning);
    CHECK(download.summary == "client1 downloading over 6 Mbit/s for 2 min");
    CHECK(detailOf(download, "direction") == "download");
    CHECK(detailOf(download, "threshold") == "5");
    CHECK(upload.severity == Severity::kCritical);
    CHECK(upload.summary == "client1 uploading over 12 Mbit/s for 2 min");
    CHECK(detailOf(upload, "direction") == "upload");
    CHECK(detailOf(upload, "threshold") == "10");
    CHECK(download.id != upload.id);
    CHECK(counted(rules) == 2);
}

TEST_CASE("each direction compares with its own threshold", "[load_rules]") {
    Scenario s;
    addDevices(s);
    // The download needs 10 Mbit/s and the upload 2 Mbit/s, the device does 5 Mbit/s of each.
    Rules rules(s, ModuleConfig{.options = {{"device_download_info_mbps", {"10"}},
                                            {"device_upload_info_mbps", {"2"}},
                                            {"device_traffic_hold_min", {"2"}}}});
    publishPairs(s, {{5, 5}, {5, 5}, {5, 5}});
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].key == "upload");
    CHECK(s.notified[0].summary.ends_with("uploading over 5 Mbit/s for 2 min"));
    CHECK(detailOf(s.notified[0], "threshold") == "2");
    CHECK(counted(rules) == 1);
}

TEST_CASE("bursts of the download and the upload that alternate alert neither", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_download_info_mbps", {"2"}},
                                            {"device_upload_info_mbps", {"2"}},
                                            {"device_traffic_hold_min", {"2"}}}});
    // Each direction is over its threshold for one minute at a time, under a hold of two.
    publishPairs(s, {{9, 0}, {0, 9}, {9, 0}, {0, 9}, {9, 0}, {0, 9}});
    CHECK(s.notified.empty());
    CHECK(counted(rules) == 0);
}

TEST_CASE("one direction recovers while the other keeps its incident", "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    Rules rules(s, deviceHold("2"));
    publishPairs(s, {{6, 12}, {6, 12}, {6, 12}});
    const Alert download = openDirection(s, "download");
    REQUIRE(download.id != 0);
    REQUIRE(openDirection(s, "upload").id != 0);

    publishPairs(s, {{6, 0}, {6, 0}, {6, 0}});
    s.advance(minutes{6});
    CHECK(openDirection(s, "upload").id == 0);
    const Alert kept = openDirection(s, "download");
    CHECK(kept.id == download.id);
    CHECK(kept.severity == Severity::kWarning);
    CHECK(s.core->alerts.alerts().size() == 2);
}

TEST_CASE("a restored upload alert and a fresh download alert do not affect each other",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    {
        Rules rules(s, ModuleConfig{});
        traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 95}, 16);
        REQUIRE(openDirection(s, "upload").severity == Severity::kCritical);
    }
    s.restart();
    s.notified.clear();
    Rules rules(s, deviceHold("3"));
    const uint64_t id = openDirection(s, "upload").id;
    // The download is over the warning threshold. The upload spikes over the critical one, so
    // that its level is undecided while info settles, which would lower the restored alert.
    publishPairs(s, {{6, 3}, {6, 12}, {6, 3}, {6, 12}});
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].key == "download");
    CHECK(s.notified[0].severity == Severity::kWarning);
    CHECK(s.changed.empty());
    CHECK(openDirection(s, "upload").id == id);
    CHECK(openDirection(s, "upload").severity == Severity::kCritical);
    CHECK(counted(rules) == 1);
}

TEST_CASE("an open alert of an older build without a direction is not followed", "[load_rules]") {
    Scenario s;
    addDevices(s);
    s.core->alerts.set(AlertType::kDeviceTraffic, mac(1), "", true, "client1 downloading", {});
    REQUIRE(openCount(s, AlertType::kDeviceTraffic) == 1);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 0}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kDeviceTraffic) == 1);
    CHECK(openDirection(s, "download").id == 0);
}

TEST_CASE("an ignore rule of the device silences both directions", "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    Rules rules(s, ModuleConfig{});
    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    traffic(s, DeviceLoad{.rx1 = 12, .tx1 = 12}, 16);
    CHECK(s.notified.empty());
    CHECK(openLevels(s).empty());
    // The detections are counted all the same.
    CHECK(counted(rules) == 2);
}

TEST_CASE("an entry is followed until both directions settled off", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_download_info_mbps", {"2"}},
                                            {"device_upload_info_mbps", {"2"}},
                                            {"device_traffic_hold_min", {"2"}}}});
    // Only the upload is over, so the download settles off first.
    publishPairs(s, {{0, 8}, {0, 8}, {0, 8}});
    REQUIRE(openLevels(s).size() == 1);
    // The device goes quiet and the open upload alert is still resolved.
    publishPairs(s, {{0, 0}, {0, 0}, {0, 0}});
    s.advance(minutes{6});
    CHECK(openLevels(s).empty());
}

TEST_CASE("a spike that restarts the top level does not hold back a fresh warning",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    annotateClient1(s);
    Rules rules(s, deviceHold("3"));
    const TimePoint start = s.clock.monotonicNow();
    // Around 7 Mbit/s with a spike over 10 Mbit/s every two minutes, so critical never settles.
    const std::array<double, 9> rates = {7, 7, 12, 7, 12, 7, 12, 7, 12};
    for (size_t i = 0; i < 3; ++i) {
        sampleAt(s, start, static_cast<int>(i) * 60, rates[i]);
    }
    CHECK(s.notified.empty());
    for (size_t i = 3; i < rates.size(); ++i) {
        sampleAt(s, start, static_cast<int>(i) * 60, rates[i]);
    }
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].severity == Severity::kWarning);
    CHECK(s.notified[0].summary == "client1 uploading over 7 Mbit/s for 3 min");
    CHECK(detailOf(s.notified[0], "threshold") == "5");
    CHECK(s.changed.empty());
    CHECK(counted(rules) == 1);
}

TEST_CASE("a rise that settles while an ignore rule holds is counted and shown later",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, threeLevels());
    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    traffic(s, DeviceLoad{.rx1 = 20}, 16);
    CHECK(counted(rules) == 1);
    traffic(s, DeviceLoad{.rx1 = 60}, 16);
    CHECK(counted(rules) == 2);
    CHECK(openLevels(s).empty());

    s.core->alerts.removeIgnore(rule.value_or(0));
    traffic(s, DeviceLoad{.rx1 = 1}, 1);
    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    CHECK(openTraffic(s).summary.ends_with("downloading over 60 Mbit/s for 15 min"));
    CHECK(detailOf(openTraffic(s), "threshold") == "50");
    CHECK(counted(rules) == 2);
}

TEST_CASE("device_traffic reopens after an ignore rule with the last reading and its threshold",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 16);
    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    CHECK(openLevels(s).empty());

    // The rate falls inside the hold and the threshold of the device is raised.
    traffic(s, DeviceLoad{.rx1 = 1}, 5);
    UserAnnotation note{.name = "", .watched = false, .description = ""};
    note.download_warning_mbps = 90;
    REQUIRE(s.core->inventory.annotate(mac(1), note));
    traffic(s, DeviceLoad{.rx1 = 1}, 5);
    s.core->alerts.removeIgnore(rule.value_or(0));
    traffic(s, DeviceLoad{.rx1 = 1}, 1);

    REQUIRE(openLevels(s) == std::vector<std::string>{"warning"});
    CHECK(openTraffic(s).summary.ends_with("downloading over 60 Mbit/s for 15 min"));
    CHECK(detailOf(openTraffic(s), "rate") == "60");
    CHECK(detailOf(openTraffic(s), "threshold") == "50");
}

}  // namespace
}  // namespace marmot::test
