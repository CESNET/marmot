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

    dumps(s, Load{.rx = 1}, 16);
    s.advance(minutes{6});
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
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

/// Returns the options of the device traffic rule with a threshold of @p mbps Mbit/s for the
/// download.
ModuleConfig downloadAt(const char* mbps) {
    return ModuleConfig{.options = {{"device_download_mbps", {mbps}}}};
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
std::vector<std::string> openSeverities(const Scenario& s) {
    std::vector<std::string> levels;
    s.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.type == AlertType::kDeviceTraffic && isOpen(alert)) {
            levels.emplace_back(severityName(alert.severity));
        }
    });
    return levels;
}

TEST_CASE("a device over a threshold alerts after the hold time and says so", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 14);
    CHECK(openSeverities(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 2);
    REQUIRE(openSeverities(s) == std::vector<std::string>{"warning"});
    const std::vector<Alert> alerts = sent(s, AlertType::kDeviceTraffic);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].subject == Subject{mac(1)});
    CHECK(alerts[0].key == "download");
    CHECK(alerts[0].severity == Severity::kWarning);
    CHECK(alerts[0].summary.ends_with(
        "downloading over 50 Mbit/s for 15 min (min. 60 Mbit/s, max. 60 Mbit/s)"));
    REQUIRE(alerts[0].details.size() == 5);
    CHECK(alerts[0].details[0].key == "direction");
    CHECK(alerts[0].details[0].value == "download");
    CHECK(alerts[0].details[1].key == "threshold");
    CHECK(alerts[0].details[1].value == "50");
    CHECK(alerts[0].details[2].key == "hold_min");
    CHECK(alerts[0].details[2].value == "15");
    CHECK(alerts[0].details[3].value == "60");
    CHECK(alerts[0].details[4].value == "60");

    // Under the threshold again, the alert is resolved after the hold and the flap window.
    traffic(s, DeviceLoad{.rx1 = 1, .tx1 = 0}, 16);
    s.advance(minutes{6});
    CHECK(openSeverities(s).empty());
}

TEST_CASE("the text names the lowest and the highest rate of the run, rounded down",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 80.9}, 4);
    traffic(s, DeviceLoad{.rx1 = 50.9}, 4);
    traffic(s, DeviceLoad{.rx1 = 70}, 8);
    REQUIRE(openSeverities(s).size() == 1);
    CHECK(openTraffic(s).summary.ends_with("(min. 50 Mbit/s, max. 80 Mbit/s)"));
    // A rate that rounds down under the threshold does not qualify.
    traffic(s, DeviceLoad{.rx1 = 49.9}, 16);
    s.advance(minutes{6});
    CHECK(openSeverities(s).empty());
}

TEST_CASE("the upload has its own threshold and a direction without one is off", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_upload_mbps", {"20"}}}});
    traffic(s, DeviceLoad{.rx1 = 500, .tx1 = 10}, 30);
    CHECK(openSeverities(s).empty());
    traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 25}, 16);
    REQUIRE(openSeverities(s) == std::vector<std::string>{"warning"});
    const std::vector<Alert> alerts = sent(s, AlertType::kDeviceTraffic);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].key == "upload");
    CHECK(alerts[0].summary.ends_with(
        "uploading over 20 Mbit/s for 15 min (min. 25 Mbit/s, max. 25 Mbit/s)"));
    CHECK(alerts[0].details[0].value == "upload");
}

TEST_CASE("the two directions are two incidents", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_download_mbps", {"50"}},
                                            {"device_upload_mbps", {"20"}}}});
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
    REQUIRE(openSeverities(s).size() == 1);
    // The upload joins while the download goes on, each has its own alert.
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 30}, 16);
    CHECK(openSeverities(s).size() == 2);
    REQUIRE(sent(s, AlertType::kDeviceTraffic).size() == 2);
    CHECK(sent(s, AlertType::kDeviceTraffic)[0].key == "download");
    CHECK(sent(s, AlertType::kDeviceTraffic)[1].key == "upload");

    // The download ends and only its alert resolves.
    traffic(s, DeviceLoad{.rx1 = 1, .tx1 = 30}, 16);
    s.advance(minutes{6});
    REQUIRE(openSeverities(s).size() == 1);
    CHECK(openTraffic(s).key == "upload");
}

TEST_CASE("the severity is the global one, and the one of a device replaces it", "[load_rules]") {
    Scenario s;
    addDevices(s);
    // The device 1 has its own severity, the device 2 follows the global one.
    UserAnnotation note{.name = "", .watched = false, .description = ""};
    note.traffic_severity = Severity::kInfo;
    REQUIRE(s.core->inventory.annotate(mac(1), note));
    Rules rules(s, ModuleConfig{.options = {{"device_download_mbps", {"50"}},
                                            {"device_traffic_severity", {"critical"}}}});
    traffic(s, DeviceLoad{.rx1 = 60, .rx2 = 60}, 16);
    const std::vector<Alert> alerts = sent(s, AlertType::kDeviceTraffic);
    REQUIRE(alerts.size() == 2);
    CHECK(alerts[0].subject == Subject{mac(1)});
    CHECK(alerts[0].severity == Severity::kInfo);
    CHECK(alerts[1].subject == Subject{mac(2)});
    CHECK(alerts[1].severity == Severity::kCritical);
}

TEST_CASE("a bad severity option is ignored and the default is warning", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_download_mbps", {"50"}},
                                            {"device_traffic_severity", {"urgent"}}}});
    CHECK(rules.analyzer.status().message.find("device_traffic_severity") != std::string::npos);
    traffic(s, DeviceLoad{.rx1 = 60}, 16);
    REQUIRE(openSeverities(s) == std::vector<std::string>{"warning"});
}

TEST_CASE("a severity changed while an alert is open applies to the next incident",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 16);
    REQUIRE(openSeverities(s) == std::vector<std::string>{"warning"});
    s.notified.clear();

    rules.analyzer.reload(ModuleConfig{
        .options = {{"device_download_mbps", {"50"}}, {"device_traffic_severity", {"critical"}}}});
    UserAnnotation note{.name = "", .watched = false, .description = ""};
    note.traffic_severity = Severity::kInfo;
    REQUIRE(s.core->inventory.annotate(mac(1), note));
    traffic(s, DeviceLoad{.rx1 = 70}, 5);
    CHECK(openSeverities(s) == std::vector<std::string>{"warning"});
    CHECK(openTraffic(s).summary.ends_with("(min. 60 Mbit/s, max. 60 Mbit/s)"));
    CHECK(s.notified.empty());

    // After the resolution the next incident opens with the new severity.
    traffic(s, DeviceLoad{.rx1 = 1}, 16);
    s.advance(minutes{6});
    REQUIRE(openSeverities(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60}, 16);
    CHECK(openSeverities(s) == std::vector<std::string>{"info"});
}

TEST_CASE("a device that is not in the sample had no traffic", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
    REQUIRE(openSeverities(s).size() == 1);

    for (int i = 0; i < 16; ++i) {
        s.core->bus.publish(TrafficSample{.devices = {}, .seconds = 60});
        s.advance(minutes{1});
    }
    s.advance(minutes{6});
    CHECK(openSeverities(s).empty());
}

TEST_CASE("the annotation of a device replaces the global thresholds it sets", "[load_rules]") {
    Scenario s;
    addDevices(s);
    // The device 1 alerts from 10 Mbit/s download, the device 2 has the global 50.
    UserAnnotation note{.name = "", .watched = false, .description = ""};
    note.download_mbps = 10;
    REQUIRE(s.core->inventory.annotate(mac(1), note));
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 20, .tx1 = 0, .rx2 = 20}, 16);
    REQUIRE(openSeverities(s).size() == 1);
    CHECK(sent(s, AlertType::kDeviceTraffic)[0].subject == Subject{mac(1)});

    // A threshold that the annotation does not set falls back to the global one, and the device
    // 1 is not over its own threshold any more.
    UserAnnotation other{.name = "", .watched = false, .description = ""};
    other.upload_mbps = 5;
    REQUIRE(s.core->inventory.annotate(mac(2), other));
    traffic(s, DeviceLoad{.rx1 = 0, .tx1 = 0, .rx2 = 60}, 16);
    s.advance(minutes{6});
    REQUIRE(openSeverities(s).size() == 1);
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
    REQUIRE(openSeverities(s).size() == 1);
    CHECK(sent(s, AlertType::kDeviceTraffic)[0].subject == Subject{mac(2)});
}

TEST_CASE("the hold of the rule is an option", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, ModuleConfig{.options = {{"device_download_mbps", {"50"}},
                                            {"device_traffic_hold_min", {"2"}}}});
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 3);
    CHECK(openSeverities(s).size() == 1);
}

TEST_CASE("a removed threshold closes the alert as untracked", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
    REQUIRE(openSeverities(s).size() == 1);
    s.notified.clear();

    // The threshold takes effect on the next sample, not on the reload.
    rules.analyzer.reload(ModuleConfig{});
    CHECK(openSeverities(s).size() == 1);
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 1);
    CHECK(openSeverities(s).empty());
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kUntracked);
}

TEST_CASE("a new threshold starts the hold of its direction again", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 10);
    rules.analyzer.reload(downloadAt("55"));
    traffic(s, DeviceLoad{.rx1 = 60}, 14);
    CHECK(openSeverities(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60}, 2);
    REQUIRE(openSeverities(s).size() == 1);
    CHECK(openTraffic(s).summary.ends_with(
        "over 55 Mbit/s for 15 min (min. 60 Mbit/s, max. 60 Mbit/s)"));
}

TEST_CASE("an open alert waits for a full hold after a new threshold", "[load_rules]") {
    Scenario s;
    addDevices(s);
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 16);
    REQUIRE(openSeverities(s).size() == 1);

    // The rate drops and the recovery is pending, then a new threshold that it is still under
    // comes. Without the reset the recovery would settle 5 minutes after the change.
    traffic(s, DeviceLoad{.rx1 = 30}, 10);
    REQUIRE(openSeverities(s).size() == 1);
    rules.analyzer.reload(downloadAt("40"));
    traffic(s, DeviceLoad{.rx1 = 30}, 6);
    CHECK(openSeverities(s).size() == 1);
    traffic(s, DeviceLoad{.rx1 = 30}, 10);
    CHECK(openSeverities(s).empty());
}

TEST_CASE("a loaded device traffic alert is folded and then resolved", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
        REQUIRE(openSeverities(s).size() == 1);
    }

    s.restart();
    s.notified.clear();
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
        CHECK(openSeverities(s).size() == 1);
        CHECK(s.notified.empty());
        CHECK(s.core->alerts.alerts().size() == 1);
    }

    s.restart();
    Rules rules(s, downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 1, .tx1 = 0}, 16);
    s.advance(minutes{6});
    CHECK(openSeverities(s).empty());
}

TEST_CASE("after a restart a loaded alert is not closed before a hold has passed", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60}, 16);
        REQUIRE(openSeverities(s).size() == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s, downloadAt("50"));
    // The rate flickers across the threshold, so no level settles.
    for (int i = 0; i < 10; ++i) {
        traffic(s, DeviceLoad{.rx1 = 60}, 1);
        traffic(s, DeviceLoad{.rx1 = 20}, 1);
    }
    s.advance(minutes{6});
    CHECK(openSeverities(s).size() == 1);
    CHECK(s.notified.empty());
}

TEST_CASE("after a restart a loaded alert of a direction without a threshold is closed",
          "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60}, 16);
        REQUIRE(openSeverities(s).size() == 1);
    }

    s.restart();
    s.notified.clear();
    Rules rules(s, ModuleConfig{.options = {{"device_upload_mbps", {"50"}}}});
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    CHECK(openSeverities(s).empty());
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kUntracked);
}

TEST_CASE("at most 256 devices are followed and an entry is dropped once both directions are off",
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
    CHECK(openSeverities(s).size() == 256);

    // The followed devices go quiet and are dropped, so a device that was left out is followed.
    publish(0, 256);
    s.advance(minutes{6});
    CHECK(openSeverities(s).empty());
    first = 256;
    publish(60, 44);
    CHECK(openSeverities(s).size() == 44);
}

TEST_CASE("a loaded alert of a device that is not in the samples is resolved", "[load_rules]") {
    Scenario s;
    addDevices(s);
    {
        Rules rules(s, downloadAt("50"));
        traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 0}, 16);
        REQUIRE(openSeverities(s).size() == 1);
    }

    s.restart();
    Rules rules(s, downloadAt("50"));
    for (int i = 0; i < 16; ++i) {
        s.core->bus.publish(TrafficSample{.devices = {}, .seconds = 60});
        s.advance(minutes{1});
    }
    s.advance(minutes{6});
    CHECK(openSeverities(s).empty());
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

TEST_CASE("wan_saturated names the threshold, the hold and the range of the run", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 96.9}, 8);
    dumps(s, Load{.rx = 99.9}, 4);
    dumps(s, Load{.rx = 97}, 4);
    const std::vector<Alert> alerts = sent(s, AlertType::kWanSaturated);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary ==
          "WAN download over 95 % of 100 Mbit/s for 15 min (min. 96 %, max. 99 %)");
    REQUIRE(alerts[0].details.size() == 6);
    CHECK(alerts[0].details[0].key == "direction");
    CHECK(alerts[0].details[0].value == "download");
    CHECK(alerts[0].details[1].key == "speed");
    CHECK(alerts[0].details[1].value == "100");
    CHECK(alerts[0].details[2].key == "threshold");
    CHECK(alerts[0].details[2].value == "95");
    CHECK(alerts[0].details[3].key == "hold_min");
    CHECK(alerts[0].details[3].value == "15");
    CHECK(alerts[0].details[4].key == "min");
    CHECK(alerts[0].details[4].value == "96");
    CHECK(alerts[0].details[5].key == "max");
    CHECK(alerts[0].details[5].value == "99");
}

TEST_CASE("a new threshold or speed starts the hold of wan_saturated again", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 97}, 10);
    rules.analyzer.reload(ModuleConfig{.options = {{"wan_download_mbps", {"100"}},
                                                   {"wan_upload_mbps", {"10"}},
                                                   {"wan_percent", {"96"}}}});
    dumps(s, Load{.rx = 97}, 13);
    CHECK(openCount(s, AlertType::kWanSaturated) == 0);
    dumps(s, Load{.rx = 97}, 3);
    REQUIRE(sent(s, AlertType::kWanSaturated).size() == 1);
    CHECK(sent(s, AlertType::kWanSaturated)[0].summary ==
          "WAN download over 96 % of 100 Mbit/s for 15 min (min. 97 %, max. 97 %)");
}

TEST_CASE("a new speed starts the hold of wan_saturated again", "[load_rules]") {
    Scenario s;
    Rules rules(s);
    dumps(s, Load{.rx = 1, .tx = 10}, 10);
    rules.analyzer.reload(
        ModuleConfig{.options = {{"wan_download_mbps", {"100"}}, {"wan_upload_mbps", {"20"}}}});
    dumps(s, Load{.rx = 1, .tx = 20}, 13);
    CHECK(sent(s, AlertType::kWanSaturated).empty());
    dumps(s, Load{.rx = 1, .tx = 20}, 3);
    REQUIRE(sent(s, AlertType::kWanSaturated).size() == 1);
    CHECK(sent(s, AlertType::kWanSaturated)[0].key == "upload");
}

/// Publishes a RadioSample of phy0 with the busy time @p percent every 10 seconds for
/// @p minutes_count minutes.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void busyFor(Scenario& s, double percent, int minutes_count) {
    for (int i = 0; i < minutes_count * 6; ++i) {
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = percent});
        s.advance(std::chrono::seconds{10});
    }
}

TEST_CASE("a busy channel names the threshold, the hold and the range", "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    busyFor(s, 91.9, 8);
    busyFor(s, 97.5, 4);
    busyFor(s, 93, 4);
    const std::vector<Alert> alerts = sent(s, AlertType::kWifiChannelOverloaded);
    REQUIRE(alerts.size() == 1);
    CHECK(alerts[0].summary ==
          "Channel of phy0 busy over 90 % of the time for 15 min (min. 91 %, max. 97 %)");
    REQUIRE(alerts[0].details.size() == 5);
    CHECK(alerts[0].details[0].key == "phy");
    CHECK(alerts[0].details[1].key == "threshold");
    CHECK(alerts[0].details[1].value == "90");
    CHECK(alerts[0].details[2].key == "hold_min");
    CHECK(alerts[0].details[3].key == "min");
    CHECK(alerts[0].details[3].value == "91");
    CHECK(alerts[0].details[4].key == "max");
    CHECK(alerts[0].details[4].value == "97");
}

TEST_CASE("a new threshold starts the hold of the channel rule again", "[load_rules]") {
    Scenario s;
    Rules rules(s, ModuleConfig{});
    busyFor(s, 95, 10);
    rules.analyzer.reload(ModuleConfig{.options = {{"wifi_busy_percent", {"92"}}}});
    busyFor(s, 95, 13);
    CHECK(openCount(s, AlertType::kWifiChannelOverloaded) == 0);
    busyFor(s, 95, 3);
    REQUIRE(sent(s, AlertType::kWifiChannelOverloaded).size() == 1);
    CHECK(sent(s, AlertType::kWifiChannelOverloaded)[0].summary ==
          "Channel of phy0 busy over 92 % of the time for 15 min (min. 95 %, max. 95 %)");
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
    REQUIRE(openSeverities(s) == std::vector<std::string>{"warning"});
    traffic(s, DeviceLoad{.rx1 = 60}, 5);
    CHECK(openTraffic(s).count == 1);
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    const auto rule = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(rule.has_value());
    traffic(s, DeviceLoad{.rx1 = 60}, 2);
    CHECK(openSeverities(s).empty());
    // The deleted rule lets the next sample open the alert again.
    s.core->alerts.removeIgnore(rule.value_or(0));
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    CHECK(openSeverities(s) == std::vector<std::string>{"warning"});
    CHECK(rules.analyzer.status().counters["alerts"] == 1);

    // The load falls while a rule ignores the alert, so it does not return.
    const auto again = s.core->alerts.addIgnore(AlertType::kDeviceTraffic, mac(1));
    REQUIRE(again.has_value());
    traffic(s, DeviceLoad{.rx1 = 1}, 16);
    s.core->alerts.removeIgnore(again.value_or(0));
    traffic(s, DeviceLoad{.rx1 = 1}, 2);
    CHECK(openSeverities(s).empty());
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
    CHECK(openSeverities(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60}, 6);
    REQUIRE(openSeverities(s) == std::vector<std::string>{"warning"});

    traffic(s, DeviceLoad{.rx1 = 1}, 10);
    s.advance(minutes{5});
    traffic(s, DeviceLoad{.rx1 = 1}, 10);
    CHECK(openSeverities(s) == std::vector<std::string>{"warning"});
    CHECK_FALSE(s.core->alerts.find(1)->resolving_since.has_value());
    traffic(s, DeviceLoad{.rx1 = 1}, 6);
    s.advance(minutes{6});
    CHECK(openSeverities(s).empty());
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

/// Publishes a RadioSample of @p percent for phy0 every 10 seconds, for @p minutes_count minutes.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void radio(Scenario& s, double percent, int minutes_count) {
    for (int i = 0; i < minutes_count * 6; ++i) {
        s.core->bus.publish(RadioSample{.phy = "phy0", .busy_percent = percent});
        s.advance(std::chrono::seconds{10});
    }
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
    REQUIRE(openSeverities(s).empty());
    rules.analyzer.reload(downloadAt("50"));
    traffic(s, DeviceLoad{.rx1 = 60}, 8);
    CHECK(openSeverities(s).empty());
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    CHECK(openSeverities(s) == std::vector<std::string>{"warning"});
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

TEST_CASE("device_traffic counts when a direction settles", "[load_rules]") {
    Scenario s;
    addDevices(s);
    const ModuleConfig config{
        .options = {{"device_download_mbps", {"50"}}, {"device_upload_mbps", {"20"}}}};
    Rules rules(s, config);
    traffic(s, DeviceLoad{.rx1 = 60}, 15);
    CHECK(counted(rules) == 0);
    CHECK_FALSE(rules.analyzer.status().last_data.has_value());
    TimePoint at = s.clock.monotonicNow();
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    REQUIRE(openSeverities(s).size() == 1);
    expectCount(rules, 1, at);

    // More samples and a reload with the same options change nothing.
    traffic(s, DeviceLoad{.rx1 = 60}, 3);
    rules.analyzer.reload(config);
    traffic(s, DeviceLoad{.rx1 = 60}, 1);
    expectCount(rules, 1, at);

    // The other direction counts when it settles.
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 30}, 15);
    expectCount(rules, 1, at);
    at = s.clock.monotonicNow();
    traffic(s, DeviceLoad{.rx1 = 60, .tx1 = 30}, 1);
    REQUIRE(openSeverities(s).size() == 2);
    expectCount(rules, 2, at);

    // A resolution does not count.
    traffic(s, DeviceLoad{.rx1 = 1}, 16);
    s.advance(minutes{6});
    REQUIRE(openSeverities(s).empty());
    expectCount(rules, 2, at);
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
    options.options["device_download_mbps"] = {"50"};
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

}  // namespace
}  // namespace marmot::test
