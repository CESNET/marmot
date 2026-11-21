#include "snmp/snmp_module.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>  // NOLINT(build/c++17): makes the directories of the fake sysfs.
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/options.h"
#include "core/series.h"
#include "core/subject.h"
#include "openwrt/uloop.h"
#include "snmp/client.h"
#include "snmp/fake_switch.h"
#include "snmp/poller.h"
#include "snmp/test_agent.h"
#include "tests/scenarios/scenario.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot::snmp {
namespace {

using ::marmot::test::ip;
using ::marmot::test::mac;
using ::marmot::test::Scenario;
using std::chrono::milliseconds;
using std::chrono::minutes;
using std::chrono::seconds;

/// Tells whether the series @p id of @p module has a point.
bool hasPoint(const SnmpModule& module, const std::string& id) {
    const Series* series = module.series(id);
    return series != nullptr && series->last().has_value();
}

/// Returns the value of the latest point of the series @p id of @p module, NaN if there is none.
double lastValue(const SnmpModule& module, const std::string& id) {
    const Series* series = module.series(id);
    return series == nullptr ? std::nan("") : series->last().value_or(Series::Sample{}).value;
}

/// Returns the time of the latest point of the series @p id of @p module.
TimePoint lastTime(const SnmpModule& module, const std::string& id) {
    const Series* series = module.series(id);
    return series == nullptr ? TimePoint{} : series->last().value_or(Series::Sample{}).time;
}

/// A switch that the module polls: the agent and what it serves.
struct Fake {
    std::string id;                          ///< The section of the configuration.
    std::unique_ptr<fake::TestAgent> agent;  ///< The socket.
    fake::FakeSwitch description;            ///< The MIB.
    std::string community = "test";          ///< The community of the section.
    Options extra;                           ///< More options of the section.
};

/// The module on the Core of a scenario, with the real loop and the manual timers.
struct Env {
    std::unique_ptr<Uloop> loop = Uloop::create().value();
    Scenario scenario;
    test::TempDir sys;
    SnmpModule module;
    Context context{.core = *scenario.core,
                    .timers = scenario.timers,
                    .clock = scenario.clock,
                    .config = ModuleConfig{}};
    std::deque<Fake> fakes;
    uint64_t expected_polls = 0;  ///< Polls that round() waited for so far.
    /// Whether round() lets the uptime of the switches grow by the time that it moves.
    bool auto_uptime = true;

    explicit Env(const PollTimes& times = {}) : module(sys.path(), times) {}

    Env(const Env&) = delete;
    Env& operator=(const Env&) = delete;
    ~Env() { module.stop(); }

    /// Adds a switch with @p ports ports and the bridge address ending in @p last.
    Fake& addFake(const std::string& id, uint32_t ports = 3, uint8_t last = 1) {
        Fake item;
        item.id = id;
        item.agent = fake::TestAgent::create(false);
        REQUIRE(item.agent != nullptr);
        item.description = fake::makeSwitch(ports);
        item.description.sys_name = id + "-name";
        item.description.bridge_mac.bytes = {0x02, 0, 0, 0, 1, last};
        fake::serve(*item.agent, item.description);
        fakes.push_back(std::move(item));
        return fakes.back();
    }

    /// Serves the description of @p item again.
    static void publish(Fake& item) { fake::serve(*item.agent, item.description); }

    /// Sets the sections `snmp_target` of the configuration to @p sections.
    void setSections(std::vector<ConfigSection> sections) {
        context.config.sections["snmp_target"] = std::move(sections);
    }

    /// Sets the configuration to a target for each switch that is not hidden.
    void writeConfig(const std::vector<std::string>& ids) {
        std::vector<ConfigSection> sections;
        for (const Fake& item : fakes) {
            if (std::ranges::find(ids, item.id) == ids.end()) {
                continue;
            }
            ConfigSection section{.name = item.id,
                                  .options = {{"address", {"127.0.0.1"}},
                                              {"port", {std::to_string(item.agent->port)}},
                                              {"community", {item.community}}}};
            section.options.insert(item.extra.begin(), item.extra.end());
            sections.push_back(std::move(section));
        }
        setSections(std::move(sections));
    }

    /// Starts the module on all the switches.
    void start() {
        std::vector<std::string> ids;
        ids.reserve(fakes.size());
        for (const Fake& item : fakes) {
            ids.push_back(item.id);
        }
        writeConfig(ids);
        REQUIRE(module.start(context).has_value());
    }

    /// Returns the counter @p name of the status.
    uint64_t counter(const std::string& name) const {
        const auto counters = module.status().counters;
        const auto found = counters.find(name);
        return found == counters.end() ? 0 : found->second;
    }

    /// Returns the name that the Inventory has for the switch @p id.
    std::string sysName(const std::string& id) const {
        const auto found = inventory().switches().find(id);
        return found == inventory().switches().end() ? "?" : found->second.sys_name;
    }

    /// Moves the time by @p step and waits until each switch was polled once more.
    ///
    /// The poll is due at the start of the step, and the timers of its requests fire inside the
    /// step too, so a step longer than kRequestTimeout lets the first request time out before the
    /// loop has answered it. The first round of a test therefore takes a short step.
    void round(Duration step = seconds{60}) {
        for (Fake& item : fakes) {
            if (auto_uptime) {
                item.description.uptime_ticks += static_cast<uint32_t>(
                    std::chrono::duration_cast<milliseconds>(step).count() / 10);
                publish(item);
            }
        }
        expected_polls += fakes.size();
        scenario.advance(step);
        REQUIRE(test::runUntil(
            [&] { return counter("polls") + counter("poll_failures") >= expected_polls; }));
    }

    /// Returns the Inventory.
    Inventory& inventory() const { return scenario.core->inventory; }

    /// Returns the port @p name of the switch @p id.
    const Port* port(const std::string& id, const std::string& name) const {
        return inventory().ports().find(PortRef{.switch_id = id, .name = name});
    }

    /// Returns how many alerts of the type switch_unreachable are open.
    size_t openAlerts() const {
        size_t count = 0;
        scenario.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
            if (alert.type == AlertType::kSwitchUnreachable && isOpen(alert)) {
                ++count;
            }
        });
        return count;
    }

    /// Lets the Inventory know a device.
    void knowDevice(uint8_t last) const {
        inventory().neighborSeen(mac(last), ip("192.168.1.50"), "br-lan");
    }

    /// Returns the current port of the device, empty names if there is none.
    PortRef attachment(uint8_t last) const { return attachedTo(last).value_or(PortRef{}); }

    /// Returns the current port of the device, if any.
    std::optional<PortRef> attachedTo(uint8_t last) const {
        const Device* device = inventory().device(mac(last));
        return device == nullptr ? std::nullopt : device->attached.current();
    }

    /// Writes the MAC address of the netdev @p netdev into the fake sysfs.
    void routerAddress(const std::string& netdev, const MacAddr& address) const {
        const std::string dir = sys.path() + "/class/net/" + netdev;
        std::filesystem::create_directories(dir);
        std::ofstream(dir + "/address") << address.toString() << "\n";
    }
};

TEST_CASE("the module provides the switch links", "[snmp_module]") {
    const SnmpModule module;
    CHECK(module.inputs() == std::vector<Input>{Input::kSwitchLinks});
}

TEST_CASE("a poll reports the switch, its ports and the devices on them", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.ports[1].neighbor = "ap-1";
    sw.description.ports[0].rx_bytes = 5000;
    sw.description.fdb = {{mac(5), 2}, {mac(6), 3}};
    Env::publish(sw);
    env.knowDevice(5);
    env.start();
    // The switch is known at once, with no name.
    const auto& switches = env.inventory().switches();
    REQUIRE(switches.contains("sw1"));
    CHECK(env.sysName("sw1").empty());
    CHECK(switches.find("sw1")->second.addr == ip("127.0.0.1"));
    env.round(milliseconds{1});

    CHECK(env.sysName("sw1") == "sw1-name");
    REQUIRE(env.port("sw1", "Gi1") != nullptr);
    CHECK(env.port("sw1", "Gi1")->counters.rx_bytes == 5000);
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 0);
    CHECK(env.port("sw1", "Gi2")->neighbor == "ap-1");
    CHECK(env.port("sw1", "Gi1")->link.current().value_or(LinkState{}).carrier);
    // A known device is attached, an unknown one is not added.
    REQUIRE(env.attachedTo(5).has_value());
    CHECK(env.attachment(5).switch_id == "sw1");
    CHECK(env.attachment(5).name == "Gi2");
    CHECK(env.inventory().device(mac(6)) == nullptr);
    CHECK(env.module.status().state == ModuleState::kRunning);
    CHECK(env.module.status().last_data.has_value());
    CHECK(env.module.status().message.empty());
    CHECK(env.counter("requests") > 0);
    CHECK(env.counter("polls") == 1);
}

TEST_CASE("a port that carries the router is an uplink and attaches nothing", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    const MacAddr router{.bytes = {0x02, 0xaa, 0, 0, 0, 1}};
    env.routerAddress("br-lan", router);
    sw.description.fdb = {{router, 1}, {mac(5), 1}, {mac(6), 2}};
    Env::publish(sw);
    env.knowDevice(5);
    env.knowDevice(6);
    env.start();
    env.round(milliseconds{1});
    CHECK_FALSE(env.attachedTo(5).has_value());
    REQUIRE(env.attachedTo(6).has_value());
    CHECK(env.attachment(6).name == "Gi2");
}

TEST_CASE("a port that carries the bridge address of another switch is an uplink",
          "[snmp_module]") {
    Env env;
    Fake& first = env.addFake("sw1", 3, 1);
    Fake& second = env.addFake("sw2", 2, 2);
    env.knowDevice(5);
    env.knowDevice(6);
    env.start();
    env.round(milliseconds{1});
    // Both switches are known now, the first learns the second one and two devices.
    first.description.fdb = {{second.description.bridge_mac, 3}, {mac(5), 3}, {mac(6), 2}};
    Env::publish(first);
    env.round();
    CHECK_FALSE(env.attachedTo(5).has_value());
    REQUIRE(env.attachedTo(6).has_value());
    CHECK(env.attachment(6).switch_id == "sw1");
}

TEST_CASE("an entry that is not learned neither attaches nor refreshes a device", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.fdb = {{mac(5), 2}, {mac(6), 3}};
    sw.description.invalid = {mac(5)};
    Env::publish(sw);
    env.knowDevice(5);
    env.knowDevice(6);
    const TimePoint seen = env.inventory().device(mac(5))->last_seen;
    env.start();
    env.round(milliseconds{1});
    CHECK_FALSE(env.attachedTo(5).has_value());
    CHECK(env.inventory().device(mac(5))->last_seen == seen);
    CHECK(env.attachedTo(6).has_value());
}

TEST_CASE("a switch without the FDB status shows a note and attaches nothing", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.fdb = {{mac(5), 2}};
    sw.description.fdb_status = false;
    Env::publish(sw);
    env.knowDevice(5);
    env.start();
    env.round(milliseconds{1});
    CHECK_FALSE(env.attachedTo(5).has_value());
    CHECK(env.module.status().message.find("sw1: the switch has no dot1qTpFdbStatus") !=
          std::string::npos);
    CHECK(env.port("sw1", "Gi1") != nullptr);
}

TEST_CASE("an address on several ports is left where it is", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    // The address 5 is on two ports in two FDBs, the address 6 twice on the same port.
    sw.description.fdb = {{mac(5), 2}, {mac(6), 3}};
    sw.description.fdb2 = {{mac(5), 3}, {mac(6), 3}};
    Env::publish(sw);
    env.knowDevice(5);
    env.knowDevice(6);
    env.start();
    env.scenario.events->clear();
    env.round(milliseconds{1});
    CHECK_FALSE(env.attachedTo(5).has_value());
    REQUIRE(env.attachedTo(6).has_value());
    CHECK(env.attachment(6).name == "Gi3");
    CHECK(env.scenario.events->attachment.size() == 1);
    env.round();
    env.round();
    CHECK_FALSE(env.attachedTo(5).has_value());
    CHECK(env.scenario.events->attachment.size() == 1);
    // The device keeps its place once the address is on one port only.
    sw.description.fdb2.clear();
    Env::publish(sw);
    env.round();
    REQUIRE(env.attachedTo(5).has_value());
    CHECK(env.attachment(5).name == "Gi2");
}

TEST_CASE("a static entry of the router marks an uplink, one of a device attaches nothing",
          "[snmp_module]") {
    for (const int32_t status : {5, 1}) {
        Env env;
        Fake& sw = env.addFake("sw1");
        const MacAddr router{.bytes = {0x02, 0xaa, 0, 0, 0, 1}};
        env.routerAddress("br-lan", router);
        // The router is a static entry on Gi1, where a device is learned. The device 7 has only
        // a static entry on Gi3.
        sw.description.fdb = {{router, 1}, {mac(5), 1}, {mac(6), 2}, {mac(7), 3}};
        sw.description.status = {{router, status}, {mac(7), 5}};
        Env::publish(sw);
        env.knowDevice(5);
        env.knowDevice(6);
        env.knowDevice(7);
        const TimePoint seen = env.inventory().device(mac(7))->last_seen;
        env.start();
        env.round(milliseconds{1});
        CHECK_FALSE(env.attachedTo(5).has_value());
        CHECK(env.attachment(6).name == "Gi2");
        CHECK_FALSE(env.attachedTo(7).has_value());
        CHECK(env.inventory().device(mac(7))->last_seen == seen);
    }
}

TEST_CASE("an invalid or unknown status gives no entry", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    const MacAddr router{.bytes = {0x02, 0xaa, 0, 0, 0, 1}};
    env.routerAddress("br-lan", router);
    // An invalid or out of range status of the router marks nothing, so Gi1 is no uplink.
    sw.description.fdb = {{router, 1}, {mac(5), 1}, {mac(6), 2}, {mac(7), 3}};
    sw.description.status = {{router, 7}, {mac(6), 2}, {mac(7), 7}};
    Env::publish(sw);
    env.knowDevice(5);
    env.knowDevice(6);
    env.knowDevice(7);
    env.start();
    env.round(milliseconds{1});
    CHECK(env.attachment(5).name == "Gi1");
    CHECK_FALSE(env.attachedTo(6).has_value());
    CHECK_FALSE(env.attachedTo(7).has_value());
}

TEST_CASE("an address on a port that is not reported is not attached", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    // Gi3 lacks a counter, so the poll does not report it, though its FDB entries are read. The
    // address 5 is on Gi2 and Gi3, the address 6 only on Gi3.
    sw.description.ports[2].counters = false;
    sw.description.fdb = {{mac(5), 2}, {mac(6), 3}, {mac(7), 2}};
    sw.description.fdb2 = {{mac(5), 3}};
    Env::publish(sw);
    env.knowDevice(5);
    env.knowDevice(6);
    env.knowDevice(7);
    env.start();
    env.round(milliseconds{1});
    CHECK(env.port("sw1", "Gi3") == nullptr);
    CHECK_FALSE(env.attachedTo(5).has_value());
    CHECK_FALSE(env.attachedTo(6).has_value());
    CHECK(env.attachment(7).name == "Gi2");
    // A device that was attached keeps its place while its only port is not reported.
    sw.description.fdb = {{mac(5), 2}, {mac(7), 3}};
    sw.description.fdb2.clear();
    Env::publish(sw);
    env.round();
    CHECK(env.attachment(5).name == "Gi2");
    CHECK(env.attachment(7).name == "Gi2");
    CHECK(env.scenario.events->attachment.size() == 2);
}

TEST_CASE("the BRIDGE-MIB FDB attaches devices too", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.qbridge = false;
    sw.description.fdb = {{mac(5), 3}};
    Env::publish(sw);
    env.knowDevice(5);
    env.start();
    env.round(milliseconds{1});
    REQUIRE(env.attachedTo(5).has_value());
    CHECK(env.attachment(5).name == "Gi3");
}

TEST_CASE("a switch without a required column gets a warning and no ports", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.ports.clear();
    Env::publish(sw);
    env.start();
    env.round(milliseconds{1});
    CHECK(env.inventory().ports().size() == 0);
    CHECK(env.sysName("sw1") == "sw1-name");
    CHECK(env.module.status().message.find("sw1: the switch has no ifType") != std::string::npos);
    CHECK(env.openAlerts() == 0);
}

TEST_CASE("a switch that does not answer is unreachable until a poll works", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.agent->silent = true;
    env.start();
    // Three tries of two seconds each.
    env.expected_polls = 1;
    env.scenario.advance(milliseconds{1});
    REQUIRE(test::runUntil([&] { return sw.agent->requests.size() == 1; }));
    env.scenario.advance(kRequestTimeout);
    REQUIRE(test::runUntil([&] { return sw.agent->requests.size() == 2; }));
    env.scenario.advance(kRequestTimeout);
    REQUIRE(test::runUntil([&] { return sw.agent->requests.size() == 3; }));
    env.scenario.advance(kRequestTimeout);
    CHECK(env.openAlerts() == 1);
    CHECK(env.module.status().message.find("Unreachable: sw1") != std::string::npos);
    CHECK(env.counter("timeouts") == 1);
    CHECK(env.counter("poll_failures") == 1);

    sw.agent->silent = false;
    env.round(seconds{60});
    CHECK(env.module.status().message.empty());
    // The alert is on its way out: it ends after the flap window.
    size_t resolving = 0;
    env.scenario.core->alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (alert.resolving_since.has_value()) {
            ++resolving;
        }
    });
    CHECK(resolving == 1);
}

TEST_CASE("a restart of the switch starts a new epoch of its counters", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.uptime_ticks = 100000;
    Env::publish(sw);
    env.start();
    env.round(milliseconds{1});
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 0);
    // A few seconds of jitter in the uptime are no restart.
    sw.description.uptime_ticks += 500;
    env.round();
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 0);
    // A boot a minute ago.
    env.auto_uptime = false;
    sw.description.uptime_ticks = 6000;
    Env::publish(sw);
    env.round();
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 1);
    env.auto_uptime = true;
    env.round();
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 1);
}

TEST_CASE("the series have the rate over the time between two polls", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.ports[0].name = "Gi1/0/1";
    sw.description.ports[0].rx_bytes = 1000;
    sw.description.ports[0].tx_bytes = 2000;
    Env::publish(sw);
    env.start();
    env.round(milliseconds{1});
    const std::string id = "sw1/Gi1/0/1";
    REQUIRE(env.module.series(id + "/rx") != nullptr);
    // The first poll is the reference only.
    CHECK_FALSE(hasPoint(env.module, id + "/rx"));

    sw.description.ports[0].rx_bytes = 7000;
    sw.description.ports[0].tx_bytes = 2600;
    Env::publish(sw);
    env.round();
    REQUIRE(hasPoint(env.module, id + "/rx"));
    CHECK(lastValue(env.module, id + "/rx") == 100.0);
    CHECK(lastValue(env.module, id + "/tx") == 10.0);
    const TimePoint first_point = lastTime(env.module, id + "/rx");

    // A counter that went back sets the baseline only.
    sw.description.ports[0].rx_bytes = 100;
    Env::publish(sw);
    env.round();
    CHECK(lastTime(env.module, id + "/rx") == first_point);
    sw.description.ports[0].rx_bytes = 700;
    Env::publish(sw);
    env.round();
    CHECK(lastValue(env.module, id + "/rx") == 10.0);

    // So does a restart, though the counters only grew.
    const TimePoint before_restart = lastTime(env.module, id + "/rx");
    sw.description.ports[0].rx_bytes = 900000;
    sw.description.uptime_ticks = 1000;
    Env::publish(sw);
    env.auto_uptime = false;
    env.round();
    env.auto_uptime = true;
    CHECK(lastTime(env.module, id + "/rx") == before_restart);
    sw.description.ports[0].rx_bytes = 900600;
    Env::publish(sw);
    env.round();
    CHECK(lastValue(env.module, id + "/rx") == 10.0);
}

/// Lets a poll of @p item run into its timeout: the poll starts after the interval, and each of
/// the three tries is two seconds.
void failedPoll(Env& env, Fake& item, Duration wait = seconds{60}) {
    const size_t before = item.agent->requests.size();
    ++env.expected_polls;
    env.scenario.advance(wait);
    REQUIRE(test::runUntil([&] { return item.agent->requests.size() == before + 1; }));
    env.scenario.advance(kRequestTimeout);
    REQUIRE(test::runUntil([&] { return item.agent->requests.size() == before + 2; }));
    env.scenario.advance(kRequestTimeout);
    REQUIRE(test::runUntil([&] { return item.agent->requests.size() == before + 3; }));
    env.scenario.advance(kRequestTimeout);
}

TEST_CASE("a gap of more than three intervals only sets the baseline", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.ports[0].rx_bytes = 1000;
    Env::publish(sw);
    env.start();
    env.round(milliseconds{1});
    sw.description.ports[0].rx_bytes = 7000;
    Env::publish(sw);
    env.round();
    const TimePoint point = lastTime(env.module, "sw1/Gi1/rx");

    sw.agent->silent = true;
    failedPoll(env, sw);
    failedPoll(env, sw);
    sw.agent->silent = false;
    sw.description.ports[0].rx_bytes = 9000;
    Env::publish(sw);
    env.round();
    CHECK(lastTime(env.module, "sw1/Gi1/rx") == point);
    sw.description.ports[0].rx_bytes = 9600;
    Env::publish(sw);
    env.round();
    CHECK(lastTime(env.module, "sw1/Gi1/rx") != point);
    CHECK(lastValue(env.module, "sw1/Gi1/rx") == 10.0);
}

TEST_CASE("a poll that takes long is no restart", "[snmp_module]") {
    // The requests wait 20 s for a reply, so that one poll can last more than the slack of 10 s.
    Env env(PollTimes{.request_timeout = seconds{20}, .deadline = seconds{40}});
    Fake& sw = env.addFake("sw1");
    env.start();
    env.round(milliseconds{1});

    // The second poll gets its first answer at once, the first walk is lost once and goes through
    // 20 s later, when the uptime that was told is 20 s old.
    sw.description.uptime_ticks += 6000;
    Env::publish(sw);
    sw.agent->silent_from = sw.agent->requests.size() + 1;
    ++env.expected_polls;
    env.scenario.advance(seconds{60});
    REQUIRE(test::runUntil([&] { return sw.agent->requests.size() >= sw.agent->silent_from + 1; }));
    sw.agent->silent_from = SIZE_MAX;
    env.scenario.advance(seconds{20});
    REQUIRE(test::runUntil([&] { return env.counter("polls") >= env.expected_polls; }));
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 0);
    // The restart is still found.
    env.auto_uptime = false;
    sw.description.uptime_ticks = 100;
    Env::publish(sw);
    env.round();
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 1);
}

TEST_CASE("the texts of a switch are cut, so that the names are those of the Inventory",
          "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.ports[0].name = std::string(100, 'n');
    sw.description.sys_name = std::string(100, 's');
    Env::publish(sw);
    env.start();
    env.round(milliseconds{1});
    const std::string cut(64, 'n');
    CHECK(env.port("sw1", cut) != nullptr);
    CHECK(env.module.series("sw1/" + cut + "/rx") != nullptr);
    CHECK(env.sysName("sw1") == std::string(64, 's'));
}

TEST_CASE("a target whose socket cannot be set up is retried and polled once it works",
          "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    // A datagram socket cannot be connected to the broadcast address.
    env.setSections({ConfigSection{
        .name = "sw1", .options = {{"address", {"255.255.255.255"}}, {"community", {"test"}}}}});
    REQUIRE(env.module.start(env.context).has_value());
    env.scenario.advance(milliseconds{1});
    CHECK(env.module.status().message.find("sw1: connect") != std::string::npos);
    CHECK(env.counter("poll_failures") == 1);
    CHECK(env.openAlerts() == 0);
    env.writeConfig({"sw1"});
    env.module.reload(env.context.config);
    env.expected_polls = 1;
    env.round(milliseconds{1});
    CHECK(env.module.status().message.empty());
    CHECK(env.port("sw1", "Gi1") != nullptr);
    CHECK(sw.agent->requests.size() > 1);
}

TEST_CASE("a port that is away at a restart has no spike when it comes back", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.ports[0].rx_bytes = 1000;
    Env::publish(sw);
    env.start();
    env.round(milliseconds{1});
    env.round();
    CHECK(hasPoint(env.module, "sw1/Gi1/rx"));
    const TimePoint point = lastTime(env.module, "sw1/Gi1/rx");
    // The switch restarts and Gi1 is not in the poll that finds it.
    const fake::FakePort gone = sw.description.ports[0];
    sw.description.ports.erase(sw.description.ports.begin());
    env.auto_uptime = false;
    sw.description.uptime_ticks = 100;
    Env::publish(sw);
    env.round();
    CHECK(env.port("sw1", "Gi2")->counters.epoch == 1);
    // It is back, with counters of the new run that are above the old ones.
    sw.description.ports.insert(sw.description.ports.begin(), gone);
    sw.description.ports[0].rx_bytes = 900000;
    sw.description.uptime_ticks = 6100;
    Env::publish(sw);
    env.round();
    CHECK(lastTime(env.module, "sw1/Gi1/rx") == point);
    // The next poll has a rate again.
    sw.description.ports[0].rx_bytes = 900600;
    sw.description.uptime_ticks = 12100;
    Env::publish(sw);
    env.round();
    CHECK(lastValue(env.module, "sw1/Gi1/rx") == 10.0);
}

TEST_CASE("the series of a port that is gone for a day makes room for another", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1", SnmpModule::kMaxSeriesPorts + 1);
    env.auto_uptime = false;
    env.start();
    env.round(milliseconds{1});
    CHECK(env.module.series("sw1/Gi1/rx") != nullptr);
    CHECK(env.module.series("sw1/Gi129/rx") == nullptr);
    // Gi1 is gone, the others report, and the day is not over yet. The clock is moved by hand,
    // because the timers would fire on the way.
    sw.description.ports.erase(sw.description.ports.begin());
    Env::publish(sw);
    env.scenario.clock.advance(std::chrono::hours{12});
    env.round(milliseconds{1});
    CHECK(env.module.series("sw1/Gi1/rx") != nullptr);
    CHECK(env.module.series("sw1/Gi129/rx") == nullptr);
    // Now it is more than a day, and the room is given in the same poll.
    env.scenario.clock.advance(std::chrono::hours{13});
    env.round(milliseconds{1});
    CHECK(env.module.series("sw1/Gi1/rx") == nullptr);
    CHECK(env.module.series("sw1/Gi129/rx") != nullptr);
    CHECK(env.module.seriesIds().size() == 2 * SnmpModule::kMaxSeriesPorts);
}

TEST_CASE("a failed poll drops the series that are a day old and keeps the others",
          "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1", 2);
    env.auto_uptime = false;
    env.start();
    env.round(milliseconds{1});
    sw.agent->silent = true;
    failedPoll(env, sw);
    CHECK(env.module.series("sw1/Gi1/rx") != nullptr);
    // Gi2 reports once more, a day after the first poll, and then the switch is silent again.
    sw.agent->silent = false;
    sw.description.ports.erase(sw.description.ports.begin());
    Env::publish(sw);
    env.scenario.clock.advance(std::chrono::hours{20});
    env.round(milliseconds{1});
    sw.agent->silent = true;
    env.scenario.clock.advance(std::chrono::hours{5});
    failedPoll(env, sw, milliseconds{1});
    CHECK(env.module.series("sw1/Gi1/rx") == nullptr);
    CHECK(env.module.series("sw1/Gi2/rx") != nullptr);
}

TEST_CASE("the ids of the series are those of the ports", "[snmp_module]") {
    Env env;
    env.addFake("sw1", 2);
    env.start();
    env.round(milliseconds{1});
    const std::vector<std::string> ids = env.module.seriesIds();
    CHECK(ids.size() == 4);
    CHECK(env.module.series("sw1/Gi1/rx") != nullptr);
    CHECK(env.module.series("sw1/Gi2/tx") != nullptr);
    CHECK(env.module.series("sw1/Gi3/rx") == nullptr);
    CHECK(env.module.series("sw1/Gi1/up") == nullptr);
    CHECK(env.module.series("sw2/Gi1/rx") == nullptr);
    CHECK(env.module.series("sw1/rx") == nullptr);
    CHECK(env.module.series("Gi1") == nullptr);
}

TEST_CASE("the switch keeps the name that it reported", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    env.start();
    env.round(milliseconds{1});
    sw.description.sys_name.clear();
    Env::publish(sw);
    env.round();
    CHECK(env.sysName("sw1") == "sw1-name");
}

TEST_CASE("more ports than the series cap keep series for the cap only", "[snmp_module]") {
    Env env;
    env.addFake("sw1", 130);
    env.start();
    env.round(milliseconds{1});
    CHECK(env.inventory().ports().size() == 130);
    CHECK(env.module.seriesIds().size() == 2 * SnmpModule::kMaxSeriesPorts);
    CHECK(env.module.status().message.find("series are kept for 128 ports only") !=
          std::string::npos);
}

TEST_CASE("the status shows what is wrong with the configuration", "[snmp_module]") {
    Env env;
    env.addFake("sw1");
    env.start();
    env.setSections({ConfigSection{
        .name = "sw1",
        .options = {{"address", {"switch.example.net"}}, {"community", {"secret"}}}}});
    env.module.reload(env.context.config);
    const ModuleStatus status = env.module.status();
    CHECK(status.message.find("'sw1'") != std::string::npos);
    CHECK(status.message.find("secret") == std::string::npos);
    // sw1 is not in the configuration any more.
    CHECK_FALSE(env.inventory().switches().contains("sw1"));
    CHECK(env.counter("switches") == 0);
}

TEST_CASE("a module without sections starts and waits for them", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    REQUIRE(env.module.start(env.context).has_value());
    CHECK(env.module.status().state == ModuleState::kRunning);
    CHECK(env.module.status().message.empty());
    CHECK(env.counter("switches") == 0);
    env.writeConfig({"sw1"});
    env.module.reload(env.context.config);
    env.round(milliseconds{1});
    CHECK(env.module.status().message.empty());
    CHECK(env.port("sw1", "Gi1") != nullptr);
    CHECK(sw.agent->requests.size() > 1);
}

TEST_CASE("removing the last target removes the switch", "[snmp_module]") {
    Env env;
    env.addFake("sw1");
    env.start();
    env.round(milliseconds{1});
    REQUIRE(env.inventory().switches().contains("sw1"));
    env.context.config.sections.clear();
    env.module.reload(env.context.config);
    CHECK(env.inventory().switches().empty());
    CHECK(env.port("sw1", "Gi1") == nullptr);
    CHECK(env.counter("switches") == 0);
}

TEST_CASE("a target that is removed takes its ports and alert with it", "[snmp_module]") {
    Env env;
    env.addFake("sw1");
    env.addFake("sw2");
    env.start();
    env.round(milliseconds{1});
    env.scenario.core->alerts.set(AlertType::kSwitchUnreachable, SwitchId{.id = "sw2"}, "", true,
                                  "gone");
    REQUIRE(env.openAlerts() == 1);
    env.writeConfig({"sw1"});
    env.module.reload(env.context.config);
    CHECK(env.inventory().switches().size() == 1);
    CHECK(env.port("sw1", "Gi1") != nullptr);
    CHECK(env.port("sw2", "Gi1") == nullptr);
    CHECK(env.openAlerts() == 0);
    // The rest goes on.
    env.fakes.pop_back();
    env.round();
    CHECK(env.counter("switches") == 1);
}

TEST_CASE("a new address starts the switch again, other changes keep its state", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    sw.description.uptime_ticks = 100000;
    env.start();
    env.round(milliseconds{1});
    // A restart makes the epoch 1, which a change of the community must not reset.
    env.auto_uptime = false;
    sw.description.uptime_ticks = 100;
    Env::publish(sw);
    env.round();
    env.auto_uptime = true;
    REQUIRE(env.port("sw1", "Gi1")->counters.epoch == 1);

    sw.agent->community = "other";
    sw.community = "other";
    sw.extra = {{"interval_s", {"30"}}};
    env.writeConfig({"sw1"});
    env.module.reload(env.context.config);
    CHECK(env.port("sw1", "Gi1") != nullptr);
    CHECK(env.module.series("sw1/Gi1/rx") != nullptr);
    env.round(milliseconds{1});
    // The poll works with the new community, and the time to the next one is 30 s.
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 1);
    env.round(seconds{30});
    CHECK(env.port("sw1", "Gi1")->counters.epoch == 1);

    env.setSections({ConfigSection{
        .name = "sw1", .options = {{"address", {"127.0.0.2"}}, {"community", {"other"}}}}});
    env.module.reload(env.context.config);
    CHECK(env.port("sw1", "Gi1") == nullptr);
    CHECK(env.module.seriesIds().empty());
    REQUIRE(env.inventory().switches().contains("sw1"));
    CHECK(env.inventory().switches().find("sw1")->second.addr == ip("127.0.0.2"));
}

TEST_CASE("switches that are not configured are removed at start", "[snmp_module]") {
    Env env;
    env.addFake("sw1");
    Inventory& inventory = env.inventory();
    inventory.switchState(Switch{.id = "old", .addr = ip("192.0.2.9"), .sys_name = "old"});
    inventory.portState(PortRef{.switch_id = "old", .name = "p1"}, LinkState{.carrier = true},
                        Counters64{});
    inventory.portState(PortRef{.switch_id = "orphan", .name = "p1"}, LinkState{.carrier = true},
                        Counters64{});
    inventory.portState(PortRef{.switch_id = "", .name = "lan1"}, LinkState{.carrier = true},
                        Counters64{});
    env.scenario.core->alerts.set(AlertType::kSwitchUnreachable, SwitchId{.id = "ghost"}, "", true,
                                  "ghost");
    REQUIRE(env.openAlerts() == 1);
    env.start();
    CHECK(inventory.switches().size() == 1);
    CHECK(inventory.switches().contains("sw1"));
    CHECK(inventory.ports().size() == 1);
    CHECK(inventory.ports().find(PortRef{.switch_id = "", .name = "lan1"}) != nullptr);
    CHECK(env.openAlerts() == 0);
}

TEST_CASE("stopping in the middle of a poll leaves nothing running", "[snmp_module]") {
    Env env;
    Fake& sw = env.addFake("sw1");
    env.start();
    env.scenario.advance(milliseconds{1});
    REQUIRE(test::runUntil([&] { return sw.agent->requests.size() >= 3; }));
    env.module.stop();
    CHECK(env.module.status().state == ModuleState::kStopped);
    const size_t requests = sw.agent->requests.size();
    test::runFor(milliseconds{30});
    env.scenario.advance(minutes{10});
    test::runFor(milliseconds{30});
    CHECK(sw.agent->requests.size() <= requests + 1);
    CHECK(env.counter("polls") == 0);
    CHECK(env.counter("requests") >= 3);
    // It starts again.
    REQUIRE(env.module.start(env.context).has_value());
    env.round(milliseconds{1});
    CHECK(env.counter("polls") == 1);
}

}  // namespace
}  // namespace marmot::snmp
