#include "modules/sources/links.h"

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/deferred_ubus_object.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/private_ubusd.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// The relevant part of a real `network.interface dump`, with the interface `lan` and `wan`.
constexpr const char* kDump = R"({"interface":[
  {"interface":"lan","up":true,"l3_device":"br-lan","proto":"static","device":"br-lan",
   "ipv4-address":[{"address":"192.168.1.1","mask":24}],"ipv6-address":[],
   "ipv6-prefix-assignment":[{"address":"fdb9:6ea:f38d::","mask":60,
     "local-address":{"address":"fdb9:6ea:f38d::1","mask":60}}],
   "neighbors":[],"data":{}},
  {"interface":"wan","up":false,"device":"eth1","proto":"dhcp",
   "ipv4-address":[{"address":"10.78.0.73","mask":24}],
   "ipv6-address":[{"address":"fd10:100:78::71b","mask":128,"preferred":0,"valid":0}]}
]})";

/// Parses @p json, which the test knows to be valid, and reads the interfaces from it.
std::vector<InterfaceState> parse(const std::string& json) {
    const auto built = BlobBuilder::fromJson(json);
    REQUIRE(built.has_value());
    return parseInterfaceDump(built->view());
}

IpPrefix prefix(const char* text) { return IpPrefix::parse(text).value_or(IpPrefix{}); }

TEST_CASE("the interfaces of a real dump are read", "[links]") {
    const std::vector<InterfaceState> states = parse(kDump);
    REQUIRE(states.size() == 2);
    CHECK(states[0].network == "lan");
    CHECK(states[0].device == "br-lan");
    CHECK(states[0].up);
    CHECK(states[0].members.empty());
    REQUIRE(states[0].prefixes.size() == 2);
    CHECK(states[0].prefixes[0] == prefix("192.168.1.1/24"));
    CHECK(states[0].prefixes[1] == prefix("fdb9:6ea:f38d::/60"));
    // No l3_device: the device is used. A down interface is reported as down.
    CHECK(states[1].network == "wan");
    CHECK(states[1].device == "eth1");
    CHECK_FALSE(states[1].up);
    CHECK(states[1].prefixes.size() == 2);
}

TEST_CASE("odd members of a dump are skipped", "[links]") {
    CHECK(parse("{}").empty());
    CHECK(parse(R"({"interface":5})").empty());
    // No name, no device, a prefix without a mask or with a bad address.
    const std::vector<InterfaceState> states = parse(R"({"interface":[
        {"up":true,"device":"x"},
        {"interface":"a","up":true},
        {"interface":"b","device":"eth9","up":"yes",
         "ipv4-address":[{"address":"10.0.0.1"},{"address":"nonsense","mask":8},
                         {"address":"10.0.0.2","mask":99},5,{"address":"10.0.0.3","mask":8}]}]})");
    REQUIRE(states.size() == 1);
    CHECK(states[0].network == "b");
    CHECK_FALSE(states[0].up);
    REQUIRE(states[0].prefixes.size() == 1);
    CHECK(states[0].prefixes[0] == prefix("10.0.0.3/8"));
}

/// Runs the loop for @p duration.
void runFor(milliseconds duration) {
    const auto end = std::chrono::steady_clock::now() + duration;
    while (std::chrono::steady_clock::now() < end) {
        Uloop::runOnce(milliseconds{5});
    }
}

/// How long the source waits for netifd in the tests, in real time.
constexpr milliseconds kTestTimeout{200};

/// A private ubusd, a server that may serve `network.interface`, and a running source on manual
/// time.
struct Env {
    /// Starts everything, or fails the test.
    Env()
        : loop(Uloop::create().value()),
          ubusd(test::PrivateUbusd::start().value()),
          server(UbusConnection::connect(ubusd->socketPath()).value()),
          client(UbusConnection::connect(ubusd->socketPath()).value()),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&) {}, test::countingIds()),
          context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}},
          source(*client, kTestTimeout) {}

    /// Serves `network.interface dump` with @p json, and counts the calls.
    void serve(const std::string& json) {
        object =
            UbusObject::add(
                *server, "network.interface",
                [&] {
                    std::vector<UbusObject::Method> methods;
                    methods.push_back({"dump", [this, json](const BlobView&, BlobBuilder& reply) {
                                           ++calls;
                                           auto built = BlobBuilder::fromJson(json);
                                           reply = std::move(built).value_or(BlobBuilder());
                                           return UbusStatus::kOk;
                                       }});
                    return methods;
                }())
                .value_or(nullptr);
        REQUIRE(object != nullptr);
    }

    std::unique_ptr<Uloop> loop;                       ///< Lives longest.
    std::unique_ptr<test::PrivateUbusd> ubusd;         ///< The bus.
    std::unique_ptr<UbusConnection> server;            ///< Serves netifd.
    std::unique_ptr<UbusConnection> client;            ///< Asks.
    test::ManualClock clock;                           ///< Time of the Core and the source.
    test::ManualTimerFactory timers{clock};            ///< Timers of the Core and the source.
    Core core;                                         ///< Receives the observations.
    Context context;                                   ///< What the source runs with.
    LinksSource source;                                ///< Under test.
    std::unique_ptr<UbusObject> object;                ///< The fake netifd.
    std::unique_ptr<test::DeferredUbusObject> silent;  ///< A fake netifd that never answers.
    int calls = 0;                                     ///< How often the dump was asked for.
};

TEST_CASE("the source reports the interfaces at the start and every minute", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    runFor(milliseconds{200});

    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    CHECK(lan->device == "br-lan");
    CHECK(env.calls == 1);
    ModuleStatus status = env.source.status();
    CHECK(status.state == ModuleState::kRunning);
    CHECK(status.last_data.has_value());
    CHECK(status.message.empty());
    CHECK(status.counters["interfaces"] == 2);

    env.timers.advance(LinksSource::kPollInterval);
    runFor(milliseconds{200});
    CHECK(env.calls == 2);

    env.source.stop();
    CHECK(env.source.status().state == ModuleState::kStopped);
    env.timers.advance(LinksSource::kPollInterval);
    runFor(milliseconds{100});
    CHECK(env.calls == 2);
}

TEST_CASE("an interface with a name that is too long is refused and reported", "[links]") {
    Env env;
    const std::string name(65, 'n');
    env.serve(R"({"interface":[{"interface":"lan","up":true,"l3_device":"br-lan"},
                               {"interface":")" +
              name + R"(","up":true,"l3_device":"eth9"}]})");
    REQUIRE(env.source.start(env.context).has_value());
    runFor(milliseconds{200});

    ModuleStatus status = env.source.status();
    CHECK(status.counters["rejected"] == 1);
    // The counter is the one of the last dump, not a sum.
    env.timers.advance(LinksSource::kPollInterval);
    runFor(milliseconds{200});
    CHECK(env.source.status().counters["rejected"] == 1);
    CHECK(status.counters["interfaces"] == 2);
    CHECK(status.message.starts_with("network name longer than 64 bytes: nnnn"));
    CHECK(status.message.size() < 100);
    CHECK(env.core.inventory.interfaces().size() == 1);
}

TEST_CASE("the source says so when netifd is not there and recovers", "[links]") {
    Env env;
    REQUIRE(env.source.start(env.context).has_value());
    CHECK(env.source.status().state == ModuleState::kRunning);
    CHECK_FALSE(env.source.status().message.empty());
    CHECK_FALSE(env.source.status().last_data.has_value());
    CHECK(env.source.status().counters["failures"] == 1);

    env.serve(kDump);
    env.timers.advance(LinksSource::kPollInterval);
    runFor(milliseconds{200});
    CHECK(env.source.status().message.empty());
    CHECK(env.source.status().last_data.has_value());
    CHECK(env.source.alertTypes().empty());
    env.source.reload(ModuleConfig{});
    env.source.stop();
}

/// Runs the loop until @p object has @p count calls without a reply, or five seconds passed.
void runUntilPending(const test::DeferredUbusObject& object, size_t count) {
    const auto end = std::chrono::steady_clock::now() + seconds{5};
    while (object.pending() < count && std::chrono::steady_clock::now() < end) {
        Uloop::runOnce(milliseconds{5});
    }
}

TEST_CASE("an unanswered question is a failure after the timeout and is asked again", "[links]") {
    Env env;
    env.silent =
        test::DeferredUbusObject::add(*env.server, "network.interface", "dump").value_or(nullptr);
    REQUIRE(env.silent != nullptr);
    REQUIRE(env.source.start(env.context).has_value());
    runUntilPending(*env.silent, 1);
    CHECK(env.silent->pending() == 1);
    CHECK(env.source.status().counters["failures"] == 0);

    runFor(kTestTimeout * 2);
    ModuleStatus status = env.source.status();
    CHECK(status.counters["failures"] == 1);
    CHECK(status.message == "netifd did not answer network.interface dump");

    env.timers.advance(LinksSource::kPollInterval);
    runUntilPending(*env.silent, 2);
    CHECK(env.source.status().counters["polls"] == 2);
    CHECK(env.silent->pending() == 2);
}

}  // namespace
}  // namespace marmot
