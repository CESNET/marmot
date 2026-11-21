#include "modules/sources/dhcp.h"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/notifying_ubus_object.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::milliseconds;
using std::chrono::seconds;

TEST_CASE("a lease line gives the lease", "[dhcp]") {
    const auto parsed =
        parseLeaseLine("1793000000 02:5a:11:22:33:44 192.168.1.200 marmot-test-client1 01:02:5a");
    REQUIRE(parsed.has_value());
    const LeaseLine lease = parsed.value_or(LeaseLine{});
    CHECK(lease.expiry_epoch == 1793000000);
    CHECK(lease.mac.toString() == "02:5a:11:22:33:44");
    CHECK(lease.ip.toString() == "192.168.1.200");
    CHECK(lease.hostname == "marmot-test-client1");
    CHECK(lease.client_id == "01:02:5a");
}

TEST_CASE("a star stands for no hostname and no client ID", "[dhcp]") {
    const auto parsed = parseLeaseLine("0 02:5a:11:22:33:44 192.168.1.200 * *");
    REQUIRE(parsed.has_value());
    const LeaseLine lease = parsed.value_or(LeaseLine{});
    CHECK(lease.expiry_epoch == 0);
    CHECK(lease.hostname.empty());
    CHECK(lease.client_id.empty());
}

TEST_CASE("a line that is not an IPv4 lease gives nothing", "[dhcp]") {
    CHECK_FALSE(parseLeaseLine("").has_value());
    CHECK_FALSE(parseLeaseLine("duid 00:01:00:01:2a:3b:4c:5d:02:5a:11:22:33:44").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 1234 fd00::5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 02:5a:11:22:33:44 fd00::5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 02:5a:11:22:33:44 192.168.1.5 host").has_value());
    CHECK_FALSE(parseLeaseLine("soon 02:5a:11:22:33:44 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("-5 02:5a:11:22:33:44 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("12x 02:5a:11:22:33:44 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 not-a-mac 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 02:5a:11:22:33:44 300.1.1.1 host *").has_value());
}

TEST_CASE("a DUID of type 1 or 3 for Ethernet holds the hardware address", "[dhcp]") {
    const auto llt = macFromDuid("000100012a3b4c5d025a11223344");
    REQUIRE(llt.has_value());
    CHECK(llt.value_or(MacAddr{}).toString() == "02:5a:11:22:33:44");
    const auto ll = macFromDuid("00030001025A11223344");
    REQUIRE(ll.has_value());
    CHECK(ll.value_or(MacAddr{}).toString() == "02:5a:11:22:33:44");
}

TEST_CASE("any other DUID holds no hardware address", "[dhcp]") {
    CHECK_FALSE(macFromDuid("").has_value());
    // Type 2 (enterprise number), hardware type 6, a wrong length, and not hexadecimal.
    CHECK_FALSE(macFromDuid("00020001025a11223344").has_value());
    CHECK_FALSE(macFromDuid("00030006025a11223344").has_value());
    CHECK_FALSE(macFromDuid("00030001025a112233").has_value());
    CHECK_FALSE(macFromDuid("00030001025a1122334455").has_value());
    CHECK_FALSE(macFromDuid("000100012a3b4c5d025a1122334").has_value());
    CHECK_FALSE(macFromDuid("00030001025a1122334g").has_value());
}

TEST_CASE("the reply of odhcpd gives a lease for each address", "[dhcp]") {
    const auto reply = BlobBuilder::fromJson(R"({"device":{
        "br-lan":{"leases":[
            {"duid":"00030001025a11223344","iaid":1,"hostname":"phone","valid":3000,
             "ipv6-addr":[{"address":"fd00::5"},{"address":"fd00::6"}]},
            {"duid":"00030001025a11223355","valid":100,
             "ipv6-prefix":[{"address":"fd00:1::","prefix-length":60}]},
            {"duid":"zz","valid":-1,"ipv6-addr":[{"address":"fd00::7"},{"address":"nonsense"},
                                                   {"address":"192.168.1.5"},{}]}]},
        "guest":{"leases":[{"ipv6-addr":[{"address":"fd00:2::5"}]}]},
        "wan":{}}})");
    REQUIRE(reply.has_value());
    const std::vector<Dhcpv6Lease> leases = parseIpv6Leases(reply->view(), 100);
    REQUIRE(leases.size() == 4);
    CHECK(leases[0].ip.toString() == "fd00::5");
    CHECK(leases[0].hostname == "phone");
    CHECK(leases[0].valid_seconds == 3000);
    CHECK(leases[0].mac.value_or(MacAddr{}).toString() == "02:5a:11:22:33:44");
    CHECK(leases[1].ip.toString() == "fd00::6");
    CHECK(leases[2].ip.toString() == "fd00::7");
    CHECK_FALSE(leases[2].mac.has_value());
    // The largest lifetime of odhcpd, which comes as -1, is for ever.
    CHECK(leases[2].valid_seconds ==
          std::chrono::duration_cast<std::chrono::seconds>(DhcpSource::kInfiniteLease).count());
    CHECK(leases[3].ip.toString() == "fd00:2::5");
    CHECK(parseIpv6Leases(reply->view(), 2).size() == 2);
}

TEST_CASE("a reply without devices gives no leases", "[dhcp]") {
    const auto reply = BlobBuilder::fromJson(R"({"other":1})");
    REQUIRE(reply.has_value());
    CHECK(parseIpv6Leases(reply->view(), 100).empty());
}

/// The wall time at which the tests start, in seconds since the epoch.
constexpr int64_t kWallStart = 1'000'000;

/// The MAC address of the client of the tests.
const MacAddr kClient = MacAddr::parse("02:5a:11:22:33:44").value_or(MacAddr{});

/// The address of the client of the tests.
const IpAddr kClientIp = IpAddr::parse("192.168.1.200").value_or(IpAddr{});

/// A private ubusd with a fake dnsmasq, a lease file and a running source on manual time.
struct Env {
    /// Starts everything, or fails the test.
    Env()
        : loop(Uloop::create().value()),
          ubusd(test::PrivateUbusd::start().value()),
          server(UbusConnection::connect(ubusd->socketPath()).value()),
          client(UbusConnection::connect(ubusd->socketPath()).value()),
          clock(test::ManualClock::MonotonicTime{hours{1}},
                test::ManualClock::WallTime{seconds{kWallStart}}),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()),
          context{.core = core,
                  .timers = timers,
                  .clock = clock,
                  .config = ModuleConfig{.options = {{"lease_file", {dir.file("dhcp.leases")}}}}},
          source(*client) {
        core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        core.inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{}),
                                        IpPrefix::parse("fd00::1/64").value_or(IpPrefix{})},
                           .members = {}});
    }

    /// Writes the lease file with the line of the client that ends @p expiry seconds after the
    /// start, and the name @p hostname.
    void lease(int64_t expiry, const std::string& hostname = "laptop") const {
        dir.write("dhcp.leases", std::to_string(kWallStart + expiry) +
                                     " 02:5a:11:22:33:44 192.168.1.200 " + hostname + " *\n");
    }

    /// Serves `dhcp ipv6leases` with @p json on the server, and counts the calls.
    void serveLeases(const std::string& json) {
        std::vector<UbusObject::Method> methods;
        methods.push_back({"ipv6leases", [this, json](const BlobView&, BlobBuilder& reply) {
                               ++calls;
                               auto built = BlobBuilder::fromJson(json);
                               reply = std::move(built).value_or(BlobBuilder());
                               return UbusStatus::kOk;
                           }});
        odhcpd = UbusObject::add(*server, "dhcp", std::move(methods)).value_or(nullptr);
        REQUIRE(odhcpd != nullptr);
    }

    /// Makes the device of the client known, as the neighbour table would.
    void knowClient() {
        core.inventory.neighborSeen(kClient, IpAddr::parse("192.168.1.7").value_or(IpAddr{}),
                                    "br-lan");
    }

    /// Starts the source, whose first read is done at once.
    void start() { REQUIRE(source.start(context).has_value()); }

    /// Makes the fake dnsmasq tell about an acknowledged lease.
    void ack() {
        if (!dnsmasq) {
            dnsmasq = test::NotifyingUbusObject::add(*server, "dnsmasq").value_or(nullptr);
            REQUIRE(dnsmasq != nullptr);
            test::runFor(milliseconds{100});
        }
        dnsmasq->notify("dhcp.ack", BlobBuilder());
        test::runFor(milliseconds{100});
    }

    /// Stops the source and removes the fake dnsmasq, then lets the loop deliver what that queued.
    void finish() {
        source.stop();
        dnsmasq.reset();
        odhcpd.reset();
        test::settleUbus();
    }

    /// Returns a counter of the source.
    uint64_t counter(const std::string& name) const {
        const auto counters = source.status().counters;
        const auto found = counters.find(name);
        return found == counters.end() ? 0 : found->second;
    }

    std::unique_ptr<Uloop> loop;                         ///< Lives longest.
    std::unique_ptr<test::PrivateUbusd> ubusd;           ///< The bus.
    std::unique_ptr<UbusConnection> server;              ///< Serves the fake dnsmasq.
    std::unique_ptr<UbusConnection> client;              ///< Listens.
    test::TempDir dir;                                   ///< Holds the lease file.
    test::ManualClock clock;                             ///< Time of the Core and the source.
    test::ManualTimerFactory timers{clock};              ///< Timers of the Core and the source.
    Core core;                                           ///< Receives the observations.
    Context context;                                     ///< What the source runs with.
    DhcpSource source;                                   ///< Under test.
    std::unique_ptr<test::NotifyingUbusObject> dnsmasq;  ///< The fake dnsmasq.
    std::unique_ptr<UbusObject> odhcpd;                  ///< The fake odhcpd.
    int calls = 0;                                       ///< How often the leases were asked for.
};

TEST_CASE("the first read does not mark presence", "[dhcp]") {
    Env env;
    env.lease(3600);
    env.knowClient();
    const TimePoint seen = env.core.inventory.device(kClient)->last_seen;
    env.clock.advance(seconds{30});
    env.start();

    CHECK(env.counter("leases") == 1);
    CHECK(env.counter("observed") == 0);
    const Device* device = env.core.inventory.device(kClient);
    REQUIRE(device != nullptr);
    CHECK(device->last_seen == seen);
    REQUIRE(device->lease.has_value());
    const Lease current = device->lease.value_or(Lease{});
    CHECK(current.ip == kClientIp);
    CHECK(current.expires ==
          env.clock.fromWall(test::ManualClock::WallTime{seconds{kWallStart + 3600}}));
    CHECK(env.core.inventory.displayName(kClient) == "laptop");
    CHECK(env.source.status().last_data.has_value());
    env.finish();
}

TEST_CASE("the first read ignores a device that is not known", "[dhcp]") {
    Env env;
    env.lease(3600);
    env.start();
    CHECK(env.core.inventory.devices().size() == 0);
    CHECK(env.counter("leases") == 1);
    env.finish();
}

TEST_CASE("the source provides the leases", "[dhcp]") {
    Env env;
    CHECK(env.source.inputs() == std::vector<Input>{Input::kLeases});
}

TEST_CASE("a new lease is presence, an unchanged one is not, a renewed one is", "[dhcp]") {
    Env env;
    env.dir.write("dhcp.leases", "");
    env.start();
    CHECK(env.counter("leases") == 0);

    env.lease(3600);
    env.timers.advance(DhcpSource::kPollInterval);
    const Device* device = env.core.inventory.device(kClient);
    REQUIRE(device != nullptr);
    CHECK(env.counter("observed") == 1);
    const TimePoint first = device->last_seen;

    // Nothing changed, so the device is not seen again.
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.counter("observed") == 1);
    CHECK(env.core.inventory.device(kClient)->last_seen == first);

    // The client renewed.
    env.lease(7200);
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.counter("observed") == 2);
    CHECK(env.core.inventory.device(kClient)->last_seen > first);

    // The lease is gone from the file, and the device stays as it is. The lease is remembered
    // until it runs out.
    env.dir.write("dhcp.leases", "");
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.counter("leases") == 1);
    CHECK(env.core.inventory.device(kClient) != nullptr);
    env.timers.advance(std::chrono::hours{2});
    CHECK(env.counter("leases") == 0);
    env.finish();
}

TEST_CASE("a device that another source creates later gets its lease from the unchanged file",
          "[dhcp]") {
    Env env;
    env.lease(3600);
    env.start();
    CHECK(env.core.inventory.device(kClient) == nullptr);

    env.knowClient();
    env.timers.advance(DhcpSource::kPollInterval);
    const Device* device = env.core.inventory.device(kClient);
    REQUIRE(device != nullptr);
    REQUIRE(device->lease.has_value());
    CHECK(device->lease.value_or(Lease{}).ip == kClientIp);
    CHECK(env.core.inventory.displayName(kClient) == "laptop");
    CHECK(env.counter("observed") == 0);
    env.finish();
}

TEST_CASE("a new hostname with the same expiry is applied", "[dhcp]") {
    Env env;
    env.lease(3600, "laptop");
    env.knowClient();
    env.start();
    CHECK(env.core.inventory.displayName(kClient) == "laptop");
    const TimePoint seen = env.core.inventory.device(kClient)->last_seen;

    env.lease(3600, "desktop");
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.core.inventory.displayName(kClient) == "desktop");
    CHECK(env.counter("observed") == 0);

    // A name that comes back is the newest again.
    env.lease(3600, "laptop");
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.core.inventory.displayName(kClient) == "laptop");
    CHECK(env.core.inventory.device(kClient)->last_seen == seen);
    env.finish();
}

TEST_CASE("a lease line that did not change does not refresh last_seen", "[dhcp]") {
    Env env;
    env.lease(3600);
    env.knowClient();
    env.start();
    const TimePoint seen = env.core.inventory.device(kClient)->last_seen;

    env.clock.advance(seconds{30});
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.core.inventory.device(kClient)->last_seen == seen);
    env.finish();
}

TEST_CASE("an empty read between two reads does not make the leases observed", "[dhcp]") {
    Env env;
    env.knowClient();
    env.lease(3600);
    env.start();
    // dnsmasq rewrites the file in place, so a read can see it empty.
    env.dir.write("dhcp.leases", "");
    env.timers.advance(DhcpSource::kPollInterval);
    env.lease(3600);
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.counter("observed") == 0);
    CHECK(env.counter("leases") == 1);
    env.finish();
}

TEST_CASE("a lease without an end is not renewed by every read", "[dhcp]") {
    Env env;
    env.knowClient();
    env.lease(-kWallStart);
    env.start();
    env.timers.advance(DhcpSource::kPollInterval);
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.counter("observed") == 0);
    env.finish();
}

TEST_CASE("a dhcp.ack makes the source read the file a second later, once", "[dhcp]") {
    Env env;
    env.dir.write("dhcp.leases", "");
    env.start();
    env.lease(3600);

    env.ack();
    env.ack();
    env.ack();
    CHECK(env.counter("notifications") == 3);
    CHECK(env.core.inventory.device(kClient) == nullptr);
    env.timers.advance(DhcpSource::kAckDelay);
    CHECK(env.core.inventory.device(kClient) != nullptr);
    CHECK(env.counter("observed") == 1);
    env.finish();
}

TEST_CASE("another notification of dnsmasq is ignored", "[dhcp]") {
    Env env;
    env.dir.write("dhcp.leases", "");
    env.start();
    env.lease(3600);
    env.ack();
    env.dnsmasq->notify("dhcp.release", BlobBuilder());
    test::runFor(milliseconds{100});
    CHECK(env.counter("notifications") == 1);
    env.finish();
}

TEST_CASE("a lease without an end ends in ten years", "[dhcp]") {
    Env env;
    env.knowClient();
    env.lease(-kWallStart);
    env.start();
    const Device* device = env.core.inventory.device(kClient);
    REQUIRE(device->lease.has_value());
    const Lease current = device->lease.value_or(Lease{});
    CHECK(current.expires == env.clock.monotonicNow() + DhcpSource::kInfiniteLease);
    env.finish();
}

TEST_CASE("a lease that ends beyond ten years is cut to ten years", "[dhcp]") {
    Env env;
    env.knowClient();
    env.lease(int64_t{4'000'000'000});
    env.start();
    const Device* device = env.core.inventory.device(kClient);
    REQUIRE(device->lease.has_value());
    const Lease current = device->lease.value_or(Lease{});
    CHECK(current.expires == env.clock.monotonicNow() + DhcpSource::kInfiniteLease);
    env.finish();
}

TEST_CASE("a lease file that cannot be read is counted and the source recovers", "[dhcp]") {
    Env env;
    env.serveLeases(R"({"device":{}})");
    env.start();
    CHECK(env.counter("read_failures") == 1);
    CHECK(env.source.status().message == "cannot read " + env.dir.file("dhcp.leases"));
    CHECK_FALSE(env.source.status().last_data.has_value());

    env.lease(3600);
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.source.status().message.empty());
    CHECK(env.counter("leases") == 1);
    CHECK(env.counter("read_failures") == 1);
    env.finish();
}

TEST_CASE("the first read after a restart is not presence", "[dhcp]") {
    Env env;
    env.dir.write("dhcp.leases", "");
    env.start();
    env.source.stop();
    CHECK(env.source.status().state == ModuleState::kStopped);

    env.lease(3600);
    env.start();
    CHECK(env.core.inventory.devices().size() == 0);
    CHECK(env.counter("observed") == 0);
    env.finish();
}

/// The reply of odhcpd with one lease of the client of the tests, for the DUID @p duid.
std::string v6Reply(const std::string& duid) {
    return R"({"device":{"br-lan":{"leases":[{"duid":")" + duid +
           R"(","hostname":"phone","valid":3000,"ipv6-addr":[{"address":"fd00::5"}]}]}}})";
}

TEST_CASE("a DHCPv6 lease updates the known device without marking presence", "[dhcp]") {
    Env env;
    env.knowClient();
    env.dir.write("dhcp.leases", "");
    env.serveLeases(v6Reply("00030001025a11223344"));
    const TimePoint seen = env.core.inventory.device(kClient)->last_seen;
    env.clock.advance(seconds{30});
    env.start();
    test::runFor(milliseconds{200});

    CHECK(env.calls == 1);
    CHECK(env.counter("v6_leases") == 1);
    CHECK(env.source.status().message.empty());
    const Device* device = env.core.inventory.device(kClient);
    const IpAddr address = IpAddr::parse("fd00::5").value_or(IpAddr{});
    CHECK(device->leases.find(address) != nullptr);
    CHECK(device->last_seen == seen);
    CHECK_FALSE(device->lease.has_value());
    CHECK(env.core.inventory.displayName(kClient) == "phone");
    CHECK_FALSE(env.core.inventory.owner(address).has_value());

    env.timers.advance(DhcpSource::kPollInterval);
    test::runFor(milliseconds{200});
    CHECK(env.calls == 2);
    env.finish();
}

TEST_CASE("a DHCPv6 lease of an unknown device is skipped", "[dhcp]") {
    Env env;
    env.dir.write("dhcp.leases", "");
    env.serveLeases(v6Reply("00030001025a11223344"));
    env.start();
    test::runFor(milliseconds{200});
    CHECK(env.counter("v6_leases") == 1);
    CHECK(env.core.inventory.devices().size() == 0);
    env.finish();
}

TEST_CASE("a reload moves the source to another lease file", "[dhcp]") {
    Env env;
    env.lease(3600);
    env.start();
    CHECK(env.counter("leases") == 1);

    env.dir.write("other.leases", "");
    env.source.reload(ModuleConfig{.options = {{"lease_file", {env.dir.file("other.leases")}}}});
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.source.status().message.empty());
    CHECK(env.counter("read_failures") == 0);

    env.source.reload(ModuleConfig{.options = {{"lease_file", {env.dir.file("missing.leases")}}}});
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.source.status().message == "cannot read " + env.dir.file("missing.leases"));
    env.finish();
}

TEST_CASE("a lease in the file of a reload is not presence", "[dhcp]") {
    Env env;
    env.knowClient();
    env.lease(3600);
    env.start();
    const TimePoint seen = env.core.inventory.device(kClient)->last_seen;

    env.dir.write("other.leases",
                  std::to_string(kWallStart + 7200) + " 02:5a:11:22:33:44 192.168.1.200 other *\n");
    env.source.reload(ModuleConfig{.options = {{"lease_file", {env.dir.file("other.leases")}}}});
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.counter("leases") == 1);
    CHECK(env.counter("observed") == 0);
    CHECK(env.core.inventory.device(kClient)->last_seen == seen);
    env.finish();
}

TEST_CASE("a DHCPv6 lease without a hardware address goes to the owner of the address", "[dhcp]") {
    Env env;
    env.knowClient();
    env.core.inventory.neighborSeen(kClient, IpAddr::parse("fd00::5").value_or(IpAddr{}), "br-lan");
    env.dir.write("dhcp.leases", "");
    env.serveLeases(v6Reply("0002000000090102"));
    env.start();
    test::runFor(milliseconds{200});
    CHECK(env.core.inventory.displayName(kClient) == "phone");
    CHECK(env.core.inventory.device(kClient)->leases.find(
              IpAddr::parse("fd00::5").value_or(IpAddr{})) != nullptr);
    env.finish();
}

TEST_CASE("a DHCPv6 lease goes to the owner of the address, not to the DUID", "[dhcp]") {
    Env env;
    env.knowClient();
    const MacAddr other = MacAddr::parse("02:5a:11:22:33:55").value_or(MacAddr{});
    env.core.inventory.neighborSeen(other, IpAddr::parse("fd00::5").value_or(IpAddr{}), "br-lan");
    env.dir.write("dhcp.leases", "");
    env.serveLeases(v6Reply("00030001025a11223344"));
    env.start();
    test::runFor(milliseconds{200});
    const IpAddr address = IpAddr::parse("fd00::5").value_or(IpAddr{});
    CHECK(env.core.inventory.device(other)->leases.find(address) != nullptr);
    CHECK(env.core.inventory.device(kClient)->leases.find(address) == nullptr);
    env.finish();
}

TEST_CASE("a router without odhcpd gets neither a message nor a failure", "[dhcp]") {
    Env env;
    env.dir.write("dhcp.leases", "");
    env.start();
    CHECK(env.source.status().message.empty());
    CHECK(env.counter("v6_leases") == 0);
    CHECK(env.counter("call_failures") == 0);
    env.finish();
}

TEST_CASE("an odhcpd that refuses the question is counted", "[dhcp]") {
    Env env;
    env.dir.write("dhcp.leases", "");
    std::vector<UbusObject::Method> methods;
    methods.push_back({"ipv6leases", [](const BlobView&, BlobBuilder&) {
                           return UbusStatus::kPermissionDenied;
                       }});
    env.odhcpd = UbusObject::add(*env.server, "dhcp", std::move(methods)).value_or(nullptr);
    REQUIRE(env.odhcpd != nullptr);
    env.start();
    test::runFor(milliseconds{200});
    CHECK(env.counter("call_failures") == 1);
    CHECK(env.source.status().message == "odhcpd refused the question");
    env.finish();
}

TEST_CASE("a lease file that is given several times is ignored", "[dhcp]") {
    Env env;
    env.lease(3600);
    env.start();
    REQUIRE(env.counter("leases") == 1);

    // The default file is read again only at the next poll, so no lease of it is counted yet.
    const std::string file = env.dir.file("dhcp.leases");
    env.source.reload(ModuleConfig{.options = {{"lease_file", {file, file}}}});
    CHECK(env.source.status().message == "ignored options: lease_file");
    CHECK(env.counter("leases") == 0);

    env.source.reload(ModuleConfig{.options = {{"lease_file", {env.dir.file("dhcp.leases")}}}});
    env.timers.advance(DhcpSource::kPollInterval);
    CHECK(env.source.status().message.empty());
    CHECK(env.counter("leases") == 1);
    env.finish();
}

TEST_CASE("the messages about the file and odhcpd are shown together", "[dhcp]") {
    Env env;
    std::vector<UbusObject::Method> methods;
    methods.push_back({"ipv6leases", [](const BlobView&, BlobBuilder&) {
                           return UbusStatus::kPermissionDenied;
                       }});
    env.odhcpd = UbusObject::add(*env.server, "dhcp", std::move(methods)).value_or(nullptr);
    REQUIRE(env.odhcpd != nullptr);
    env.start();
    test::runFor(milliseconds{200});
    CHECK(env.source.status().message ==
          "cannot read " + env.dir.file("dhcp.leases") + ". odhcpd refused the question");
    env.finish();
}

TEST_CASE("the message about the option comes first", "[dhcp]") {
    Env env;
    std::vector<UbusObject::Method> methods;
    methods.push_back({"ipv6leases", [](const BlobView&, BlobBuilder&) {
                           return UbusStatus::kPermissionDenied;
                       }});
    env.odhcpd = UbusObject::add(*env.server, "dhcp", std::move(methods)).value_or(nullptr);
    REQUIRE(env.odhcpd != nullptr);
    env.context.config = ModuleConfig{.options = {{"lease_file", {"/a", "/b"}}}};
    env.start();
    test::runFor(milliseconds{200});
    const std::string message = env.source.status().message;
    CHECK(message.starts_with("ignored options: lease_file"));
    CHECK(message.ends_with("odhcpd refused the question"));
    env.finish();
}

}  // namespace
}  // namespace marmot
