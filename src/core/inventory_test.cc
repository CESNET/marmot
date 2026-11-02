#include "core/inventory.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/subject.h"
#include "core/tuning.h"
#include "tests/support/event_recorder.h"
#include "tests/support/manual_clock.h"

namespace marmot {
namespace {

using std::chrono::minutes;
using std::chrono::seconds;
using test::EventRecorder;
using test::ManualClock;

Duration days(int count) { return std::chrono::hours{24 * count}; }

MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x00, 0x11, 0x22, 0x33, 0x44, last}}; }

IpAddr ip(std::string_view text) { return IpAddr::parse(text).value_or(IpAddr{}); }

UserAnnotation note(std::string name, bool important = false) {
    return UserAnnotation{.name = std::move(name), .important = important, .description = ""};
}

WifiStation station(std::string ap_iface, std::string ssid = "") {
    return WifiStation{
        .ap_iface = std::move(ap_iface), .ssid = std::move(ssid), .signal_dbm = 0, .rate_kbps = 0};
}

LinkState link(bool carrier) {
    return LinkState{.carrier = carrier, .speed_mbps = 0, .duplex = Duplex::kUnknown};
}

Counters64 counters(uint64_t rx_bytes) {
    Counters64 result;
    result.rx_bytes = rx_bytes;
    return result;
}

InterfaceState interfaceState(const std::string& network, bool up, const std::string& prefix) {
    InterfaceState state{
        .network = network, .device = "eth-" + network, .up = up, .prefixes = {}, .members = {}};
    if (!prefix.empty()) {
        state.prefixes.push_back(IpPrefix::parse(prefix).value_or(IpPrefix{}));
    }
    return state;
}

PortRef routerPort(std::string name) { return PortRef{.switch_id = "", .name = std::move(name)}; }

PortRef switchPort(std::string name) {
    return PortRef{.switch_id = "sw1", .name = std::move(name)};
}

/// Returns what @p source observed about @p device, or nullptr if nothing.
const OsFindings* osOf(const Device& device, OsSource source) {
    const auto& slot = device.os[static_cast<size_t>(source)];
    return slot ? &*slot : nullptr;
}

/// An Inventory with a monitored `lan` (br-lan, lan1..lan4, 192.168.1.1/24).
struct Fixture {
    explicit Fixture(size_t max_devices = 100) : Fixture(Limits{.max_devices = max_devices}) {}

    explicit Fixture(Limits limits) : inventory(clock, bus, limits), events(bus) {
        inventory.setRemovalHook([this](const Subject& subject) { removed.push_back(subject); });
        inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        InterfaceState lan = interfaceState("lan", true, "192.168.1.1/24");
        lan.device = "br-lan";
        lan.members = {"lan1", "lan2", "lan3", "lan4"};
        inventory.interfaceState(lan);
        events.clear();
    }

    void advance(Duration duration) { clock.advance(duration); }

    ManualClock clock;
    EventBus bus;
    Inventory inventory;
    EventRecorder events;
    std::vector<Subject> removed;  ///< What the removal hook was told, in order.
};

/// A lease that expires in an hour, without client ID.
LeaseObservation lease(const Fixture& f, std::string_view address, std::string_view hostname = "") {
    return LeaseObservation{.ip = ip(address),
                            .hostname = hostname,
                            .client_id = "",
                            .expires = f.clock.monotonicNow() + std::chrono::hours{1}};
}

TEST_CASE("setLimits raises the device limit at once and a lower one removes nothing",
          "[inventory]") {
    Fixture f(Limits{.max_devices = 1});
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(f.inventory.devices().size() == 1);
    CHECK(f.inventory.devicesDropped() == 1);

    f.inventory.setLimits(Limits{.max_devices = 3});
    f.inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    f.inventory.neighborSeen(mac(3), ip("192.168.1.12"), "br-lan");
    CHECK(f.inventory.devices().size() == 3);

    f.inventory.setLimits(Limits{.max_devices = 1});
    CHECK(f.inventory.devices().size() == 3);
}

TEST_CASE("new devices are refused, not evicted, while above a lowered limit", "[inventory]") {
    Fixture f(Limits{.max_devices = 3});
    for (uint8_t last = 1; last <= 3; ++last) {
        f.inventory.neighborSeen(mac(last), ip("192.168.1.10"), "br-lan");
        f.advance(minutes{20});
        f.inventory.expire();
    }
    f.inventory.setLimits(Limits{.max_devices = 1});
    f.inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");
    CHECK(f.inventory.devices().size() == 3);
    CHECK(f.inventory.device(mac(4)) == nullptr);
    CHECK(f.inventory.devicesDropped() == 1);

    // At exactly the limit the usual eviction applies again.
    REQUIRE(f.inventory.forgetDevice(mac(1)));
    REQUIRE(f.inventory.forgetDevice(mac(2)));
    f.inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");
    CHECK(f.inventory.device(mac(3)) == nullptr);
    CHECK(f.inventory.device(mac(4)) != nullptr);
    CHECK(f.inventory.devices().size() == 1);
}

TEST_CASE("an annotation can be removed without the device", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    CHECK(f.inventory.annotate(mac(1), note("Alice")));
    CHECK(f.inventory.removeAnnotation(mac(1)));
    CHECK_FALSE(f.inventory.removeAnnotation(mac(1)));
    CHECK(f.inventory.device(mac(1)) != nullptr);
    CHECK(f.inventory.annotations().empty());
}

TEST_CASE("a neighbour entry creates an online device and publishes its events", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");

    REQUIRE(f.events.added.size() == 1);
    CHECK(f.events.added[0].mac == mac(1));
    REQUIRE(f.events.presence.size() == 1);
    CHECK_FALSE(f.events.presence[0].before.has_value());
    CHECK(f.events.presence[0].online);
    REQUIRE(f.events.assigned.size() == 1);
    CHECK(f.events.assigned[0].ip == ip("192.168.1.10"));
    CHECK(f.inventory.owner(ip("192.168.1.10")) == mac(1));

    const Device* device = f.inventory.device(mac(1));
    REQUIRE(device != nullptr);
    CHECK(device->online.current() == true);
    CHECK(device->first_seen == f.clock.monotonicNow());

    // A repeat changes nothing and publishes nothing.
    f.events.clear();
    f.advance(seconds{30});
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    CHECK(f.events.added.empty());
    CHECK(f.events.presence.empty());
    CHECK(f.events.assigned.empty());
    CHECK(f.inventory.device(mac(1))->last_seen == f.clock.monotonicNow());
}

TEST_CASE("the monitored networks are the ones that were set", "[inventory]") {
    Fixture f;
    CHECK(f.inventory.monitoredNetworks() == std::vector<NetworkName>{NetworkName{.name = "lan"}});
    f.inventory.setMonitoredNetworks({});
    CHECK(f.inventory.monitoredNetworks().empty());
}

TEST_CASE("observations outside the monitored networks are dropped", "[inventory]") {
    Fixture f;
    SECTION("neighbour on an unknown netdev") {
        f.inventory.neighborSeen(mac(1), ip("10.0.0.5"), "wan");
    }
    SECTION("forwarding table entry on an unmonitored router port") {
        f.inventory.fdbEntry(mac(1), routerPort("eth9"));
    }
    SECTION("lease outside the monitored prefixes") {
        f.inventory.leaseSeen(mac(1), lease(f, "10.0.0.5", "host"));
    }
    SECTION("Wi-Fi station on an unmonitored AP interface") {
        f.inventory.wifiStation(mac(1), station("phy9-ap0"));
    }
    CHECK(f.inventory.devices().size() == 0);
    CHECK(f.events.added.empty());
}

TEST_CASE("observations on the bridge, its members and in its prefix are kept", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    f.inventory.neighborSeen(mac(2), ip("192.168.1.12"), "lan3");
    f.inventory.fdbEntry(mac(3), routerPort("lan1"));
    f.inventory.leaseSeen(mac(4), lease(f, "192.168.1.14"));
    f.inventory.wifiStation(mac(5), station("lan2"));
    // IPv6 link-local addresses are kept when the netdev is monitored.
    f.inventory.neighborSeen(mac(6), ip("fe80::1"), "br-lan");
    CHECK(f.inventory.devices().size() == 6);
}

TEST_CASE("switch ports are always monitored", "[inventory]") {
    Fixture f;
    f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/1"));
    CHECK(f.inventory.device(mac(1)) != nullptr);
}

TEST_CASE("traffic is kept only for an address in a monitored prefix", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.advance(seconds{5});
    f.inventory.trafficSeen(mac(1), ip("8.8.8.8"));
    CHECK(f.inventory.device(mac(1))->last_seen != f.clock.monotonicNow());
    f.inventory.trafficSeen(mac(1), ip("192.168.1.10"));
    CHECK(f.inventory.device(mac(1))->last_seen == f.clock.monotonicNow());
}

TEST_CASE("an address moves to the device that reports it and the old one keeps the history",
          "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.advance(seconds{10});
    f.inventory.neighborSeen(mac(2), ip("192.168.1.10"), "br-lan");

    CHECK(f.inventory.owner(ip("192.168.1.10")) == mac(2));
    REQUIRE(f.events.assigned.size() == 2);
    CHECK(f.events.assigned[1].mac == mac(2));
    CHECK(f.inventory.device(mac(1))->addrs.find(ip("192.168.1.10")) != nullptr);

    // A lease for the new owner is not a move.
    f.events.clear();
    f.inventory.leaseSeen(mac(2), lease(f, "192.168.1.10"));
    CHECK(f.events.assigned.empty());
}

TEST_CASE("traffic never changes the owner of an address", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.neighborSeen(mac(2), ip("192.168.1.20"), "br-lan");
    f.events.clear();

    f.inventory.trafficSeen(mac(2), ip("192.168.1.10"));

    CHECK(f.inventory.owner(ip("192.168.1.10")) == mac(1));
    CHECK(f.inventory.device(mac(2))->addrs.find(ip("192.168.1.10")) == nullptr);
    CHECK(f.events.assigned.empty());
}

TEST_CASE("traffic from an unknown device creates nothing", "[inventory]") {
    Fixture f;
    f.inventory.trafficSeen(mac(1), ip("192.168.1.10"));
    CHECK(f.inventory.devices().size() == 0);
}

TEST_CASE("an address evicted from a device history leaves the index", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.100"), "br-lan");
    for (uint8_t i = 1; i <= kMaxAddrs; ++i) {
        f.advance(seconds{1});
        f.inventory.neighborSeen(mac(1), ip("192.168.1." + std::to_string(100 + i)), "br-lan");
    }
    CHECK(f.inventory.device(mac(1))->addrs.size() == kMaxAddrs);
    CHECK_FALSE(f.inventory.owner(ip("192.168.1.100")).has_value());
    CHECK(f.inventory.owner(ip("192.168.1.108")) == mac(1));
}

TEST_CASE("a lease sets the current IPv4 lease, the history, the client ID and the name",
          "[inventory]") {
    Fixture f;
    const TimePoint expires = f.clock.monotonicNow() + std::chrono::hours{12};
    LeaseObservation observation = lease(f, "192.168.1.10", "laptop");
    observation.client_id = "client-1";
    observation.expires = expires;
    f.inventory.leaseSeen(mac(1), observation);

    const Device* device = f.inventory.device(mac(1));
    REQUIRE(device != nullptr);
    const Lease current = device->lease.value_or(Lease{});
    CHECK(device->lease.has_value());
    CHECK(current.ip == ip("192.168.1.10"));
    CHECK(current.expires == expires);
    CHECK(device->leases.find(ip("192.168.1.10")) != nullptr);
    CHECK(device->client_id == "client-1");
    CHECK(f.inventory.displayName(mac(1)) == "laptop");
    CHECK(f.events.presence.size() == 1);
}

TEST_CASE("a lease that is not observed does not create a device or mark presence", "[inventory]") {
    Fixture f;
    LeaseObservation observation = lease(f, "192.168.1.10", "laptop");
    observation.observed = false;
    f.inventory.leaseSeen(mac(1), observation);
    CHECK(f.inventory.devices().size() == 0);
    CHECK(f.events.added.empty());

    f.inventory.fdbEntry(mac(1), routerPort("lan1"));
    f.clock.advance(std::chrono::hours{2});
    const std::optional<bool> before = f.inventory.device(mac(1))->online.current();
    const TimePoint seen = f.inventory.device(mac(1))->last_seen;
    observation.client_id = "client-1";
    f.inventory.leaseSeen(mac(1), observation);

    const Device* device = f.inventory.device(mac(1));
    CHECK(device->last_seen == seen);
    CHECK(device->online.current() == before);
    CHECK(device->lease.has_value());
    CHECK(device->leases.find(ip("192.168.1.10")) != nullptr);
    CHECK(device->client_id == "client-1");
    CHECK(f.inventory.displayName(mac(1)) == "laptop");
    CHECK_FALSE(f.inventory.owner(ip("192.168.1.10")).has_value());
}

TEST_CASE("a lease that is not observed leaves the times of the known leases and names",
          "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.leaseSeen(mac(1), lease(f, "192.168.1.10", "laptop"));
    const TimePoint exchange = f.clock.monotonicNow();
    f.clock.advance(std::chrono::hours{1});

    LeaseObservation read = lease(f, "192.168.1.10", "laptop");
    read.observed = false;
    f.inventory.leaseSeen(mac(1), read);
    const Device* device = f.inventory.device(mac(1));
    const auto* known = device->leases.find(ip("192.168.1.10"));
    REQUIRE(known != nullptr);
    CHECK(known->last_seen == exchange);

    // A lease and a name that are missing are added, with the time of the read.
    LeaseObservation other = lease(f, "192.168.1.11", "tablet");
    other.observed = false;
    f.inventory.leaseSeen(mac(1), other);
    const auto* added = device->leases.find(ip("192.168.1.11"));
    REQUIRE(added != nullptr);
    CHECK(added->last_seen == f.clock.monotonicNow());
    CHECK(f.inventory.displayName(mac(1)) == "tablet");
}

TEST_CASE("a lease without a client ID keeps the known one", "[inventory]") {
    Fixture f;
    LeaseObservation observation = lease(f, "192.168.1.10", "laptop");
    observation.client_id = "client-1";
    f.inventory.leaseSeen(mac(1), observation);
    observation.client_id = "";
    f.inventory.leaseSeen(mac(1), observation);
    CHECK(f.inventory.device(mac(1))->client_id == "client-1");
}

TEST_CASE("an IPv6 lease does not become the current lease", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.interfaceState(interfaceState("lan", true, "fd00::1/64"));
    f.inventory.leaseSeen(mac(1), lease(f, "fd00::5"));
    const Device* device = f.inventory.device(mac(1));
    CHECK_FALSE(device->lease.has_value());
    CHECK(device->leases.find(ip("fd00::5")) != nullptr);
}

TEST_CASE("untrusted strings are cut at a UTF-8 character boundary", "[inventory]") {
    Fixture f;
    // 63 ASCII bytes and a 2-byte character: the character would end at byte 65.
    const std::string name = std::string(63, 'a') + "\xC3\xA9";
    LeaseObservation observation = lease(f, "192.168.1.10", name);
    observation.client_id = name;
    f.inventory.leaseSeen(mac(1), observation);
    const Device* device = f.inventory.device(mac(1));
    CHECK(device->client_id == std::string(63, 'a'));
    CHECK(f.inventory.displayName(mac(1)) == std::string(63, 'a'));

    const std::string banner = std::string(127, 'b') + "\xE2\x82\xAC";
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, banner);
    const ServiceInfo* service = device->services.find(22);
    REQUIRE(service != nullptr);
    CHECK(service->banner == std::string(127, 'b'));

    f.inventory.wifiStation(mac(1), station("lan1", name));
    CHECK(device->wifi.value_or(WifiStation{}).ssid == std::string(63, 'a'));
}

TEST_CASE("the display name prefers the user's name, then DHCP, mDNS, NetBIOS and SSDP",
          "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    CHECK(f.inventory.displayName(mac(1)) == mac(1).toString());

    f.inventory.nameSeen(mac(1), Name{.source = NameSource::kSsdp, .text = "ssdp"});
    CHECK(f.inventory.displayName(mac(1)) == "ssdp");
    f.inventory.nameSeen(mac(1), Name{.source = NameSource::kMdns, .text = "mdns-old"});
    f.advance(seconds{1});
    f.inventory.nameSeen(mac(1), Name{.source = NameSource::kMdns, .text = "mdns-new"});
    CHECK(f.inventory.displayName(mac(1)) == "mdns-new");
    f.inventory.nameSeen(mac(1), Name{.source = NameSource::kDhcp, .text = "dhcp"});
    CHECK(f.inventory.displayName(mac(1)) == "dhcp");

    CHECK(f.inventory.annotate(mac(1), note("Alice's phone")));
    CHECK(f.inventory.displayName(mac(1)) == "Alice's phone");
    // An annotation without a name leaves the discovered one.
    CHECK(f.inventory.annotate(mac(1), note("", true)));
    CHECK(f.inventory.displayName(mac(1)) == "dhcp");
    CHECK(f.inventory.important(mac(1)));
    CHECK_FALSE(f.inventory.important(mac(2)));
}

TEST_CASE("names and services never create devices", "[inventory]") {
    Fixture f;
    f.inventory.nameSeen(mac(1), Name{.source = NameSource::kMdns, .text = "x"});
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 80, "");
    CHECK(f.inventory.devices().size() == 0);
    CHECK(f.events.service.empty());
}

TEST_CASE("a service counts only from the owner of an address in a monitored prefix",
          "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.neighborSeen(mac(2), ip("192.168.1.20"), "br-lan");

    // A routed connection: the MAC of the next hop with the address of a remote server.
    f.inventory.serviceSeen(mac(1), ip("8.8.8.8"), 443, "");
    // The address belongs to another device, or to none that is known.
    f.inventory.serviceSeen(mac(1), ip("192.168.1.20"), 22, "");
    f.inventory.serviceSeen(mac(1), ip("192.168.1.99"), 23, "");
    CHECK(f.inventory.device(mac(1))->services.size() == 0);
    CHECK(f.inventory.device(mac(2))->services.size() == 0);
    CHECK(f.events.service.empty());

    // A network that is no longer monitored gives no services.
    f.inventory.setMonitoredNetworks({});
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 80, "");
    CHECK(f.inventory.device(mac(1))->services.size() == 0);

    f.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 80, "");
    CHECK(f.inventory.device(mac(1))->services.size() == 1);
}

TEST_CASE("an empty banner keeps the known one", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "SSH-2.0-a");
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "");
    const Device* dev = f.inventory.device(mac(1));
    REQUIRE(dev != nullptr);
    const ServiceInfo* service = dev->services.find(22);
    REQUIRE(service != nullptr);
    CHECK(service->banner == "SSH-2.0-a");
}

TEST_CASE("OS observations count per label and per source", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.events.clear();
    const TimePoint first = f.clock.monotonicNow();

    f.inventory.osObserved(mac(1), OsSource::kTcp, "linux_like");
    f.advance(seconds{5});
    f.inventory.osObserved(mac(1), OsSource::kTcp, "linux_like");
    f.inventory.osObserved(mac(1), OsSource::kTcp, "windows_like");
    f.advance(seconds{5});
    f.inventory.osObserved(mac(1), OsSource::kTcp, std::nullopt);

    const Device* dev = f.inventory.device(mac(1));
    REQUIRE(dev != nullptr);
    const OsFindings* tcp = osOf(*dev, OsSource::kTcp);
    REQUIRE(tcp != nullptr);
    CHECK(tcp->since == first);
    CHECK(tcp->last_observed == first + seconds{10});
    CHECK(tcp->unmatched == 1);
    REQUIRE(tcp->labels.size() == 2);
    const OsObservation* linux_like = tcp->labels.find("linux_like");
    REQUIRE(linux_like != nullptr);
    CHECK(linux_like->count == 2);
    CHECK(linux_like->first == first);
    CHECK(linux_like->last == first + seconds{5});
    CHECK(tcp->labels.find("windows_like")->count == 1);
    CHECK(osOf(*dev, OsSource::kHttp) == nullptr);
    CHECK(osOf(*dev, OsSource::kSsh) == nullptr);
    CHECK(dev->last_seen == first);
    CHECK(f.events.presence.empty());
}

TEST_CASE("an OS observation of an unknown device is ignored", "[inventory]") {
    Fixture f;
    f.inventory.osObserved(mac(9), OsSource::kSsh, "openssh");
    CHECK(f.inventory.device(mac(9)) == nullptr);
}

TEST_CASE("an OS label is cut to a safe length", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.osObserved(mac(1), OsSource::kHttp, std::string(kMaxTextBytes + 10, 'a'));
    const OsFindings* http = osOf(*f.inventory.device(mac(1)), OsSource::kHttp);
    REQUIRE(http != nullptr);
    CHECK(http->labels.find(std::string(kMaxTextBytes, 'a')) != nullptr);
}

TEST_CASE("OS labels and sources expire after a week without observation", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.osObserved(mac(1), OsSource::kTcp, "old");
    f.inventory.osObserved(mac(1), OsSource::kSsh, "gone");
    f.advance(days(6));
    f.inventory.osObserved(mac(1), OsSource::kTcp, "fresh");
    f.advance(days(1) + seconds{1});
    f.inventory.expire();

    const Device* dev = f.inventory.device(mac(1));
    const OsFindings* tcp = osOf(*dev, OsSource::kTcp);
    REQUIRE(tcp != nullptr);
    CHECK(tcp->labels.find("old") == nullptr);
    CHECK(tcp->labels.find("fresh") != nullptr);
    CHECK(osOf(*dev, OsSource::kSsh) == nullptr);
}

TEST_CASE("OS labels expire only after more than a week", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.osObserved(mac(1), OsSource::kTcp, "old");
    f.advance(days(7));
    f.inventory.expire();
    CHECK(osOf(*f.inventory.device(mac(1)), OsSource::kTcp) != nullptr);
    f.advance(seconds{1});
    f.inventory.expire();
    CHECK(osOf(*f.inventory.device(mac(1)), OsSource::kTcp) == nullptr);
}

TEST_CASE("a source whose labels all expire stays while it is observed", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.osObserved(mac(1), OsSource::kTcp, "old");
    f.advance(days(6));
    f.inventory.osObserved(mac(1), OsSource::kTcp, std::nullopt);
    f.advance(days(2));
    f.inventory.expire();
    const OsFindings* tcp = osOf(*f.inventory.device(mac(1)), OsSource::kTcp);
    REQUIRE(tcp != nullptr);
    CHECK(tcp->labels.size() == 0);
    CHECK(tcp->unmatched == 1);
}

TEST_CASE("a ninth OS label replaces the one that was seen least recently", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    // A file may hold as many labels as the limit.
    Device loaded(mac(2));
    OsFindings& findings = loaded.os[static_cast<size_t>(OsSource::kTcp)].emplace();
    const TimePoint t0 = f.clock.monotonicNow();
    for (size_t i = 0; i < kMaxOsLabels; ++i) {
        findings.labels.insert(
            "label" + std::to_string(i),
            OsObservation{
                .count = 1, .first = t0, .last = t0 + seconds{static_cast<int64_t>(10 - i)}});
    }
    findings.last_observed = t0 + seconds{10};
    REQUIRE(f.inventory.restoreDevice(loaded));

    f.advance(seconds{20});
    f.inventory.osObserved(mac(2), OsSource::kTcp, "ninth");
    const OsFindings* tcp = osOf(*f.inventory.device(mac(2)), OsSource::kTcp);
    REQUIRE(tcp != nullptr);
    CHECK(tcp->labels.size() == kMaxOsLabels);
    CHECK(tcp->labels.find("ninth") != nullptr);
    // The last label has the oldest time.
    CHECK(tcp->labels.find("label7") == nullptr);
    CHECK(tcp->labels.find("label0") != nullptr);
}

TEST_CASE("the OS counts stop at their largest value", "[inventory]") {
    Fixture f;
    Device loaded(mac(2));
    OsFindings& findings = loaded.os[static_cast<size_t>(OsSource::kTcp)].emplace();
    findings.unmatched = UINT32_MAX;
    findings.labels.insert("full", OsObservation{.count = UINT32_MAX, .first = {}, .last = {}});
    REQUIRE(f.inventory.restoreDevice(loaded));
    f.inventory.osObserved(mac(2), OsSource::kTcp, std::nullopt);
    f.inventory.osObserved(mac(2), OsSource::kTcp, "full");
    const OsFindings* tcp = osOf(*f.inventory.device(mac(2)), OsSource::kTcp);
    REQUIRE(tcp != nullptr);
    CHECK(tcp->unmatched == UINT32_MAX);
    CHECK(tcp->labels.find("full")->count == UINT32_MAX);
}

TEST_CASE("restored OS labels are cut and merged like the new ones", "[inventory]") {
    Fixture f;
    Device loaded(mac(2));
    OsFindings& findings = loaded.os[static_cast<size_t>(OsSource::kTcp)].emplace();
    findings.labels.insert(std::string(70, 'a'),
                           OsObservation{.count = 1, .first = {}, .last = {}});
    findings.labels.insert(std::string(80, 'a'),
                           OsObservation{.count = 2, .first = {}, .last = {}});
    findings.labels.insert("short", OsObservation{.count = 3, .first = {}, .last = {}});
    REQUIRE(f.inventory.restoreDevice(loaded));
    const OsFindings* tcp = osOf(*f.inventory.device(mac(2)), OsSource::kTcp);
    REQUIRE(tcp != nullptr);
    CHECK(tcp->labels.size() == 2);
    CHECK(tcp->labels.find(std::string(kMaxTextBytes, 'a')) != nullptr);
    CHECK(tcp->labels.find("short") != nullptr);
}

TEST_CASE("models are kept with their service and times", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.events.clear();
    const DeviceModel tv{.service = "_airplay._tcp.local", .key = "model", .text = "AppleTV6,2"};
    const TimePoint first = f.clock.monotonicNow();
    f.inventory.modelSeen(mac(1), tv);
    f.advance(seconds{5});
    f.inventory.modelSeen(mac(1), tv);
    f.inventory.modelSeen(mac(1),
                          DeviceModel{.service = "_ipp._tcp.local", .key = "ty", .text = "X"});

    const Device* dev = f.inventory.device(mac(1));
    REQUIRE(dev != nullptr);
    CHECK(dev->models.size() == 2);
    const auto* entry = dev->models.find(tv);
    REQUIRE(entry != nullptr);
    CHECK(entry->first_seen == first);
    CHECK(entry->last_seen == first + seconds{5});
    CHECK(dev->last_seen == first);
    CHECK(f.events.presence.empty());
}

TEST_CASE("models of unknown devices and with an empty part are ignored", "[inventory]") {
    Fixture f;
    f.inventory.modelSeen(mac(9), DeviceModel{.service = "s", .key = "k", .text = "t"});
    CHECK(f.inventory.device(mac(9)) == nullptr);
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.modelSeen(mac(1), DeviceModel{.service = "", .key = "k", .text = "t"});
    f.inventory.modelSeen(mac(1), DeviceModel{.service = "s", .key = "", .text = "t"});
    f.inventory.modelSeen(mac(1), DeviceModel{.service = "s", .key = "k", .text = ""});
    CHECK(f.inventory.device(mac(1))->models.empty());
}

TEST_CASE("models are cut and bounded, and the least recent one goes", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.inventory.modelSeen(
        mac(1),
        DeviceModel{.service = "s", .key = "k", .text = std::string(kMaxTextBytes + 10, 'a')});
    CHECK(f.inventory.device(mac(1))->models.find(DeviceModel{
              .service = "s", .key = "k", .text = std::string(kMaxTextBytes, 'a')}) != nullptr);
    for (size_t i = 0; i < kMaxModels; ++i) {
        f.advance(seconds{1});
        f.inventory.modelSeen(mac(1),
                              DeviceModel{.service = "s", .key = "k", .text = std::to_string(i)});
    }
    const Device* dev = f.inventory.device(mac(1));
    CHECK(dev->models.size() == kMaxModels);
    CHECK(dev->models.find(DeviceModel{.service = "s", .key = "k", .text = "0"}) != nullptr);
}

TEST_CASE("restored models are cut and corrected like the names", "[inventory]") {
    Fixture f;
    const TimePoint loaded = f.clock.monotonicNow() - days(1);
    Device old_device(mac(1));
    old_device.models.restore(
        DeviceModel{.service = "s", .key = "k", .text = std::string(kMaxTextBytes + 5, 'b')},
        loaded, loaded);
    old_device.models.restore(DeviceModel{.service = "s", .key = "k", .text = ""}, loaded, loaded);
    REQUIRE(f.inventory.restoreDevice(old_device));
    f.inventory.correctTimes(seconds{100});
    const Device* dev = f.inventory.device(mac(1));
    REQUIRE(dev->models.size() == 1);
    const auto* entry = dev->models.find(
        DeviceModel{.service = "s", .key = "k", .text = std::string(kMaxTextBytes, 'b')});
    REQUIRE(entry != nullptr);
    CHECK(entry->first_seen == loaded - seconds{100});
}

TEST_CASE("a service is published once per newly opened port", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.events.clear();

    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "SSH-2.0");
    f.advance(seconds{5});
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "SSH-2.0-new");
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 80, "");

    REQUIRE(f.events.service.size() == 2);
    CHECK(f.events.service[0].tcp_port == 22);
    CHECK(f.events.service[1].tcp_port == 80);
    const ServiceInfo* ssh = f.inventory.device(mac(1))->services.find(22);
    CHECK(ssh->banner == "SSH-2.0-new");
    CHECK(ssh->last_seen - ssh->first_seen == seconds{5});
}

TEST_CASE("a router port is ignored as attachment while a switch port is fresh", "[inventory]") {
    Fixture f;
    f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
    REQUIRE(f.events.attachment.size() == 1);
    CHECK_FALSE(f.events.attachment[0].before.has_value());

    f.advance(minutes{2});
    f.events.clear();
    f.inventory.fdbEntry(mac(1), routerPort("lan1"));
    CHECK(f.events.attachment.empty());
    CHECK(f.inventory.device(mac(1))->attached.current() == switchPort("Gi1/0/3"));
    // The device was seen anyway.
    CHECK(f.inventory.device(mac(1))->last_seen == f.clock.monotonicNow());

    // The router port does not refresh the confirmation, so it is accepted after 5 minutes.
    f.advance(minutes{3});
    f.inventory.fdbEntry(mac(1), routerPort("lan1"));
    REQUIRE(f.events.attachment.size() == 1);
    CHECK(f.events.attachment[0].before == switchPort("Gi1/0/3"));
    CHECK(f.events.attachment[0].after == routerPort("lan1"));
}

TEST_CASE("a switch port report refreshes the confirmation", "[inventory]") {
    Fixture f;
    f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
    f.advance(minutes{4});
    f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
    f.advance(minutes{4});
    f.events.clear();
    f.inventory.fdbEntry(mac(1), routerPort("lan1"));
    CHECK(f.events.attachment.empty());
}

TEST_CASE("a Wi-Fi station attaches to its AP interface and can be dropped", "[inventory]") {
    Fixture f;
    f.inventory.wifiStation(
        mac(1),
        WifiStation{.ap_iface = "lan2", .ssid = "home", .signal_dbm = -55, .rate_kbps = 866});
    const Device* device = f.inventory.device(mac(1));
    CHECK(device->wifi.has_value());
    CHECK(device->wifi.value_or(WifiStation{}).signal_dbm == -55);
    REQUIRE(f.events.attachment.size() == 1);
    CHECK(f.events.attachment[0].after == routerPort("lan2"));

    f.inventory.wifiGone(mac(1), "lan2");
    CHECK_FALSE(device->wifi.has_value());
    f.inventory.wifiGone(mac(9), "lan2");
}

TEST_CASE("a Wi-Fi association is dropped only by the AP interface it is on", "[inventory]") {
    Fixture f;
    f.inventory.wifiStation(mac(1), station("lan2"));
    f.inventory.wifiStation(mac(1), station("lan3"));
    f.inventory.wifiGone(mac(1), "lan2");
    CHECK(f.inventory.device(mac(1))->wifi.has_value());
    f.inventory.wifiGone(mac(1), "lan3");
    CHECK_FALSE(f.inventory.device(mac(1))->wifi.has_value());
}

TEST_CASE("an interface without a device matches no netdev", "[inventory]") {
    Fixture f;
    f.inventory.interfaceState(
        InterfaceState{.network = "lan", .device = "", .up = false, .prefixes = {}, .members = {}});
    f.inventory.neighborSeen(mac(1), IpAddr::parse("192.168.1.7").value_or(IpAddr{}), "");
    CHECK(f.inventory.device(mac(1)) == nullptr);
}

TEST_CASE("the AP interface of an association is cut like the port", "[inventory]") {
    Fixture f;
    const std::string name(kMaxTextBytes + 10, 'a');
    InterfaceState lan = interfaceState("lan", true, "192.168.1.1/24");
    lan.device = "br-lan";
    lan.members = {name.substr(0, kMaxTextBytes)};
    f.inventory.interfaceState(lan);
    f.inventory.wifiStation(mac(1), station(name));
    const Device* device = f.inventory.device(mac(1));
    REQUIRE(device != nullptr);
    REQUIRE(device->wifi.has_value());
    CHECK(device->wifi.value_or(WifiStation{}).ap_iface == name.substr(0, kMaxTextBytes));
    f.inventory.wifiGone(mac(1), name);
    CHECK_FALSE(device->wifi.has_value());
}

TEST_CASE("a Wi-Fi association wins over a switch port report", "[inventory]") {
    Fixture f;
    SECTION("the association comes after the report") {
        f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
        f.events.clear();
        f.inventory.wifiStation(mac(1), station("lan2"));
        REQUIRE(f.events.attachment.size() == 1);
        CHECK(f.events.attachment[0].before == switchPort("Gi1/0/3"));
        CHECK(f.events.attachment[0].after == routerPort("lan2"));
        CHECK(f.inventory.device(mac(1))->attached.current() == routerPort("lan2"));
    }
    SECTION("the report comes after the association") {
        f.inventory.wifiStation(mac(1), station("lan2"));
        f.events.clear();
        f.advance(minutes{1});
        f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
        CHECK(f.events.attachment.empty());
        CHECK(f.inventory.device(mac(1))->attached.current() == routerPort("lan2"));
        CHECK(f.inventory.device(mac(1))->last_seen == f.clock.monotonicNow());
    }
    SECTION("roaming between two access points moves the attachment once") {
        f.inventory.wifiStation(mac(1), station("lan2"));
        f.events.clear();
        f.inventory.wifiStation(mac(1), station("lan3"));
        REQUIRE(f.events.attachment.size() == 1);
        CHECK(f.events.attachment[0].before == routerPort("lan2"));
        CHECK(f.events.attachment[0].after == routerPort("lan3"));
        CHECK(f.inventory.device(mac(1))->attached.current() == routerPort("lan3"));
    }
    SECTION("the report applies again after the association is gone") {
        f.inventory.wifiStation(mac(1), station("lan2"));
        f.inventory.wifiGone(mac(1), "lan2");
        f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
        REQUIRE_FALSE(f.events.attachment.empty());
        CHECK(f.events.attachment.back().after == switchPort("Gi1/0/3"));
        CHECK(f.inventory.device(mac(1))->attached.current() == switchPort("Gi1/0/3"));
    }
}

TEST_CASE("the association is stored before the attachment change is published", "[inventory]") {
    Fixture f;
    std::string seen;  // The AP interface and SSID that a subscriber reads.
    const Subscription subscription =
        f.bus.subscribe<AttachmentChanged>([&](const AttachmentChanged& change) {
            const Device* device = f.inventory.device(change.mac);
            const WifiStation wifi = device->wifi.value_or(WifiStation{});
            seen = wifi.ap_iface + " " + wifi.ssid;
        });

    SECTION("from a switch port to Wi-Fi") {
        f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
        f.inventory.wifiStation(mac(1), station("lan2", "home"));
        CHECK(seen == "lan2 home");
    }
    SECTION("roaming between access points") {
        f.inventory.wifiStation(mac(1), station("lan2", "home"));
        f.inventory.wifiStation(mac(1), station("lan3", "guest"));
        CHECK(seen == "lan3 guest");
    }
}

TEST_CASE("a device goes offline after 10 minutes without observation", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.events.clear();

    f.advance(minutes{9});
    f.inventory.expire();
    CHECK(f.events.presence.empty());

    f.advance(minutes{1});
    f.inventory.expire();
    REQUIRE(f.events.presence.size() == 1);
    CHECK(f.events.presence[0].before == true);
    CHECK_FALSE(f.events.presence[0].online);

    f.inventory.expire();
    CHECK(f.events.presence.size() == 1);

    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    REQUIRE(f.events.presence.size() == 2);
    CHECK(f.events.presence[1].online);
}

TEST_CASE("a changed tuning applies to the devices that are already stored", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    f.events.clear();

    f.advance(Tuning{}.offline_after - minutes{1});
    f.inventory.setTuning(Tuning{.offline_after = minutes{2}});
    f.inventory.expire();
    REQUIRE(f.events.presence.size() == 1);
    CHECK_FALSE(f.events.presence[0].online);

    f.advance(Tuning{}.forget_after);
    f.inventory.setTuning(Tuning{.forget_after = days(1)});
    f.inventory.age();
    CHECK(f.removed == std::vector<Subject>{mac(1)});
    CHECK(f.inventory.device(mac(1)) == nullptr);
}

TEST_CASE("a loaded device is unknown and expires 10 minutes after the start", "[inventory]") {
    Fixture f;
    Device loaded(mac(1));
    loaded.first_seen = f.clock.monotonicNow() - days(3);
    loaded.last_seen = f.clock.monotonicNow() - days(1);
    loaded.online.report(true, loaded.last_seen);
    REQUIRE(f.inventory.restoreDevice(loaded));
    CHECK(f.events.added.empty());
    CHECK_FALSE(f.inventory.device(mac(1))->online.current().has_value());

    f.advance(minutes{9});
    f.inventory.expire();
    CHECK(f.events.presence.empty());
    f.advance(minutes{1});
    f.inventory.expire();
    REQUIRE(f.events.presence.size() == 1);
    CHECK_FALSE(f.events.presence[0].before.has_value());
    CHECK_FALSE(f.events.presence[0].online);
    // The first report appends nothing: the newest loaded entry already says online, and the
    // offline report differs, so it does.
    CHECK(f.inventory.device(mac(1))->online.size() == 2);
}

TEST_CASE("the first report after a load appends only a different value", "[inventory]") {
    Fixture f;
    Device loaded(mac(1));
    loaded.online.report(true, f.clock.monotonicNow() - days(1));
    REQUIRE(f.inventory.restoreDevice(loaded));

    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    REQUIRE(f.events.presence.size() == 1);
    CHECK_FALSE(f.events.presence[0].before.has_value());
    CHECK(f.events.presence[0].online);
    CHECK(f.inventory.device(mac(1))->online.size() == 1);
}

TEST_CASE("interface and port state changes are reported from unknown", "[inventory]") {
    Fixture f;
    const InterfaceState wan = interfaceState("wan", false, "");
    f.inventory.interfaceState(wan);
    REQUIRE(f.events.interface.size() == 1);
    CHECK(f.events.interface[0].network == NetworkName{.name = "wan"});
    CHECK_FALSE(f.events.interface[0].before.has_value());
    CHECK_FALSE(f.events.interface[0].up);

    f.inventory.interfaceState(wan);
    CHECK(f.events.interface.size() == 1);
    InterfaceState up = wan;
    up.up = true;
    f.inventory.interfaceState(up);
    REQUIRE(f.events.interface.size() == 2);
    CHECK(f.events.interface[1].before == false);

    const LinkState gigabit{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull};
    f.inventory.portState(routerPort("lan1"), gigabit, counters(5));
    REQUIRE(f.events.link.size() == 1);
    CHECK_FALSE(f.events.link[0].before.has_value());
    f.inventory.portState(routerPort("lan1"), gigabit, counters(9));
    CHECK(f.events.link.size() == 1);
    CHECK(f.inventory.ports().find(routerPort("lan1"))->counters.rx_bytes == 9);
    f.inventory.portState(routerPort("lan1"), link(false), Counters64{});
    REQUIRE(f.events.link.size() == 2);
    CHECK(f.events.link[1].before == gigabit);
}

TEST_CASE("a port keeps the LLDP neighbor that the last report gave", "[inventory]") {
    Fixture f;
    const LinkState up_link = link(true);
    f.inventory.portState(switchPort("Gi1/0/1"), up_link, Counters64{}, "ap-1");
    const PortRef ref = switchPort("Gi1/0/1");
    CHECK(f.inventory.ports().find(ref)->neighbor == "ap-1");
    // A change of the neighbor is no link change.
    f.inventory.portState(ref, up_link, Counters64{}, "ap-2");
    CHECK(f.inventory.ports().find(ref)->neighbor == "ap-2");
    CHECK(f.events.link.size() == 1);
    // A report without one clears it, and a long one is cut.
    f.inventory.portState(ref, up_link, Counters64{});
    CHECK(f.inventory.ports().find(ref)->neighbor.empty());
    f.inventory.portState(ref, up_link, Counters64{}, std::string(100, 'n'));
    CHECK(f.inventory.ports().find(ref)->neighbor == std::string(kMaxTextBytes, 'n'));
}

TEST_CASE("an interface name of 64 bytes is kept, a longer or empty one is refused",
          "[inventory]") {
    Fixture f;
    const size_t before = f.inventory.interfaces().size();
    CHECK(f.inventory.interfaceState(interfaceState(std::string(64, 'n'), true, "")));
    REQUIRE(f.events.interface.size() == 1);
    for (const std::string& name : {std::string(65, 'n'), std::string()}) {
        CHECK_FALSE(f.inventory.interfaceState(interfaceState(name, true, "")));
    }
    CHECK(f.events.interface.size() == 1);
    CHECK(f.inventory.interfaces().size() == before + 1);
}

TEST_CASE("an interface remembers the prefixes it had", "[inventory]") {
    Fixture f;
    f.inventory.interfaceState(interfaceState("wan", true, "203.0.113.5/24"));
    f.inventory.interfaceState(interfaceState("wan", true, "203.0.113.9/24"));
    const Interface* wan = f.inventory.interfaces().find("wan");
    REQUIRE(wan != nullptr);
    CHECK(wan->addrs.size() == 2);
    CHECK(wan->prefixes.size() == 1);
}

TEST_CASE("removing a switch drops its ports and tells the hook about them and the switch",
          "[inventory]") {
    Fixture f;
    const LinkState up_link = link(true);
    f.inventory.switchState(Switch{.id = "sw1", .addr = ip("192.168.1.2"), .sys_name = "core"});
    f.inventory.portState(switchPort("Gi1/0/1"), up_link, Counters64{});
    f.inventory.portState(switchPort("Gi1/0/2"), up_link, Counters64{});
    f.inventory.portState(PortRef{.switch_id = "sw2", .name = "Gi1/0/1"}, up_link, Counters64{});
    f.inventory.portState(routerPort("lan1"), up_link, Counters64{});

    f.inventory.switchRemoved(SwitchId{.id = "sw1"});

    CHECK(f.removed.size() == 3);
    CHECK(std::ranges::find(f.removed, Subject{switchPort("Gi1/0/1")}) != f.removed.end());
    CHECK(std::ranges::find(f.removed, Subject{switchPort("Gi1/0/2")}) != f.removed.end());
    CHECK(std::ranges::find(f.removed, Subject{SwitchId{.id = "sw1"}}) != f.removed.end());
    CHECK(f.inventory.switches().empty());
    CHECK(f.inventory.ports().size() == 2);
    CHECK(f.inventory.ports().find(routerPort("lan1")) != nullptr);
}

TEST_CASE("a full inventory evicts the least recently seen offline device without annotation",
          "[inventory]") {
    Fixture f(3);
    f.inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    f.advance(seconds{1});
    f.inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    f.advance(seconds{1});
    f.inventory.neighborSeen(mac(3), ip("192.168.1.13"), "br-lan");
    f.advance(minutes{11});
    f.inventory.expire();
    // Device 1 was seen again, so device 2 is the least recently seen.
    f.inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    f.events.clear();

    f.inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");

    CHECK(f.inventory.device(mac(2)) == nullptr);
    CHECK(f.removed == std::vector<Subject>{mac(2)});
    REQUIRE(f.events.removed.size() == 1);
    CHECK(f.events.removed[0].mac == mac(2));
    CHECK_FALSE(f.inventory.owner(ip("192.168.1.12")).has_value());
    CHECK(f.inventory.device(mac(4)) != nullptr);
    CHECK(f.inventory.devices().size() == 3);
    CHECK(f.inventory.devicesDropped() == 0);
}

TEST_CASE("annotated and online devices are never evicted, and the drop is counted",
          "[inventory]") {
    Fixture f(2);
    f.inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    f.inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    f.advance(minutes{11});
    f.inventory.expire();
    // Device 2 is offline but annotated, device 1 is online again.
    CHECK(f.inventory.annotate(mac(2), note("", true)));
    f.inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    f.events.clear();

    f.inventory.neighborSeen(mac(3), ip("192.168.1.13"), "br-lan");
    f.inventory.fdbEntry(mac(4), switchPort("Gi1/0/1"));

    CHECK(f.inventory.device(mac(3)) == nullptr);
    CHECK(f.inventory.device(mac(4)) == nullptr);
    CHECK(f.inventory.devicesDropped() == 2);
    CHECK(f.events.added.empty());
    CHECK(f.inventory.owner(ip("192.168.1.13")) == std::nullopt);
}

TEST_CASE("annotations are limited and may exist without a device", "[inventory]") {
    Fixture f(Limits{.max_devices = 4, .max_annotations = 2});
    CHECK(f.inventory.annotate(mac(1), note("a")));
    CHECK(f.inventory.annotate(mac(2), note("b")));
    CHECK_FALSE(f.inventory.annotate(mac(3), note("c")));
    // Replacing an existing one always works.
    CHECK(f.inventory.annotate(mac(2), note("b2")));
    CHECK(f.inventory.annotations().find(mac(2))->second.name == "b2");
    CHECK(f.inventory.device(mac(1)) == nullptr);
}

TEST_CASE("a lowered annotation limit keeps the annotations and refuses new ones", "[inventory]") {
    Fixture f(Limits{.max_devices = 10, .max_annotations = 3});
    for (uint8_t last = 1; last <= 3; ++last) {
        REQUIRE(f.inventory.annotate(mac(last), note("x")));
    }
    f.inventory.setLimits(Limits{.max_devices = 10, .max_annotations = 1});
    CHECK(f.inventory.annotations().size() == 3);
    CHECK_FALSE(f.inventory.annotate(mac(4), note("new")));
    CHECK(f.inventory.annotate(mac(1), note("replaced")));
    f.inventory.setLimits(Limits{.max_devices = 10, .max_annotations = 4});
    CHECK(f.inventory.annotate(mac(4), note("new")));
}

TEST_CASE("forgetting a device removes its annotation and address ownership", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    CHECK(f.inventory.annotate(mac(1), note("x")));

    CHECK(f.inventory.forgetDevice(mac(1)));
    CHECK(f.inventory.device(mac(1)) == nullptr);
    CHECK_FALSE(f.inventory.annotations().contains(mac(1)));
    CHECK_FALSE(f.inventory.owner(ip("192.168.1.10")).has_value());
    CHECK_FALSE(f.inventory.forgetDevice(mac(1)));

    CHECK(f.inventory.annotate(mac(2), note("only annotation")));
    CHECK(f.inventory.forgetDevice(mac(2)));
}

TEST_CASE("a device that is forgotten, evicted or aged out is published as removed",
          "[inventory]") {
    Fixture f(2);
    f.inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    f.inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    f.events.clear();

    CHECK(f.inventory.forgetDevice(mac(1)));
    REQUIRE(f.events.removed.size() == 1);
    CHECK(f.events.removed[0].mac == mac(1));

    // A MAC address without a device, and one with an annotation only, give no event.
    f.events.clear();
    CHECK_FALSE(f.inventory.forgetDevice(mac(1)));
    CHECK(f.inventory.annotate(mac(5), note("only annotation")));
    CHECK(f.inventory.forgetDevice(mac(5)));
    CHECK(f.events.removed.empty());

    // The inventory is full again and device 2 is offline, so it is evicted for device 3.
    f.inventory.neighborSeen(mac(3), ip("192.168.1.13"), "br-lan");
    f.advance(minutes{11});
    f.inventory.expire();
    f.events.clear();
    f.inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");
    REQUIRE(f.events.removed.size() == 1);
    CHECK(f.inventory.device(f.events.removed[0].mac) == nullptr);

    f.events.clear();
    f.advance(days(31));
    f.inventory.age();
    CHECK(f.events.removed.size() == 2);
}

TEST_CASE(
    "ageing removes what was unseen for 30 days, except annotated devices and monitored "
    "interfaces",
    "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    f.inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    CHECK(f.inventory.annotate(mac(2), note("", true)));
    f.inventory.portState(routerPort("lan1"), link(false), Counters64{});
    f.advance(days(29));
    f.inventory.neighborSeen(mac(3), ip("192.168.1.13"), "br-lan");
    f.inventory.interfaceState(interfaceState("wan", true, ""));
    f.inventory.age();
    CHECK(f.removed.empty());

    f.advance(days(2));
    f.inventory.age();

    // Device 1 and the port are old. The wan interface was reported 2 days ago, and `lan` is
    // old but monitored.
    CHECK(f.removed.size() == 2);
    CHECK(f.inventory.device(mac(1)) == nullptr);
    CHECK_FALSE(f.inventory.owner(ip("192.168.1.11")).has_value());
    CHECK(f.inventory.device(mac(2)) != nullptr);
    CHECK(f.inventory.device(mac(3)) != nullptr);
    CHECK(f.inventory.ports().size() == 0);
    CHECK(f.inventory.interfaces().find("lan") != nullptr);

    f.advance(days(29));
    f.removed.clear();
    f.inventory.age();
    CHECK(std::ranges::find(f.removed, Subject{NetworkName{.name = "wan"}}) != f.removed.end());
    CHECK(f.inventory.interfaces().find("wan") == nullptr);
    CHECK(f.inventory.interfaces().find("lan") != nullptr);
}

TEST_CASE("correcting times moves only times before the process start", "[inventory]") {
    Fixture f;
    const TimePoint loaded = f.clock.monotonicNow() - days(1);
    Device old_device(mac(1));
    old_device.first_seen = loaded;
    old_device.last_seen = loaded;
    old_device.addrs.observe(ip("192.168.1.10"), loaded);
    old_device.online.report(true, loaded);
    old_device.services.insert(
        22, ServiceInfo{.first_seen = loaded, .last_seen = loaded, .banner = ""});
    auto& tcp = old_device.os[static_cast<size_t>(OsSource::kTcp)].emplace();
    tcp.since = loaded;
    tcp.last_observed = loaded;
    tcp.labels.insert("linux_like", OsObservation{.count = 1, .first = loaded, .last = loaded});
    REQUIRE(f.inventory.restoreDevice(old_device));

    f.advance(seconds{30});
    f.inventory.neighborSeen(mac(2), ip("192.168.1.20"), "br-lan");
    const TimePoint since_boot = f.clock.monotonicNow();

    f.inventory.correctTimes(seconds{100});

    const Device* corrected = f.inventory.device(mac(1));
    CHECK(corrected->first_seen == loaded - seconds{100});
    CHECK(corrected->last_seen == loaded - seconds{100});
    const auto* addr = corrected->addrs.find(ip("192.168.1.10"));
    REQUIRE(addr != nullptr);
    CHECK(addr->last_seen == loaded - seconds{100});
    CHECK(corrected->online.begin()->since == loaded - seconds{100});
    const ServiceInfo* service = corrected->services.find(22);
    REQUIRE(service != nullptr);
    CHECK(service->first_seen == loaded - seconds{100});
    const OsFindings* findings = osOf(*corrected, OsSource::kTcp);
    REQUIRE(findings != nullptr);
    CHECK(findings->since == loaded - seconds{100});
    CHECK(findings->last_observed == loaded - seconds{100});
    CHECK(findings->labels.find("linux_like")->first == loaded - seconds{100});
    CHECK(findings->labels.find("linux_like")->last == loaded - seconds{100});
    CHECK(f.inventory.device(mac(2))->last_seen == since_boot);
}

TEST_CASE("correcting times keeps the unset attachment time of a device", "[inventory]") {
    Fixture f;
    Device never_attached(mac(1));
    never_attached.first_seen = f.clock.monotonicNow() - days(1);
    REQUIRE(f.inventory.restoreDevice(never_attached));

    f.inventory.correctTimes(seconds{100});

    CHECK(f.inventory.device(mac(1))->attached_seen == TimePoint{});
}

TEST_CASE("restoring publishes nothing and restores the saved owners", "[inventory]") {
    Fixture f;
    const TimePoint t0 = f.clock.monotonicNow() - days(2);
    Device first(mac(1));
    first.addrs.observe(ip("192.168.1.10"), t0);
    first.addrs.observe(ip("192.168.1.11"), t0 + seconds{50});
    first.owned = {ip("192.168.1.11")};
    Device second(mac(2));
    second.addrs.observe(ip("192.168.1.10"), t0 + seconds{10});
    second.owned = {ip("192.168.1.10")};
    second.lease = Lease{.ip = ip("192.168.1.10"), .expires = t0};
    second.wifi = station("lan1");
    second.online.report(true, t0);

    CHECK(f.inventory.restoreDevice(first));
    CHECK(f.inventory.restoreDevice(second));

    CHECK(f.events.added.empty());
    CHECK(f.events.assigned.empty());
    CHECK(f.events.presence.empty());
    CHECK(f.inventory.owner(ip("192.168.1.10")) == mac(2));
    CHECK(f.inventory.owner(ip("192.168.1.11")) == mac(1));
    // Only restoring reads the marks.
    CHECK(f.inventory.device(mac(1))->owned.empty());
    CHECK_FALSE(f.inventory.device(mac(2))->lease.has_value());
    CHECK_FALSE(f.inventory.device(mac(2))->wifi.has_value());
    CHECK_FALSE(f.inventory.device(mac(2))->online.current().has_value());
}

TEST_CASE("restoring owns only the flagged addresses that are in the history", "[inventory]") {
    Fixture f;
    const TimePoint t0 = f.clock.monotonicNow() - days(2);
    Device device(mac(1));
    device.addrs.observe(ip("192.168.1.10"), t0);
    device.addrs.observe(ip("192.168.1.11"), t0);
    device.owned = {ip("192.168.1.11"), ip("192.168.1.12")};

    REQUIRE(f.inventory.restoreDevice(device));

    CHECK_FALSE(f.inventory.owner(ip("192.168.1.10")).has_value());
    CHECK(f.inventory.owner(ip("192.168.1.11")) == mac(1));
    CHECK_FALSE(f.inventory.owner(ip("192.168.1.12")).has_value());
}

TEST_CASE("an address that two devices flag goes to the device loaded first", "[inventory]") {
    Fixture f;
    const TimePoint t0 = f.clock.monotonicNow() - days(2);
    Device first(mac(1));
    first.addrs.observe(ip("192.168.1.10"), t0);
    first.owned = {ip("192.168.1.10")};
    Device second(mac(2));
    second.addrs.observe(ip("192.168.1.10"), t0 + seconds{10});
    second.owned = {ip("192.168.1.10")};

    REQUIRE(f.inventory.restoreDevice(first));
    REQUIRE(f.inventory.restoreDevice(second));

    CHECK(f.inventory.owner(ip("192.168.1.10")) == mac(1));
}

TEST_CASE("restoring refuses known keys and stops at the limits without changing anything",
          "[inventory]") {
    Fixture f(2);
    Device first(mac(1));
    first.client_id = "first";
    CHECK(f.inventory.restoreDevice(first));
    CHECK(f.inventory.restoreDevice(Device(mac(2))));
    CHECK_FALSE(f.inventory.restoreDevice(Device(mac(3))));
    CHECK(f.inventory.devices().size() == 2);

    // A known device is left as it is.
    CHECK_FALSE(f.inventory.restoreDevice(Device(mac(1))));
    CHECK(f.inventory.device(mac(1))->client_id == "first");

    CHECK(f.inventory.restorePort(Port(routerPort("lan1"))));
    CHECK_FALSE(f.inventory.restorePort(Port(routerPort("lan1"))));
    CHECK(f.inventory.restoreInterface(Interface("wan")));
    CHECK_FALSE(f.inventory.restoreInterface(Interface("wan")));
}

TEST_CASE("restored annotations ignore the other limits and are cut", "[inventory]") {
    Fixture f(Limits{.max_devices = 2, .max_annotations = 1, .restore_annotations = 100});
    for (uint8_t i = 1; i <= 5; ++i) {
        f.inventory.restoreAnnotation(mac(i), note(std::string(70, 'x')));
    }
    CHECK(f.inventory.annotations().size() == 5);
    CHECK(f.inventory.annotations().find(mac(1))->second.name == std::string(64, 'x'));
    // The limit still applies to new annotations from the user.
    CHECK_FALSE(f.inventory.annotate(mac(9), note("new")));
    CHECK(f.inventory.annotate(mac(1), note("replaced")));
}

TEST_CASE("restored annotations stop at their limit and replace known ones", "[inventory]") {
    constexpr size_t kRestore = 600;
    Fixture f(Limits{.max_devices = 100, .max_annotations = 1, .restore_annotations = kRestore});
    // More addresses than mac() has, which differ in the fifth byte too.
    const auto nth = [](size_t i) {
        MacAddr address = mac(static_cast<uint8_t>(i % 256));
        address.bytes[4] = static_cast<uint8_t>(i / 256);
        return address;
    };
    for (size_t i = 0; i < kRestore; ++i) {
        REQUIRE(f.inventory.restoreAnnotation(nth(i), note("x")));
    }
    CHECK_FALSE(f.inventory.restoreAnnotation(nth(kRestore), note("new")));
    CHECK(f.inventory.restoreAnnotation(nth(0), note("replaced")));
    CHECK(f.inventory.annotations().size() == kRestore);
}

TEST_CASE("restored ports and interfaces start unknown without RAM-only state", "[inventory]") {
    Fixture f;
    Port port(routerPort("lan1"));
    port.link.report(link(true), f.clock.monotonicNow());
    port.counters.rx_bytes = 7;
    port.neighbor = "core-switch";
    CHECK(f.inventory.restorePort(port));
    const Port* stored = f.inventory.ports().find(routerPort("lan1"));
    CHECK_FALSE(stored->link.current().has_value());
    CHECK(stored->counters.rx_bytes == 0);
    CHECK(stored->neighbor.empty());

    Interface wan("wan");
    wan.up.report(true, f.clock.monotonicNow());
    wan.prefixes = {IpPrefix::parse("203.0.113.5/24").value_or(IpPrefix{})};
    wan.device = "eth1";
    CHECK(f.inventory.restoreInterface(wan));
    const Interface* restored = f.inventory.interfaces().find("wan");
    CHECK_FALSE(restored->up.current().has_value());
    CHECK(restored->prefixes.empty());
    CHECK(restored->device.empty());
    CHECK(restored->up.size() == 1);
}

TEST_CASE("names of ports and switches from the network are cut", "[inventory]") {
    Fixture f;
    const std::string longer(200, 'x');
    const std::string cut(64, 'x');
    const LinkState up_link = link(true);
    const PortRef raw{.switch_id = longer, .name = longer};
    f.inventory.switchState(Switch{.id = longer, .addr = ip("192.168.1.2"), .sys_name = ""});
    f.inventory.portState(raw, up_link, Counters64{});
    f.inventory.fdbEntry(mac(1), raw);

    const PortRef stored{.switch_id = cut, .name = cut};
    CHECK(f.inventory.switches().contains(cut));
    CHECK(f.inventory.ports().find(stored) != nullptr);
    REQUIRE(f.events.link.size() == 1);
    CHECK(f.events.link[0].port == stored);
    CHECK(f.inventory.device(mac(1))->attached.newest()->value == stored);

    f.removed.clear();
    f.inventory.switchRemoved(SwitchId{.id = longer});
    CHECK(f.inventory.switches().empty());
    CHECK(f.inventory.ports().find(stored) == nullptr);
    CHECK(f.removed.size() == 2);
}

TEST_CASE("restored strings are cut like the ones the mutators are given", "[inventory]") {
    Fixture f;
    const TimePoint now = f.clock.monotonicNow();
    const std::string longer(200, 'x');
    Device loaded(mac(1));
    loaded.client_id = longer;
    loaded.names.restore(Name{.source = NameSource::kDhcp, .text = longer}, now, now);
    loaded.names.restore(Name{.source = NameSource::kMdns, .text = ""}, now, now);
    loaded.attached.restore(PortRef{.switch_id = longer, .name = longer}, now);
    loaded.services.insert(80, ServiceInfo{.first_seen = now, .last_seen = now, .banner = longer});
    REQUIRE(f.inventory.restoreDevice(loaded));
    REQUIRE(f.inventory.restorePort(Port(PortRef{.switch_id = longer, .name = longer})));

    const Device* stored = f.inventory.device(mac(1));
    CHECK(stored->client_id == std::string(64, 'x'));
    REQUIRE(stored->names.size() == 1);
    CHECK(stored->names.begin()->value.text == std::string(64, 'x'));
    REQUIRE(stored->attached.size() == 1);
    CHECK(stored->attached.newest()->value.switch_id == std::string(64, 'x'));
    CHECK(stored->attached.newest()->value.name == std::string(64, 'x'));
    const ServiceInfo* service = stored->services.find(80);
    REQUIRE(service != nullptr);
    CHECK(service->banner == std::string(128, 'x'));
    const PortRef cut{.switch_id = std::string(64, 'x'), .name = std::string(64, 'x')};
    CHECK(f.inventory.ports().find(cut) != nullptr);
}

TEST_CASE("eviction follows the stored last-seen times, not the order of loading", "[inventory]") {
    Fixture f(3);
    const TimePoint now = f.clock.monotonicNow();
    // Loaded newest first: the device seen longest ago is loaded last.
    for (uint8_t i = 1; i <= 3; ++i) {
        Device loaded(mac(i));
        loaded.last_seen = now - days(i);
        REQUIRE(f.inventory.restoreDevice(loaded));
    }

    f.inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");

    CHECK(f.inventory.device(mac(3)) == nullptr);
    CHECK(f.inventory.device(mac(1)) != nullptr);
    CHECK(f.inventory.device(mac(2)) != nullptr);
    CHECK(f.inventory.device(mac(4)) != nullptr);
}

TEST_CASE("a full port table evicts the port with the oldest report", "[inventory]") {
    Fixture f;
    for (size_t i = 0; i <= Inventory::kMaxPorts; ++i) {
        f.advance(seconds{1});
        f.inventory.portState(routerPort("p" + std::to_string(i)), link(true), Counters64{});
    }
    CHECK(f.inventory.ports().size() == Inventory::kMaxPorts);
    CHECK(f.inventory.ports().find(routerPort("p0")) == nullptr);
    CHECK(f.inventory.ports().find(routerPort("p1")) != nullptr);
    CHECK(f.removed == std::vector<Subject>{routerPort("p0")});
}

TEST_CASE("a full service table evicts the service seen longest ago", "[inventory]") {
    Fixture f;
    f.inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    for (uint16_t port = 1; port <= kMaxServices; ++port) {
        f.advance(seconds{1});
        f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), port, "");
    }
    // Seeing port 1 again makes port 2 the oldest.
    f.advance(seconds{1});
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 1, "");
    f.inventory.serviceSeen(mac(1), ip("192.168.1.10"), 1000, "");

    const Device* dev = f.inventory.device(mac(1));
    CHECK(dev->services.size() == kMaxServices);
    CHECK(dev->services.find(2) == nullptr);
    CHECK(dev->services.find(1) != nullptr);
    CHECK(dev->services.find(1000) != nullptr);
}

TEST_CASE("after a restart a router port is ignored for 5 minutes behind a loaded switch port",
          "[inventory]") {
    Fixture f;
    Device loaded(mac(1));
    loaded.attached.report(switchPort("Gi1/0/3"), f.clock.monotonicNow() - days(1));
    loaded.attached_seen = f.clock.monotonicNow() - days(1);
    REQUIRE(f.inventory.restoreDevice(loaded));

    f.advance(minutes{4});
    f.inventory.fdbEntry(mac(1), routerPort("lan1"));
    CHECK(f.events.attachment.empty());

    // The switch reports: a transition from unknown, not from the router port.
    f.inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
    REQUIRE(f.events.attachment.size() == 1);
    CHECK_FALSE(f.events.attachment[0].before.has_value());
    CHECK(f.inventory.device(mac(1))->attached.size() == 1);
}

TEST_CASE("after a restart a router port wins when the switch does not report", "[inventory]") {
    Fixture f;
    Device loaded(mac(1));
    loaded.attached.report(switchPort("Gi1/0/3"), f.clock.monotonicNow() - days(1));
    REQUIRE(f.inventory.restoreDevice(loaded));

    f.advance(minutes{5});
    f.inventory.fdbEntry(mac(1), routerPort("lan1"));
    REQUIRE(f.events.attachment.size() == 1);
    CHECK_FALSE(f.events.attachment[0].before.has_value());
    CHECK(f.events.attachment[0].after == routerPort("lan1"));
}

}  // namespace
}  // namespace marmot
