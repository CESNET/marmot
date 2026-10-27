#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/subject.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::minutes;
using std::chrono::seconds;

LeaseObservation lease(const Scenario& s, std::string_view address) {
    return LeaseObservation{.ip = ip(address),
                            .hostname = "",
                            .client_id = "",
                            .expires = s.clock.monotonicNow() + std::chrono::hours{1}};
}

TEST_CASE("a device that gets a lease, shows up and falls silent goes offline after 10 minutes",
          "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;

    inventory.leaseSeen(mac(1), lease(s, "192.168.1.10"));
    s.advance(seconds{30});
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    REQUIRE(s.events->presence.size() == 1);
    CHECK(s.events->presence[0].online);

    s.advance(minutes{10} - seconds{1});
    CHECK(s.events->presence.size() == 1);
    s.advance(seconds{31});
    REQUIRE(s.events->presence.size() == 2);
    CHECK(s.events->presence[1].before == true);
    CHECK_FALSE(s.events->presence[1].online);
}

TEST_CASE("a device seen again before 10 minutes stays online", "[inventory]") {
    Scenario s;
    for (int i = 0; i < 5; ++i) {
        s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
        s.advance(minutes{8});
    }
    CHECK(s.events->presence.size() == 1);
}

TEST_CASE("devices loaded at start are unknown and expire 10 minutes after the start",
          "[inventory]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.advance(minutes{3});
    s.restart();

    const Device* device = s.core->inventory.device(mac(1));
    REQUIRE(device != nullptr);
    CHECK_FALSE(device->online.current().has_value());

    // Last seen 3 minutes before the restart, but counted from the start.
    s.advance(minutes{9});
    CHECK(s.events->presence.empty());
    s.advance(minutes{1});
    REQUIRE(s.events->presence.size() == 1);
    CHECK_FALSE(s.events->presence[0].before.has_value());
    CHECK_FALSE(s.events->presence[0].online);
}

TEST_CASE("the first report after a restart appends to the change log only if it differs",
          "[inventory]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.advance(minutes{10});  // both offline: logs are [online, offline]
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");  // [.., online]
    s.restart();

    REQUIRE(s.core->inventory.device(mac(1))->online.size() == 2);
    REQUIRE(s.core->inventory.device(mac(2))->online.size() == 3);

    // Device 2 was online and reports online again: a transition from unknown, but the newest
    // loaded entry already says online, so nothing is appended.
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    REQUIRE(s.events->presence.size() == 1);
    CHECK_FALSE(s.events->presence[0].before.has_value());
    CHECK(s.core->inventory.device(mac(2))->online.size() == 3);

    // Device 1 comes back: online differs from the newest loaded entry, so it is appended.
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    CHECK(s.core->inventory.device(mac(1))->online.size() == 3);
}

TEST_CASE("after a restart the switch gets time to report before a router port wins",
          "[inventory]") {
    Scenario s;
    s.core->inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
    s.advance(minutes{20});
    s.restart();
    Inventory& inventory = s.core->inventory;

    // The device is still behind the switch, which has not reported yet.
    s.advance(minutes{4});
    inventory.fdbEntry(mac(1), routerPort("lan1"));
    CHECK(s.events->attachment.empty());

    // The switch report is a transition from unknown, not from the router port.
    inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
    REQUIRE(s.events->attachment.size() == 1);
    CHECK_FALSE(s.events->attachment[0].before.has_value());
    CHECK(inventory.device(mac(1))->attached.size() == 1);
}

TEST_CASE(
    "an IP address moves to the device that reports it and the old device keeps it in its "
    "history",
    "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.advance(minutes{1});
    inventory.leaseSeen(mac(2), lease(s, "192.168.1.10"));

    CHECK(inventory.owner(ip("192.168.1.10")) == mac(2));
    REQUIRE(s.events->assigned.size() == 2);
    CHECK(s.events->assigned[1].mac == mac(2));
    CHECK(inventory.device(mac(1))->addrs.find(ip("192.168.1.10")) != nullptr);
}

TEST_CASE("traffic never changes who owns an IP address", "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    inventory.neighborSeen(mac(2), ip("192.168.1.20"), "br-lan");
    s.events->clear();

    inventory.trafficSeen(mac(2), ip("192.168.1.10"));
    inventory.trafficSeen(mac(3), ip("192.168.1.10"));

    CHECK(inventory.owner(ip("192.168.1.10")) == mac(1));
    CHECK(inventory.device(mac(3)) == nullptr);
    CHECK(s.events->assigned.empty());
    CHECK(s.events->added.empty());
}

TEST_CASE("a router port is ignored as attachment while a switch port is fresh", "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.fdbEntry(mac(1), switchPort("Gi1/0/3"));
    s.advance(minutes{1});
    inventory.fdbEntry(mac(1), routerPort("lan1"));
    s.advance(minutes{3});
    inventory.fdbEntry(mac(1), routerPort("lan1"));

    REQUIRE(s.events->attachment.size() == 1);
    CHECK(inventory.device(mac(1))->attached.current() == switchPort("Gi1/0/3"));

    // 5 minutes after the last switch confirmation the router port wins.
    s.advance(minutes{2});
    inventory.fdbEntry(mac(1), routerPort("lan1"));
    REQUIRE(s.events->attachment.size() == 2);
    CHECK(s.events->attachment[1].after == routerPort("lan1"));
    CHECK(s.events->attachment[1].before == switchPort("Gi1/0/3"));
}

TEST_CASE("neighbours, FDB entries and Wi-Fi stations are kept only on monitored netdevs",
          "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;

    inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    inventory.neighborSeen(mac(2), ip("192.168.1.12"), "lan4");
    inventory.neighborSeen(mac(3), ip("192.168.1.13"), "eth1");
    inventory.fdbEntry(mac(4), routerPort("lan2"));
    inventory.fdbEntry(mac(5), routerPort("eth1"));
    inventory.wifiStation(
        mac(6), WifiStation{.ap_iface = "phy1-ap0", .ssid = "", .signal_dbm = 0, .rate_kbps = 0});
    // The netdev decides, not the address: a link-local address on the bridge is kept.
    inventory.neighborSeen(mac(7), ip("fe80::7"), "br-lan");

    CHECK(inventory.device(mac(1)) != nullptr);
    CHECK(inventory.device(mac(2)) != nullptr);
    CHECK(inventory.device(mac(3)) == nullptr);
    CHECK(inventory.device(mac(4)) != nullptr);
    CHECK(inventory.device(mac(5)) == nullptr);
    CHECK(inventory.device(mac(6)) == nullptr);
    CHECK(inventory.device(mac(7)) != nullptr);
    CHECK(s.events->added.size() == 4);
}

TEST_CASE("leases and traffic, which have no netdev, are kept only in a monitored prefix",
          "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;

    inventory.leaseSeen(mac(1), lease(s, "192.168.1.11"));
    inventory.leaseSeen(mac(2), lease(s, "10.0.0.12"));
    CHECK(inventory.device(mac(1)) != nullptr);
    CHECK(inventory.device(mac(2)) == nullptr);

    s.advance(minutes{1});
    const TimePoint seen = inventory.device(mac(1))->last_seen;
    inventory.trafficSeen(mac(1), ip("8.8.8.8"));
    CHECK(inventory.device(mac(1))->last_seen == seen);
    inventory.trafficSeen(mac(1), ip("192.168.1.11"));
    CHECK(inventory.device(mac(1))->last_seen == s.clock.monotonicNow());
}

TEST_CASE("switch ports are always monitored", "[inventory]") {
    Scenario s;
    s.core->inventory.fdbEntry(mac(1), switchPort("Gi1/0/1"));
    CHECK(s.core->inventory.device(mac(1)) != nullptr);
}

TEST_CASE("a name from the network is cut at a UTF-8 character boundary", "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");

    // The 2-byte character starts at byte 63 and would end at 65.
    const std::string name = std::string(63, 'x') + "\xC3\xA9" + "tail";
    inventory.nameSeen(mac(1), Name{.source = NameSource::kMdns, .text = name});

    CHECK(inventory.displayName(mac(1)) == std::string(63, 'x'));
}

TEST_CASE("a randomized MAC address is recognised", "[inventory]") {
    CHECK(MacAddr::parse("da:a1:19:12:34:56").value_or(MacAddr{}).locallyAdministered());
    CHECK_FALSE(mac(1).locallyAdministered());
}

TEST_CASE("the display name follows the source priority and the user's name wins", "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    CHECK(inventory.displayName(mac(1)) == mac(1).toString());

    inventory.nameSeen(mac(1), Name{.source = NameSource::kSsdp, .text = "ssdp"});
    inventory.nameSeen(mac(1), Name{.source = NameSource::kNetbios, .text = "netbios"});
    CHECK(inventory.displayName(mac(1)) == "netbios");
    inventory.nameSeen(mac(1), Name{.source = NameSource::kMdns, .text = "mdns"});
    CHECK(inventory.displayName(mac(1)) == "mdns");
    LeaseObservation observation = lease(s, "192.168.1.10");
    observation.hostname = "dhcp";
    inventory.leaseSeen(mac(1), observation);
    CHECK(inventory.displayName(mac(1)) == "dhcp");

    inventory.annotate(
        mac(1), UserAnnotation{.name = "Kitchen tablet", .important = false, .description = ""});
    CHECK(inventory.displayName(mac(1)) == "Kitchen tablet");
}

TEST_CASE("a full inventory evicts the least recently seen offline device without annotation",
          "[inventory]") {
    Scenario s(3);
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    s.advance(seconds{1});
    inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    s.advance(seconds{1});
    inventory.neighborSeen(mac(3), ip("192.168.1.13"), "br-lan");
    s.advance(minutes{11});
    inventory.annotate(mac(1),
                       UserAnnotation{.name = "keep", .important = false, .description = ""});

    // Device 1 is the oldest but annotated, so device 2 goes.
    inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");

    CHECK(inventory.device(mac(1)) != nullptr);
    CHECK(inventory.device(mac(2)) == nullptr);
    CHECK(inventory.device(mac(3)) != nullptr);
    CHECK(inventory.device(mac(4)) != nullptr);
    CHECK_FALSE(inventory.owner(ip("192.168.1.12")).has_value());
    CHECK(inventory.devicesDropped() == 0);
}

TEST_CASE("a new device is dropped and counted when nothing can be evicted", "[inventory]") {
    Scenario s(2);
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    s.events->clear();

    // Both are online.
    inventory.neighborSeen(mac(3), ip("192.168.1.13"), "br-lan");
    CHECK(inventory.device(mac(3)) == nullptr);
    CHECK(inventory.devicesDropped() == 1);
    CHECK(s.events->added.empty());

    // Device 1 is offline but annotated, device 2 is online again.
    s.advance(minutes{11});
    inventory.annotate(mac(1), UserAnnotation{.name = "a", .important = false, .description = ""});
    inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    inventory.neighborSeen(mac(3), ip("192.168.1.13"), "br-lan");
    CHECK(inventory.device(mac(3)) == nullptr);
    CHECK(inventory.devicesDropped() == 2);
}

TEST_CASE("devices are aged out after 30 days, but only once the wall time is usable",
          "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    inventory.annotate(mac(2),
                       UserAnnotation{.name = "keep", .important = false, .description = ""});

    s.advance(days(31));
    CHECK(inventory.device(mac(1)) != nullptr);

    s.clock.setWallTime(Clock::WallTime{days(20000)});
    s.core->onWallTimeUsable();
    s.advance(minutes{1});
    CHECK(s.core->wallTimeUsable());
    CHECK(inventory.device(mac(1)) == nullptr);
    CHECK_FALSE(inventory.owner(ip("192.168.1.11")).has_value());
    CHECK(inventory.device(mac(2)) != nullptr);
}

TEST_CASE("forgetting a device removes its annotation and its addresses", "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    inventory.annotate(mac(1), UserAnnotation{.name = "x", .important = true, .description = ""});

    CHECK(s.core->inventory.forgetDevice(mac(1)));

    CHECK(inventory.device(mac(1)) == nullptr);
    CHECK_FALSE(inventory.annotations().contains(mac(1)));
    CHECK_FALSE(inventory.owner(ip("192.168.1.10")).has_value());
    CHECK_FALSE(inventory.important(mac(1)));

    // The address belongs to the next device that reports it.
    inventory.neighborSeen(mac(2), ip("192.168.1.10"), "br-lan");
    CHECK(inventory.owner(ip("192.168.1.10")) == mac(2));
}

TEST_CASE("an address that leaves a device's history is no longer owned by it", "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    for (size_t i = 0; i <= kMaxAddrs; ++i) {
        s.advance(seconds{1});
        inventory.neighborSeen(mac(1), ip("192.168.1." + std::to_string(100 + i)), "br-lan");
    }
    CHECK_FALSE(inventory.owner(ip("192.168.1.100")).has_value());
    CHECK(inventory.owner(ip("192.168.1.101")) == mac(1));
}

TEST_CASE("times loaded before the sync are corrected and times since boot are not",
          "[inventory]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    const Duration offset_at_start = s.clock.wallOffset();
    const TimePoint loaded = s.clock.monotonicNow() - days(2);
    Device old_device(mac(1));
    old_device.first_seen = loaded;
    old_device.last_seen = loaded;
    inventory.restoreDevice(old_device);
    s.advance(minutes{2});
    inventory.neighborSeen(mac(2), ip("192.168.1.12"), "br-lan");
    const TimePoint since_boot = s.clock.monotonicNow();

    s.clock.setWallTime(s.clock.wallNow() + std::chrono::hours{2});
    const Duration step = s.clock.wallOffset() - offset_at_start;
    s.core->onWallTimeUsable();

    CHECK(s.core->wallTimeUsable());
    CHECK(inventory.device(mac(1))->last_seen == loaded - step);
    CHECK(inventory.device(mac(1))->first_seen == loaded - step);
    CHECK(inventory.device(mac(2))->first_seen == since_boot);
}

}  // namespace
}  // namespace marmot::test
