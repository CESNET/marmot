#include <chrono>
#include <cstddef>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/subject.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::minutes;

TEST_CASE("DeviceAdded is raised once, for a MAC address new to the Inventory", "[events]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->inventory.fdbEntry(mac(1), routerPort("lan1"));
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");

    REQUIRE(s.events->added.size() == 2);
    CHECK(s.events->added[0].mac == mac(1));
    CHECK(s.events->added[1].mac == mac(2));
}

TEST_CASE("DeviceAdded comes after the first observation is recorded", "[events]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    size_t addresses = 0;
    size_t names = 0;
    size_t attachments = 0;
    const Subscription sub = s.core->bus.subscribe<DeviceAdded>([&](const DeviceAdded& added) {
        const Device* dev = inventory.device(added.mac);
        REQUIRE(dev != nullptr);
        addresses = dev->addrs.size();
        names = dev->names.size();
        attachments = dev->attached.current() ? 1 : 0;
    });

    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    CHECK(addresses == 1);

    const std::string_view host = "phone";
    inventory.leaseSeen(mac(2), LeaseObservation{.ip = ip("192.168.1.11"),
                                                 .hostname = host,
                                                 .client_id = "",
                                                 .expires = s.clock.monotonicNow() + minutes{60}});
    CHECK(addresses == 1);
    CHECK(names == 1);

    inventory.fdbEntry(mac(3), routerPort("lan1"));
    CHECK(attachments == 1);
}

TEST_CASE("PresenceChanged is raised on a transition, not on a repeat", "[events]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    REQUIRE(s.events->presence.size() == 1);
    CHECK_FALSE(s.events->presence[0].before.has_value());

    s.advance(minutes{10});
    s.advance(minutes{10});
    REQUIRE(s.events->presence.size() == 2);
    CHECK(s.events->presence[1].before == true);

    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    REQUIRE(s.events->presence.size() == 3);
    CHECK(s.events->presence[2].before == false);
    CHECK(s.events->presence[2].online);
}

TEST_CASE("AddressAssigned is raised when an IP gets a new owner, not on a repeat", "[events]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    inventory.neighborSeen(mac(1), ip("192.168.1.11"), "br-lan");
    REQUIRE(s.events->assigned.size() == 2);

    inventory.neighborSeen(mac(2), ip("192.168.1.10"), "br-lan");
    REQUIRE(s.events->assigned.size() == 3);
    CHECK(s.events->assigned[2].mac == mac(2));
    CHECK(s.events->assigned[2].ip == ip("192.168.1.10"));
}

TEST_CASE("AttachmentChanged is raised when the current port changes, not on a repeat",
          "[events]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.fdbEntry(mac(1), routerPort("lan1"));
    inventory.fdbEntry(mac(1), routerPort("lan1"));
    REQUIRE(s.events->attachment.size() == 1);
    CHECK_FALSE(s.events->attachment[0].before.has_value());

    inventory.fdbEntry(mac(1), routerPort("lan2"));
    REQUIRE(s.events->attachment.size() == 2);
    CHECK(s.events->attachment[1].before == routerPort("lan1"));
    CHECK(s.events->attachment[1].after == routerPort("lan2"));
}

TEST_CASE("LinkChanged is raised when the link state changes, not on a repeat", "[events]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    const LinkState up{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull};
    const LinkState slow{.carrier = true, .speed_mbps = 100, .duplex = Duplex::kFull};
    inventory.portState(routerPort("lan1"), up, Counters64{});
    inventory.portState(routerPort("lan1"), up, Counters64{});
    REQUIRE(s.events->link.size() == 1);
    CHECK_FALSE(s.events->link[0].before.has_value());

    inventory.portState(routerPort("lan1"), slow, Counters64{});
    REQUIRE(s.events->link.size() == 2);
    CHECK(s.events->link[1].before == up);
    CHECK(s.events->link[1].after == slow);
}

TEST_CASE("InterfaceChanged is raised when an interface goes up or down, not on a repeat",
          "[events]") {
    Scenario s;
    InterfaceState wan{
        .network = "wan", .device = "eth1", .up = false, .prefixes = {}, .members = {}};
    s.core->inventory.interfaceState(wan);
    s.core->inventory.interfaceState(wan);
    REQUIRE(s.events->interface.size() == 1);
    CHECK_FALSE(s.events->interface[0].before.has_value());
    CHECK_FALSE(s.events->interface[0].up);

    wan.up = true;
    s.core->inventory.interfaceState(wan);
    REQUIRE(s.events->interface.size() == 2);
    CHECK(s.events->interface[1].before == false);
    CHECK(s.events->interface[1].network == NetworkName{.name = "wan"});
}

TEST_CASE("ServiceOpened is raised for a TCP port new to the device only", "[events]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "");
    CHECK(s.events->service.empty());

    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "SSH");
    inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "SSH");
    inventory.serviceSeen(mac(1), ip("192.168.1.10"), 443, "");
    REQUIRE(s.events->service.size() == 2);
    CHECK(s.events->service[0].tcp_port == 22);
    CHECK(s.events->service[1].tcp_port == 443);
}

TEST_CASE("restoring raises no events, and the first reports afterwards carry no before",
          "[events]") {
    Scenario s;
    Inventory& inventory = s.core->inventory;
    inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    inventory.fdbEntry(mac(1), routerPort("lan1"));
    inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "");
    inventory.portState(routerPort("lan1"),
                        LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull},
                        Counters64{});

    s.restart();
    // Only the first interface report after the start, a transition from unknown.
    REQUIRE(s.events->interface.size() == 1);
    CHECK_FALSE(s.events->interface[0].before.has_value());
    CHECK(s.events->interface[0].network == NetworkName{.name = "lan"});
    CHECK(s.events->added.empty());
    CHECK(s.events->presence.empty());
    CHECK(s.events->assigned.empty());
    CHECK(s.events->attachment.empty());
    CHECK(s.events->link.empty());
    CHECK(s.events->service.empty());

    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->inventory.fdbEntry(mac(1), routerPort("lan1"));
    s.core->inventory.portState(
        routerPort("lan1"), LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull},
        Counters64{});
    s.core->inventory.serviceSeen(mac(1), ip("192.168.1.10"), 22, "");

    REQUIRE(s.events->presence.size() == 1);
    CHECK_FALSE(s.events->presence[0].before.has_value());
    REQUIRE(s.events->attachment.size() == 1);
    CHECK_FALSE(s.events->attachment[0].before.has_value());
    REQUIRE(s.events->link.size() == 1);
    CHECK_FALSE(s.events->link[0].before.has_value());
    // The address owner and the device are unchanged, and the service is not new.
    CHECK(s.events->added.empty());
    CHECK(s.events->assigned.empty());
    CHECK(s.events->service.empty());
}

}  // namespace
}  // namespace marmot::test
