#include "core/event_bus.h"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/events.h"
#include "core/link_state.h"
#include "core/subject.h"

namespace marmot {
namespace {

DeviceAdded added(uint8_t last_byte) {
    return DeviceAdded{.mac = MacAddr{{0, 0, 0, 0, 0, last_byte}}};
}

struct Fixture {
    EventBus bus;
    std::vector<std::string> log;  ///< What the handlers saw, in call order.
};

TEST_CASE("EventBus calls subscribers in subscription order", "[event_bus]") {
    Fixture f;
    const Subscription first = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded& event) {
        f.log.push_back("first " + std::to_string(event.mac.bytes[5]));
    });
    const Subscription second =
        f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("second"); });

    f.bus.publish(added(7));
    f.bus.publish(added(8));

    CHECK(f.log == std::vector<std::string>{"first 7", "second", "first 8", "second"});
}

TEST_CASE("EventBus delivers an event only to subscribers of its type", "[event_bus]") {
    Fixture f;
    const Subscription added_sub =
        f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("added"); });
    const Subscription link_sub = f.bus.subscribe<LinkChanged>([&](const LinkChanged& event) {
        f.log.push_back("link " + event.port.name + (event.before ? " known" : " unknown"));
    });

    f.bus.publish(LinkChanged{.port = PortRef{.switch_id = "", .name = "lan1"},
                              .before = std::nullopt,
                              .after = LinkState{.carrier = true}});

    CHECK(f.log == std::vector<std::string>{"link lan1 unknown"});
}

TEST_CASE("EventBus stops calling a subscriber when its handle is destroyed or reset",
          "[event_bus]") {
    Fixture f;
    {
        const Subscription scoped =
            f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("scoped"); });
        f.bus.publish(added(1));
    }
    Subscription reset =
        f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("reset"); });
    f.bus.publish(added(1));
    reset.reset();
    reset.reset();
    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"scoped", "reset"});
}

TEST_CASE("Subscription can be moved and keeps its subscription", "[event_bus]") {
    Fixture f;
    Subscription outer;
    {
        Subscription inner =
            f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("called"); });
        outer = std::move(inner);
    }
    f.bus.publish(added(1));
    CHECK(f.log == std::vector<std::string>{"called"});

    // Assigning over a handle drops the subscription it held.
    outer = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("other"); });
    f.bus.publish(added(1));
    CHECK(f.log == std::vector<std::string>{"called", "other"});
}

TEST_CASE("A handler may publish another event", "[event_bus]") {
    Fixture f;
    const Subscription outer = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded& event) {
        f.log.emplace_back("added begin");
        f.bus.publish(AddressAssigned{.mac = event.mac, .ip = IpAddr{}});
        f.log.emplace_back("added end");
    });
    const Subscription inner = f.bus.subscribe<AddressAssigned>(
        [&](const AddressAssigned&) { f.log.emplace_back("assigned"); });

    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"added begin", "assigned", "added end"});
}

TEST_CASE("A handler may publish an event of its own type", "[event_bus]") {
    Fixture f;
    int depth = 0;
    const Subscription recursive = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) {
        f.log.push_back("recursive " + std::to_string(depth));
        if (depth == 0) {
            ++depth;
            f.bus.publish(added(2));
        }
    });
    const Subscription other =
        f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("other"); });

    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"recursive 0", "recursive 1", "other", "other"});
}

}  // namespace
}  // namespace marmot
