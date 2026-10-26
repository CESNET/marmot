#include "core/event_bus.h"

#include <cstdint>
#include <memory>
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

TEST_CASE("A handler may drop its own subscription", "[event_bus]") {
    Fixture f;
    Subscription self;
    self = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) {
        f.log.emplace_back("self");
        self.reset();
    });
    const Subscription other =
        f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("other"); });

    f.bus.publish(added(1));
    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"self", "other", "other"});
}

TEST_CASE("A subscriber dropped by an earlier handler is not called for that event",
          "[event_bus]") {
    Fixture f;
    Subscription victim;
    const Subscription killer = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) {
        f.log.emplace_back("killer");
        victim.reset();
    });
    victim =
        f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("victim"); });

    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"killer"});
}

TEST_CASE("A subscriber added by a handler is not called for the event in progress",
          "[event_bus]") {
    Fixture f;
    Subscription late;
    bool added_once = false;
    const Subscription adder = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) {
        f.log.emplace_back("adder");
        if (!added_once) {
            added_once = true;
            late = f.bus.subscribe<DeviceAdded>(
                [&](const DeviceAdded&) { f.log.emplace_back("late"); });
        }
    });

    f.bus.publish(added(1));
    CHECK(f.log == std::vector<std::string>{"adder"});
    f.bus.publish(added(1));
    CHECK(f.log == std::vector<std::string>{"adder", "adder", "late"});
}

TEST_CASE("A handler survives many subscriptions added while it runs", "[event_bus]") {
    Fixture f;
    std::vector<Subscription> more;
    const Subscription first = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) {
        for (int i = 0; i < 100; ++i) {
            more.push_back(f.bus.subscribe<DeviceAdded>([](const DeviceAdded&) {}));
        }
        // The captured state of this handler must still be intact.
        f.log.emplace_back("done");
    });

    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"done"});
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

TEST_CASE("A handler may publish the same type and drop a subscriber meanwhile", "[event_bus]") {
    Fixture f;
    Subscription victim;
    int depth = 0;
    const Subscription recursive = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) {
        f.log.push_back("recursive " + std::to_string(depth));
        if (depth == 0) {
            ++depth;
            victim.reset();
            f.bus.publish(added(2));
        }
    });
    victim =
        f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) { f.log.emplace_back("victim"); });

    f.bus.publish(added(1));
    f.bus.publish(added(3));

    CHECK(f.log == std::vector<std::string>{"recursive 0", "recursive 1", "recursive 1"});
}

TEST_CASE("A subscription of another type dropped by a handler is destroyed after the dispatch",
          "[event_bus]") {
    Fixture f;
    const auto token = std::make_shared<int>(0);
    Subscription victim =
        f.bus.subscribe<LinkChanged>([token](const LinkChanged&) { *token += 1; });
    const Subscription killer = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded&) {
        victim.reset();
        // Still held while the dispatch runs, since a handler of it could be running.
        f.log.push_back("use count " + std::to_string(token.use_count()));
    });
    REQUIRE(token.use_count() == 2);

    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"use count 2"});
    CHECK(token.use_count() == 1);
}

TEST_CASE("Subscriptions dropped in nested dispatches are destroyed when the outer one ends",
          "[event_bus]") {
    Fixture f;
    const auto token = std::make_shared<int>(0);
    Subscription victim =
        f.bus.subscribe<LinkChanged>([token](const LinkChanged&) { *token += 1; });
    const Subscription inner =
        f.bus.subscribe<AddressAssigned>([&](const AddressAssigned&) { victim.reset(); });
    const Subscription outer = f.bus.subscribe<DeviceAdded>([&](const DeviceAdded& event) {
        f.bus.publish(AddressAssigned{.mac = event.mac, .ip = IpAddr{}});
        // The nested dispatch ended, the outer one has not.
        f.log.push_back("use count " + std::to_string(token.use_count()));
    });

    f.bus.publish(added(1));

    CHECK(f.log == std::vector<std::string>{"use count 2"});
    CHECK(token.use_count() == 1);
}

}  // namespace
}  // namespace marmot
