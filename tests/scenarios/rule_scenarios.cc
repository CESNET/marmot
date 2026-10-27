#include <chrono>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "modules/analyzers/inventory_rules.h"
#include "tests/scenarios/scenario.h"

namespace marmot::test {
namespace {

using std::chrono::hours;
using std::chrono::seconds;

/// The `inventory-rules` analyzer running on the Core of a scenario.
struct Rules {
    /// Starts the analyzer on the current Core of @p scenario.
    explicit Rules(Scenario& scenario)
        : context{.core = *scenario.core,
                  .timers = scenario.timers,
                  .clock = scenario.clock,
                  .config = ModuleConfig{}} {
        REQUIRE(analyzer.start(context).has_value());
    }

    Context context;          ///< What the analyzer runs with.
    InventoryRules analyzer;  ///< Under test.
};

/// Returns the value of the detail @p key of @p alert, empty if it has none.
std::string detail(const Alert& alert, const std::string& key) {
    for (const Detail& item : alert.details) {
        if (item.key == key) {
            return item.value;
        }
    }
    return "";
}

TEST_CASE("a new device raises no alert while the network is being learned", "[rules]") {
    Scenario s;
    Rules rules(s);
    // The wall time is not usable yet.
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->onWallTimeUsable();
    s.advance(hours{23});
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(s.notified.empty());
}

TEST_CASE("a new device raises an alert with its address after the learning", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.advance(hours{25});
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");

    REQUIRE(s.notified.size() == 1);
    const Alert& alert = s.notified[0];
    CHECK(alert.type == AlertType::kNewDevice);
    CHECK(alert.subject == Subject{mac(2)});
    CHECK(alert.summary == "New device 192.168.1.11");
    CHECK(detail(alert, "mac") == mac(2).toString());
    CHECK(detail(alert, "ip") == "192.168.1.11");
    CHECK(detail(alert, "name").empty());
    CHECK(rules.analyzer.status().counters["alerts"] == 1);
}

TEST_CASE("the alert names the device when it has a name", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.advance(hours{25});
    s.core->inventory.leaseSeen(mac(3),
                                LeaseObservation{.ip = ip("192.168.1.12"),
                                                 .hostname = "android-1234",
                                                 .client_id = "",
                                                 .expires = s.clock.monotonicNow() + hours{1}});

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].summary == "New device android-1234");
    CHECK(detail(s.notified[0], "name") == "android-1234");
    CHECK(detail(s.notified[0], "ip") == "192.168.1.12");
}

TEST_CASE("a device that is known raises no second alert", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.advance(hours{25});
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    s.core->inventory.fdbEntry(mac(2), routerPort("lan1"));
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a device that was restored by a restart raises no alert", "[rules]") {
    Scenario s;
    s.core->onWallTimeUsable();
    const auto started = s.core->learningStart();
    s.advance(hours{25});
    {
        Rules rules(s);
        s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
        REQUIRE(s.notified.size() == 1);
    }

    s.restart();
    REQUIRE(started.has_value());
    s.core->restoreLearningStart(started.value_or(Clock::WallTime{}));
    s.core->onWallTimeUsable();
    REQUIRE_FALSE(s.core->learning());
    Rules rules(s);
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(s.notified.empty());
    s.core->inventory.neighborSeen(mac(4), ip("192.168.1.14"), "br-lan");
    CHECK(s.notified.size() == 1);
}

TEST_CASE("a stopped analyzer raises no alert", "[rules]") {
    Scenario s;
    Rules rules(s);
    s.core->onWallTimeUsable();
    s.advance(hours{25});
    rules.analyzer.stop();
    s.core->inventory.neighborSeen(mac(2), ip("192.168.1.11"), "br-lan");
    CHECK(s.notified.empty());
    CHECK(rules.analyzer.status().state == ModuleState::kStopped);
    CHECK(rules.analyzer.alertTypes() == std::vector<AlertType>{AlertType::kNewDevice});
    rules.analyzer.reload(ModuleConfig{});
}

}  // namespace
}  // namespace marmot::test
