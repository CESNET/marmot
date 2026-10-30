#include <chrono>
#include <cstdint>
#include <optional>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/subject.h"
#include "tests/scenarios/scenario.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/stored_alert.h"

namespace marmot::test {
namespace {

using std::chrono::minutes;
using std::chrono::seconds;

constexpr AlertType kCondition = AlertType::kDeviceGone;
constexpr AlertType kOneOff = AlertType::kNewOpenPort;

TEST_CASE("a condition that stays active folds into one alert and sends one message", "[alerts]") {
    Scenario s;
    for (int i = 0; i < 4; ++i) {
        s.core->alerts.set(kCondition, mac(1), "", true);
        s.advance(minutes{1});
    }

    CHECK(s.notified.size() == 1);
    CHECK(s.core->alerts.alerts().size() == 1);
    CHECK(test::storedAlert(s.core->alerts, 1).count == 1);
}

TEST_CASE("a flap inside the window produces no notification", "[alerts]") {
    Scenario s;
    s.core->alerts.set(kCondition, mac(1), "", true);
    s.core->alerts.acknowledge(1);
    s.core->alerts.set(kCondition, mac(1), "", false);
    s.advance(minutes{2});
    s.core->alerts.set(kCondition, mac(1), "", true);
    s.advance(minutes{20});

    CHECK(s.notified.size() == 1);
    const Alert* alert = s.core->alerts.find(1);
    REQUIRE(alert != nullptr);
    CHECK(alert->count == 2);
    CHECK_FALSE(alert->acked.has_value());
    CHECK(isOpen(*alert));
}

TEST_CASE("a resolution on hold is sent after 5 minutes with the time it was put on hold",
          "[alerts]") {
    Scenario s;
    s.core->alerts.set(kCondition, mac(1), "", true);
    s.advance(minutes{1});
    const TimePoint held = s.clock.monotonicNow();
    s.core->alerts.set(kCondition, mac(1), "", false);

    s.advance(minutes{4});
    CHECK(s.notified.size() == 1);
    s.advance(minutes{1});
    REQUIRE(s.notified.size() == 2);
    CHECK(s.notified[1].resolved == held);
    CHECK_FALSE(isOpen(test::storedAlert(s.core->alerts, 1)));
}

TEST_CASE(
    "a one-off alert is counted inside its window and repeated after an acknowledgement or "
    "the window",
    "[alerts]") {
    Scenario s;
    s.core->alerts.fire(kOneOff, mac(1), "22", "", {});
    s.advance(minutes{10});
    s.core->alerts.fire(kOneOff, mac(1), "22", "", {});
    CHECK(s.notified.size() == 1);
    CHECK(test::storedAlert(s.core->alerts, 1).count == 2);

    s.core->alerts.acknowledge(1);
    s.core->alerts.fire(kOneOff, mac(1), "22", "", {});
    CHECK(s.notified.size() == 2);

    s.advance(minutes{60});
    s.core->alerts.fire(kOneOff, mac(1), "22", "", {});
    CHECK(s.notified.size() == 3);
}

TEST_CASE("an ignore rule added while an alert is open closes it and hides later ones",
          "[alerts]") {
    Scenario s;
    s.core->alerts.set(kCondition, mac(1), "", true);
    s.notified.clear();

    const std::optional<uint32_t> rule = s.core->alerts.addIgnore(std::nullopt, mac(1));
    REQUIRE(rule.has_value());
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].closure == Closure::kIgnored);
    CHECK_FALSE(isOpen(test::storedAlert(s.core->alerts, 1)));

    s.core->alerts.set(kCondition, mac(1), "", true);
    s.core->alerts.fire(kOneOff, mac(1), "22", "", {});
    s.core->alerts.fire(kOneOff, mac(2), "22", "", {});
    CHECK(s.core->alerts.alerts().size() == 2);
    CHECK(s.notified.size() == 2);

    CHECK(s.core->alerts.removeIgnore(rule.value_or(0)));
    s.core->alerts.set(kCondition, mac(1), "", true);
    CHECK(s.core->alerts.alerts().size() == 3);
    CHECK(s.notified.size() == 3);
}

TEST_CASE("forgetting a device with an open alert resolves the alert and notifies", "[alerts]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->alerts.set(kCondition, mac(1), "", true);
    s.notified.clear();

    CHECK(s.core->inventory.forgetDevice(mac(1)));

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].resolved.has_value());
    CHECK(s.notified[0].closure == Closure::kUntracked);
    CHECK(s.notified[0].subject == Subject{mac(1)});
    CHECK_FALSE(isOpen(test::storedAlert(s.core->alerts, 1)));
}

TEST_CASE("the history is bounded: closed alerts go oldest first, open ones stay", "[alerts]") {
    ManualClock clock;
    AlertManager manager(clock, [](const Alert&, AlertEvent) {}, 3, countingIds());
    manager.set(kCondition, mac(1), "", true);
    manager.fire(kOneOff, mac(1), "a", "", {});
    manager.fire(kOneOff, mac(1), "b", "", {});
    manager.fire(kOneOff, mac(1), "c", "", {});

    CHECK(manager.alerts().size() == 3);
    CHECK(manager.find(1) != nullptr);
    CHECK(manager.find(2) == nullptr);
    CHECK(manager.find(4) != nullptr);
}

TEST_CASE("a new alert is dropped and counted when the history is full of open ones", "[alerts]") {
    ManualClock clock;
    AlertManager manager(clock, [](const Alert&, AlertEvent) {}, 2, countingIds());
    manager.set(kCondition, mac(1), "", true);
    manager.set(kCondition, mac(2), "", true);
    manager.set(kCondition, mac(3), "", true);
    manager.fire(kOneOff, mac(3), "a", "", {});

    CHECK(manager.alerts().size() == 2);
    CHECK(manager.alertsDropped() == 2);
    CHECK(manager.find(1) != nullptr);
    CHECK(manager.find(2) != nullptr);
}

TEST_CASE("after a restart the alerts keep their ids", "[alerts]") {
    Scenario s;
    s.core->alerts.set(kCondition, mac(1), "", true);

    s.restart();

    // The source of the new Core counts from 1 again, and the id of the loaded alert is skipped.
    s.core->alerts.set(kCondition, mac(2), "", true);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].id == 2);
    CHECK(s.core->alerts.alerts().size() == 2);
}

}  // namespace
}  // namespace marmot::test
