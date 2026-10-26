#include <chrono>
#include <cstdint>
#include <optional>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/inventory_types.h"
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
    CHECK(test::storedAlert(s.core->alerts, 1).count == 4);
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
    s.core->alerts.fire(kOneOff, mac(1), "22");
    s.advance(minutes{10});
    s.core->alerts.fire(kOneOff, mac(1), "22");
    CHECK(s.notified.size() == 1);
    CHECK(test::storedAlert(s.core->alerts, 1).count == 2);

    s.core->alerts.acknowledge(1);
    s.core->alerts.fire(kOneOff, mac(1), "22");
    CHECK(s.notified.size() == 2);

    s.advance(minutes{60});
    s.core->alerts.fire(kOneOff, mac(1), "22");
    CHECK(s.notified.size() == 3);
}

TEST_CASE("an ignore rule added while an alert is open resolves it silently and hides later ones",
          "[alerts]") {
    Scenario s;
    s.core->alerts.set(kCondition, mac(1), "", true);
    s.notified.clear();

    const std::optional<uint32_t> rule = s.core->alerts.addIgnore(std::nullopt, mac(1));
    REQUIRE(rule.has_value());
    CHECK(s.notified.empty());
    CHECK_FALSE(isOpen(test::storedAlert(s.core->alerts, 1)));

    s.core->alerts.set(kCondition, mac(1), "", true);
    s.core->alerts.fire(kOneOff, mac(1), "22");
    s.core->alerts.fire(kOneOff, mac(2), "22");
    CHECK(s.core->alerts.alerts().size() == 2);
    CHECK(s.notified.size() == 1);

    CHECK(s.core->alerts.removeIgnore(rule.value_or(0)));
    s.core->alerts.set(kCondition, mac(1), "", true);
    CHECK(s.core->alerts.alerts().size() == 3);
    CHECK(s.notified.size() == 2);
}

TEST_CASE("forgetting a device with an open alert resolves the alert and notifies", "[alerts]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->alerts.set(kCondition, mac(1), "", true);
    s.notified.clear();

    CHECK(s.core->inventory.forgetDevice(mac(1)));

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].resolved.has_value());
    CHECK(s.notified[0].subject == Subject{mac(1)});
    CHECK_FALSE(isOpen(test::storedAlert(s.core->alerts, 1)));
}

TEST_CASE("the history is bounded: closed alerts go oldest first, open ones stay", "[alerts]") {
    ManualClock clock;
    AlertManager manager(clock, [](const Alert&) {}, 3, countingIds());
    manager.set(kCondition, mac(1), "", true);
    manager.fire(kOneOff, mac(1), "a");
    manager.fire(kOneOff, mac(1), "b");
    manager.fire(kOneOff, mac(1), "c");

    CHECK(manager.alerts().size() == 3);
    CHECK(manager.find(1) != nullptr);
    CHECK(manager.find(2) == nullptr);
    CHECK(manager.find(4) != nullptr);
}

TEST_CASE("a new alert is dropped and counted when the history is full of open ones", "[alerts]") {
    ManualClock clock;
    AlertManager manager(clock, [](const Alert&) {}, 2, countingIds());
    manager.set(kCondition, mac(1), "", true);
    manager.set(kCondition, mac(2), "", true);
    manager.set(kCondition, mac(3), "", true);
    manager.fire(kOneOff, mac(3), "a");

    CHECK(manager.alerts().size() == 2);
    CHECK(manager.alertsDropped() == 2);
    CHECK(manager.find(1) != nullptr);
    CHECK(manager.find(2) != nullptr);
}

TEST_CASE("every kind of change bumps the sequence number of the alert", "[alerts]") {
    Scenario s;
    AlertManager& alerts = s.core->alerts;
    uint64_t seq = 0;
    const auto bumped = [&] {
        const bool result = test::storedAlert(alerts, 1).seq > seq;
        seq = test::storedAlert(alerts, 1).seq;
        return result;
    };
    alerts.set(kCondition, mac(1), "", true);
    CHECK(bumped());
    alerts.set(kCondition, mac(1), "", true);
    CHECK(bumped());
    alerts.set(kCondition, mac(1), "", false);
    CHECK(bumped());
    alerts.set(kCondition, mac(1), "", true);
    CHECK(bumped());
    alerts.acknowledge(1);
    CHECK(bumped());
    alerts.set(kCondition, mac(1), "", false);
    CHECK(bumped());
    s.advance(minutes{6});
    CHECK(bumped());
    CHECK_FALSE(isOpen(test::storedAlert(alerts, 1)));
}

TEST_CASE("a silent resolution and a one-off repeat also bump the sequence number", "[alerts]") {
    Scenario s;
    AlertManager& alerts = s.core->alerts;
    alerts.set(kCondition, mac(1), "", true);
    alerts.fire(kOneOff, mac(2), "22");
    const uint64_t condition_seq = test::storedAlert(alerts, 1).seq;
    const uint64_t one_off_seq = test::storedAlert(alerts, 2).seq;

    alerts.fire(kOneOff, mac(2), "22");
    CHECK(test::storedAlert(alerts, 2).seq > one_off_seq);
    CHECK(test::storedAlert(alerts, 2).count == 2);

    REQUIRE(alerts.addIgnore(kCondition, mac(1)).has_value());
    CHECK(test::storedAlert(alerts, 1).seq > condition_seq);
    CHECK(test::storedAlert(alerts, 1).resolved.has_value());
}

TEST_CASE("after a restart the alerts keep their ids and a new run starts", "[alerts]") {
    Scenario s;
    s.core->alerts.set(kCondition, mac(1), "", true);
    const uint64_t run = s.core->alerts.run();

    s.restart();

    CHECK(s.core->alerts.run() != run);
    CHECK(s.core->alerts.nextSeq() == 1);
    CHECK(test::storedAlert(s.core->alerts, 1).seq == 0);
    // The source of the new Core counts from 1 again, and the id of the loaded alert is skipped.
    s.core->alerts.set(kCondition, mac(2), "", true);
    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].id == 2);
    CHECK(s.notified[0].seq == 1);
    CHECK(s.core->alerts.alerts().size() == 2);
}

TEST_CASE("an important device that is offline after a restart folds into the loaded alert",
          "[alerts]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->inventory.annotate(mac(1),
                               UserAnnotation{.name = "NAS", .important = true, .description = ""});
    s.advance(minutes{10});
    REQUIRE(s.notified.size() == 1);
    REQUIRE(isOpen(test::storedAlert(s.core->alerts, 1)));

    s.restart();
    CHECK(isOpen(test::storedAlert(s.core->alerts, 1)));

    // Silent: the device is unknown until it reports or is declared offline after 10 minutes.
    s.advance(minutes{9});
    CHECK(s.notified.empty());
    s.advance(minutes{1});

    CHECK(s.notified.empty());
    CHECK(s.core->alerts.alerts().size() == 1);
    const Alert* alert = s.core->alerts.find(1);
    REQUIRE(alert != nullptr);
    CHECK(isOpen(*alert));
    CHECK(alert->count == 2);
}

TEST_CASE(
    "an important device that reappears after a restart resolves the loaded alert after "
    "the hold",
    "[alerts]") {
    Scenario s;
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
    s.core->inventory.annotate(mac(1),
                               UserAnnotation{.name = "NAS", .important = true, .description = ""});
    s.advance(minutes{10});
    REQUIRE(isOpen(test::storedAlert(s.core->alerts, 1)));

    s.restart();
    s.advance(minutes{1});
    s.core->inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");

    // Held, still open, nothing sent.
    CHECK(s.notified.empty());
    CHECK(isOpen(test::storedAlert(s.core->alerts, 1)));
    s.advance(minutes{4});
    CHECK(s.notified.empty());
    s.advance(minutes{1});

    REQUIRE(s.notified.size() == 1);
    CHECK(s.notified[0].resolved.has_value());
    CHECK(s.core->alerts.alerts().size() == 1);
}

}  // namespace
}  // namespace marmot::test
