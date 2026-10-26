#include "core/alert_manager.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/random_id.h"
#include "core/subject.h"
#include "core/tuning.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/stored_alert.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;
using test::ManualClock;

Subject device(uint8_t last) { return MacAddr{.bytes = {0, 0, 0, 0, 0, last}}; }

struct Fixture {
    explicit Fixture(size_t max_alerts = 1000, IdSource ids = test::countingIds())
        : manager(
              clock, [this](const Alert& alert) { notified.push_back(alert); }, max_alerts,
              std::move(ids)) {}

    /// A copy of the first alert in the history, for tests that have exactly one.
    Alert only() const {
        Alert result;
        manager.alerts().forEach([&](uint64_t, const Alert& alert) { result = alert; });
        return result;
    }

    ManualClock clock;
    std::vector<Alert> notified;  ///< Alerts handed to the sinks, as they were then.
    AlertManager manager;
};

TEST_CASE("an active condition opens an alert and notifies", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    REQUIRE(f.notified.size() == 1);
    const Alert& alert = f.notified[0];
    CHECK(alert.id == 1);
    CHECK(alert.seq == 1);
    CHECK(alert.type == AlertType::kDeviceGone);
    CHECK(alert.severity == Severity::kWarning);
    CHECK(alert.subject == device(1));
    CHECK(alert.count == 1);
    CHECK(alert.first == f.clock.monotonicNow());
    CHECK_FALSE(alert.resolved.has_value());
    CHECK(isOpen(alert));
}

TEST_CASE("a repeated active condition folds into the open alert without a message", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.clock.advance(minutes{1});
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    CHECK(f.notified.size() == 1);
    const Alert& alert = f.only();
    CHECK(alert.count == 2);
    CHECK(alert.last == f.clock.monotonicNow());
    CHECK(alert.seq == 2);
}

TEST_CASE("conditions with another subject or key are separate alerts", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kPortDown, device(1), "", true);
    f.manager.set(AlertType::kPortDown, device(2), "", true);
    f.manager.set(AlertType::kPortDown, device(1), "other", true);
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    CHECK(f.manager.alerts().size() == 4);
    CHECK(f.notified.size() == 4);
}

TEST_CASE("an inactive condition without an alert does nothing", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    CHECK(f.manager.alerts().size() == 0);
    CHECK(f.manager.nextSeq() == 1);
}

TEST_CASE("a flap inside the window sends no message and clears the acknowledgement", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    REQUIRE(f.manager.acknowledge(1));
    f.clock.advance(minutes{1});
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    CHECK(f.only().resolving_since == f.clock.monotonicNow());
    f.clock.advance(minutes{2});
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    CHECK(f.notified.size() == 1);
    const Alert& alert = f.only();
    CHECK(alert.count == 2);
    CHECK_FALSE(alert.resolving_since.has_value());
    CHECK_FALSE(alert.acked.has_value());
    CHECK_FALSE(alert.resolved.has_value());

    f.clock.advance(minutes{10});
    f.manager.expire();
    CHECK(f.notified.size() == 1);
}

TEST_CASE("the flap window of the tuning applies to a hold that is running", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    f.clock.advance(minutes{1});
    f.manager.setTuning(Tuning{.flap_window = minutes{1}});
    f.manager.expire();
    CHECK(f.notified.size() == 2);
    CHECK_FALSE(isOpen(f.only()));
}

TEST_CASE("a flap window of zero resolves without a hold and leaves other holds alone",
          "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(2), "", true);
    f.manager.set(AlertType::kDeviceGone, device(2), "", false);
    f.manager.setTuning(Tuning{.flap_window = Duration::zero()});
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    REQUIRE(f.notified.size() == 3);
    CHECK(f.notified[2].resolved == f.clock.monotonicNow());
    // The hold that started under the old window is still running.
    CHECK(isOpen(test::storedAlert(f.manager, 1)));
    CHECK(test::storedAlert(f.manager, 1).resolving_since.has_value());
}

TEST_CASE("a held resolution is sent after the flap window with the time it was put on hold",
          "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.clock.advance(minutes{1});
    const TimePoint held = f.clock.monotonicNow();
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);

    // Repeating the report does not restart the hold.
    f.clock.advance(minutes{2});
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    f.clock.advance(seconds{179});
    f.manager.expire();
    CHECK(f.notified.size() == 1);
    CHECK(isOpen(f.only()));

    f.clock.advance(seconds{1});
    f.manager.expire();
    REQUIRE(f.notified.size() == 2);
    CHECK(f.notified[1].resolved == held);
    CHECK_FALSE(isOpen(f.only()));
    CHECK_FALSE(f.only().resolving_since.has_value());

    // A resolved alert is history: the next report opens a new one.
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    CHECK(f.manager.alerts().size() == 2);
    CHECK(f.notified.size() == 3);
    CHECK(f.notified[2].id == 2);
}

TEST_CASE("a one-off alert is counted, not repeated, inside its window", "[alerts]") {
    Fixture f;
    f.manager.fire(AlertType::kNewDevice, device(1), "");
    f.clock.advance(minutes{30});
    f.manager.fire(AlertType::kNewDevice, device(1), "");

    CHECK(f.notified.size() == 1);
    CHECK(f.only().count == 2);
    CHECK_FALSE(isOpen(f.only()));
    CHECK(f.only().severity == Severity::kInfo);
}

TEST_CASE("a one-off alert repeats as a new alert after the window", "[alerts]") {
    Fixture f;
    f.manager.fire(AlertType::kNewDevice, device(1), "");
    f.clock.advance(hours{1});
    f.manager.fire(AlertType::kNewDevice, device(1), "");
    CHECK(f.notified.size() == 2);
    CHECK(f.manager.alerts().size() == 2);
}

TEST_CASE("a one-off alert repeats as a new alert after an acknowledgement", "[alerts]") {
    Fixture f;
    f.manager.fire(AlertType::kNewOpenPort, device(1), "22");
    REQUIRE(f.manager.acknowledge(1));
    f.manager.fire(AlertType::kNewOpenPort, device(1), "22");
    CHECK(f.notified.size() == 2);

    // Another key is a different alert.
    f.manager.fire(AlertType::kNewOpenPort, device(1), "80");
    CHECK(f.notified.size() == 3);
}

TEST_CASE("an ignore rule stops matching alerts from opening", "[alerts]") {
    Fixture f;
    SECTION("by type") {
        REQUIRE(f.manager.addIgnore(AlertType::kDeviceGone, std::nullopt).has_value());
    }
    SECTION("by subject") { REQUIRE(f.manager.addIgnore(std::nullopt, device(1)).has_value()); }
    SECTION("by both") {
        REQUIRE(f.manager.addIgnore(AlertType::kDeviceGone, device(1)).has_value());
    }
    SECTION("by nothing, which matches everything") {
        REQUIRE(f.manager.addIgnore(std::nullopt, std::nullopt).has_value());
    }
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    CHECK(f.manager.alerts().size() == 0);
    CHECK(f.notified.empty());
}

TEST_CASE("an ignore rule does not match other types or subjects", "[alerts]") {
    Fixture f;
    REQUIRE(f.manager.addIgnore(AlertType::kDeviceGone, device(1)).has_value());
    f.manager.set(AlertType::kDeviceGone, device(2), "", true);
    f.manager.set(AlertType::kPortDown, device(1), "", true);
    CHECK(f.manager.alerts().size() == 2);
}

TEST_CASE("an ignore rule added while an alert is open resolves it silently", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.fire(AlertType::kNewDevice, device(1), "");
    f.notified.clear();
    f.clock.advance(minutes{1});

    const std::optional<uint32_t> rule = f.manager.addIgnore(std::nullopt, device(1));
    REQUIRE(rule.has_value());

    CHECK(f.notified.empty());
    const Alert* alert = f.manager.find(1);
    REQUIRE(alert != nullptr);
    CHECK(alert->resolved == f.clock.monotonicNow());
    CHECK(alert->seq > 1);

    // Later reports are not recorded, folds included.
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.fire(AlertType::kScan, device(1), "");
    CHECK(f.manager.alerts().size() == 2);
    CHECK(f.notified.empty());

    // Removing the rule restores normal behaviour.
    CHECK(f.manager.removeIgnore(rule.value_or(0)));
    CHECK_FALSE(f.manager.removeIgnore(rule.value_or(0)));
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    CHECK(f.notified.size() == 1);
}

TEST_CASE("there are at most 100 ignore rules", "[alerts]") {
    Fixture f;
    for (uint32_t i = 0; i < AlertManager::kMaxIgnoreRules; ++i) {
        CHECK(f.manager.addIgnore(AlertType::kScan, device(static_cast<uint8_t>(i))).has_value());
    }
    CHECK_FALSE(f.manager.addIgnore(AlertType::kScan, std::nullopt).has_value());
    CHECK(f.manager.addIgnore(AlertType::kScan, device(0)) == f.manager.ignoreRules().front().id);
    CHECK(f.manager.ignoreRules().size() == AlertManager::kMaxIgnoreRules);
}

TEST_CASE("an equal ignore rule is not added again", "[alerts]") {
    Fixture f;
    const auto first = f.manager.addIgnore(AlertType::kScan, device(1));
    REQUIRE(first.has_value());
    CHECK(f.manager.addIgnore(AlertType::kScan, device(1)) == first);
    CHECK(f.manager.addIgnore(AlertType::kScan, std::nullopt) != first);
    CHECK(f.manager.addIgnore(std::nullopt, device(1)) != first);
    CHECK(f.manager.ignoreRules().size() == 3);
}

TEST_CASE("resolving a subject resolves its open alerts at once and notifies", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.set(AlertType::kIpWithoutLease, device(1), "", true);
    f.manager.set(AlertType::kDeviceGone, device(2), "", true);
    f.manager.fire(AlertType::kNewDevice, device(1), "");
    f.notified.clear();
    f.clock.advance(minutes{1});

    f.manager.resolveSubject(device(1));

    REQUIRE(f.notified.size() == 2);
    for (const Alert& alert : f.notified) {
        CHECK(alert.subject == device(1));
        CHECK(alert.resolved == f.clock.monotonicNow());
    }
    CHECK(isOpen(test::storedAlert(f.manager, 3)));
    // The one-off alert has no resolution.
    CHECK_FALSE(test::storedAlert(f.manager, 4).resolved.has_value());
}

TEST_CASE("resolving silently resolves the alerts the predicate accepts", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.set(AlertType::kPortDown, device(2), "", true);
    f.notified.clear();

    const size_t count = f.manager.resolveSilently(
        [](const Alert& alert) { return alert.type == AlertType::kPortDown; });

    CHECK(count == 1);
    CHECK(f.notified.empty());
    CHECK(isOpen(test::storedAlert(f.manager, 1)));
    CHECK_FALSE(isOpen(test::storedAlert(f.manager, 2)));
}

TEST_CASE("acknowledging works on any alert and counts as a change", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.fire(AlertType::kNewDevice, device(1), "");
    const uint64_t seq = f.manager.nextSeq();

    CHECK(f.manager.acknowledge(2));
    CHECK(test::storedAlert(f.manager, 2).acked.has_value());
    CHECK(test::storedAlert(f.manager, 2).seq == seq);
    CHECK_FALSE(f.manager.acknowledge(99));
    CHECK(f.notified.size() == 2);
}

TEST_CASE("every kind of change gets the next sequence number", "[alerts]") {
    Fixture f;
    const Subject subject = device(1);
    f.manager.set(AlertType::kDeviceGone, subject, "", true);  // new
    CHECK(f.only().seq == 1);
    f.manager.set(AlertType::kDeviceGone, subject, "", true);  // fold
    CHECK(f.only().seq == 2);
    f.manager.set(AlertType::kDeviceGone, subject, "", false);  // hold
    CHECK(f.only().seq == 3);
    f.manager.set(AlertType::kDeviceGone, subject, "", true);  // cancelled hold
    CHECK(f.only().seq == 4);
    f.manager.acknowledge(1);
    CHECK(f.only().seq == 5);
    f.manager.set(AlertType::kDeviceGone, subject, "", false);
    f.clock.advance(minutes{5});
    f.manager.expire();  // resolve
    CHECK(f.only().seq == 7);
    CHECK(f.manager.nextSeq() == 8);
}

TEST_CASE("the history evicts the oldest closed alert and never an open one", "[alerts]") {
    Fixture f(3);
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);  // 1, stays open
    f.manager.fire(AlertType::kScan, device(1), "a");            // 2
    f.manager.fire(AlertType::kScan, device(1), "b");            // 3

    f.manager.fire(AlertType::kScan, device(1), "c");  // evicts 2
    CHECK(f.manager.find(1) != nullptr);
    CHECK(f.manager.find(2) == nullptr);
    CHECK(f.manager.find(3) != nullptr);
    CHECK(f.manager.find(4) != nullptr);
    CHECK(f.manager.alertsDropped() == 0);
}

TEST_CASE("a new alert is dropped and counted when the history is full of open ones", "[alerts]") {
    Fixture f(2);
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.set(AlertType::kDeviceGone, device(2), "", true);
    f.notified.clear();

    f.manager.set(AlertType::kDeviceGone, device(3), "", true);
    f.manager.fire(AlertType::kScan, device(3), "");

    CHECK(f.manager.alerts().size() == 2);
    CHECK(f.manager.alertsDropped() == 2);
    CHECK(f.notified.empty());
}

TEST_CASE("restoring keeps open alerts open, as not changed, and notifies nothing", "[alerts]") {
    Fixture f;
    const TimePoint t0 = f.clock.monotonicNow() - hours{5};
    Alert open;
    open.id = 7;
    open.seq = 40;
    open.type = AlertType::kDeviceGone;
    open.subject = device(1);
    open.first = t0;
    open.last = t0;
    open.resolving_since = t0;
    const IgnoreRule rule{.id = 3, .type = AlertType::kScan, .subject = std::nullopt};

    CHECK(f.manager.restore(AlertSnapshot{.alerts = {open}, .rules = {rule}}));

    CHECK(f.notified.empty());
    CHECK(f.manager.nextSeq() == 1);
    const Alert* restored = f.manager.find(7);
    REQUIRE(restored != nullptr);
    CHECK(isOpen(*restored));
    CHECK(restored->seq == 0);
    CHECK_FALSE(restored->resolving_since.has_value());
    CHECK(f.manager.ignoreRules().size() == 1);
    CHECK(f.manager.addIgnore(std::nullopt, device(9)) == 4);
}

TEST_CASE("restoring resolves the open alerts that a restored rule matches", "[alerts]") {
    Fixture f;
    Alert matched;
    matched.id = 7;
    matched.type = AlertType::kDeviceGone;
    matched.subject = device(1);
    Alert other = matched;
    other.id = 8;
    other.subject = device(2);
    const IgnoreRule rule{.id = 3, .type = AlertType::kDeviceGone, .subject = device(1)};

    CHECK(f.manager.restore(AlertSnapshot{.alerts = {matched, other}, .rules = {rule}}));

    CHECK(f.notified.empty());
    CHECK_FALSE(isOpen(*f.manager.find(7)));
    CHECK(isOpen(*f.manager.find(8)));
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    CHECK(f.manager.alerts().size() == 2);
    CHECK(f.manager.find(7)->count == 1);
    CHECK_FALSE(isOpen(*f.manager.find(7)));
}

TEST_CASE("an id that is in the history is drawn again", "[alerts]") {
    const std::vector<uint64_t> drawn{5, 5, 5, 6};
    Fixture f(1000, [&drawn, i = size_t{0}]() mutable { return drawn[i++]; });
    f.manager.fire(AlertType::kScan, device(1), "a");
    f.manager.fire(AlertType::kScan, device(1), "b");

    REQUIRE(f.notified.size() == 2);
    CHECK(f.notified[0].id == 5);
    CHECK(f.notified[1].id == 6);
}

TEST_CASE("a new alert after a restore does not take an id of the history", "[alerts]") {
    Fixture f;
    Alert old;
    old.type = AlertType::kScan;
    old.subject = device(1);
    old.id = 1;
    Alert older = old;
    older.id = 2;
    REQUIRE(f.manager.restore(AlertSnapshot{.alerts = {old, older}, .rules = {}}));

    f.manager.fire(AlertType::kScan, device(2), "");

    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].id == 3);
    CHECK(f.manager.alerts().size() == 3);
}

TEST_CASE("every run has a run number of its own", "[alerts]") {
    const Fixture a;
    const Fixture b;
    CHECK(a.manager.run() >= 1);
    CHECK(a.manager.run() < kIdEnd);
    CHECK(a.manager.run() != b.manager.run());
}

TEST_CASE("the history evicts the closed alert that opened longest ago, not the lowest id",
          "[alerts]") {
    const std::vector<uint64_t> drawn{90, 30, 50};
    Fixture f(2, [&drawn, i = size_t{0}]() mutable { return drawn[i++]; });
    f.manager.fire(AlertType::kScan, device(1), "a");  // 90, the oldest
    f.clock.advance(seconds{1});
    f.manager.fire(AlertType::kScan, device(1), "b");  // 30
    f.clock.advance(seconds{1});

    f.manager.fire(AlertType::kScan, device(1), "c");  // evicts 90, not the lowest id

    CHECK(f.manager.find(90) == nullptr);
    CHECK(f.manager.find(30) != nullptr);
    CHECK(f.manager.find(50) != nullptr);
}

TEST_CASE("after a restore the same condition folds into the loaded alert", "[alerts]") {
    Fixture f;
    Alert open;
    open.id = 7;
    open.type = AlertType::kDeviceGone;
    open.subject = device(1);
    open.first = f.clock.monotonicNow() - hours{5};
    open.last = open.first;
    REQUIRE(f.manager.restore(AlertSnapshot{.alerts = {open}, .rules = {}}));

    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    CHECK(f.notified.empty());
    CHECK(f.manager.alerts().size() == 1);
    CHECK(test::storedAlert(f.manager, 7).count == 2);
}

TEST_CASE("restoring stops at the limits", "[alerts]") {
    Fixture f(1);
    Alert first;
    first.id = 1;
    first.type = AlertType::kScan;
    Alert second = first;
    second.id = 2;
    CHECK_FALSE(f.manager.restore(AlertSnapshot{.alerts = {first, second}, .rules = {}}));
    CHECK(f.manager.alerts().size() == 1);
}

TEST_CASE("correcting times moves only times before the construction", "[alerts]") {
    Fixture f;
    const TimePoint loaded = f.clock.monotonicNow() - hours{1};
    Alert old_alert;
    old_alert.id = 1;
    old_alert.type = AlertType::kDeviceGone;
    old_alert.subject = device(1);
    old_alert.first = loaded;
    old_alert.last = loaded;
    old_alert.acked = loaded;
    REQUIRE(f.manager.restore(AlertSnapshot{.alerts = {old_alert}, .rules = {}}));
    f.clock.advance(seconds{10});
    f.manager.set(AlertType::kDeviceGone, device(2), "", true);
    const TimePoint now = f.clock.monotonicNow();

    f.manager.correctTimes(seconds{100});

    const Alert* corrected = f.manager.find(1);
    CHECK(corrected->first == loaded - seconds{100});
    CHECK(corrected->last == loaded - seconds{100});
    CHECK(corrected->acked == loaded - seconds{100});
    CHECK(test::storedAlert(f.manager, 2).first == now);
}

}  // namespace
}  // namespace marmot
