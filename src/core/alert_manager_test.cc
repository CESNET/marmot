#include "core/alert_manager.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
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
              clock,
              [this](const Alert& alert, AlertEvent event) {
                  (event == AlertEvent::kChanged ? changed : notified).push_back(alert);
              },
              max_alerts, std::move(ids)) {}

    /// A copy of the first alert in the history, for tests that have exactly one.
    Alert only() const {
        Alert result;
        manager.alerts().forEach([&](uint64_t, const Alert& alert) { result = alert; });
        return result;
    }

    ManualClock clock;
    std::vector<Alert> notified;  ///< Alerts handed to the sinks, as they were then.
    std::vector<Alert> changed;   ///< Alerts handed over for a change of severity.
    AlertManager manager;
};

TEST_CASE("an active condition opens an alert and notifies", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    REQUIRE(f.notified.size() == 1);
    const Alert& alert = f.notified[0];
    CHECK(alert.id == 1);
    CHECK(alert.type == AlertType::kDeviceGone);
    CHECK(alert.severity == Severity::kWarning);
    CHECK(alert.subject == device(1));
    CHECK(alert.count == 1);
    CHECK(alert.first == f.clock.monotonicNow());
    CHECK_FALSE(alert.resolved.has_value());
    CHECK(isOpen(alert));
}

TEST_CASE("an opening condition keeps its summary and details through folds", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true, "first", {{"a", "1"}});
    f.manager.set(AlertType::kDeviceGone, device(1), "", true, "second", {{"b", "2"}});

    REQUIRE(f.notified.size() == 1);
    const Alert alert = f.only();
    CHECK(alert.summary == "first");
    REQUIRE(alert.details.size() == 1);
    CHECK(alert.details[0].key == "a");
    CHECK(alert.count == 1);
}

TEST_CASE("a condition opens with the severity it is given, also as its peak", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true, "", {}, Severity::kCritical);
    f.manager.set(AlertType::kDeviceGone, device(2), "", true);

    REQUIRE(f.notified.size() == 2);
    CHECK(f.notified[0].severity == Severity::kCritical);
    CHECK(f.notified[0].peak == Severity::kCritical);
    CHECK(f.notified[1].severity == Severity::kWarning);
    CHECK(f.notified[1].peak == Severity::kWarning);
    CHECK(f.changed.empty());
}

TEST_CASE("a fold with another severity changes the alert and notifies", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true, "at 10", {{"rate", "10"}},
                  Severity::kInfo);
    f.clock.advance(minutes{1});
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true, "at 90", {{"rate", "90"}},
                  Severity::kCritical);

    REQUIRE(f.changed.size() == 1);
    CHECK(f.changed[0].severity == Severity::kCritical);
    CHECK(f.changed[0].peak == Severity::kCritical);
    CHECK(f.changed[0].summary == "at 90");
    CHECK(f.changed[0].details[0].value == "90");
    CHECK(f.changed[0].last == f.clock.monotonicNow());

    // Going back lowers the severity and keeps the peak, the alert stays open and is the same.
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true, "at 40", {{"rate", "40"}},
                  Severity::kWarning);
    REQUIRE(f.changed.size() == 2);
    CHECK(f.changed[1].severity == Severity::kWarning);
    CHECK(f.changed[1].peak == Severity::kCritical);
    CHECK(f.notified.size() == 1);
    CHECK(f.manager.alerts().size() == 1);
    CHECK(isOpen(f.only()));
    CHECK(f.only().count == 1);
}

TEST_CASE("a fold with the same severity or none sends nothing and keeps the content", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true, "first", {}, Severity::kWarning);
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true, "second", {}, Severity::kWarning);
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true, "third");

    CHECK(f.notified.size() == 1);
    CHECK(f.changed.empty());
    CHECK(f.only().summary == "first");
    CHECK(f.only().severity == Severity::kWarning);
}

TEST_CASE("a change of severity cuts the new content to the limits", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true, "a", {}, Severity::kInfo);
    f.manager.set(AlertType::kDeviceTraffic, device(1), "", true,
                  std::string(AlertManager::kMaxSummaryBytes + 10, 'x'), {}, Severity::kWarning);

    CHECK(f.only().summary.size() == AlertManager::kMaxSummaryBytes);
}

TEST_CASE("a held resolution is cancelled before the severity is compared", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true, "a", {}, Severity::kInfo);
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    REQUIRE(f.only().resolving_since.has_value());

    f.manager.set(AlertType::kDeviceGone, device(1), "", true, "b", {}, Severity::kCritical);

    CHECK_FALSE(f.only().resolving_since.has_value());
    CHECK(f.only().count == 2);
    REQUIRE(f.changed.size() == 1);
    CHECK(f.changed[0].severity == Severity::kCritical);
}

TEST_CASE("a restored alert keeps its severity", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true, "", {}, Severity::kCritical);
    Alert saved = f.only();
    Fixture g;
    const bool restored = g.manager.restore(std::move(saved));
    REQUIRE(restored);
    CHECK(g.only().severity == Severity::kCritical);
    CHECK(g.only().peak == Severity::kCritical);
}

TEST_CASE("a repeated active condition folds into the open alert without a message", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.clock.advance(minutes{1});
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    CHECK(f.notified.size() == 1);
    const Alert& alert = f.only();
    CHECK(alert.count == 1);
    CHECK(alert.last == f.clock.monotonicNow());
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
}

TEST_CASE("a flap inside the window sends no message", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.clock.advance(minutes{1});
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    CHECK(f.only().resolving_since == f.clock.monotonicNow());
    f.clock.advance(minutes{2});
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    CHECK(f.notified.size() == 1);
    const Alert& alert = f.only();
    CHECK(alert.count == 2);
    CHECK_FALSE(alert.resolving_since.has_value());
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
    CHECK(f.notified[1].closure == Closure::kRecovered);
    CHECK_FALSE(isOpen(f.only()));
    CHECK_FALSE(f.only().resolving_since.has_value());

    // A resolved alert is history: the next report opens a new one.
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    CHECK(f.manager.alerts().size() == 2);
    CHECK(f.notified.size() == 3);
    CHECK(f.notified[2].id == 2);
}

TEST_CASE("a sustained condition resolves at once and an event-driven one waits", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kCpuHigh, Subject{}, "", true);
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.notified.clear();

    f.manager.set(AlertType::kCpuHigh, Subject{}, "", false);
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].type == AlertType::kCpuHigh);
    CHECK(f.notified[0].closure == Closure::kRecovered);
    CHECK_FALSE(isOpen(test::storedAlert(f.manager, 1)));
    CHECK(isOpen(test::storedAlert(f.manager, 2)));

    f.clock.advance(minutes{5});
    f.manager.expire();
    CHECK(f.notified.size() == 2);
    CHECK(f.notified[1].type == AlertType::kDeviceGone);
}

TEST_CASE("a one-off alert is counted, not repeated, inside its window", "[alerts]") {
    Fixture f;
    f.manager.fire(AlertType::kNewDevice, device(1), "", "", {});
    f.clock.advance(minutes{30});
    f.manager.fire(AlertType::kNewDevice, device(1), "", "", {});

    CHECK(f.notified.size() == 1);
    CHECK(f.only().count == 2);
    CHECK_FALSE(isOpen(f.only()));
    CHECK(f.only().severity == Severity::kInfo);
}

TEST_CASE("a one-off alert stores its summary and details and keeps them when folded", "[alerts]") {
    Fixture f;
    f.manager.fire(AlertType::kNewDevice, device(1), "", "New device", {{"ip", "192.168.1.23"}});
    f.manager.fire(AlertType::kNewDevice, device(1), "", "Other", {{"name", "x"}});

    REQUIRE(f.notified.size() == 1);
    CHECK(f.only().count == 2);
    CHECK(f.only().summary == "New device");
    REQUIRE(f.only().details.size() == 1);
    CHECK(f.only().details[0].key == "ip");
    CHECK(f.only().details[0].value == "192.168.1.23");
}

TEST_CASE("the summary and details of an alert are cut to the limits", "[alerts]") {
    Fixture f;
    Details details;
    for (size_t i = 0; i < AlertManager::kMaxDetails + 2; ++i) {
        details.push_back(
            Detail{.key = std::string(AlertManager::kMaxDetailKeyBytes + 5, 'k'),
                   .value = std::string(AlertManager::kMaxDetailValueBytes + 5, 'v')});
    }
    f.manager.fire(AlertType::kNewDevice, device(1), "",
                   std::string(AlertManager::kMaxSummaryBytes + 5, 's'), details);

    const Alert alert = f.only();
    CHECK(alert.summary.size() == AlertManager::kMaxSummaryBytes);
    REQUIRE(alert.details.size() == AlertManager::kMaxDetails);
    CHECK(alert.details[0].key.size() == AlertManager::kMaxDetailKeyBytes);
    CHECK(alert.details[0].value.size() == AlertManager::kMaxDetailValueBytes);
}

TEST_CASE("a restore cuts the summary and details to the limits", "[alerts]") {
    Fixture f;
    Alert alert;
    alert.id = 7;
    alert.summary = std::string(AlertManager::kMaxSummaryBytes + 5, 's');
    alert.details.assign(AlertManager::kMaxDetails + 1, Detail{.key = "k", .value = "v"});
    alert.details[0].value = std::string(AlertManager::kMaxDetailValueBytes + 5, 'v');
    REQUIRE(f.manager.restore(alert));

    const Alert* restored = f.manager.find(7);
    REQUIRE(restored != nullptr);
    CHECK(restored->summary.size() == AlertManager::kMaxSummaryBytes);
    CHECK(restored->details.size() == AlertManager::kMaxDetails);
    CHECK(restored->details[0].value.size() == AlertManager::kMaxDetailValueBytes);
}

TEST_CASE("a one-off alert repeats as a new alert after the window", "[alerts]") {
    Fixture f;
    f.manager.fire(AlertType::kNewDevice, device(1), "", "", {});
    f.clock.advance(hours{1});
    f.manager.fire(AlertType::kNewDevice, device(1), "", "", {});
    CHECK(f.notified.size() == 2);
    CHECK(f.manager.alerts().size() == 2);
}

TEST_CASE("a one-off alert folds a repeat of its key inside the window, another key is another",
          "[alerts]") {
    Fixture f;
    f.manager.fire(AlertType::kNewOpenPort, device(1), "22", "", {});
    f.manager.fire(AlertType::kNewOpenPort, device(1), "22", "", {});
    CHECK(f.notified.size() == 1);
    CHECK(f.only().count == 2);

    f.manager.fire(AlertType::kNewOpenPort, device(1), "80", "", {});
    CHECK(f.notified.size() == 2);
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

TEST_CASE("an ignore rule added while an alert is open closes it as ignored and notifies",
          "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.fire(AlertType::kNewDevice, device(1), "", "", {});
    f.notified.clear();
    f.clock.advance(minutes{1});

    const std::optional<uint32_t> rule = f.manager.addIgnore(std::nullopt, device(1));
    REQUIRE(rule.has_value());

    // Only the condition alert has a resolution.
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].id == 1);
    CHECK(f.notified[0].closure == Closure::kIgnored);
    const Alert* alert = f.manager.find(1);
    REQUIRE(alert != nullptr);
    CHECK(alert->resolved == f.clock.monotonicNow());
    CHECK(alert->closure == Closure::kIgnored);

    // Later reports are not recorded, folds included.
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.fire(AlertType::kScan, device(1), "", "", {});
    CHECK(f.manager.alerts().size() == 2);
    CHECK(f.notified.size() == 1);

    // Removing the rule restores normal behaviour.
    CHECK(f.manager.removeIgnore(rule.value_or(0)));
    CHECK_FALSE(f.manager.removeIgnore(rule.value_or(0)));
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    CHECK(f.notified.size() == 2);
}

TEST_CASE("there are at most 100 ignore rules by default", "[alerts]") {
    Fixture f;
    for (uint32_t i = 0; i < AlertManager::kDefaultIgnoreRules; ++i) {
        CHECK(f.manager.addIgnore(AlertType::kScan, device(static_cast<uint8_t>(i))).has_value());
    }
    CHECK_FALSE(f.manager.addIgnore(AlertType::kScan, std::nullopt).has_value());
    CHECK(f.manager.addIgnore(AlertType::kScan, device(0)) == f.manager.ignoreRules().front().id);
    CHECK(f.manager.ignoreRules().size() == AlertManager::kDefaultIgnoreRules);
}

TEST_CASE("a lowered rule limit keeps the rules, refuses new ones and returns equal ones",
          "[alerts]") {
    Fixture f;
    const auto first = f.manager.addIgnore(AlertType::kScan, device(1));
    REQUIRE(f.manager.addIgnore(AlertType::kScan, device(2)).has_value());
    f.manager.setMaxIgnoreRules(1);
    CHECK(f.manager.ignoreRules().size() == 2);
    CHECK_FALSE(f.manager.addIgnore(AlertType::kScan, device(3)).has_value());
    CHECK(f.manager.addIgnore(AlertType::kScan, device(1)) == first);
}

TEST_CASE("a restore keeps rules up to the hard maximum whatever the limit", "[alerts]") {
    Fixture f;
    f.manager.setMaxIgnoreRules(1);
    for (uint32_t i = 1; i <= AlertManager::kMaxIgnoreRules; ++i) {
        REQUIRE(f.manager.restoreRule(
            IgnoreRule{.id = i, .type = AlertType::kScan, .subject = std::nullopt}));
    }
    CHECK_FALSE(f.manager.restoreRule(
        IgnoreRule{.id = 5000, .type = AlertType::kScan, .subject = std::nullopt}));
    CHECK(f.manager.ignoreRules().size() == AlertManager::kMaxIgnoreRules);
    CHECK_FALSE(f.manager.addIgnore(AlertType::kScan, device(1)).has_value());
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
    f.manager.fire(AlertType::kNewDevice, device(1), "", "", {});
    f.notified.clear();
    f.clock.advance(minutes{1});

    f.manager.resolveSubject(device(1));

    REQUIRE(f.notified.size() == 2);
    for (const Alert& alert : f.notified) {
        CHECK(alert.subject == device(1));
        CHECK(alert.resolved == f.clock.monotonicNow());
        CHECK(alert.closure == Closure::kUntracked);
    }
    CHECK(isOpen(test::storedAlert(f.manager, 3)));
    // The one-off alert has no resolution.
    CHECK_FALSE(test::storedAlert(f.manager, 4).resolved.has_value());
}

TEST_CASE("an alert closed while its resolution is on hold recovered at the start of the hold",
          "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.set(AlertType::kPortDown, device(2), "", true);
    f.clock.advance(minutes{1});
    const TimePoint held = f.clock.monotonicNow();
    f.manager.set(AlertType::kDeviceGone, device(1), "", false);
    f.manager.set(AlertType::kPortDown, device(2), "", false);
    f.clock.advance(minutes{1});
    f.notified.clear();

    REQUIRE(f.manager.addIgnore(AlertType::kDeviceGone, std::nullopt).has_value());
    CHECK(f.manager.resolveUntracked(
              [](const Alert& alert) { return alert.type == AlertType::kPortDown; }) == 1);

    REQUIRE(f.notified.size() == 2);
    for (const Alert& alert : f.notified) {
        CHECK(alert.closure == Closure::kRecovered);
        CHECK(alert.resolved == held);
        CHECK_FALSE(alert.resolving_since.has_value());
    }
}

TEST_CASE("disregarding closes an open alert now as disregarded and notifies", "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kPortDown, device(1), "", true);
    f.clock.advance(minutes{1});
    f.notified.clear();

    CHECK(f.manager.disregard(1));
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].closure == Closure::kDisregarded);
    CHECK(f.notified[0].resolved == f.clock.monotonicNow());
    CHECK_FALSE(isOpen(test::storedAlert(f.manager, 1)));
    // A new alert opens for the same condition.
    f.manager.set(AlertType::kPortDown, device(1), "", true);
    CHECK(f.notified.size() == 2);
}

TEST_CASE("disregarding while the resolution is on hold closes now and drops the hold",
          "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kPortDown, device(1), "", true);
    f.clock.advance(minutes{1});
    f.manager.set(AlertType::kPortDown, device(1), "", false);
    f.clock.advance(minutes{1});
    f.notified.clear();

    CHECK(f.manager.disregard(1));
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].closure == Closure::kDisregarded);
    CHECK(f.notified[0].resolved == f.clock.monotonicNow());
    CHECK_FALSE(f.notified[0].resolving_since.has_value());
}

TEST_CASE("disregarding refuses an unknown alert, a closed one and a type that cannot be",
          "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.fire(AlertType::kScan, device(2), "", "", {});
    f.manager.set(AlertType::kPortDown, device(3), "", true);
    f.manager.set(AlertType::kPortDown, device(4), "", true);
    f.manager.resolveSubject(device(4));
    f.notified.clear();

    CHECK_FALSE(f.manager.disregard(99));
    CHECK_FALSE(f.manager.disregard(1));
    CHECK_FALSE(f.manager.disregard(2));
    CHECK_FALSE(f.manager.disregard(4));
    CHECK(f.manager.disregard(3));
    CHECK_FALSE(f.manager.disregard(3));
    CHECK(f.notified.size() == 1);
    CHECK(test::storedAlert(f.manager, 4).closure == Closure::kUntracked);
}

TEST_CASE("resolving as untracked closes the alerts the predicate accepts and notifies",
          "[alerts]") {
    Fixture f;
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);
    f.manager.set(AlertType::kPortDown, device(2), "", true);
    f.notified.clear();

    const size_t count = f.manager.resolveUntracked(
        [](const Alert& alert) { return alert.type == AlertType::kPortDown; });

    CHECK(count == 1);
    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].id == 2);
    CHECK(f.notified[0].closure == Closure::kUntracked);
    CHECK(isOpen(test::storedAlert(f.manager, 1)));
    CHECK_FALSE(isOpen(test::storedAlert(f.manager, 2)));
}

TEST_CASE("the history evicts the oldest closed alert and never an open one", "[alerts]") {
    Fixture f(3);
    f.manager.set(AlertType::kDeviceGone, device(1), "", true);  // 1, stays open
    f.manager.fire(AlertType::kScan, device(1), "a", "", {});    // 2
    f.manager.fire(AlertType::kScan, device(1), "b", "", {});    // 3

    f.manager.fire(AlertType::kScan, device(1), "c", "", {});  // evicts 2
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
    f.manager.fire(AlertType::kScan, device(3), "", "", {});

    CHECK(f.manager.alerts().size() == 2);
    CHECK(f.manager.alertsDropped() == 2);
    CHECK(f.notified.empty());
}

TEST_CASE("restoring keeps open alerts open and notifies nothing", "[alerts]") {
    Fixture f;
    const TimePoint t0 = f.clock.monotonicNow() - hours{5};
    Alert open;
    open.id = 7;
    open.type = AlertType::kDeviceGone;
    open.subject = device(1);
    open.first = t0;
    open.last = t0;
    open.resolving_since = t0;
    const IgnoreRule rule{.id = 3, .type = AlertType::kScan, .subject = std::nullopt};

    CHECK(f.manager.restoreRule(rule));
    CHECK(f.manager.restore(open));

    CHECK(f.notified.empty());
    const Alert* restored = f.manager.find(7);
    REQUIRE(restored != nullptr);
    CHECK(isOpen(*restored));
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

    CHECK(f.manager.restoreRule(rule));
    CHECK(f.manager.restore(matched));
    CHECK(f.manager.restore(other));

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
    f.manager.fire(AlertType::kScan, device(1), "a", "", {});
    f.manager.fire(AlertType::kScan, device(1), "b", "", {});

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
    REQUIRE(f.manager.restore(old));
    REQUIRE(f.manager.restore(older));

    f.manager.fire(AlertType::kScan, device(2), "", "", {});

    REQUIRE(f.notified.size() == 1);
    CHECK(f.notified[0].id == 3);
    CHECK(f.manager.alerts().size() == 3);
}

TEST_CASE("the history evicts the closed alert that opened longest ago, not the lowest id",
          "[alerts]") {
    const std::vector<uint64_t> drawn{90, 30, 50};
    Fixture f(2, [&drawn, i = size_t{0}]() mutable { return drawn[i++]; });
    f.manager.fire(AlertType::kScan, device(1), "a", "", {});  // 90, the oldest
    f.clock.advance(seconds{1});
    f.manager.fire(AlertType::kScan, device(1), "b", "", {});  // 30
    f.clock.advance(seconds{1});

    f.manager.fire(AlertType::kScan, device(1), "c", "", {});  // evicts 90, not the lowest id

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
    REQUIRE(f.manager.restore(open));

    f.manager.set(AlertType::kDeviceGone, device(1), "", true);

    CHECK(f.notified.empty());
    CHECK(f.manager.alerts().size() == 1);
    CHECK(test::storedAlert(f.manager, 7).count == 1);
}

TEST_CASE("a subject is within bounds up to 64 bytes in each string", "[alerts]") {
    const std::string fits(64, 'x');
    const std::string longer(65, 'x');
    CHECK(subjectWithinBounds(Subject{}));
    CHECK(subjectWithinBounds(Subject{PortRef{.switch_id = fits, .name = fits}}));
    CHECK(subjectWithinBounds(Subject{SwitchId{.id = fits}}));
    CHECK(subjectWithinBounds(Subject{NetworkName{.name = fits}}));
    CHECK_FALSE(subjectWithinBounds(Subject{PortRef{.switch_id = longer, .name = "p"}}));
    CHECK_FALSE(subjectWithinBounds(Subject{PortRef{.switch_id = "", .name = longer}}));
    CHECK_FALSE(subjectWithinBounds(Subject{SwitchId{.id = longer}}));
    CHECK_FALSE(subjectWithinBounds(Subject{NetworkName{.name = longer}}));
}

TEST_CASE("restoring refuses an id that is in the history", "[alerts]") {
    Fixture f;
    Alert first;
    first.id = 1;
    first.type = AlertType::kScan;
    first.summary = "first";
    Alert same = first;
    same.summary = "same";
    REQUIRE(f.manager.restore(first));
    CHECK_FALSE(f.manager.restore(same));
    CHECK(f.manager.find(1)->summary == "first");
}

TEST_CASE("restoring an alert that a restored rule matches notifies nothing", "[alerts]") {
    Fixture f;
    REQUIRE(f.manager.restoreRule(
        IgnoreRule{.id = 1, .type = AlertType::kDeviceGone, .subject = std::nullopt}));
    Alert open;
    open.id = 7;
    open.type = AlertType::kDeviceGone;
    Alert closed = open;
    closed.id = 8;
    closed.resolved = f.clock.monotonicNow() - seconds{5};
    REQUIRE(f.manager.restore(open));
    REQUIRE(f.manager.restore(closed));

    CHECK(f.notified.empty());
    REQUIRE(f.manager.find(7) != nullptr);
    CHECK(f.manager.find(7)->resolved.has_value());
    CHECK(f.manager.find(7)->closure == Closure::kIgnored);
    CHECK(f.manager.find(8)->resolved == f.clock.monotonicNow() - seconds{5});
}

TEST_CASE("restoring stops at the limits", "[alerts]") {
    Fixture f(1);
    Alert first;
    first.id = 1;
    first.type = AlertType::kScan;
    Alert second = first;
    second.id = 2;
    CHECK(f.manager.restore(first));
    CHECK_FALSE(f.manager.restore(second));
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
    REQUIRE(f.manager.restore(old_alert));
    f.clock.advance(seconds{10});
    f.manager.set(AlertType::kDeviceGone, device(2), "", true);
    const TimePoint now = f.clock.monotonicNow();

    f.manager.correctTimes(seconds{100});

    const Alert* corrected = f.manager.find(1);
    CHECK(corrected->first == loaded - seconds{100});
    CHECK(corrected->last == loaded - seconds{100});
    CHECK(test::storedAlert(f.manager, 2).first == now);
}

}  // namespace
}  // namespace marmot
