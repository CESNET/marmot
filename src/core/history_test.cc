#include "core/history.h"

#include <chrono>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"

namespace marmot {
namespace {

using std::chrono::seconds;

const TimePoint kT0{std::chrono::hours{10}};

TimePoint at(int secs) { return kT0 + seconds{secs}; }

std::vector<std::string> values(const History<std::string>& history) {
    std::vector<std::string> result;
    for (const auto& entry : history) {
        result.push_back(entry.value);
    }
    return result;
}

TEST_CASE("History records new values and updates known ones", "[history]") {
    History<std::string> history(4);
    CHECK(history.empty());

    CHECK_FALSE(history.observe("a", at(1)).has_value());
    CHECK_FALSE(history.observe("b", at(2)).has_value());
    CHECK_FALSE(history.observe("a", at(3)).has_value());

    const auto* a = history.find("a");
    REQUIRE(a != nullptr);
    CHECK(a->first_seen == at(1));
    CHECK(a->last_seen == at(3));
    CHECK(history.find("x") == nullptr);
    CHECK(history.size() == 2);
}

TEST_CASE("History keeps the least recently seen value first", "[history]") {
    History<std::string> history(4);
    history.observe("a", at(1));
    history.observe("b", at(2));
    history.observe("c", at(3));
    history.observe("a", at(4));

    CHECK(values(history) == std::vector<std::string>{"b", "c", "a"});
}

TEST_CASE("History evicts the least recently seen value when full", "[history]") {
    History<std::string> history(3);
    history.observe("a", at(1));
    history.observe("b", at(2));
    history.observe("c", at(3));
    history.observe("a", at(4));
    CHECK(history.observe("d", at(5)) == "b");

    CHECK(values(history) == std::vector<std::string>{"c", "a", "d"});
    CHECK(history.find("b") == nullptr);
}

TEST_CASE("History::observe names the value it evicts, not one that is only updated", "[history]") {
    History<std::string> history(2);
    history.observe("a", at(1));
    history.observe("b", at(2));
    CHECK_FALSE(history.observe("a", at(3)).has_value());
    CHECK(history.observe("c", at(4)) == "b");
    CHECK(history.observe("d", at(5)) == "a");
}

TEST_CASE("History::shiftBefore moves only times before the limit", "[history]") {
    History<std::string> history(4);
    history.observe("old", at(10));
    history.observe("old", at(20));
    history.observe("new", at(500));

    history.shiftBefore(at(100), seconds{7});

    const auto* old_entry = history.find("old");
    REQUIRE(old_entry != nullptr);
    CHECK(old_entry->first_seen == at(3));
    CHECK(old_entry->last_seen == at(13));
    const auto* new_entry = history.find("new");
    REQUIRE(new_entry != nullptr);
    CHECK(new_entry->first_seen == at(500));

    // A negative correction moves times forward.
    history.shiftBefore(at(100), -seconds{7});
    CHECK(old_entry->first_seen == at(10));
}

TEST_CASE("History::restore keeps the stored times and the order", "[history]") {
    History<std::string> history(2);
    history.restore("a", at(1), at(5));
    history.restore("a", at(2), at(6));
    history.restore("b", at(3), at(7));
    CHECK(values(history) == std::vector<std::string>{"a", "b"});
    const auto* a = history.find("a");
    REQUIRE(a != nullptr);
    CHECK(a->first_seen == at(1));
    CHECK(a->last_seen == at(5));

    history.restore("c", at(4), at(8));
    CHECK(values(history) == std::vector<std::string>{"b", "c"});
}

TEST_CASE("ChangeLog reports transitions only", "[history]") {
    ChangeLog<bool> log(4);
    CHECK_FALSE(log.current().has_value());

    CHECK(log.report(true, at(1)));
    CHECK_FALSE(log.report(true, at(2)));
    CHECK(log.report(false, at(3)));
    CHECK(log.report(true, at(4)));

    REQUIRE(log.current().has_value());
    CHECK(log.current().value_or(false));
    std::vector<TimePoint> since;
    for (const auto& entry : log) {
        since.push_back(entry.since);
    }
    CHECK(since == std::vector<TimePoint>{at(1), at(3), at(4)});
}

TEST_CASE("ChangeLog::newest stays available while the current value is unknown", "[history]") {
    ChangeLog<int> log(4);
    CHECK(log.newest() == nullptr);
    log.report(1, at(1));
    log.report(2, at(2));
    log.setUnknown();
    REQUIRE(log.newest() != nullptr);
    CHECK(log.newest()->value == 2);
}

TEST_CASE("ChangeLog drops the oldest entry when full", "[history]") {
    ChangeLog<int> log(2);
    log.report(1, at(1));
    log.report(2, at(2));
    log.report(3, at(3));
    CHECK(log.size() == 2);
    CHECK(log.begin()->value == 2);
}

TEST_CASE("ChangeLog after setUnknown appends only a different value", "[history]") {
    ChangeLog<int> log(4);
    log.report(1, at(1));
    log.report(2, at(2));
    log.setUnknown();
    CHECK_FALSE(log.current().has_value());

    SECTION("same value as the newest entry") {
        CHECK(log.report(2, at(10)));
        CHECK(log.size() == 2);
    }
    SECTION("different value") {
        CHECK(log.report(1, at(10)));
        CHECK(log.size() == 3);
    }
    CHECK(log.current().has_value());
}

TEST_CASE("ChangeLog::restore appends and leaves the current value unknown", "[history]") {
    ChangeLog<int> log(2);
    log.restore(1, at(1));
    log.restore(2, at(2));
    log.restore(3, at(3));
    CHECK(log.size() == 2);
    CHECK(log.newest()->value == 3);
    CHECK(log.newest()->since == at(3));
    CHECK_FALSE(log.current().has_value());
    // The first report is a transition even though it equals the newest entry.
    CHECK(log.report(3, at(4)));
    CHECK(log.size() == 2);
}

TEST_CASE("ChangeLog::shiftBefore moves only times before the limit", "[history]") {
    ChangeLog<int> log(4);
    log.report(1, at(10));
    log.report(2, at(500));
    log.shiftBefore(at(100), seconds{7});

    std::vector<TimePoint> since;
    for (const auto& entry : log) {
        since.push_back(entry.since);
    }
    CHECK(since == std::vector<TimePoint>{at(3), at(500)});
}

}  // namespace
}  // namespace marmot
