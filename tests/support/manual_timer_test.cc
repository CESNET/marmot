#include "tests/support/manual_timer.h"

#include <chrono>
#include <memory>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "core/timer.h"
#include "tests/support/manual_clock.h"

namespace marmot::test {
namespace {

using std::chrono::seconds;

struct Fixture {
    ManualClock clock;
    ManualTimerFactory factory{clock};
    std::vector<int> fired;  ///< Ids of the callbacks in the order they ran.
    std::vector<TimePoint> fired_at;
};

TEST_CASE("ManualTimerFactory fires a timer once when it is due", "[timer]") {
    Fixture f;
    const TimePoint start = f.clock.monotonicNow();
    auto timer = f.factory.create([&] {
        f.fired.push_back(1);
        f.fired_at.push_back(f.clock.monotonicNow());
    });
    timer->start(seconds{10});

    f.factory.advance(seconds{9});
    CHECK(f.fired.empty());
    f.factory.advance(seconds{5});
    CHECK(f.fired == std::vector<int>{1});
    // The clock stood at the due time inside the callback and ends at the end time.
    CHECK(f.fired_at.front() == start + seconds{10});
    CHECK(f.clock.monotonicNow() == start + seconds{14});

    f.factory.advance(seconds{100});
    CHECK(f.fired.size() == 1);
}

TEST_CASE("ManualTimerFactory fires in due-time order and FIFO on ties", "[timer]") {
    Fixture f;
    auto a = f.factory.create([&] { f.fired.push_back(1); });
    auto b = f.factory.create([&] { f.fired.push_back(2); });
    auto c = f.factory.create([&] { f.fired.push_back(3); });
    a->start(seconds{5});
    b->start(seconds{2});
    c->start(seconds{5});
    f.factory.advance(seconds{5});
    CHECK(f.fired == std::vector<int>{2, 1, 3});
}

TEST_CASE("Timer::start re-arms and Timer::stop cancels", "[timer]") {
    Fixture f;
    auto timer = f.factory.create([&] { f.fired.push_back(1); });

    timer->start(seconds{5});
    f.factory.advance(seconds{3});
    timer->start(seconds{5});
    f.factory.advance(seconds{3});
    CHECK(f.fired.empty());
    f.factory.advance(seconds{2});
    CHECK(f.fired.size() == 1);

    timer->start(seconds{1});
    timer->stop();
    timer->stop();
    f.factory.advance(seconds{10});
    CHECK(f.fired.size() == 1);
}

TEST_CASE("ManualTimerFactory counts the armed timers", "[timer]") {
    Fixture f;
    auto timer = f.factory.create([&] { f.fired.push_back(1); });
    CHECK(f.factory.armed() == 0);
    timer->start(seconds{5});
    CHECK(f.factory.armed() == 1);
    timer->stop();
    CHECK(f.factory.armed() == 0);
}

TEST_CASE("A destroyed timer is never called", "[timer]") {
    Fixture f;
    auto timer = f.factory.create([&] { f.fired.push_back(1); });
    timer->start(seconds{1});
    timer.reset();
    f.factory.advance(seconds{5});
    CHECK(f.fired.empty());
}

TEST_CASE("A callback may re-arm itself, stop others and create timers", "[timer]") {
    Fixture f;
    std::unique_ptr<Timer> periodic;
    std::unique_ptr<Timer> victim;
    std::unique_ptr<Timer> spawned;
    periodic = f.factory.create([&] {
        f.fired.push_back(1);
        periodic->start(seconds{60});
    });
    victim = f.factory.create([&] { f.fired.push_back(2); });
    auto killer = f.factory.create([&] {
        victim->stop();
        spawned = f.factory.create([&] { f.fired.push_back(3); });
        spawned->start(seconds{1});
    });
    periodic->start(seconds{60});
    victim->start(seconds{20});
    killer->start(seconds{10});

    f.factory.advance(seconds{200});
    // Periodic at 60, 120 and 180. The spawned timer once at 11. The victim never.
    CHECK(f.fired == std::vector<int>{3, 1, 1, 1});
}

}  // namespace
}  // namespace marmot::test
