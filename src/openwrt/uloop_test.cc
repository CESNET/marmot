#include "openwrt/uloop.h"

#include <unistd.h>

#include <array>
#include <chrono>
#include <climits>
#include <memory>

#include <catch2/catch_test_macros.hpp>

#include "core/timer.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// Runs the loop for about @p duration of wall time.
void runFor(milliseconds duration) {
    const auto end = std::chrono::steady_clock::now() + duration;
    while (std::chrono::steady_clock::now() < end) {
        Uloop::runOnce(milliseconds{5});
    }
}

TEST_CASE("uloopMilliseconds rounds up and clamps", "[uloop]") {
    using std::chrono::hours;
    using std::chrono::microseconds;
    CHECK(uloopMilliseconds(milliseconds{-5}) == 0);
    CHECK(uloopMilliseconds(Duration::zero()) == 0);
    CHECK(uloopMilliseconds(microseconds{1}) == 1);
    CHECK(uloopMilliseconds(microseconds{1001}) == 2);
    CHECK(uloopMilliseconds(seconds{2}) == 2000);
    CHECK(uloopMilliseconds(hours{24 * 365 * 10}) == INT_MAX);
    CHECK(uloopMilliseconds(Duration::zero(), 1) == 1);
    CHECK(uloopMilliseconds(milliseconds{-5}, 1) == 1);
    CHECK(uloopMilliseconds(milliseconds{7}, 1) == 7);
}

/// A real loop, initialized for the length of a test.
struct Fixture {
    Fixture() : loop(Uloop::create().value()) {}

    std::unique_ptr<Uloop> loop;  ///< Global in libubox, one per test.
    UloopTimerFactory factory;    ///< Creates the timers of the test.
    int fired = 0;                ///< Counts the callbacks.
};

TEST_CASE("UloopTimer fires once after its delay", "[uloop]") {
    Fixture f;
    auto timer = f.factory.create([&] { ++f.fired; });
    timer->start(milliseconds{200});
    runFor(milliseconds{20});
    CHECK(f.fired == 0);
    runFor(milliseconds{600});
    CHECK(f.fired == 1);
    runFor(milliseconds{30});
    CHECK(f.fired == 1);
}

TEST_CASE("UloopTimer stop and destruction cancel a pending shot", "[uloop]") {
    Fixture f;
    auto stopped = f.factory.create([&] { ++f.fired; });
    stopped->start(milliseconds{10});
    stopped->stop();
    stopped->stop();
    auto destroyed = f.factory.create([&] { ++f.fired; });
    destroyed->start(milliseconds{10});
    destroyed.reset();
    runFor(milliseconds{60});
    CHECK(f.fired == 0);
}

TEST_CASE("UloopTimer start replaces a pending shot", "[uloop]") {
    Fixture f;
    auto timer = f.factory.create([&] { ++f.fired; });
    timer->start(milliseconds{10});
    timer->start(seconds{60});
    runFor(milliseconds{60});
    CHECK(f.fired == 0);
    timer->start(milliseconds{1});
    runFor(milliseconds{60});
    CHECK(f.fired == 1);
}

TEST_CASE("UloopTimer callback may re-arm its own timer and start others", "[uloop]") {
    Fixture f;
    std::unique_ptr<Timer> other;
    std::unique_ptr<Timer> timer;
    int other_fired = 0;
    other = f.factory.create([&] { ++other_fired; });
    timer = f.factory.create([&] {
        if (++f.fired < 3) {
            timer->start(milliseconds{1});
        } else {
            other->start(milliseconds{1});
        }
    });
    timer->start(milliseconds{1});
    runFor(milliseconds{100});
    CHECK(f.fired == 3);
    CHECK(other_fired == 1);
}

TEST_CASE("UloopTimer treats a negative delay as due now", "[uloop]") {
    Fixture f;
    auto timer = f.factory.create([&] { ++f.fired; });
    timer->start(-seconds{5});
    runFor(milliseconds{50});
    CHECK(f.fired == 1);
}

TEST_CASE("only one Uloop exists at a time", "[uloop]") {
    Fixture f;
    CHECK_FALSE(Uloop::create().has_value());
    f.loop.reset();
    CHECK(Uloop::create().has_value());
}

TEST_CASE("Uloop stop ends run from a callback", "[uloop]") {
    Fixture f;
    auto timer = f.factory.create([&] {
        ++f.fired;
        Uloop::stop();
    });
    timer->start(milliseconds{5});
    CHECK(Uloop::run() == 0);
    CHECK(f.fired == 1);
}

TEST_CASE("UloopFd calls back while the descriptor is readable", "[uloop]") {
    Fixture f;
    std::array<int, 2> pipe_fds{};
    REQUIRE(pipe(pipe_fds.data()) == 0);
    auto watch = UloopFd::add(pipe_fds[0], [&] {
        std::array<char, 8> buffer{};
        if (read(pipe_fds[0], buffer.data(), buffer.size()) > 0) {
            ++f.fired;
        }
    });
    REQUIRE(watch.has_value());

    runFor(milliseconds{20});
    CHECK(f.fired == 0);
    CHECK(write(pipe_fds[1], "x", 1) == 1);
    runFor(milliseconds{50});
    CHECK(f.fired == 1);

    // After the registration is gone nothing is called.
    watch->reset();
    CHECK(write(pipe_fds[1], "x", 1) == 1);
    runFor(milliseconds{50});
    CHECK(f.fired == 1);
    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

}  // namespace
}  // namespace marmot
