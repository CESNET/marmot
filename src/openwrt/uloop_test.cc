#include "openwrt/uloop.h"

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <memory>

#include <catch2/catch_test_macros.hpp>

#include "core/timer.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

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
    test::runFor(milliseconds{20});
    CHECK(f.fired == 0);
    test::runFor(milliseconds{600});
    CHECK(f.fired == 1);
    test::runFor(milliseconds{30});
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
    test::runFor(milliseconds{60});
    CHECK(f.fired == 0);
}

TEST_CASE("UloopTimer start replaces a pending shot", "[uloop]") {
    Fixture f;
    auto timer = f.factory.create([&] { ++f.fired; });
    timer->start(milliseconds{10});
    timer->start(seconds{60});
    test::runFor(milliseconds{60});
    CHECK(f.fired == 0);
    timer->start(milliseconds{1});
    test::runFor(milliseconds{60});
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
    test::runFor(milliseconds{100});
    CHECK(f.fired == 3);
    CHECK(other_fired == 1);
}

TEST_CASE("UloopTimer treats a negative delay as due now", "[uloop]") {
    Fixture f;
    auto timer = f.factory.create([&] { ++f.fired; });
    timer->start(-seconds{5});
    test::runFor(milliseconds{50});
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

    test::runFor(milliseconds{20});
    CHECK(f.fired == 0);
    CHECK(write(pipe_fds[1], "x", 1) == 1);
    test::runFor(milliseconds{50});
    CHECK(f.fired == 1);

    // After the registration is gone nothing is called.
    watch->reset();
    CHECK(write(pipe_fds[1], "x", 1) == 1);
    test::runFor(milliseconds{50});
    CHECK(f.fired == 1);
    close(pipe_fds[0]);
    close(pipe_fds[1]);
}

/// Returns a UDP socket on the loopback, bound to @p address, which a port of 0 makes free and
/// which then holds the port, or -1.
int openUdp(sockaddr_in& address) {
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (fd >= 0 && (bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
                    getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0)) {
        close(fd);
        return -1;
    }
    return fd;
}

/// What a UDP socket received.
struct Received {
    int datagrams = 0;  ///< The datagrams.
    int refused = 0;    ///< The sends that the peer refused.
};

/// Reads @p fd until it is empty, into @p received.
void drain(int fd, Received& received) {
    std::array<char, 8> buffer{};
    while (true) {
        const ssize_t bytes = recv(fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
        if (bytes < 0 && errno == ECONNREFUSED) {
            ++received.refused;
        } else if (bytes > 0) {
            ++received.datagrams;
        } else {
            return;
        }
    }
}

TEST_CASE("UloopFd keeps watching after a socket error", "[uloop]") {
    Fixture f;
    sockaddr_in peer_address{};
    sockaddr_in own_address{};
    int peer = openUdp(peer_address);
    const int own = openUdp(own_address);
    REQUIRE(std::min(peer, own) >= 0);
    const auto* peer_sockaddr = reinterpret_cast<const sockaddr*>(&peer_address);
    REQUIRE(connect(own, peer_sockaddr, sizeof(peer_address)) == 0);
    Received received;
    auto watch = UloopFd::add(own, [&] { drain(own, received); });
    REQUIRE(watch.has_value());

    // The port unreachable of a send to a closed port is a pending error, like an overrun.
    close(peer);
    CHECK(send(own, "x", 1, 0) == 1);
    test::runFor(milliseconds{50});
    CHECK(received.refused == 1);

    // The same port opens again and its data still arrives.
    peer = openUdp(peer_address);
    REQUIRE(peer >= 0);
    CHECK(sendto(peer, "x", 1, 0, reinterpret_cast<const sockaddr*>(&own_address),
                 sizeof(own_address)) == 1);
    test::runFor(milliseconds{50});
    CHECK(received.datagrams == 1);
    watch->reset();
    close(own);
    close(peer);
}

}  // namespace
}  // namespace marmot
