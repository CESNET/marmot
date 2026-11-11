#include "email/ustream_transport.h"

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <thread>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "email/smtp_session.h"
#include "openwrt/uloop.h"

namespace marmot::email {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;
using SteadyClock = std::chrono::steady_clock;

/// The size of what the server sends at a time.
constexpr size_t kChunk = size_t{16} * 1024;
/// More than the sockets hold, so that a write waits for a server that never reads.
constexpr size_t kBigWrite = size_t{8} * 1024 * 1024;

/// A server on the loopback that accepts one connection on a thread of its own and never reads
/// from it. It sends nothing, or a flood, and keeps the connection until it is stopped.
class Server {
  public:
    /// What the server does with the connection.
    enum class Mode : uint8_t {
        kStall,  ///< Sends nothing.
        kFlood,  ///< Sends far more than the largest reply.
    };

    /// Starts listening and the thread that serves one connection in @p mode.
    explicit Server(Mode mode) : mode_(mode) {
        listener_ = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        REQUIRE(listener_ >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        auto* const generic = reinterpret_cast<sockaddr*>(&address);
        REQUIRE(bind(listener_, generic, sizeof(address)) == 0);
        // A small buffer, which the accepted socket has too, so that a server that does not read
        // holds little, whatever the limits of the host are.
        const int small = 4096;
        // NOLINTNEXTLINE(misc-include-cleaner)
        REQUIRE(setsockopt(listener_, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0);
        REQUIRE(listen(listener_, 1) == 0);
        socklen_t size = sizeof(address);
        REQUIRE(getsockname(listener_, generic, &size) == 0);
        port_ = ntohs(address.sin_port);
        thread_ = std::thread([this] { serve(); });
    }

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    /// Stops the thread, which closes what it has, and the listener.
    ~Server() {
        stop_ = true;
        // Wakes an accept() that nobody came to.
        shutdown(listener_, SHUT_RDWR);
        thread_.join();
        close(listener_);
    }

    /// Returns the port of the listener.
    uint16_t port() const { return port_; }

  private:
    /// Accepts the connection and keeps it, as the mode says, until the server is stopped.
    void serve() {
        const int connection = accept(listener_, nullptr, nullptr);
        if (connection < 0) {
            return;
        }
        if (mode_ == Mode::kFlood) {
            const std::string chunk(kChunk, 'x');
            // Not blocking, so that a client that does not read cannot hold the thread.
            for (size_t sent = 0; sent < 4 * kMaxReplyBytes && !stop_;) {
                const ssize_t count =
                    send(connection, chunk.data(), chunk.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
                if (count > 0) {
                    sent += static_cast<size_t>(count);
                } else {
                    std::this_thread::sleep_for(milliseconds{5});
                }
            }
        }
        while (!stop_) {
            std::this_thread::sleep_for(milliseconds{10});
        }
        close(connection);
    }

    Mode mode_;                      ///< What to do with the connection.
    int listener_ = -1;              ///< The listening socket.
    uint16_t port_ = 0;              ///< Its port.
    std::atomic<bool> stop_{false};  ///< Set when the server is to end.
    std::thread thread_;             ///< Serves the connection.
};

/// Returns the milliseconds since @p start.
int64_t elapsedSince(SteadyClock::time_point start) {
    return std::chrono::duration_cast<milliseconds>(SteadyClock::now() - start).count();
}

TEST_CASE("a reply that overflows ends a write that is blocked, at once", "[transport]") {
    const auto loop = Uloop::create().value();
    Server server(Server::Mode::kFlood);
    {
        UstreamTransport transport("");
        REQUIRE(transport.connect("127.0.0.1", server.port(), false, seconds{5}).has_value());
        const std::string big(kBigWrite, 'm');
        const auto start = SteadyClock::now();
        const auto written = transport.write(big, seconds{10});
        REQUIRE_FALSE(written.has_value());
        CHECK(written.error() == TransportError::kOverflow);
        CHECK(elapsedSince(start) < 5000);

        // The state stays until the transport is gone.
        const auto read = transport.read(seconds{1});
        REQUIRE_FALSE(read.has_value());
        CHECK(read.error() == TransportError::kOverflow);
        const auto again = transport.write("x", seconds{1});
        REQUIRE_FALSE(again.has_value());
        CHECK(again.error() == TransportError::kOverflow);
    }
}

TEST_CASE("a write that is blocked by a server that is silent times out when it should",
          "[transport]") {
    const auto loop = Uloop::create().value();
    Server server(Server::Mode::kStall);
    {
        UstreamTransport transport("");
        REQUIRE(transport.connect("127.0.0.1", server.port(), false, seconds{5}).has_value());
        const std::string big(kBigWrite, 'm');
        const auto start = SteadyClock::now();
        const auto written = transport.write(big, milliseconds{500});
        REQUIRE_FALSE(written.has_value());
        CHECK(written.error() == TransportError::kTimeout);
        const int64_t waited = elapsedSince(start);
        CHECK(waited >= 400);
        CHECK(waited < 5000);
    }
}

}  // namespace
}  // namespace marmot::email
