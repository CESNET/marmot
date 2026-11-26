#pragma once

#include <fcntl.h>
#include <unistd.h>

#include <cstddef>
#include <cstdlib>
#include <span>

#include "openwrt/netlink.h"

namespace marmot {

/// Reaches into a NetlinkSocket for the tests of its owners.
struct NetlinkSocketTest {
    /// Makes every later request of @p socket fail, by putting a file that is no socket under its
    /// descriptor.
    static void breakSending(NetlinkSocket& socket) {
        const int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (null < 0 || dup2(null, socket.fd_) < 0) {
            std::abort();
        }
        close(null);
    }

    /// Hands @p socket a datagram as if the kernel had sent it.
    static void receive(NetlinkSocket& socket, std::span<const std::byte> bytes) {
        socket.handle(bytes);
    }

    /// Puts @p fd under the descriptor of @p socket, so that it reads from there.
    static void readFrom(NetlinkSocket& socket, int fd) {
        if (dup2(fd, socket.fd_) < 0) {
            std::abort();
        }
    }

    /// Tells @p socket once that it is readable, as the loop does.
    static void readable(NetlinkSocket& socket) { socket.onReadable(); }

    /// Tells whether @p socket waits out the pause of a dump, with its descriptor not watched.
    static bool paused(const NetlinkSocket& socket) { return socket.paused_; }
};

}  // namespace marmot
