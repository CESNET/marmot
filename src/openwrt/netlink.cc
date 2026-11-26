#include "openwrt/netlink.h"

#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "openwrt/uloop.h"

namespace marmot {

namespace {

/// The size of the buffer that receives a datagram, of which a larger one is counted as damaged,
/// and how much of a dump is handled before the rest of the loop gets its turn.
constexpr size_t kBufferBytes = size_t{64} * 1024;

/// The size of the receive buffer in the kernel, so that a burst of events fits.
constexpr int kReceiveBufferBytes = 256 * 1024;

/// Returns @p length rounded up to the alignment of netlink.
constexpr size_t align(size_t length) { return (length + 3U) & ~size_t{3U}; }

/// Returns the text for a failed @p what with the error number @p error.
std::string errnoText(const char* what, int error) {
    std::string text = what;
    text += ": ";
    text += std::strerror(error);
    return text;
}

}  // namespace

NetlinkDatagram parseNetlinkDatagram(std::span<const std::byte> bytes) {
    NetlinkDatagram result;
    while (!bytes.empty()) {
        nlmsghdr header{};
        if (bytes.size() < sizeof(header)) {
            result.malformed = true;
            break;
        }
        std::memcpy(&header, bytes.data(), sizeof(header));
        if (header.nlmsg_len < sizeof(header) || header.nlmsg_len > bytes.size()) {
            result.malformed = true;
            break;
        }
        result.messages.push_back(NetlinkMessage{
            .type = header.nlmsg_type,
            .payload = bytes.subspan(sizeof(header), header.nlmsg_len - sizeof(header)),
            .flags = header.nlmsg_flags,
            .seq = header.nlmsg_seq});
        bytes = bytes.subspan(std::min(align(header.nlmsg_len), bytes.size()));
    }
    return result;
}

int dumpError(const NetlinkMessage& done) {
    int error = 0;
    if (done.payload.size() >= sizeof(error)) {
        std::memcpy(&error, done.payload.data(), sizeof(error));
    }
    return error;
}

std::optional<NetlinkAttr> takeNetlinkAttr(std::span<const std::byte>& bytes) {
    // An attribute header is the length and the type, two 16 bit numbers.
    std::array<uint16_t, 2> header{};
    if (bytes.size() < sizeof(header)) {
        return std::nullopt;
    }
    std::memcpy(header.data(), bytes.data(), sizeof(header));
    const size_t length = header[0];
    if (length < sizeof(header) || length > bytes.size()) {
        return std::nullopt;
    }
    const NetlinkAttr attr{.type = static_cast<uint16_t>(header[1] & NLA_TYPE_MASK),
                           .data = bytes.subspan(sizeof(header), length - sizeof(header))};
    bytes = bytes.subspan(std::min(align(length), bytes.size()));
    return attr;
}

std::optional<std::vector<NetlinkAttr>> parseNetlinkAttrs(std::span<const std::byte> bytes) {
    std::vector<NetlinkAttr> attrs;
    while (!bytes.empty()) {
        const auto attr = takeNetlinkAttr(bytes);
        if (!attr) {
            return std::nullopt;
        }
        attrs.push_back(*attr);
    }
    return attrs;
}

std::expected<std::unique_ptr<NetlinkSocket>, std::string> NetlinkSocket::create(
    int protocol, std::span<const unsigned> groups, MessageHandler on_message,
    std::move_only_function<void()> on_overrun) {
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, protocol);
    if (fd < 0) {
        return std::unexpected(errnoText("cannot open a netlink socket", errno));
    }
    // From here on the object owns the descriptor.
    std::unique_ptr<NetlinkSocket> self(
        new NetlinkSocket(fd, std::move(on_message), std::move(on_overrun)));
    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    if (bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        return std::unexpected(errnoText("cannot bind the netlink socket", errno));
    }
    const auto join = [fd](unsigned group) {
        return setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group, sizeof(group)) == 0;
    };
    if (!std::ranges::all_of(groups, join)) {
        return std::unexpected(errnoText("cannot join a netlink group", errno));
    }
    // A smaller buffer than asked for is no failure, it only makes an overrun likelier.
    // NOLINTNEXTLINE(misc-include-cleaner)
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &kReceiveBufferBytes, sizeof(kReceiveBufferBytes));
    auto watch = UloopFd::add(fd, [raw = self.get()] { raw->onReadable(); });
    if (!watch) {
        return std::unexpected(watch.error());
    }
    self->watch_ = std::move(*watch);
    self->resume_ = UloopTimerFactory{}.create([raw = self.get()] { raw->resume(); });
    return self;
}

NetlinkSocket::NetlinkSocket(int fd, MessageHandler on_message,
                             std::move_only_function<void()> on_overrun)
    : fd_(fd),
      on_message_(std::move(on_message)),
      on_overrun_(std::move(on_overrun)),
      buffer_(kBufferBytes) {}

NetlinkSocket::~NetlinkSocket() {
    watch_.reset();
    close(fd_);
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::expected<uint32_t, std::string> NetlinkSocket::requestDump(uint16_t type, uint8_t family,
                                                                size_t body_bytes) {
    // The body is zeros but for the family, which is its first byte in every rtnetlink header.
    std::vector<std::byte> body(body_bytes);
    body[0] = static_cast<std::byte>(family);
    const auto sent = send(type, NLM_F_REQUEST | NLM_F_DUMP, body);
    if (!sent) {
        return std::unexpected(sent.error());
    }
    dumping_ = true;
    return sequence_;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::expected<void, std::string> NetlinkSocket::send(uint16_t type, uint16_t flags,
                                                     std::span<const std::byte> body) {
    std::vector<std::byte> request(sizeof(nlmsghdr) + body.size());
    nlmsghdr header{};
    header.nlmsg_len = static_cast<uint32_t>(request.size());
    header.nlmsg_type = type;
    header.nlmsg_flags = flags;
    header.nlmsg_seq = ++sequence_;
    std::memcpy(request.data(), &header, sizeof(header));
    if (!body.empty()) {
        std::memcpy(request.data() + sizeof(header), body.data(), body.size());
    }
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    const ssize_t sent = sendto(fd_, request.data(), request.size(), 0,
                                reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel));
    if (sent < 0 || std::cmp_not_equal(sent, request.size())) {
        return std::unexpected(errnoText("cannot send the netlink request", errno));
    }
    return {};
}

void NetlinkSocket::handle(std::span<const std::byte> bytes) {
    const NetlinkDatagram datagram = parseNetlinkDatagram(bytes);
    for (const NetlinkMessage& message : datagram.messages) {
        if (message.type == NLMSG_ERROR) {
            // An acknowledgement has the error code 0.
            nlmsgerr error{};
            if (message.payload.size() < sizeof(error)) {
                ++damaged_;
            } else {
                std::memcpy(&error, message.payload.data(), sizeof(error));
                kernel_errors_ += error.error != 0 ? 1 : 0;
                // The dump goes on after ENOBUFS (a full buffer at the first fill) and EBUSY (a
                // request while the last dump runs). After another error no end comes.
                const bool goes_on =
                    error.error == 0 || error.error == -ENOBUFS || error.error == -EBUSY;
                dumping_ = dumping_ && goes_on;
            }
        } else if (message.type != NLMSG_NOOP) {
            dumping_ = dumping_ && message.type != NLMSG_DONE;
            on_message_(message);
        }
    }
    if (datagram.malformed) {
        // The end of the dump may be in the part that is lost.
        dumping_ = false;
        ++damaged_;
    }
}

void NetlinkSocket::resume() {
    // A failure is tried again after the next pause.
    paused_ = !watch_->setWatched(true);
    if (paused_) {
        resume_->start(kNetlinkDumpPause);
    }
}

void NetlinkSocket::onReadable() {
    // The kernel goes on with a dump while it is read, so without a limit the dump of a large
    // table would be handled in one go. Outside a dump uloop calls again while there is more,
    // during a dump the pause below comes first.
    size_t handled = 0;
    while (handled < kBufferBytes) {
        sockaddr_nl from{};
        socklen_t from_length = sizeof(from);
        // MSG_TRUNC makes the result the real size, so a datagram that did not fit is seen.
        const ssize_t received = recvfrom(fd_, buffer_.data(), buffer_.size(), MSG_TRUNC,
                                          reinterpret_cast<sockaddr*>(&from), &from_length);
        if (received < 0 && errno == ENOBUFS) {
            on_overrun_();
        } else if (received < 0 && errno != EINTR) {
            // EAGAIN: everything is read. Anything else repeats on the next readiness.
            return;
        } else if (received >= 0 && from.nl_pid == 0) {
            // Only the kernel (port 0) is trusted.
            handled += static_cast<size_t>(received);
            if (std::cmp_greater(received, buffer_.size())) {
                // The end of the dump may be in the datagram that is lost.
                dumping_ = false;
                ++damaged_;
            } else {
                handle(std::span<const std::byte>(buffer_.data(), static_cast<size_t>(received)));
            }
        }
    }
    // The kernel does its part of a dump inside the reads, which keeps the CPU that handles the
    // packets busy, so a pause lets their backlog drain. The descriptor stays readable, so it is
    // not watched meanwhile.
    if (dumping_ && watch_->setWatched(false)) {
        paused_ = true;
        resume_->start(kNetlinkDumpPause);
    }
}

}  // namespace marmot
