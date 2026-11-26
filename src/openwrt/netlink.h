#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "core/clock.h"
#include "core/timer.h"
#include "openwrt/uloop.h"

namespace marmot {

/// How long a socket waits after a piece of a dump before it reads on. The kernel does its part
/// of the dump inside the reads, so the pause lets the backlog of the packet CPU drain.
inline constexpr Duration kNetlinkDumpPause = std::chrono::milliseconds{10};

/// One message of a netlink datagram.
struct NetlinkMessage {
    uint16_t type = 0;                   ///< The message type, such as RTM_NEWNEIGH.
    std::span<const std::byte> payload;  ///< What follows the netlink header.
    uint16_t flags = 0;                  ///< The nlmsg_flags, such as NLM_F_DUMP_INTR.
    uint32_t seq = 0;                    ///< The nlmsg_seq, that of the request it answers.
};

/// The messages of one datagram.
struct NetlinkDatagram {
    std::vector<NetlinkMessage> messages;  ///< The well-formed messages before any damage.
    bool malformed = false;                ///< Whether a header was truncated or had a bad length.
};

/// Splits @p bytes into messages, without trusting any length. The payloads point into @p bytes.
NetlinkDatagram parseNetlinkDatagram(std::span<const std::byte> bytes);

/// Returns the error that ends a dump, which is the negative errno in the payload of the
/// NLMSG_DONE message @p done, or 0 if the dump succeeded.
int dumpError(const NetlinkMessage& done);

/// One attribute (rtattr) of a message.
struct NetlinkAttr {
    uint16_t type = 0;  ///< The attribute type, without the nested and byte-order flags.
    std::span<const std::byte> data;  ///< The value, without header and padding.
};

/// Takes the first attribute off @p bytes, which must not be empty.
///
/// Reads with memcpy, so the bytes need no alignment.
/// @return The attribute, or nullopt if it is truncated or has a bad length.
std::optional<NetlinkAttr> takeNetlinkAttr(std::span<const std::byte>& bytes);

/// Reads the attributes in @p bytes, which start after the fixed header of the message.
///
/// @return The attributes in order, or nullopt if one is truncated or has a bad length.
std::optional<std::vector<NetlinkAttr>> parseNetlinkAttrs(std::span<const std::byte> bytes);

/// A netlink socket of one protocol on the uloop that hands out the messages it receives.
///
/// Without libnl, only what the sources need: multicast groups, dump requests and the received
/// messages. Datagrams that do not come from the kernel are ignored. The Uloop must exist while
/// the socket does.
class NetlinkSocket {
  public:
    /// Receives a data message or the end of a dump (NLMSG_DONE).
    using MessageHandler = std::move_only_function<void(const NetlinkMessage&)>;

    /// Opens the socket, joins the multicast @p groups (numbers like RTNLGRP_NEIGH, not masks)
    /// and registers it on the loop, or returns why that failed.
    /// @param protocol The netlink protocol, such as NETLINK_ROUTE or NETLINK_NETFILTER.
    /// @param groups The multicast groups to join.
    /// @param on_message Called for each message.
    /// @param on_overrun Called when the kernel dropped events because the socket was too slow,
    /// so the owner dumps again.
    static std::expected<std::unique_ptr<NetlinkSocket>, std::string> create(
        int protocol, std::span<const unsigned> groups, MessageHandler on_message,
        std::move_only_function<void()> on_overrun);

    NetlinkSocket(const NetlinkSocket&) = delete;
    NetlinkSocket& operator=(const NetlinkSocket&) = delete;
    ~NetlinkSocket();

    /// Asks for a dump (see kNetlinkDumpPause) of the entries of the message type @p type (such as
    /// RTM_GETNEIGH) of the address @p family.
    /// @param type The request type, such as RTM_GETNEIGH.
    /// @param family The address family, the first byte of the body.
    /// @param body_bytes The size of the fixed header after the netlink header, which is that of
    /// the struct of the type (ndmsg for the neighbours, ifinfomsg for the links). It is
    /// zero but for the family, so it is at least one byte.
    /// @return The sequence number of the request, which its replies carry.
    std::expected<uint32_t, std::string> requestDump(uint16_t type, uint8_t family,
                                                     size_t body_bytes);

    /// Sends a request of the type @p type with the flags @p flags and the bytes @p body after the
    /// netlink header, which hold the fixed header of the type and its attributes. The kernel
    /// answers with an error message, counted by kernelErrors(), or with an acknowledgement
    /// only when @p flags has NLM_F_ACK.
    /// @param type The request type, such as RTM_NEWNEIGH.
    /// @param flags The netlink flags, such as NLM_F_REQUEST | NLM_F_CREATE.
    /// @param body The bytes after the netlink header, padded to the netlink alignment.
    std::expected<void, std::string> send(uint16_t type, uint16_t flags,
                                          std::span<const std::byte> body);

    /// Returns how many datagrams were damaged: too long, truncated or with a bad length.
    uint64_t damaged() const { return damaged_; }

    /// Returns how many requests the kernel answered with an error.
    uint64_t kernelErrors() const { return kernel_errors_; }

  private:
    friend struct NetlinkSocketTest;  ///< Breaks the sending and injects datagrams.

    /// Takes over @p fd, which is not on the loop yet.
    NetlinkSocket(int fd, MessageHandler on_message, std::move_only_function<void()> on_overrun);

    /// Reads the datagrams that wait and hands out their messages, but not more than a piece of
    /// a long dump, so that the rest of the loop gets its turn in between. After a piece of a
    /// dump it waits kNetlinkDumpPause before it reads on.
    void onReadable();
    /// Hands out the messages of one datagram and counts what is damaged.
    void handle(std::span<const std::byte> bytes);
    /// Watches the descriptor again after the pause of a dump.
    void resume();

    int fd_;                                      ///< Owned, closed by the destructor.
    MessageHandler on_message_;                   ///< Receives the messages.
    std::move_only_function<void()> on_overrun_;  ///< Told when events were lost.
    std::vector<std::byte> buffer_;               ///< Receives one datagram.
    uint32_t sequence_ = 0;                       ///< Sequence number of the last request.
    uint64_t damaged_ = 0;                        ///< See damaged().
    uint64_t kernel_errors_ = 0;                  ///< See kernelErrors().
    bool dumping_ = false;            ///< Whether a dump runs, from its request to its end.
    bool paused_ = false;             ///< Whether the descriptor waits out the pause of a dump.
    std::unique_ptr<Timer> resume_;   ///< Watches the descriptor again after a pause.
    std::unique_ptr<UloopFd> watch_;  ///< Declared last, so it is removed before the fd closes.
};

}  // namespace marmot
