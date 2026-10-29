#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

#include "core/address.h"

namespace marmot {

/// What a conntrack message says about one connection.
struct ConntrackEntry {
    uint32_t id = 0;           ///< The id of the connection in the kernel.
    IpAddr orig_src;           ///< The source of the first packet, before any NAT.
    IpAddr reply_src;          ///< The source of the first reply, which is after NAT the host
                               ///< that the first packet went to, else its destination.
    uint64_t orig_bytes = 0;   ///< Bytes counted in the direction of the first packet.
    uint64_t reply_bytes = 0;  ///< Bytes counted in the direction of the replies.
};

/// Why a conntrack message gives no entry.
enum class ConntrackReject : uint8_t {
    kNoCounters,  ///< A well-formed message without byte counters, as when accounting is off.
    kMalformed,   ///< The message or an attribute is truncated or has an impossible size.
};

/// Reads the payload of a conntrack message, a dump entry or the event of a destroyed connection.
///
/// The payload is the nfgenmsg and the attributes after it. The counters are those of both
/// directions, and a message with only one of them has none. The addresses are IPv4 or IPv6,
/// both tuples of the same family.
std::expected<ConntrackEntry, ConntrackReject> parseConntrack(std::span<const std::byte> payload);

}  // namespace marmot
