#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <span>

#include "core/address.h"
#include "core/inventory.h"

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

/// The bytes that a device received and sent.
struct DeviceBytes {
    uint64_t rx = 0;  ///< Bytes the device received.
    uint64_t tx = 0;  ///< Bytes the device sent.
};

/// The counters of the connections as last seen, and the bytes of the devices that follow.
///
/// A connection counts for the device that owns its original source address, which sends what
/// the original direction carries and receives what the replies carry. If no device owns that
/// address, it counts for the one that owns the source of the replies (a connection from outside:
/// the internal host of a forwarded port, or the original destination without NAT), which
/// receives what the original direction carries and sends what the replies carry. Anything else
/// is not counted. Conntrack sees what passes the IP stack of the router (routed, translated, and
/// to or from the router itself), not what is bridged inside one LAN.
///
/// A dump gives the counters of every connection, which minus those of the last time is what the
/// connection carried in between. A destroyed connection gives its final counters the same way
/// and is forgotten. A connection that a dump did not list stays for one more dump, because a
/// dump of a busy table may skip an entry, and is forgotten if the next one misses it too. The
/// connections are bounded: a new one over the capacity is dropped and counted, and
/// contributes its bytes only when it is destroyed.
///
/// Counters that went back are taken for a new connection that got the id of a gone one, and
/// count in full. That is also what a reader that zeroes the counters causes (nlbwmon does every
/// 30 s, as does `conntrack -z`), so Marmot undercounts while such a reader runs.
class ConnectionTable {
  public:
    /// The most connections that are remembered.
    static constexpr size_t kMaxConnections = 32768;

    /// Creates an empty table that holds at most @p capacity connections.
    explicit ConnectionTable(size_t capacity = kMaxConnections) : capacity_(capacity) {}

    /// Starts a dump, whose entries are given to dumped() and which endDump() ends.
    void beginDump() { ++dump_; }

    /// Counts what the connection @p entry of the dump carried since the last time.
    /// @param entry One connection of the dump.
    /// @param owners Tells which device owns an address.
    void dumped(const ConntrackEntry& entry, const Inventory& owners);

    /// Ends the dump and forgets the connections that this and the dump before did not list.
    void endDump();

    /// Counts what the destroyed connection @p entry carried since the last time and forgets it.
    void destroyed(const ConntrackEntry& entry, const Inventory& owners);

    /// Returns the bytes counted since the last call, per device, and starts afresh.
    std::map<MacAddr, DeviceBytes> take();

    /// Returns how many connections are remembered.
    size_t size() const { return connections_.size(); }

    /// Returns how many new connections were dropped because the table was full.
    uint64_t dropped() const { return dropped_; }

    /// Returns how many times the counters of a connection went back.
    uint64_t resets() const { return resets_; }

  private:
    /// What is remembered of one connection.
    struct Counters {
        uint64_t orig_bytes = 0;   ///< The original direction at the last sight.
        uint64_t reply_bytes = 0;  ///< The replies at the last sight.
        uint64_t dump = 0;         ///< The number of the last dump that listed it.
    };

    /// Adds the bytes that @p entry carried since @p seen to the device that they belong to.
    void attribute(const ConntrackEntry& entry, const Counters& seen, const Inventory& owners);

    size_t capacity_;                           ///< The most connections.
    std::map<uint32_t, Counters> connections_;  ///< By the id in the kernel.
    std::map<MacAddr, DeviceBytes> bytes_;      ///< Counted since take().
    uint64_t dump_ = 0;                         ///< The number of the running or last dump.
    uint64_t dropped_ = 0;                      ///< See dropped().
    uint64_t resets_ = 0;                       ///< See resets().
};

}  // namespace marmot
