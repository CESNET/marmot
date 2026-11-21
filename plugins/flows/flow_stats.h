#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "flows/flow_record.h"

namespace marmot::flows {

/// What a service is: the transport protocol and the port of the server.
struct ServiceKey {
    uint8_t protocol = 0;  ///< The IP protocol number, 6 for TCP or 17 for UDP.
    uint16_t port = 0;     ///< The port of the server.

    /// Orders by protocol, then port.
    auto operator<=>(const ServiceKey&) const = default;
};

/// A peer or a service with its counters, as it is tracked by the Space-Saving algorithm.
///
/// For an entry of one hourly table the true weight of the key in that hour is in
/// [estimate() - error, estimate()]. `sent`, `received` and `records` are what was accumulated
/// while the key was tracked, so they can be less than the truth. The estimate is what was
/// accumulated plus the error, so it is not stored.
///
/// A summary merges the entries of several hourly tables by summing them. A key that is missing
/// from one of the tables may have had traffic in that hour, which is in no sum, so the interval
/// does not hold for a merged entry: its estimate() and `error` only serve to rank.
/// @tparam Key The thing that is counted.
/// @tparam Records The type of the record counter, which is small in the tables and wide in sums.
template <typename Key, typename Records>
struct Counted {
    uint64_t error = 0;     ///< The most that estimate() can be above the truth.
    uint64_t sent = 0;      ///< Bytes sent by the device while the key was tracked.
    uint64_t received = 0;  ///< Bytes received by the device while the key was tracked.
    Records records = 0;    ///< Flow records while the key was tracked.
    Key key;                ///< The peer address or the service.

    /// Returns the upper bound of the weight of the key, sent and received plus the error.
    uint64_t estimate() const { return error + sent + received; }
};

/// Keeps statistics of the traffic of the devices that the Inventory knows.
///
/// For each device there are 24 hourly buckets in a ring. The hour is the whole hours of the
/// monotonic time, the slot is the hour modulo 24, and a slot that was stamped with another hour
/// is cleared when it is used, so nothing runs on a timer. A bucket has the exact totals of the
/// records for the peers inside and outside, and the heaviest peers and services by weighted
/// Space-Saving with at most kTableSize entries each. The totals count the packets too, the peers
/// and the services do not. The weight of a record is its bytes in both directions. A key that is
/// tracked adds the weight to its estimate. A new key takes a free entry, or replaces the entry
/// with the smallest estimate when the table is full, and then starts at that estimate plus its
/// weight with that estimate as its error.
///
/// At most kMaxDevices devices are kept, and the ones that are tracked stay: a new device gets a
/// place only when the device with the oldest activity has been idle for more than an hour.
/// Otherwise the records of the new device are not counted, so that with more active devices than
/// places the statistics do not churn and nobody's day is wiped.
///
/// What is counted is flow records. ipfixprobe splits a connection into several records, for
/// example when the active timeout runs out or for each HTTP request, so a record is not a
/// connection and nothing here counts connections.
///
/// The server name of a TLS handshake is attached to the peer only for a flow that starts with
/// the SYN of the client (see sourceIsClient()). A record of a connection that is seen from the
/// middle gives no name, but its traffic is counted.
///
/// A service is a role heuristic on ports and not a detection of the protocol: it is the
/// destination of a TCP flow that starts with a SYN, or of a UDP flow from a port of 1024 or more
/// to one below 1024, and always seen from the side that started the flow.
///
/// A bucket also has the open TCP ports of the device: those on which it was the server in the
/// hour: the destination of a flow that starts with a client SYN and was answered with SYN and ACK
/// (see serverIsDestination()), when the device owns the address (link-local ones included, see
/// ownership.h). They are kept sorted, at most kMaxServices of them, and a port beyond
/// that is dropped. The services above are what the device uses as a client, not these.
///
/// Used from the main loop only.
class FlowStats {
  public:
    /// Devices with statistics. The note of LuCI for a device without them names the same number.
    static constexpr size_t kMaxDevices = 64;
    static constexpr size_t kHours = 24;          ///< Hourly buckets of a device.
    static constexpr size_t kTableSize = 32;      ///< Peers, and services, tracked in a bucket.
    static constexpr size_t kMaxNamedPeers = 32;  ///< Peers of a device that have names.
    static constexpr size_t kMaxSnis = 3;         ///< Names kept for a peer.
    static constexpr size_t kTopCount = 10;       ///< Peers, and services, in a summary.

    /// Records, bytes and packets sent and received.
    struct Total {
        uint64_t records = 0;           ///< Flow records.
        uint64_t sent = 0;              ///< Bytes sent by the device.
        uint64_t received = 0;          ///< Bytes received by the device.
        uint64_t packets_sent = 0;      ///< Packets sent by the device.
        uint64_t packets_received = 0;  ///< Packets received by the device.
    };

    using PeerRow = Counted<IpAddr, uint64_t>;         ///< A peer in a summary.
    using ServiceRow = Counted<ServiceKey, uint64_t>;  ///< A service in a summary.

    /// A peer of a summary with the server names that the device used for it, latest first.
    struct PeerSummary {
        PeerRow row;                     ///< The counters.
        std::vector<std::string> names;  ///< The TLS server names, at most kMaxSnis.
    };

    /// The merged statistics of the last 24 hours of a device.
    ///
    /// The result is approximate. The Space-Saving guarantee holds for each hourly table, so a
    /// key with more than a 32nd of the weight of an hour is never lost in it, but the top
    /// entries of the merged tables are not guaranteed to be the exact top of the day.
    struct Summary {
        /// The start of the oldest hour that has data. It is a whole hour of the monotonic time,
        /// which counts from the boot, so it is no round hour of the clock.
        TimePoint since;
        Total inside;                      ///< The records with peers inside.
        Total outside;                     ///< The records with peers outside.
        std::vector<PeerSummary> peers;    ///< The top peers, heaviest estimate first.
        std::vector<ServiceRow> services;  ///< The top services, heaviest estimate first.
    };

    /// A peer of an hour with where it is.
    struct HourPeer {
        PeerRow row;          ///< The counters.
        bool inside = false;  ///< Whether the peer is inside, see hours().
    };

    /// The traffic of one hour of a device, as it is stored.
    struct HourSummary {
        TimePoint start;                   ///< The start of the hour, see Summary::since.
        Total inside;                      ///< The exact totals of the records with peers inside.
        Total outside;                     ///< The exact totals of the records with peers outside.
        std::vector<HourPeer> peers;       ///< The tracked peers, heaviest estimate first.
        std::vector<ServiceRow> services;  ///< The tracked services, heaviest estimate first.
        /// The TCP ports on which the device was the server in the hour, sorted, see
        /// FlowStats.
        std::vector<uint16_t> open_ports;
        /// The smallest estimate of the peers if the table is full, otherwise std::nullopt. A
        /// peer that is missing from the hour had at most that.
        std::optional<uint64_t> peers_min_estimate;
        /// The same for the services.
        std::optional<uint64_t> services_min_estimate;
    };

    /// Counts @p flows, which were received at @p now, for the devices of @p inventory.
    ///
    /// A flow to a group address (broadcast or multicast) is skipped, it is no conversation with a
    /// peer. A device is the source when its MAC owns the source address, and the destination when
    /// its MAC owns the destination address (see owns()), so a flow between two devices counts for
    /// both. A routed flow carries the MAC of the next hop with the address of a remote host, so
    /// the next hop, which may be the gateway, gets nothing for it. A record that comes before
    /// the Inventory knows the owner of the address is not counted. A peer
    /// is inside when its address is in a prefix of a monitored network or is link-local, and
    /// outside otherwise. An outside peer may be a network that is not monitored.
    ///
    /// A flow whose source and destination MAC are the same counts twice for that device, once
    /// from each side.
    ///
    /// When kMaxDevices are kept, a new device replaces the one with the oldest activity only if
    /// that one has been idle for more than an hour, and is not counted otherwise.
    void add(const Inventory& inventory, std::span<const FlowRecord> flows, TimePoint now);

    /// Forgets the statistics and the names of the device @p mac, if it has any.
    ///
    /// A device that leaves the Inventory is forgotten at once, so that the same MAC address
    /// starts empty when it is seen again.
    void forget(const MacAddr& mac);

    /// Returns the number of records that were not counted for a device because all kMaxDevices
    /// places were taken by active devices. A record between two such devices counts twice.
    uint64_t untracked() const { return untracked_; }

    /// Returns the merged statistics of @p mac for the hours after @p now minus 24 hours, or
    /// std::nullopt if there are none.
    ///
    /// A name of a peer is left out unless it was observed within those hours too.
    std::optional<Summary> summary(const MacAddr& mac, TimePoint now) const;

    /// Returns the start of the hour that @p time is in, the same whole hour of the monotonic time
    /// that the hours of hours() and Summary::since start at.
    static TimePoint hourStart(TimePoint time);

    /// Returns the hours of the last 24 that hold data for @p mac, the newest first. It is empty
    /// for a device without statistics.
    ///
    /// The entries of an hour are the stored tables as they are, sorted by estimate and then by
    /// key, with the guarantee of Counted for each of them. Whether a peer is inside is
    /// evaluated now, with the prefixes of the monitored networks of @p inventory, and not when
    /// the flow was counted.
    std::vector<HourSummary> hours(const Inventory& inventory, const MacAddr& mac,
                                   TimePoint now) const;

  private:
    using PeerEntry = Counted<IpAddr, uint32_t>;         ///< A tracked peer.
    using ServiceEntry = Counted<ServiceKey, uint32_t>;  ///< A tracked service.

    /// The traffic of one hour.
    struct Hour {
        int64_t hour = -1;                   ///< Whole hours of the monotonic time, -1 if unused.
        std::array<Total, 2> totals;         ///< The exact totals, inside then outside.
        std::vector<PeerEntry> peers;        ///< The tracked peers.
        std::vector<ServiceEntry> services;  ///< The tracked services.
        std::vector<uint16_t> open_ports;    ///< The TCP ports of the device as the server, sorted.
    };

    /// A server name with the time it was last observed.
    struct SeenName {
        std::string text;  ///< The name, empty for an unused place.
        TimePoint seen;    ///< When a flow last carried the name.
    };

    /// The server names that a device used for a peer.
    struct PeerNames {
        IpAddr ip;                             ///< The peer.
        TimePoint updated;                     ///< When a name was last added or moved.
        std::array<SeenName, kMaxSnis> names;  ///< Latest first, unused ones are empty.
    };

    /// What is kept for a device.
    struct DeviceStats {
        TimePoint last_activity;         ///< The time of the last counted record.
        std::array<Hour, kHours> hours;  ///< The ring of hourly buckets.
        std::vector<PeerNames> names;    ///< Names of the peers, at most kMaxNamedPeers.
    };

    /// Counts the record @p flow for the device @p mac, seen from one side.
    ///
    /// @p source tells whether the device is the source of the flow, @p inside whether the peer
    /// is inside.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): the two flags are named in the doc.
    void count(const MacAddr& mac, const FlowRecord& flow, bool source, bool inside, TimePoint now);

    /// Returns the statistics of @p mac, made room for if need be, or nullptr if there is no room.
    DeviceStats* deviceFor(const MacAddr& mac, TimePoint now);

    std::map<MacAddr, DeviceStats> devices_;  ///< The devices with statistics.
    uint64_t untracked_ = 0;                  ///< The records that found no place for a device.
};

}  // namespace marmot::flows
