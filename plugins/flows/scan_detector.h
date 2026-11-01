#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "flows/flow_record.h"

namespace marmot::flows {

/// What a scan goes through.
enum class ScanKind : uint8_t {
    kVertical,    ///< Many ports of one host.
    kHorizontal,  ///< One port on many hosts.
};

/// How many distinct targets make a scan.
struct ScanThresholds {
    size_t ports = 50;          ///< Ports of one host.
    size_t hosts_inside = 10;   ///< Hosts inside the monitored networks, for one port.
    size_t hosts_outside = 30;  ///< Hosts outside the monitored networks, for one port.

    /// Compares the thresholds.
    bool operator==(const ScanThresholds&) const = default;
};

/// A scan that reached its threshold.
struct ScanFinding {
    MacAddr source;       ///< The device that probes.
    ScanKind kind;        ///< Many ports or many hosts.
    IpAddr host;          ///< The host that is probed, for a vertical scan.
    uint16_t port = 0;    ///< The port that is probed, for a horizontal scan.
    bool inside = false;  ///< Whether the hosts of a horizontal scan are inside.
    size_t count = 0;     ///< The number of distinct targets, which is the threshold.
};

/// Finds devices that probe many ports of a host, or one port on many hosts.
///
/// A probe is a failed TCP connection attempt: a flow that starts with the SYN of the client and
/// in which the destination did not send a SYN, because it refused with a RST or did not answer.
/// The source MAC has to own the source address (see owns()), so that a gateway is not blamed for
/// the probes of remote hosts that it routes.
/// A connection that succeeds is not counted, so a scan that finds an open port shows less of it,
/// and a connect scan or SYN scan that only hits open ports is not found. The flows are records
/// of ipfixprobe, so a probe that the capture misses is missed.
///
/// A vertical scan is kept per source and target host as the set of the distinct ports, a
/// horizontal one per source, port and location (inside or outside the monitored networks, see
/// Locality) as the set of the distinct hosts. Inside and outside are counted apart, so that a
/// probe of an inside host never counts towards an outside list and the other way round. Every
/// entry has the time of its last probe. The window slides: a list counts the entries younger
/// than kWindow, and a repeated probe renews its entry and is not counted twice.
///
/// A list never has more entries than its threshold. All lists together have at most kMaxEntries
/// entries, and one source has at most kMaxEntriesPerSource of them, so that a fast scanner does
/// not blind the detection for the other devices. A probe that finds no room by either limit is
/// not tracked and is counted by untracked(). A source and a list are made only when an entry is
/// stored, so that the memory is bounded by the entries even for a sweep of new hosts. A list that
/// reaches its threshold gives a finding once, and gives none again until it has emptied by
/// expiry. A new target of a full list replaces its oldest entry, so a scan that goes on keeps its
/// list alive and is not reported again, but other lists of it that reach their threshold do.
///
/// A device that is scanned for no bad reason is found too. A broken uplink for IPv6 leaves many
/// SYNs to port 443 of new servers without an answer, a firewall or the provider may block a port
/// such as 25 or 853, peer to peer and game clients and WebRTC try dead peers, and the discovery
/// of the local network (Windows network discovery on ports 445 and 139, printer drivers on 9100
/// and 631, smart home hubs, apps that list the devices) is a real scan, though a harmless one.
/// The thresholds are options, and the alerts of a device can be ignored.
///
/// Used from the main loop only.
class ScanDetector {
  public:
    /// How long a probe counts.
    static constexpr Duration kWindow = std::chrono::minutes{5};

    /// The most entries of all lists together.
    static constexpr size_t kMaxEntries = 8192;

    /// The most entries of the lists of one source, a quarter of the budget.
    static constexpr size_t kMaxEntriesPerSource = kMaxEntries / 4;

    /// Sets the thresholds. A change forgets what was tracked, as the lists were made for the
    /// old ones.
    void setThresholds(const ScanThresholds& thresholds);

    /// Looks at @p flows, which were received at @p now, for probes of the devices of
    /// @p inventory (the source owns its address) and returns the scans that reached their
    /// threshold.
    std::vector<ScanFinding> add(const Inventory& inventory, std::span<const FlowRecord> flows,
                                 TimePoint now);

    /// Drops the entries that expired by @p now, and the lists and the sources that are empty.
    void prune(TimePoint now);

    /// Drops everything that is tracked for the source @p mac and gives its entries back to the
    /// budget.
    ///
    /// A device that leaves the Inventory is forgotten at once, so that the same MAC address
    /// does not complete an old scan with a new probe.
    void forget(const MacAddr& mac);

    /// Returns the number of probes that were not tracked because the entries of all the lists or
    /// of the source ran out.
    uint64_t untracked() const { return untracked_; }

    /// Returns the number of entries that are tracked.
    size_t entries() const { return entries_; }

  private:
    /// A target of a list with the time of its last probe.
    template <typename Key>
    struct Entry {
        Key key;         ///< The port or the host.
        TimePoint last;  ///< The last probe.
    };

    /// The distinct targets of one scan.
    template <typename Key>
    struct List {
        std::vector<Entry<Key>> entries;  ///< The targets that were probed within the window.
        bool alerted = false;             ///< Whether the list gave its finding.
    };

    /// What identifies a horizontal list within a source.
    struct HostsKey {
        uint16_t port = 0;    ///< The port that is probed.
        bool inside = false;  ///< Whether the hosts are inside.

        /// Orders by port, then location.
        auto operator<=>(const HostsKey&) const = default;
    };

    /// The lists of one source.
    struct Source {
        size_t entries = 0;                      ///< The entries of all its lists.
        std::map<IpAddr, List<uint16_t>> ports;  ///< The vertical lists, by the host.
        std::map<HostsKey, List<IpAddr>> hosts;  ///< The horizontal lists.
    };

    /// Records a probe of @p key in the list @p list_key of the lists @p lists of the source
    /// @p mac, whose scan has @p threshold targets. The source and the list are made if there is
    /// room for the entry.
    /// @return Whether the list just reached the threshold and has not given its finding.
    template <typename ListKey, typename Key, typename Lists>
    bool touch(const MacAddr& mac, Lists Source::* lists, const ListKey& list_key, const Key& key,
               size_t threshold, TimePoint now);

    /// Removes the entries of @p list that expired by @p now, counts them off @p source_entries
    /// and returns whether the list is empty.
    template <typename Key>
    bool expire(List<Key>& list, size_t& source_entries, TimePoint now);

    ScanThresholds thresholds_;          ///< How many targets make a scan.
    std::map<MacAddr, Source> sources_;  ///< The tracked sources.
    size_t entries_ = 0;                 ///< The entries of all lists.
    uint64_t untracked_ = 0;             ///< The probes that found no room.
};

}  // namespace marmot::flows
