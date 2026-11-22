#include "flows/flow_stats.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "flows/flow_record.h"
#include "flows/locality.h"
#include "flows/ownership.h"

namespace marmot::flows {

namespace {

constexpr uint16_t kFirstHighPort = 1024;  ///< The first port that a client uses.
constexpr int64_t kSecondsPerHour = 3600;  ///< Seconds in an hour.

/// How long a device has to be idle before a new one may take its place.
constexpr Duration kIdleBeforeReplace = std::chrono::hours{1};

/// Returns the whole hours of @p time.
int64_t hourOf(TimePoint time) {
    return std::chrono::duration_cast<std::chrono::seconds>(time.time_since_epoch()).count() /
           kSecondsPerHour;
}

/// Returns the service that @p flow shows its source using, if it shows who started it.
std::optional<ServiceKey> serviceOf(const FlowRecord& flow) {
    if (sourceIsClient(flow)) {
        return ServiceKey{.protocol = kTcp, .port = flow.dst_port};
    }
    if (flow.protocol == kUdp && flow.src_port >= kFirstHighPort &&
        flow.dst_port < kFirstHighPort) {
        return ServiceKey{.protocol = kUdp, .port = flow.dst_port};
    }
    return std::nullopt;
}

/// Adds the weight of a record to @p table by weighted Space-Saving.
///
/// @p sent and @p received are the bytes of the record from the side of the device.
template <typename Entry, typename Key>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): the two byte counts.
void track(std::vector<Entry>& table, const Key& key, uint64_t sent, uint64_t received) {
    auto found = std::ranges::find(table, key, &Entry::key);
    if (found != table.end()) {
        found->sent += sent;
        found->received += received;
        ++found->records;
        return;
    }
    Entry entry{.error = 0, .sent = sent, .received = received, .records = 1, .key = key};
    // The table grows with its entries. A vector doubles its capacity, so a full table holds
    // exactly kTableSize places, a power of two.
    if (table.size() < FlowStats::kTableSize) {
        table.push_back(entry);
        return;
    }
    // The entry with the smallest estimate is replaced, and the new key starts above its estimate.
    found = std::ranges::min_element(
        table, [](const Entry& a, const Entry& b) { return a.estimate() < b.estimate(); });
    entry.error = found->estimate();
    *found = entry;
}

/// Adds @p port to the sorted @p ports unless it is there or kMaxServices ports are.
void addPort(std::vector<uint16_t>& ports, uint16_t port) {
    const auto at = std::ranges::lower_bound(ports, port);
    if (at != ports.end() && *at == port) {
        return;
    }
    if (ports.size() < kMaxServices) {
        ports.insert(at, port);
    }
}

/// Adds the entries of @p table to @p merged, summing the counters of equal keys.
template <typename Entry, typename Row, typename Key>
void merge(std::map<Key, Row>& merged, const std::vector<Entry>& table) {
    for (const Entry& entry : table) {
        Row& row = merged[entry.key];
        row.key = entry.key;
        row.error += entry.error;
        row.sent += entry.sent;
        row.received += entry.received;
        row.records += entry.records;
    }
}

/// Returns the heaviest rows of @p merged by estimate, ties by key, at most @p count.
template <typename Row, typename Key>
std::vector<Row> top(const std::map<Key, Row>& merged, size_t count) {
    std::vector<Row> rows;
    std::ranges::transform(merged, std::back_inserter(rows),
                           [](const auto& item) { return item.second; });
    // The map is ordered by key, so a stable sort keeps the ties in the order of the keys.
    std::ranges::stable_sort(
        rows, [](const Row& a, const Row& b) { return a.estimate() > b.estimate(); });
    rows.resize(std::min(rows.size(), count));
    return rows;
}

/// Adds the counters of @p part to @p sum.
void accumulate(FlowStats::Total& sum, const FlowStats::Total& part) {
    sum.records += part.records;
    sum.sent += part.sent;
    sum.received += part.received;
    sum.packets_sent += part.packets_sent;
    sum.packets_received += part.packets_received;
}

}  // namespace

void FlowStats::add(const Inventory& inventory, std::span<const FlowRecord> flows, TimePoint now) {
    // The prefixes are the same for all the records of a slice.
    const Locality locality(inventory);
    for (const FlowRecord& flow : flows) {
        // The I/G bit: broadcast and multicast.
        if ((flow.dst_mac.bytes[0] & 0x01U) != 0) {
            continue;
        }
        if (owns(inventory, flow.src_mac, flow.src_ip)) {
            count(flow.src_mac, flow, true, locality.inside(flow.dst_ip), now);
        }
        if (owns(inventory, flow.dst_mac, flow.dst_ip)) {
            count(flow.dst_mac, flow, false, locality.inside(flow.src_ip), now);
        }
    }
}

FlowStats::DeviceStats* FlowStats::deviceFor(const MacAddr& mac, TimePoint now) {
    if (const auto found = devices_.find(mac); found != devices_.end()) {
        return &found->second;
    }
    if (devices_.size() >= kMaxDevices) {
        const auto oldest = std::ranges::min_element(devices_, [](const auto& a, const auto& b) {
            return a.second.last_activity < b.second.last_activity;
        });
        if (now - oldest->second.last_activity <= kIdleBeforeReplace) {
            return nullptr;
        }
        devices_.erase(oldest);
    }
    return &devices_[mac];
}

void FlowStats::count(const MacAddr& mac, const FlowRecord& flow, bool source, bool inside,
                      TimePoint now) {
    DeviceStats* found = deviceFor(mac, now);
    if (found == nullptr) {
        ++untracked_;
        return;
    }
    DeviceStats& device = *found;
    device.last_activity = now;
    const int64_t hour = hourOf(now);
    Hour& bucket = device.hours[static_cast<size_t>(hour) % kHours];
    if (bucket.hour != hour) {
        bucket = Hour{};
        bucket.hour = hour;
    }
    const uint64_t sent = source ? flow.bytes : flow.bytes_rev;
    const uint64_t received = source ? flow.bytes_rev : flow.bytes;
    Total& total = bucket.totals[inside ? 0 : 1];
    ++total.records;
    total.sent += sent;
    total.received += received;
    total.packets_sent += source ? flow.packets : flow.packets_rev;
    total.packets_received += source ? flow.packets_rev : flow.packets;
    const IpAddr& peer = source ? flow.dst_ip : flow.src_ip;
    track(bucket.peers, peer, sent, received);
    if (const std::optional<ServiceKey> service = source ? serviceOf(flow) : std::nullopt) {
        track(bucket.services, *service, sent, received);
    }
    if (!source && flow.protocol == kTcp &&
        serverIsDestination(flow.tcp_syn_size, flow.tcp_flags_rev)) {
        addPort(bucket.open_ports, flow.dst_port);
    }
    // The server name tells what the client talks to, so only the client side has it, and only a
    // flow that starts with the SYN proves who the client is.
    if (!source || flow.tls_sni.empty() || !sourceIsClient(flow)) {
        return;
    }
    auto named = std::ranges::find(device.names, peer, &PeerNames::ip);
    if (named == device.names.end()) {
        if (device.names.size() < kMaxNamedPeers) {
            named = device.names.insert(device.names.end(),
                                        PeerNames{.ip = peer, .updated = {}, .names = {}});
        } else {
            named = std::ranges::min_element(
                device.names,
                [](const PeerNames& a, const PeerNames& b) { return a.updated < b.updated; });
            *named = PeerNames{.ip = peer, .updated = {}, .names = {}};
        }
    }
    named->updated = now;
    // A name that is there moves to the front, a new one pushes the oldest out. Only the name
    // that was observed gets the time, so that traffic without it keeps no name alive.
    auto* at = std::ranges::find(named->names, flow.tls_sni, &SeenName::text);
    if (at == named->names.end()) {
        at = named->names.end() - 1;
    }
    std::rotate(named->names.begin(), at, at + 1);
    named->names.front() = SeenName{.text = flow.tls_sni, .seen = now};
}

void FlowStats::forget(const MacAddr& mac) { devices_.erase(mac); }

TimePoint FlowStats::hourStart(TimePoint time) {
    return TimePoint(std::chrono::seconds(hourOf(time) * kSecondsPerHour));
}

std::vector<FlowStats::HourSummary> FlowStats::hours(const Inventory& inventory, const MacAddr& mac,
                                                     TimePoint now) const {
    std::vector<HourSummary> result;
    const auto found = devices_.find(mac);
    if (found == devices_.end()) {
        return result;
    }
    const Locality locality(inventory);
    const int64_t now_hour = hourOf(now);
    std::vector<const Hour*> used;
    for (const Hour& bucket : found->second.hours) {
        if (bucket.hour >= 0 && bucket.hour > now_hour - static_cast<int64_t>(kHours) &&
            bucket.hour <= now_hour) {
            used.push_back(&bucket);
        }
    }
    std::ranges::sort(used, [](const Hour* a, const Hour* b) { return a->hour > b->hour; });
    for (const Hour* bucket : used) {
        HourSummary hour{.start = TimePoint(std::chrono::seconds(bucket->hour * kSecondsPerHour)),
                         .inside = bucket->totals[0],
                         .outside = bucket->totals[1],
                         .peers = {},
                         .services = {},
                         .open_ports = bucket->open_ports,
                         .peers_min_estimate = std::nullopt,
                         .services_min_estimate = std::nullopt};
        std::map<IpAddr, PeerRow> peers;
        std::map<ServiceKey, ServiceRow> services;
        merge(peers, bucket->peers);
        merge(services, bucket->services);
        for (const PeerRow& row : top(peers, kTableSize)) {
            hour.peers.push_back(HourPeer{.row = row, .inside = locality.inside(row.key)});
        }
        hour.services = top(services, kTableSize);
        if (bucket->peers.size() >= kTableSize) {
            hour.peers_min_estimate = hour.peers.back().row.estimate();
        }
        if (bucket->services.size() >= kTableSize) {
            hour.services_min_estimate = hour.services.back().estimate();
        }
        result.push_back(std::move(hour));
    }
    return result;
}

std::optional<FlowStats::Summary> FlowStats::summary(const MacAddr& mac, TimePoint now) const {
    const auto found = devices_.find(mac);
    if (found == devices_.end()) {
        return std::nullopt;
    }
    const int64_t now_hour = hourOf(now);
    std::optional<int64_t> oldest;
    Summary result;
    std::map<IpAddr, PeerRow> peers;
    std::map<ServiceKey, ServiceRow> services;
    for (const Hour& bucket : found->second.hours) {
        if (bucket.hour < 0 || bucket.hour <= now_hour - static_cast<int64_t>(kHours) ||
            bucket.hour > now_hour) {
            continue;
        }
        oldest = std::min(oldest.value_or(bucket.hour), bucket.hour);
        accumulate(result.inside, bucket.totals[0]);
        accumulate(result.outside, bucket.totals[1]);
        merge(peers, bucket.peers);
        merge(services, bucket.services);
    }
    if (!oldest) {
        return std::nullopt;
    }
    result.since = TimePoint(std::chrono::seconds(*oldest * kSecondsPerHour));
    for (const PeerRow& row : top(peers, kTopCount)) {
        PeerSummary peer{.row = row, .names = {}};
        const auto named = std::ranges::find(found->second.names, row.key, &PeerNames::ip);
        if (named != found->second.names.end()) {
            // A name leaves the summary with the hours that it covers.
            for (const SeenName& name : named->names) {
                if (!name.text.empty() &&
                    hourOf(name.seen) > now_hour - static_cast<int64_t>(kHours)) {
                    peer.names.push_back(name.text);
                }
            }
        }
        result.peers.push_back(std::move(peer));
    }
    result.services = top(services, kTopCount);
    return result;
}

}  // namespace marmot::flows
