#include "flows/scan_detector.h"

#include <algorithm>
#include <cstddef>
#include <span>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "flows/flow_record.h"
#include "flows/locality.h"
#include "flows/ownership.h"

namespace marmot::flows {

namespace {

/// Tells whether @p flow is a failed attempt to connect: a flow that starts with the SYN of the
/// client, where the destination never sent a SYN.
bool isProbe(const FlowRecord& flow) {
    return sourceIsClient(flow) && (flow.tcp_flags_rev & kTcpSyn) == 0;
}

}  // namespace

void ScanDetector::setThresholds(const ScanThresholds& thresholds) {
    if (thresholds == thresholds_) {
        return;
    }
    thresholds_ = thresholds;
    sources_.clear();
    entries_ = 0;
}

template <typename Key>
bool ScanDetector::expire(List<Key>& list, size_t& source_entries, TimePoint now) {
    const size_t before = list.entries.size();
    std::erase_if(list.entries,
                  [now](const Entry<Key>& entry) { return now - entry.last >= kWindow; });
    entries_ -= before - list.entries.size();
    source_entries -= before - list.entries.size();
    if (list.entries.empty()) {
        // The list has emptied by expiry, so a scan that starts again is a new one.
        list.alerted = false;
    }
    return list.entries.empty();
}

template <typename ListKey, typename Key, typename Lists>
bool ScanDetector::touch(const MacAddr& mac, Lists Source::* lists, const ListKey& list_key,
                         const Key& key, size_t threshold, TimePoint now) {
    const auto found_source = sources_.find(mac);
    Source* source = found_source == sources_.end() ? nullptr : &found_source->second;
    List<Key>* list = nullptr;
    if (source != nullptr) {
        const auto found_list = (source->*lists).find(list_key);
        if (found_list != (source->*lists).end()) {
            list = &found_list->second;
            expire(*list, source->entries, now);
            const auto found = std::ranges::find(list->entries, key, &Entry<Key>::key);
            if (found != list->entries.end()) {
                found->last = now;
                return false;
            }
            // A list is as long as its threshold at most, and a full list has reported already.
            // A new target takes the place of the oldest one, so that a scan that goes on keeps
            // the list alive and is not reported again, and the budget does not change.
            if (list->entries.size() >= threshold) {
                *std::ranges::min_element(list->entries, {}, &Entry<Key>::last) =
                    Entry<Key>{.key = key, .last = now};
                return false;
            }
        }
    }
    if (entries_ >= kMaxEntries || (source != nullptr && source->entries >= kMaxEntriesPerSource)) {
        ++untracked_;
        return false;
    }
    // There is room, so now the source and the list are made if they are not there.
    if (source == nullptr) {
        source = &sources_[mac];
    }
    if (list == nullptr) {
        list = &(source->*lists)[list_key];
    }
    list->entries.push_back(Entry<Key>{.key = key, .last = now});
    ++entries_;
    ++source->entries;
    if (list->entries.size() < threshold || list->alerted) {
        return false;
    }
    list->alerted = true;
    return true;
}

std::vector<ScanFinding> ScanDetector::add(const Inventory& inventory,
                                           std::span<const FlowRecord> flows, TimePoint now) {
    std::vector<ScanFinding> findings;
    const Locality locality(inventory);
    for (const FlowRecord& flow : flows) {
        // A routed flow has the MAC of the next hop, so the source has to own its address.
        if (!isProbe(flow) || !owns(inventory, flow.src_mac, flow.src_ip)) {
            continue;
        }
        if (touch(flow.src_mac, &Source::ports, flow.dst_ip, flow.dst_port, thresholds_.ports,
                  now)) {
            findings.push_back(ScanFinding{.source = flow.src_mac,
                                           .kind = ScanKind::kVertical,
                                           .host = flow.dst_ip,
                                           .port = 0,
                                           .inside = false,
                                           .count = thresholds_.ports});
        }
        const bool inside = locality.inside(flow.dst_ip);
        const size_t threshold = inside ? thresholds_.hosts_inside : thresholds_.hosts_outside;
        const HostsKey key{.port = flow.dst_port, .inside = inside};
        if (touch(flow.src_mac, &Source::hosts, key, flow.dst_ip, threshold, now)) {
            findings.push_back(ScanFinding{.source = flow.src_mac,
                                           .kind = ScanKind::kHorizontal,
                                           .host = {},
                                           .port = flow.dst_port,
                                           .inside = inside,
                                           .count = threshold});
        }
    }
    return findings;
}

void ScanDetector::forget(const MacAddr& mac) {
    const auto found = sources_.find(mac);
    if (found == sources_.end()) {
        return;
    }
    entries_ -= found->second.entries;
    sources_.erase(found);
}

void ScanDetector::prune(TimePoint now) {
    for (auto source = sources_.begin(); source != sources_.end();) {
        Source& current = source->second;
        std::erase_if(current.ports,
                      [&](auto& item) { return expire(item.second, current.entries, now); });
        std::erase_if(current.hosts,
                      [&](auto& item) { return expire(item.second, current.entries, now); });
        if (source->second.ports.empty() && source->second.hosts.empty()) {
            source = sources_.erase(source);
        } else {
            ++source;
        }
    }
}

}  // namespace marmot::flows
