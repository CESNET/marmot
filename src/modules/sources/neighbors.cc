#include "modules/sources/neighbors.h"

#include <linux/neighbour.h>
#include <linux/netlink.h>    // NOLINT(misc-include-cleaner)
#include <linux/rtnetlink.h>  // NOLINT(misc-include-cleaner)
#include <net/if.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "openwrt/netlink.h"

namespace marmot {

namespace {

/// The state of an entry that tells the device is there.
///
/// DELAY and PROBE do not count, the router's own traffic and the probe of a watched device
/// move a STALE entry there, and only a reply turns it REACHABLE.
constexpr uint16_t kLiveStates = NUD_REACHABLE;

/// The multicast group of the neighbour events.
constexpr std::array<unsigned, 1> kGroups = {RTNLGRP_NEIGH};

/// Returns the MAC address in @p bytes, or nullopt if it is not a unicast, non-zero address.
std::optional<MacAddr> unicastMac(std::span<const std::byte> bytes) {
    MacAddr mac;
    std::memcpy(mac.bytes.data(), bytes.data(), mac.bytes.size());
    const bool multicast = (mac.bytes[0] & 0x01U) != 0;
    const bool zero = std::ranges::all_of(mac.bytes, [](uint8_t byte) { return byte == 0; });
    if (multicast || zero) {
        return std::nullopt;
    }
    return mac;
}

/// Returns the layer 3 device of the monitored interface that has @p ip in a prefix, or nullptr.
const std::string* monitoredDevice(const Inventory& inventory, const IpAddr& ip) {
    for (const NetworkName& network : inventory.monitoredNetworks()) {
        const Interface* interface = inventory.interfaces().find(network.name);
        if (interface != nullptr && !interface->device.empty() &&
            std::ranges::any_of(interface->prefixes,
                                [&](const IpPrefix& prefix) { return prefix.contains(ip); })) {
            return &interface->device;
        }
    }
    return nullptr;
}

}  // namespace

std::expected<NeighborObservation, NeighborReject> parseNeighbor(
    std::span<const std::byte> payload) {
    ndmsg header{};
    if (payload.size() < sizeof(header)) {
        return std::unexpected(NeighborReject::kMalformed);
    }
    std::memcpy(&header, payload.data(), sizeof(header));
    // The bridge sends its FDB entries to the same group, with the family AF_BRIDGE.
    if (header.ndm_family != AF_INET && header.ndm_family != AF_INET6) {
        return std::unexpected(NeighborReject::kIgnored);
    }
    if ((header.ndm_state & kLiveStates) == 0) {
        return std::unexpected(NeighborReject::kIgnored);
    }
    const auto attrs = parseNetlinkAttrs(payload.subspan(sizeof(header)));
    if (!attrs || header.ndm_ifindex <= 0) {
        return std::unexpected(NeighborReject::kMalformed);
    }
    std::optional<std::span<const std::byte>> lladdr;
    std::optional<std::span<const std::byte>> dst;
    for (const NetlinkAttr& attr : *attrs) {
        if (attr.type == NDA_LLADDR) {
            lladdr = attr.data;
        } else if (attr.type == NDA_DST) {
            dst = attr.data;
        }
    }
    const size_t dst_size = header.ndm_family == AF_INET ? 4 : 16;
    if (!lladdr || lladdr->size() != 6 || !dst || dst->size() != dst_size) {
        return std::unexpected(NeighborReject::kMalformed);
    }
    const std::optional<MacAddr> mac = unicastMac(*lladdr);
    if (!mac) {
        return std::unexpected(NeighborReject::kIgnored);
    }
    NeighborObservation observation{
        .mac = *mac, .ip = IpAddr{}, .ifindex = static_cast<uint32_t>(header.ndm_ifindex)};
    std::memcpy(observation.ip.bytes.data(), dst->data(), dst->size());
    observation.ip.v6 = header.ndm_family == AF_INET6;
    return observation;
}

std::vector<ProbeTarget> probeTargets(const Inventory& inventory, TimePoint now) {
    std::vector<ProbeTarget> targets;
    // Half of the offline time less one dump, so that a dump comes before the deadline.
    const Duration probe_after =
        std::max(inventory.tuning().offline_after / 2 - NeighborsSource::kDumpInterval, Duration{});
    for (const auto& [mac, annotation] : inventory.annotations()) {
        const Device* dev = inventory.device(mac);
        if (!annotation.watched || dev == nullptr ||
            now - std::max(dev->last_seen, inventory.started()) <= probe_after) {
            continue;
        }
        for (const auto& entry : dev->addrs | std::views::reverse) {
            const std::string* netdev = inventory.owner(entry.value) == mac
                                            ? monitoredDevice(inventory, entry.value)
                                            : nullptr;
            if (netdev != nullptr) {
                targets.push_back(ProbeTarget{.ip = entry.value, .netdev = *netdev});
                break;
            }
        }
    }
    return targets;
}

std::vector<std::byte> probeRequest(const IpAddr& ip, uint32_t ifindex) {
    ndmsg header{};
    header.ndm_family = ip.v6 ? AF_INET6 : AF_INET;
    header.ndm_ifindex = static_cast<int32_t>(ifindex);
    header.ndm_state = NUD_NONE;
    header.ndm_flags = NTF_USE;
    const size_t size = ip.v6 ? 16 : 4;
    // The attribute is the header, then the address, which needs no padding.
    nlattr attr_header{};
    attr_header.nla_len = static_cast<uint16_t>(sizeof(attr_header) + size);
    attr_header.nla_type = NDA_DST;
    std::vector<std::byte> body(sizeof(header) + sizeof(attr_header) + size);
    std::memcpy(body.data(), &header, sizeof(header));
    std::memcpy(body.data() + sizeof(header), &attr_header, sizeof(attr_header));
    std::memcpy(body.data() + sizeof(header) + sizeof(attr_header), ip.bytes.data(), size);
    return body;
}

std::expected<FdbObservation, NeighborReject> parseFdb(std::span<const std::byte> payload) {
    ndmsg header{};
    if (payload.size() < sizeof(header)) {
        return std::unexpected(NeighborReject::kMalformed);
    }
    std::memcpy(&header, payload.data(), sizeof(header));
    if (header.ndm_family != AF_BRIDGE || header.ndm_state != NUD_REACHABLE ||
        (header.ndm_flags & NTF_SELF) != 0) {
        return std::unexpected(NeighborReject::kIgnored);
    }
    const auto attrs = parseNetlinkAttrs(payload.subspan(sizeof(header)));
    if (!attrs || header.ndm_ifindex <= 0) {
        return std::unexpected(NeighborReject::kMalformed);
    }
    std::optional<std::span<const std::byte>> lladdr;
    std::optional<int32_t> master;
    for (const NetlinkAttr& attr : *attrs) {
        if (attr.type == NDA_LLADDR) {
            lladdr = attr.data;
        } else if (attr.type == NDA_MASTER && attr.data.size() == sizeof(uint32_t)) {
            uint32_t index = 0;
            std::memcpy(&index, attr.data.data(), sizeof(index));
            master = static_cast<int32_t>(index);
        }
    }
    if (!lladdr || lladdr->size() != 6) {
        return std::unexpected(NeighborReject::kMalformed);
    }
    const std::optional<MacAddr> mac = unicastMac(*lladdr);
    if (!mac || master == header.ndm_ifindex) {
        return std::unexpected(NeighborReject::kIgnored);
    }
    return FdbObservation{.mac = *mac, .ifindex = static_cast<uint32_t>(header.ndm_ifindex)};
}

std::expected<void, std::string> NeighborsSource::start(Context& context) {
    auto socket = NetlinkSocket::create(
        NETLINK_ROUTE, kGroups, [this](const NetlinkMessage& message) { onMessage(message); },
        [this] {
            // The kernel dropped events, so the table is read again.
            ++status_.counters["resyncs"];
            dump();
        });
    if (!socket) {
        return std::unexpected(socket.error());
    }
    context_ = &context;
    socket_ = std::move(*socket);
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] {
        probe();
        dump();
    });
    // The entries of an interface that is not known yet are dropped, so the table is read again
    // when one comes up.
    interface_changed_ =
        context.core.bus.subscribe<InterfaceChanged>([this](const InterfaceChanged& changed) {
            if (changed.up) {
                dump();
            }
        });
    dump();
    return {};
}

void NeighborsSource::reload(const ModuleConfig& /*config*/) {}

void NeighborsSource::stop() {
    interface_changed_.reset();
    timer_.reset();
    socket_.reset();
    next_family_ = 0;
    dump_again_ = false;
    dumping_ = false;
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus NeighborsSource::status() const {
    ModuleStatus status = status_;
    if (socket_) {
        status.counters["malformed"] += socket_->damaged();
        status.counters["kernel_errors"] = socket_->kernelErrors();
    }
    return status;
}

void NeighborsSource::dump() {
    timer_->start(kDumpInterval);
    const TimePoint now = context_->clock.monotonicNow();
    // The kernel runs one dump at a time on a socket, so a dump that is running is not disturbed.
    // The request is kept and served when it ends. A dump that has not ended after a whole
    // interval is taken as lost, and the next one replaces it.
    if (dumping_ && now - dump_started_ < kDumpInterval) {
        dump_again_ = true;
        return;
    }
    dump_again_ = false;
    ++status_.counters["dumps"];
    dump_started_ = now;
    dumping_ = true;
    next_family_ = 0;
    status_.message.clear();
    requestNext();
}

void NeighborsSource::probe() {
    const TimePoint now = context_->clock.monotonicNow();
    for (const ProbeTarget& target : probeTargets(context_->core.inventory, now)) {
        const unsigned ifindex = if_nametoindex(target.netdev.c_str());
        if (ifindex == 0) {
            continue;
        }
        // A refusal of the kernel comes back as an error message, which is counted.
        const auto sent = socket_->send(RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_CREATE,
                                        probeRequest(target.ip, ifindex));
        if (sent) {
            ++status_.counters["probes"];
        }
    }
}

void NeighborsSource::requestNext() {
    const uint8_t family = kDumpFamilies[next_family_++];
    const auto sent = socket_->requestDump(RTM_GETNEIGH, family, sizeof(ndmsg));
    if (!sent) {
        status_.message = sent.error();
        dumping_ = false;
        return;
    }
    dump_seq_ = *sent;
}

void NeighborsSource::onMessage(const NetlinkMessage& message) {
    if (message.type == NLMSG_DONE) {
        // The end of a dump that was given up on is not the end of the running one.
        if (!dumping_ || message.seq != dump_seq_) {
            return;
        }
        if (next_family_ < kDumpFamilies.size()) {
            requestNext();
        } else {
            dumping_ = false;
            ++status_.counters["dumps_done"];
            if (dump_again_) {
                dump();
            }
        }
        return;
    }
    if (message.type != RTM_NEWNEIGH) {
        return;
    }
    ++status_.counters["events"];
    // The family is the first byte of the entry, a message too short for it is malformed.
    if (!message.payload.empty() && static_cast<uint8_t>(message.payload[0]) == AF_BRIDGE) {
        onFdb(message.payload);
    } else {
        onNeighbor(message.payload);
    }
}

void NeighborsSource::onNeighbor(std::span<const std::byte> payload) {
    const auto observation = parseNeighbor(payload);
    if (!observation) {
        if (observation.error() == NeighborReject::kMalformed) {
            ++status_.counters["malformed"];
        }
        return;
    }
    std::array<char, IF_NAMESIZE> netdev{};
    if (if_indextoname(observation->ifindex, netdev.data()) == nullptr) {
        return;
    }
    context_->core.inventory.neighborSeen(observation->mac, observation->ip, netdev.data());
    status_.last_data = context_->clock.monotonicNow();
}

void NeighborsSource::onFdb(std::span<const std::byte> payload) {
    const auto observation = parseFdb(payload);
    if (!observation) {
        if (observation.error() == NeighborReject::kMalformed) {
            ++status_.counters["malformed"];
        }
        return;
    }
    std::array<char, IF_NAMESIZE> netdev{};
    if (if_indextoname(observation->ifindex, netdev.data()) == nullptr) {
        return;
    }
    ++status_.counters["fdb_entries"];
    context_->core.inventory.fdbEntry(observation->mac,
                                      PortRef{.switch_id = "", .name = netdev.data()});
    status_.last_data = context_->clock.monotonicNow();
}

}  // namespace marmot
