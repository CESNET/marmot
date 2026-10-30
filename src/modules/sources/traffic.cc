#include "modules/sources/traffic.h"

#include <endian.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>  // NOLINT(misc-include-cleaner)
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/series.h"
#include "openwrt/netlink.h"

namespace marmot {

namespace {

/// The multicast group of the connections that end.
constexpr std::array<unsigned, 1> kGroups = {NFNLGRP_CONNTRACK_DESTROY};

/// The type of the request for a dump of the connections.
constexpr uint16_t kGetType = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;

/// The type of the entries of a dump.
constexpr uint16_t kNewType = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW;

/// The type of the event of a connection that ended.
constexpr uint16_t kDeleteType = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;

/// What the status says when the last dump is not answered.
constexpr const char* kNoAnswer =
    "conntrack did not answer the dump, is kmod-nf-conntrack-netlink installed?";

/// What the status says when the kernel ended the last dump with an error.
constexpr const char* kDumpFailed = "the conntrack dump failed";

/// What the status says when the connections have no counters.
constexpr const char* kAccountingOff =
    "conntrack counts no bytes, net.netfilter.nf_conntrack_acct is off";

/// The resolution of the rates: a day at 5 min.
std::vector<SeriesTier> rateTiers() { return {{.step = std::chrono::minutes{5}, .capacity = 288}}; }

/// Returns the attribute of type @p type in @p attrs, or nullptr.
const NetlinkAttr* find(const std::vector<NetlinkAttr>& attrs, uint16_t type) {
    const auto found =
        std::ranges::find_if(attrs, [type](const NetlinkAttr& attr) { return attr.type == type; });
    return found == attrs.end() ? nullptr : &*found;
}

/// Returns the attributes nested in @p attr, or nullopt if @p attr is missing or damaged.
std::optional<std::vector<NetlinkAttr>> nested(const NetlinkAttr* attr) {
    return attr == nullptr ? std::nullopt : parseNetlinkAttrs(attr->data);
}

/// Returns the number in @p bytes, which is in network order, or nullopt if it has another size.
template <typename T>
std::optional<T> bigEndian(std::span<const std::byte> bytes) {
    T value{};
    if (bytes.size() != sizeof(value)) {
        return std::nullopt;
    }
    std::memcpy(&value, bytes.data(), sizeof(value));
    if constexpr (sizeof(T) == sizeof(uint32_t)) {
        return be32toh(value);
    } else {
        return be64toh(value);
    }
}

/// Returns the source address of the tuple of type @p tuple_type in @p attrs, or nullopt if there
/// is none.
std::optional<IpAddr> sourceOf(const std::vector<NetlinkAttr>& attrs, uint16_t tuple_type) {
    const auto tuple = nested(find(attrs, tuple_type));
    const auto ips = tuple ? nested(find(*tuple, CTA_TUPLE_IP)) : std::nullopt;
    const NetlinkAttr* v4 = ips ? find(*ips, CTA_IP_V4_SRC) : nullptr;
    const NetlinkAttr* v6 = ips ? find(*ips, CTA_IP_V6_SRC) : nullptr;
    IpAddr ip;
    if (v4 != nullptr && v4->data.size() == 4) {
        std::memcpy(ip.bytes.data(), v4->data.data(), 4);
        return ip;
    }
    if (v6 != nullptr && v6->data.size() == 16) {
        std::memcpy(ip.bytes.data(), v6->data.data(), 16);
        ip.v6 = true;
        return ip;
    }
    return std::nullopt;
}

/// Returns the bytes of the counters nested in @p attr, or nullopt if they are not all there.
std::optional<uint64_t> bytesOf(const NetlinkAttr* attr) {
    const auto counters = nested(attr);
    const NetlinkAttr* bytes = counters ? find(*counters, CTA_COUNTERS_BYTES) : nullptr;
    return bytes == nullptr ? std::nullopt : bigEndian<uint64_t>(bytes->data);
}

}  // namespace

std::expected<ConntrackEntry, ConntrackReject> parseConntrack(std::span<const std::byte> payload) {
    if (payload.size() < sizeof(nfgenmsg)) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    const auto attrs = parseNetlinkAttrs(payload.subspan(sizeof(nfgenmsg)));
    if (!attrs) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    const NetlinkAttr* id = find(*attrs, CTA_ID);
    const auto id_value = id != nullptr ? bigEndian<uint32_t>(id->data) : std::nullopt;
    const auto orig_src = sourceOf(*attrs, CTA_TUPLE_ORIG);
    const auto reply_src = sourceOf(*attrs, CTA_TUPLE_REPLY);
    if (!id_value || !orig_src || !reply_src || orig_src->v6 != reply_src->v6) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    const NetlinkAttr* orig = find(*attrs, CTA_COUNTERS_ORIG);
    const NetlinkAttr* reply = find(*attrs, CTA_COUNTERS_REPLY);
    if (orig == nullptr || reply == nullptr) {
        return std::unexpected(ConntrackReject::kNoCounters);
    }
    const auto orig_bytes = bytesOf(orig);
    const auto reply_bytes = bytesOf(reply);
    if (!orig_bytes || !reply_bytes) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    return ConntrackEntry{.id = *id_value,
                          .orig_src = *orig_src,
                          .reply_src = *reply_src,
                          .orig_bytes = *orig_bytes,
                          .reply_bytes = *reply_bytes};
}

void ConnectionTable::dumped(const ConntrackEntry& entry, const Inventory& owners) {
    auto found = connections_.find(entry.id);
    if (found == connections_.end()) {
        if (connections_.size() >= capacity_) {
            ++dropped_;
            return;
        }
        found = connections_.emplace(entry.id, Counters{}).first;
    }
    attribute(entry, found->second, owners);
    found->second =
        Counters{.orig_bytes = entry.orig_bytes, .reply_bytes = entry.reply_bytes, .dump = dump_};
}

void ConnectionTable::destroyed(const ConntrackEntry& entry, const Inventory& owners) {
    const auto found = connections_.find(entry.id);
    attribute(entry, found == connections_.end() ? Counters{} : found->second, owners);
    if (found != connections_.end()) {
        connections_.erase(found);
    }
}

void ConnectionTable::attribute(const ConntrackEntry& entry, const Counters& seen,
                                const Inventory& owners) {
    // Counters that went back belong to a new connection that got the id of a gone one.
    const bool reused = entry.orig_bytes < seen.orig_bytes || entry.reply_bytes < seen.reply_bytes;
    resets_ += reused ? 1 : 0;
    const uint64_t orig = reused ? entry.orig_bytes : entry.orig_bytes - seen.orig_bytes;
    const uint64_t reply = reused ? entry.reply_bytes : entry.reply_bytes - seen.reply_bytes;
    if (orig == 0 && reply == 0) {
        return;
    }
    const auto sender = owners.owner(entry.orig_src);
    const auto receiver = owners.owner(entry.reply_src);
    if (sender) {
        bytes_[*sender].tx += orig;
        bytes_[*sender].rx += reply;
    }
    // A device that owns both ends is counted once, as the sender.
    if (receiver && receiver != sender) {
        bytes_[*receiver].rx += orig;
        bytes_[*receiver].tx += reply;
    }
}

void ConnectionTable::endDump() {
    // An entry that this dump or the one before listed stays.
    std::erase_if(connections_,
                  [this](const auto& entry) { return entry.second.dump + 1 < dump_; });
}

std::map<MacAddr, DeviceBytes> ConnectionTable::take() { return std::exchange(bytes_, {}); }

TrafficSource::DeviceSeries::DeviceSeries() : rx(rateTiers()), tx(rateTiers()) {}

std::expected<void, std::string> TrafficSource::start(Context& context) {
    return startWith(context, kGroups);
}

std::expected<void, std::string> TrafficSource::startWith(Context& context,
                                                          std::span<const unsigned> groups) {
    auto socket = NetlinkSocket::create(
        NETLINK_NETFILTER, groups, [this](const NetlinkMessage& message) { onMessage(message); },
        // Lost events are connections that ended unseen, their last bytes are not recoverable.
        [this] { ++status_.counters["overruns"]; });
    if (!socket) {
        return std::unexpected(
            "cannot use the conntrack netlink, is kmod-nf-conntrack-netlink installed? (" +
            socket.error() + ")");
    }
    context_ = &context;
    socket_ = std::move(*socket);
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] { dump(); });
    dump();
    return {};
}

void TrafficSource::reload(const ModuleConfig& /*config*/) {}

void TrafficSource::stop() {
    timer_.reset();
    socket_.reset();
    table_ = ConnectionTable{};
    devices_.clear();
    last_end_.reset();
    dumping_ = false;
    generation_open_ = false;
    message_.clear();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus TrafficSource::status() const {
    ModuleStatus status = status_;
    status.message = message_;
    status.counters["connections"] = table_.size();
    status.counters["dropped"] = table_.dropped();
    status.counters["resets"] = table_.resets();
    if (socket_) {
        status.counters["malformed"] += socket_->damaged();
        status.counters["kernel_errors"] = socket_->kernelErrors();
    }
    return status;
}

std::vector<std::string> TrafficSource::seriesIds() const {
    std::vector<std::string> ids;
    ids.reserve(devices_.size() * 2);
    for (const auto& [mac, device] : devices_) {
        const std::string text = mac.toString();
        ids.push_back(text + "/rx");
        ids.push_back(text + "/tx");
    }
    return ids;
}

const Series* TrafficSource::series(std::string_view id) const {
    const size_t slash = id.rfind('/');
    if (slash == std::string_view::npos) {
        return nullptr;
    }
    const std::string_view direction = id.substr(slash + 1);
    const std::optional<MacAddr> mac = MacAddr::parse(id.substr(0, slash));
    const auto found = mac ? devices_.find(*mac) : devices_.end();
    if (found == devices_.end() || (direction != "rx" && direction != "tx")) {
        return nullptr;
    }
    return direction == "rx" ? &found->second.rx : &found->second.tx;
}

void TrafficSource::dump() {
    timer_->start(kDumpInterval);
    // The kernel runs one dump at a time. A dump that has not ended is given up and requested
    // again, and its late replies are ignored. While it still runs, the kernel refuses the new
    // request (EBUSY, counted as a kernel error), so nothing ends until the next tick.
    // The generation of a dump that failed stays open and the next dump continues it, so that
    // nothing is forgotten or counted twice.
    if (!generation_open_) {
        table_.beginDump();
        generation_open_ = true;
    }
    if (dumping_) {
        message_ = kNoAnswer;
    }
    // The request is all zeros: every family, the first version of the protocol.
    const auto sent = socket_->requestDump(kGetType, AF_UNSPEC, sizeof(nfgenmsg));
    // A request that cannot be sent changes nothing but the message, a dump that runs goes on.
    if (sent) {
        ++status_.counters["dumps"];
        dumping_ = true;
        dump_seq_ = *sent;
    } else {
        message_ = sent.error();
    }
}

void TrafficSource::onMessage(const NetlinkMessage& message) {
    // The events of the connections that end do not depend on the requests. Anything else that
    // is not a reply to the running request is stale, such as the end of one given up on.
    if (message.type != kDeleteType && (!dumping_ || message.seq != dump_seq_)) {
        return;
    }
    if (message.type == NLMSG_DONE) {
        if (dumpError(message) < 0) {
            // A part of the connections is not the whole table, so nothing ends and no rate is
            // taken. The next dump goes on from here.
            dumping_ = false;
            message_ = kDumpFailed;
        } else {
            endDump();
        }
    } else if (message.type == kNewType) {
        if (const auto entry = read(message.payload)) {
            table_.dumped(*entry, context_->core.inventory);
        }
    } else if (message.type == kDeleteType) {
        ++status_.counters["destroy_events"];
        if (const auto entry = read(message.payload)) {
            table_.destroyed(*entry, context_->core.inventory);
            status_.last_data = context_->clock.monotonicNow();
        }
    }
}

std::optional<ConntrackEntry> TrafficSource::read(std::span<const std::byte> payload) {
    const auto entry = parseConntrack(payload);
    if (entry) {
        return *entry;
    }
    ++status_.counters[entry.error() == ConntrackReject::kNoCounters ? "no_counters" : "malformed"];
    return std::nullopt;
}

void TrafficSource::endDump() {
    dumping_ = false;
    generation_open_ = false;
    ++status_.counters["dumps_done"];
    const uint64_t no_counters = status_.counters["no_counters"];
    message_ = no_counters != no_counters_seen_ ? kAccountingOff : "";
    no_counters_seen_ = no_counters;
    table_.endDump();
    const std::map<MacAddr, DeviceBytes> bytes = table_.take();
    const TimePoint now = context_->clock.monotonicNow();
    status_.last_data = now;
    const std::optional<TimePoint> before = std::exchange(last_end_, now);
    // The first dump only seeds the table, the counters hold everything since the connections
    // began.
    if (!before) {
        return;
    }
    const double seconds = std::chrono::duration<double>(now - *before).count();
    std::erase_if(devices_, [this](const auto& device) {
        return context_->core.inventory.device(device.first) == nullptr;
    });
    for (const auto& traffic : bytes) {
        devices_.try_emplace(traffic.first);
    }
    TrafficSample sample{.devices = {}, .seconds = seconds};
    sample.devices.reserve(devices_.size());
    for (auto& [mac, device] : devices_) {
        const auto found = bytes.find(mac);
        const DeviceBytes traffic = found == bytes.end() ? DeviceBytes{} : found->second;
        const double rx = static_cast<double>(traffic.rx) / seconds;
        const double tx = static_cast<double>(traffic.tx) / seconds;
        device.rx.add(now, rx);
        device.tx.add(now, tx);
        sample.devices.push_back(
            DeviceRate{.mac = mac, .rx_bytes_per_s = rx, .tx_bytes_per_s = tx});
    }
    context_->core.bus.publish(sample);
}

}  // namespace marmot
