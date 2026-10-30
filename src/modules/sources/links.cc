#include "modules/sources/links.h"

#include <linux/if.h>
#include <linux/if_link.h>
#include <linux/netlink.h>    // NOLINT(misc-include-cleaner)
#include <linux/rtnetlink.h>  // NOLINT(misc-include-cleaner)
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/series.h"
#include "core/subject.h"
#include "core/utf8.h"
#include "openwrt/blob.h"
#include "openwrt/file.h"
#include "openwrt/netlink.h"
#include "openwrt/ubus.h"

namespace marmot {

namespace {

/// The multicast group of the link events.
constexpr std::array<unsigned, 1> kGroups = {RTNLGRP_LINK};

/// How long to wait before a dump that was incomplete is repeated.
constexpr Duration kDumpRetry = std::chrono::seconds{1};

/// How much of a refused network name the message shows.
constexpr size_t kMessageNameBytes = 24;

/// Returns the message about the network @p network, which the Inventory refused.
std::string refusedMessage(const std::string& network) {
    return "network name longer than " + std::to_string(kMaxTextBytes) +
           " bytes: " + cutUtf8(network, kMessageNameBytes) + "...";
}

/// Returns the string member @p key of @p table, empty if there is none.
std::string stringOf(const BlobView& table, std::string_view key) {
    const auto member = table.find(key);
    return std::string(member ? member->asString().value_or("") : "");
}

/// Adds the prefixes in the list @p key of @p entry to @p prefixes. Each item has an `address`
/// and a `mask`, and one that does not is skipped.
void addPrefixes(const BlobView& entry, std::string_view key, std::vector<IpPrefix>& prefixes) {
    const auto list = entry.find(key);
    if (!list) {
        return;
    }
    for (const auto& [name, item] : list->children()) {
        const auto mask = item.find("mask");
        const auto number = mask ? mask->asInt64() : std::nullopt;
        if (!number) {
            continue;
        }
        const auto prefix =
            IpPrefix::parse(stringOf(item, "address") + "/" + std::to_string(*number));
        if (prefix) {
            prefixes.push_back(*prefix);
        }
    }
}

/// Reads a 32 bit number from the attribute value @p data, or returns nullopt if it has
/// another size.
std::optional<uint32_t> number32(std::span<const std::byte> data) {
    uint32_t value = 0;
    if (data.size() != sizeof(value)) {
        return std::nullopt;
    }
    std::memcpy(&value, data.data(), sizeof(value));
    return value;
}

/// Adds the string @p item to @p ports unless it is not a netdev name, is there already or the
/// list is full.
void addPort(const BlobView& item, std::vector<std::string>& ports) {
    const std::string name(item.asString().value_or(""));
    if (!name.empty() && name.size() < IFNAMSIZ && ports.size() < kMaxBoardPorts &&
        std::ranges::find(ports, name) == ports.end()) {
        ports.push_back(name);
    }
}

/// The size of the first six counters of rtnl_link_stats64, the ones that are read.
constexpr size_t kStatsBytes = 6 * sizeof(uint64_t);

}  // namespace

std::vector<std::string> parseBoardPorts(const BlobView& board) {
    std::vector<std::string> ports;
    const auto roles = board.find("network");
    if (!roles) {
        return ports;
    }
    for (const auto& [role, entry] : roles->children()) {
        const auto list = entry.find("ports");
        if (list && list->isArray()) {
            for (const auto& [index, item] : list->children()) {
                addPort(item, ports);
            }
        } else if (const auto device = entry.find("device")) {
            addPort(*device, ports);
        }
    }
    return ports;
}

LinkState readLinkState(const std::string& sys, const std::string& netdev, bool carrier) {
    LinkState state{.carrier = carrier};
    if (!carrier) {
        return state;
    }
    const std::string base = sys + "/class/net/" + netdev + "/";
    const std::string speed = readFile(base + "speed", kMaxSmallFileBytes).value_or("");
    // A speed that the driver does not know is -1, which is no number here.
    uint32_t mbps = 0;
    if (std::from_chars(speed.data(), speed.data() + speed.size(), mbps).ec == std::errc()) {
        state.speed_mbps = mbps;
    }
    const std::string duplex = readFile(base + "duplex", kMaxSmallFileBytes).value_or("");
    if (duplex.starts_with("full")) {
        state.duplex = Duplex::kFull;
    } else if (duplex.starts_with("half")) {
        state.duplex = Duplex::kHalf;
    }
    return state;
}

std::expected<LinkObservation, LinkError> parseLink(std::span<const std::byte> payload) {
    ifinfomsg header{};
    if (payload.size() < sizeof(header)) {
        return std::unexpected(LinkError::kMalformed);
    }
    std::memcpy(&header, payload.data(), sizeof(header));
    if (header.ifi_family != AF_UNSPEC) {
        return std::unexpected(LinkError::kForeign);
    }
    const auto attrs = parseNetlinkAttrs(payload.subspan(sizeof(header)));
    if (!attrs || header.ifi_index <= 0) {
        return std::unexpected(LinkError::kMalformed);
    }
    LinkObservation link;
    link.ifindex = static_cast<uint32_t>(header.ifi_index);
    link.carrier = (header.ifi_flags & IFF_LOWER_UP) != 0;
    bool named = false;
    bool counted = false;
    for (const NetlinkAttr& attr : *attrs) {
        if (attr.type == IFLA_IFNAME) {
            // The name ends with a zero byte, which the kernel counts in IFNAMSIZ.
            if (attr.data.empty() || attr.data.size() > IFNAMSIZ) {
                return std::unexpected(LinkError::kMalformed);
            }
            std::string text(attr.data.size(), '\0');
            std::memcpy(text.data(), attr.data.data(), text.size());
            text.resize(std::min(text.find('\0'), text.size()));
            if (text.empty()) {
                return std::unexpected(LinkError::kMalformed);
            }
            link.name = std::move(text);
            named = true;
        } else if (attr.type == IFLA_MASTER) {
            const auto master = number32(attr.data);
            if (!master) {
                return std::unexpected(LinkError::kMalformed);
            }
            link.master = *master;
        } else if (attr.type == IFLA_STATS64) {
            // The six counters that are used come first, a kernel may send fewer of the others.
            rtnl_link_stats64 stats{};
            if (attr.data.size() < kStatsBytes) {
                return std::unexpected(LinkError::kMalformed);
            }
            std::memcpy(&stats, attr.data.data(), std::min(attr.data.size(), sizeof(stats)));
            link.counters = Counters64{.rx_bytes = stats.rx_bytes,
                                       .tx_bytes = stats.tx_bytes,
                                       .rx_packets = stats.rx_packets,
                                       .tx_packets = stats.tx_packets,
                                       .rx_errors = stats.rx_errors,
                                       .tx_errors = stats.tx_errors};
            counted = true;
        }
    }
    if (!named || !counted) {
        return std::unexpected(LinkError::kMalformed);
    }
    return link;
}

std::optional<InterfaceState> parseInterface(const BlobView& entry) {
    InterfaceState state;
    state.network = stringOf(entry, "interface");
    const auto up = entry.find("up");
    const auto flag = up ? up->asBool() : std::nullopt;
    if (state.network.empty() || !flag) {
        return std::nullopt;
    }
    state.up = *flag;
    state.device = stringOf(entry, "l3_device");
    if (state.device.empty()) {
        state.device = stringOf(entry, "device");
    }
    addPrefixes(entry, "ipv4-address", state.prefixes);
    addPrefixes(entry, "ipv6-address", state.prefixes);
    addPrefixes(entry, "ipv6-prefix-assignment", state.prefixes);
    return state;
}

std::optional<std::vector<InterfaceState>> parseInterfaceDump(const BlobView& reply) {
    const auto list = reply.find("interface");
    if (!list || !list->isArray()) {
        return std::nullopt;
    }
    std::vector<InterfaceState> states;
    for (const auto& [name, entry] : list->children()) {
        auto state = parseInterface(entry);
        if (!state) {
            return std::nullopt;
        }
        states.push_back(std::move(*state));
    }
    return states;
}

std::expected<void, std::string> LinksSource::start(Context& context) {
    auto socket = NetlinkSocket::create(
        NETLINK_ROUTE, kGroups, [this](const NetlinkMessage& message) { onMessage(message); },
        [this] { onOverrun(); });
    if (!socket) {
        return std::unexpected(socket.error());
    }
    auto subscriber =
        UbusSubscriber::create(connection_, "network.interface",
                               [this](const std::string& /*object*/, std::string_view type,
                                      const BlobView& data) { onNotify(type, data); });
    if (!subscriber) {
        return std::unexpected(subscriber.error());
    }
    subscriber_ = std::move(*subscriber);
    context_ = &context;
    wan_interface_ = context.config.wan_interface;
    socket_ = std::move(*socket);
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] { poll(); });
    dump_timer_ = context.timers.create([this] { dump(); });
    dump();
    poll();
    return {};
}

void LinksSource::reload(const ModuleConfig& config) { wan_interface_ = config.wan_interface; }

void LinksSource::stop() {
    dump_timer_.reset();
    timer_.reset();
    call_.reset();
    subscriber_.reset();
    socket_.reset();
    dumping_ = false;
    dump_again_ = false;
    wan_now_.reset();
    wan_before_.reset();
    netdevs_.clear();
    ports_.clear();
    traffic_.clear();
    interfaces_.clear();
    netifd_message_.clear();
    netlink_message_.clear();
    board_message_.clear();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus LinksSource::status() const {
    ModuleStatus status = status_;
    for (const std::string* message : {&netifd_message_, &netlink_message_, &board_message_}) {
        if (status.message.empty()) {
            status.message = *message;
        }
    }
    status.counters["ports"] = ports_.size();
    if (socket_) {
        status.counters["malformed"] += socket_->damaged();
        status.counters["kernel_errors"] = socket_->kernelErrors();
    }
    return status;
}

void LinksSource::poll() {
    timer_->start(kPollInterval);
    if (call_) {
        return;
    }
    ++status_.counters["polls"];
    auto call = connection_.call(
        "network.interface", "dump", BlobBuilder(), call_timeout_,
        [this](UbusStatus result, const BlobView& reply) { onReply(result, reply); });
    if (!call) {
        ++status_.counters["failures"];
        netifd_message_ = call.error() == UbusStatus::kNotFound
                              ? "netifd is not on ubus (network.interface)"
                              : "cannot ask netifd";
        return;
    }
    call_ = std::move(*call);
}

void LinksSource::onReply(UbusStatus status, const BlobView& reply) {
    call_.reset();
    if (status != UbusStatus::kOk) {
        ++status_.counters["failures"];
        netifd_message_ = status == UbusStatus::kTimeout
                              ? "netifd did not answer network.interface dump"
                              : "network.interface dump failed";
        return;
    }
    auto parsed = parseInterfaceDump(reply);
    if (!parsed) {
        ++status_.counters["failures"];
        netifd_message_ = "network.interface dump is malformed";
        return;
    }
    const std::vector<InterfaceState> previous = std::move(interfaces_);
    interfaces_ = std::move(*parsed);
    std::string refused;
    size_t rejected = 0;
    for (InterfaceState& state : interfaces_) {
        if (!applyInterface(state)) {
            ++rejected;
            refused = state.network;
        }
    }
    // A network that left the dump is down and has nothing, so that it stops matching.
    for (const InterfaceState& old : previous) {
        const bool listed = std::ranges::any_of(
            interfaces_, [&](const InterfaceState& state) { return state.network == old.network; });
        if (!listed) {
            context_->core.inventory.interfaceState(InterfaceState{
                .network = old.network, .device = "", .up = false, .prefixes = {}, .members = {}});
        }
    }
    status_.counters["interfaces"] = interfaces_.size();
    status_.counters["rejected"] = rejected;
    status_.last_data = context_->clock.monotonicNow();
    netifd_message_.clear();
    if (!refused.empty()) {
        netifd_message_ = refusedMessage(refused);
    }
}

void LinksSource::onNotify(std::string_view type, const BlobView& data) {
    if (type != "interface.update" && type != "interface.down") {
        return;
    }
    ++status_.counters["notifications"];
    auto state = parseInterface(data);
    if (!state) {
        ++status_.counters["failures"];
        return;
    }
    if (!applyInterface(*state)) {
        netifd_message_ = refusedMessage(state->network);
    }
    status_.last_data = context_->clock.monotonicNow();
    const auto known = std::ranges::find(interfaces_, state->network, &InterfaceState::network);
    if (known == interfaces_.end()) {
        interfaces_.push_back(std::move(*state));
    } else {
        *known = std::move(*state);
    }
    status_.counters["interfaces"] = interfaces_.size();
}

bool LinksSource::applyInterface(InterfaceState& state) {
    state.members = membersOf(state.device);
    return context_->core.inventory.interfaceState(state);
}

void LinksSource::dump() {
    dump_timer_->start(kDumpInterval);
    readBoard();
    // A port that left the list loses its series.
    std::erase_if(traffic_, [this](const auto& entry) {
        return std::ranges::find(ports_, entry.first) == ports_.end();
    });
    const TimePoint now = context_->clock.monotonicNow();
    // The kernel runs one dump at a time on a socket, so a dump that is running is not disturbed.
    // The request is kept and served when it ends. A dump that has not ended after a whole
    // interval is taken as lost and requested again. The kernel refuses that (EBUSY) while the
    // old one still runs, which counts as a kernel error.
    if (dumping_ && now - dump_started_ < kDumpInterval) {
        dump_again_ = true;
        return;
    }
    // A request that cannot be sent changes nothing but the message, a dump that runs goes on.
    const auto sent = socket_->requestDump(RTM_GETLINK, AF_UNSPEC, sizeof(ifinfomsg));
    if (!sent) {
        netlink_message_ = sent.error();
        return;
    }
    netlink_message_.clear();
    dump_again_ = false;
    dump_incomplete_ = false;
    wan_now_.reset();
    dump_damaged_ = socket_->damaged();
    ++status_.counters["dumps"];
    dump_started_ = now;
    ++generation_;
    dumping_ = true;
    dump_seq_ = *sent;
}

void LinksSource::onOverrun() {
    // The kernel dropped events, so the links are read again. A dump that runs lost some too.
    dump_incomplete_ = true;
    dump();
}

void LinksSource::readBoard() {
    ports_.clear();
    board_message_.clear();
    const auto text = readFile(paths_.board, kMaxSmallFileBytes);
    if (!text) {
        board_message_ = "cannot read board.json, so there are no router ports";
        return;
    }
    const auto board = BlobBuilder::fromJson(*text);
    if (!board) {
        board_message_ = "board.json is not valid JSON, so there are no router ports";
        return;
    }
    ports_ = parseBoardPorts(board->view());
}

void LinksSource::onMessage(const NetlinkMessage& message) {
    // The replies of a dump that was given up on are not those of the running one. Events of the
    // kernel have no sequence number and always count.
    const bool reply =
        message.type == NLMSG_DONE || (message.type == RTM_NEWLINK && message.seq != 0);
    if (reply && (!dumping_ || message.seq != dump_seq_)) {
        return;
    }
    dump_incomplete_ = dump_incomplete_ || (message.flags & NLM_F_DUMP_INTR) != 0;
    if (message.type == NLMSG_DONE) {
        dumping_ = false;
        ++status_.counters["dumps_done"];
        const bool complete =
            !dump_incomplete_ && dumpError(message) >= 0 && socket_->damaged() == dump_damaged_;
        endWanDump(complete);
        if (!complete) {
            // The dump is not the whole list, so nothing is gone yet. Another one follows soon.
            ++status_.counters["dumps_incomplete"];
            dump_timer_->start(kDumpRetry);
        } else {
            // What the dump did not report is gone.
            std::erase_if(netdevs_, [this](const auto& entry) {
                return entry.second.generation < generation_;
            });
        }
        refreshMembers();
        if (dump_again_) {
            dump();
        }
    } else if (message.type == RTM_NEWLINK) {
        onLink(message);
    }
}

void LinksSource::onLink(const NetlinkMessage& message) {
    ++status_.counters["events"];
    const auto link = parseLink(message.payload);
    if (!link) {
        // The messages of the bridge itself are no error.
        if (link.error() == LinkError::kMalformed) {
            ++status_.counters["malformed"];
            dump_incomplete_ = true;
        }
        return;
    }
    const auto known = netdevs_.find(link->ifindex);
    if (known != netdevs_.end() || netdevs_.size() < kMaxNetdevs) {
        Netdev& netdev = netdevs_[link->ifindex];
        const bool changed = netdev.name != link->name || netdev.master != link->master;
        netdev = Netdev{.name = link->name, .master = link->master, .generation = generation_};
        // A dump ends with a refresh, which one message of it need not trigger.
        if (changed && !dumping_) {
            refreshMembers();
        }
    }
    if (message.seq != 0) {
        noteWan(*link);
    }
    reportPort(*link);
}

void LinksSource::noteWan(const LinkObservation& link) {
    // The device is what netifd reported last, an interface that is down has none.
    const auto wan = std::ranges::find(interfaces_, wan_interface_, &InterfaceState::network);
    if (wan == interfaces_.end() || wan->device != link.name) {
        return;
    }
    wan_now_ = WanCounters{.ifindex = link.ifindex,
                           .name = link.name,
                           .time = context_->clock.monotonicNow(),
                           .rx_bytes = link.counters.rx_bytes,
                           .tx_bytes = link.counters.tx_bytes};
}

void LinksSource::endWanDump(bool complete) {
    const std::optional<WanCounters> now = std::exchange(wan_now_, std::nullopt);
    if (!complete || !now) {
        wan_before_.reset();
        return;
    }
    // A reference that is missing or of another device is replaced, and one that is too young
    // stays, so that the window covers a few dumps.
    if (!wan_before_ || wan_before_->ifindex != now->ifindex || wan_before_->name != now->name) {
        wan_before_ = now;
        return;
    }
    if (now->time - wan_before_->time < kWanWindow) {
        return;
    }
    const WanCounters before = *wan_before_;
    wan_before_ = now;
    if (now->rx_bytes < before.rx_bytes || now->tx_bytes < before.tx_bytes) {
        return;
    }
    const double seconds = std::chrono::duration<double>(now->time - before.time).count();
    context_->core.bus.publish(WanSample{
        .rx_bytes_per_s = static_cast<double>(now->rx_bytes - before.rx_bytes) / seconds,
        .tx_bytes_per_s = static_cast<double>(now->tx_bytes - before.tx_bytes) / seconds});
}

void LinksSource::reportPort(const LinkObservation& link) {
    if (std::ranges::find(ports_, link.name) == ports_.end()) {
        return;
    }
    context_->core.inventory.portState(PortRef{.switch_id = "", .name = link.name},
                                       readLinkState(paths_.sys, link.name, link.carrier),
                                       link.counters);
    addRates(link.name, link.counters);
    status_.last_data = context_->clock.monotonicNow();
}

std::vector<std::string> LinksSource::seriesIds() const {
    std::vector<std::string> ids;
    for (const auto& [netdev, port] : traffic_) {
        ids.push_back(netdev + "/rx");
        ids.push_back(netdev + "/tx");
    }
    return ids;
}

const Series* LinksSource::series(std::string_view id) const {
    const size_t slash = id.rfind('/');
    if (slash == std::string_view::npos) {
        return nullptr;
    }
    const auto port = traffic_.find(std::string(id.substr(0, slash)));
    const std::string_view direction = id.substr(slash + 1);
    if (port == traffic_.end() || (direction != "rx" && direction != "tx")) {
        return nullptr;
    }
    return direction == "rx" ? &port->second.rx : &port->second.tx;
}

void LinksSource::addRates(const std::string& netdev, const Counters64& counters) {
    const TimePoint now = context_->clock.monotonicNow();
    auto found = traffic_.find(netdev);
    if (found == traffic_.end()) {
        found = traffic_
                    .emplace(netdev, PortSeries{.rx = Series(defaultTiers()),
                                                .tx = Series(defaultTiers()),
                                                .last = std::nullopt})
                    .first;
    }
    PortSeries& port = found->second;
    // An event right after a dump covers too short a span for a rate, and the dump stays the
    // reference.
    if (port.last && now - port.last->time < kDumpInterval / 2) {
        return;
    }
    const std::optional<Traffic> before = std::exchange(
        port.last,
        Traffic{.time = now, .rx_bytes = counters.rx_bytes, .tx_bytes = counters.tx_bytes});
    // A counter that went back was reset, and the first dump has nothing to compare with.
    if (!before || now <= before->time || counters.rx_bytes < before->rx_bytes ||
        counters.tx_bytes < before->tx_bytes) {
        return;
    }
    const double seconds = std::chrono::duration<double>(now - before->time).count();
    port.rx.add(now, static_cast<double>(counters.rx_bytes - before->rx_bytes) / seconds);
    port.tx.add(now, static_cast<double>(counters.tx_bytes - before->tx_bytes) / seconds);
}

std::vector<std::string> LinksSource::membersOf(const std::string& device) const {
    std::vector<std::string> members;
    const auto bridge = std::ranges::find_if(
        netdevs_, [&](const auto& entry) { return entry.second.name == device; });
    if (bridge == netdevs_.end()) {
        return members;
    }
    for (const auto& [index, netdev] : netdevs_) {
        if (netdev.master == bridge->first) {
            members.push_back(netdev.name);
        }
    }
    std::ranges::sort(members);
    return members;
}

void LinksSource::refreshMembers() {
    for (InterfaceState& state : interfaces_) {
        std::vector<std::string> members = membersOf(state.device);
        if (members != state.members) {
            state.members = std::move(members);
            context_->core.inventory.interfaceState(state);
        }
    }
}

}  // namespace marmot
