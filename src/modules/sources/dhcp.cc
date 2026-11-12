#include "modules/sources/dhcp.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "openwrt/blob.h"
#include "openwrt/file.h"
#include "openwrt/ubus.h"

namespace marmot {

namespace {

/// The number of fields of a lease line.
constexpr size_t kLeaseFields = 5;

/// Returns @p field, or nothing for the `*` that stands for an absent value.
std::string valueOf(std::string_view field) {
    return field == "*" ? std::string() : std::string(field);
}

/// Returns the value of the hexadecimal digit @p digit, or nullopt if it is none.
std::optional<uint8_t> hexValue(char digit) {
    if (digit >= '0' && digit <= '9') {
        return static_cast<uint8_t>(digit - '0');
    }
    if (digit >= 'a' && digit <= 'f') {
        return static_cast<uint8_t>(digit - 'a' + 10);
    }
    if (digit >= 'A' && digit <= 'F') {
        return static_cast<uint8_t>(digit - 'A' + 10);
    }
    return std::nullopt;
}

/// Decodes the hexadecimal text @p text, or returns nothing if it is not hexadecimal or odd.
std::optional<std::vector<uint8_t>> decodeHex(std::string_view text) {
    if (text.size() % 2 != 0) {
        return std::nullopt;
    }
    std::vector<uint8_t> bytes;
    bytes.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        const auto high = hexValue(text[i]);
        const auto low = hexValue(text[i + 1]);
        if (!high || !low) {
            return std::nullopt;
        }
        bytes.push_back(static_cast<uint8_t>(*high << 4U | *low));
    }
    return bytes;
}

/// The size of a DUID-LLT for Ethernet: type, hardware type, time, address.
constexpr size_t kDuidLltBytes = 14;
/// The size of a DUID-LL for Ethernet: type, hardware type, address.
constexpr size_t kDuidLlBytes = 10;

}  // namespace

std::optional<LeaseLine> parseLeaseLine(std::string_view line) {
    std::array<std::string_view, kLeaseFields> fields;
    for (size_t i = 0; i < kLeaseFields; ++i) {
        const size_t end = line.find(' ');
        fields[i] = line.substr(0, end);
        if (i + 1 < kLeaseFields) {
            if (end == std::string_view::npos) {
                return std::nullopt;
            }
            line.remove_prefix(end + 1);
        }
    }
    LeaseLine lease;
    const std::string_view expiry = fields[0];
    const auto [end, error] =
        std::from_chars(expiry.data(), expiry.data() + expiry.size(), lease.expiry_epoch);
    if (error != std::errc() || end != expiry.data() + expiry.size() || lease.expiry_epoch < 0) {
        return std::nullopt;
    }
    const std::optional<MacAddr> mac = MacAddr::parse(fields[1]);
    const std::optional<IpAddr> ip = IpAddr::parse(fields[2]);
    if (!mac || !ip || ip->v6) {
        return std::nullopt;
    }
    lease.mac = *mac;
    lease.ip = *ip;
    lease.hostname = valueOf(fields[3]);
    lease.client_id = valueOf(fields[4]);
    return lease;
}

std::optional<MacAddr> macFromDuid(std::string_view duid) {
    const auto bytes = decodeHex(duid);
    if (!bytes || bytes->size() < kDuidLlBytes) {
        return std::nullopt;
    }
    const std::vector<uint8_t>& raw = *bytes;
    const unsigned type = (unsigned{raw[0]} << 8U) | raw[1];
    const unsigned hardware = (unsigned{raw[2]} << 8U) | raw[3];
    const bool is_llt = type == 1 && raw.size() == kDuidLltBytes;
    const bool is_ll = type == 3 && raw.size() == kDuidLlBytes;
    if (hardware != 1 || (!is_llt && !is_ll)) {
        return std::nullopt;
    }
    MacAddr mac;
    std::copy(raw.end() - static_cast<std::ptrdiff_t>(mac.bytes.size()), raw.end(),
              mac.bytes.begin());
    return mac;
}

namespace {

/// Adds a lease for each address of the lease @p entry to @p leases, which stops at @p max_leases.
void appendLeases(const BlobView& entry, size_t max_leases, std::vector<Dhcpv6Lease>& leases) {
    const auto addresses = entry.find("ipv6-addr");
    if (!addresses) {
        return;
    }
    const auto duid = entry.find("duid");
    const auto host = entry.find("hostname");
    const auto valid = entry.find("valid");
    Dhcpv6Lease lease;
    lease.mac = macFromDuid(duid ? duid->asString().value_or("") : "");
    lease.hostname = std::string(host ? host->asString().value_or("") : "");
    // The lifetime is a 32 bit number in odhcpd, and the largest one means for ever, which comes
    // here as -1.
    const int64_t seconds = valid ? valid->asInt64().value_or(0) : 0;
    lease.valid_seconds =
        seconds < 0
            ? std::chrono::duration_cast<std::chrono::seconds>(DhcpSource::kInfiniteLease).count()
            : seconds;
    for (const auto& [position, item] : addresses->children()) {
        const auto address = item.find("address");
        const auto ip = IpAddr::parse(address ? address->asString().value_or("") : "");
        if (ip && ip->v6 && leases.size() < max_leases) {
            lease.ip = *ip;
            leases.push_back(lease);
        }
    }
}

}  // namespace

std::vector<Dhcpv6Lease> parseIpv6Leases(const BlobView& reply, size_t max_leases) {
    std::vector<Dhcpv6Lease> leases;
    const auto devices = reply.find("device");
    if (!devices) {
        return leases;
    }
    for (const auto& [device_name, device] : devices->children()) {
        const auto list = device.find("leases");
        if (!list) {
            continue;
        }
        for (const auto& [index, entry] : list->children()) {
            appendLeases(entry, max_leases, leases);
        }
    }
    return leases;
}

void DhcpSource::applyConfig(const ModuleConfig& config) {
    OptionReader reader(config);
    const std::string path = reader.text("lease_file", std::string(kDefaultLeaseFile));
    option_message_ = reader.message();
    // Another file is read like the first one after the start.
    if (path != lease_file_) {
        lease_file_ = path;
        first_read_ = true;
        expiries_.clear();
    }
}

std::expected<void, std::string> DhcpSource::start(Context& context) {
    auto subscriber =
        UbusSubscriber::create(connection_, "dnsmasq",
                               [this](const std::string& /*object*/, std::string_view type,
                                      const BlobView& /*data*/) { onNotify(type); });
    if (!subscriber) {
        return std::unexpected(subscriber.error());
    }
    subscriber_ = std::move(*subscriber);
    context_ = &context;
    applyConfig(context.config);
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] { poll(); });
    ack_timer_ = context.timers.create([this] {
        ack_pending_ = false;
        readLeases();
    });
    poll();
    return {};
}

void DhcpSource::reload(const ModuleConfig& config) { applyConfig(config); }

void DhcpSource::stop() {
    ack_timer_.reset();
    call_.reset();
    timer_.reset();
    subscriber_.reset();
    ack_pending_ = false;
    first_read_ = true;
    expiries_.clear();
    option_message_.clear();
    file_message_.clear();
    odhcpd_message_.clear();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus DhcpSource::status() const {
    ModuleStatus status = status_;
    status.message.clear();
    for (const std::string* part : {&option_message_, &file_message_, &odhcpd_message_}) {
        if (!part->empty()) {
            status.message += status.message.empty() ? "" : ". ";
            status.message += *part;
        }
    }
    status.counters["leases"] = expiries_.size();
    return status;
}

void DhcpSource::poll() {
    timer_->start(kPollInterval);
    readLeases();
    askOdhcpd();
}

void DhcpSource::askOdhcpd() {
    if (call_) {
        return;
    }
    auto call = connection_.call(
        "dhcp", "ipv6leases", BlobBuilder(), kCallTimeout,
        [this](UbusStatus status, const BlobView& reply) { onLeases(status, reply); });
    if (!call) {
        // A router without odhcpd has no DHCPv6 leases, which is no failure and no message,
        // the counter v6_leases says it.
        if (call.error() != UbusStatus::kNotFound) {
            ++status_.counters["call_failures"];
            odhcpd_message_ = "cannot ask odhcpd";
        }
        return;
    }
    call_ = std::move(*call);
}

void DhcpSource::onLeases(UbusStatus status, const BlobView& reply) {
    call_.reset();
    if (status != UbusStatus::kOk) {
        ++status_.counters["call_failures"];
        odhcpd_message_ = status == UbusStatus::kTimeout ? "odhcpd did not answer in time"
                                                         : "odhcpd refused the question";
        return;
    }
    odhcpd_message_.clear();
    const TimePoint now = context_->clock.monotonicNow();
    uint64_t count = 0;
    for (const Dhcpv6Lease& lease : parseIpv6Leases(reply, kMaxLeases)) {
        ++count;
        // The owner of the address is right, the hardware address of a DUID may be stale or cloned.
        const std::optional<MacAddr> owner = context_->core.inventory.owner(lease.ip);
        const std::optional<MacAddr> mac = owner ? owner : lease.mac;
        if (!mac) {
            continue;
        }
        const int64_t longest =
            std::chrono::duration_cast<std::chrono::seconds>(kInfiniteLease).count();
        const Duration valid = std::chrono::seconds(std::min(lease.valid_seconds, longest));
        context_->core.inventory.leaseSeen(*mac, LeaseObservation{.ip = lease.ip,
                                                                  .hostname = lease.hostname,
                                                                  .client_id = "",
                                                                  .expires = now + valid,
                                                                  .observed = false});
    }
    status_.counters["v6_leases"] = count;
    status_.last_data = now;
}

void DhcpSource::onNotify(std::string_view type) {
    if (type != "dhcp.ack") {
        return;
    }
    ++status_.counters["notifications"];
    if (!ack_pending_) {
        ack_pending_ = true;
        ack_timer_->start(kAckDelay);
    }
}

void DhcpSource::readLeases() {
    const auto content = readFile(lease_file_, kMaxSmallFileBytes);
    if (!content) {
        ++status_.counters["read_failures"];
        file_message_ = "cannot read " + lease_file_;
        return;
    }
    file_message_.clear();
    const int64_t now_epoch = wallEpochSeconds(context_->clock.wallNow());
    const int64_t horizon =
        now_epoch + std::chrono::duration_cast<std::chrono::seconds>(kInfiniteLease).count();

    std::map<LeaseKey, int64_t> read;
    std::string_view rest = *content;
    while (!rest.empty() && read.size() < kMaxLeases) {
        const size_t end = rest.find('\n');
        const std::optional<LeaseLine> line = parseLeaseLine(rest.substr(0, end));
        rest.remove_prefix(end == std::string_view::npos ? rest.size() : end + 1);
        if (!line) {
            continue;
        }
        const LeaseKey key{line->mac, line->ip};
        // The expiry of the file is compared, the horizon only limits what is reported.
        const auto known = expiries_.find(key);
        const bool changed = known == expiries_.end() || known->second != line->expiry_epoch;
        read.insert_or_assign(key, line->expiry_epoch);
        // A lease that did not change only completes a device that is known, it is no presence.
        const bool observed = !first_read_ && changed;
        const int64_t expiry =
            line->expiry_epoch == 0 ? horizon : std::min(line->expiry_epoch, horizon);
        const TimePoint expires =
            context_->clock.fromWall(Clock::WallTime(std::chrono::seconds(expiry)));
        context_->core.inventory.leaseSeen(line->mac, LeaseObservation{.ip = line->ip,
                                                                       .hostname = line->hostname,
                                                                       .client_id = line->client_id,
                                                                       .expires = expires,
                                                                       .observed = observed});
        if (observed) {
            ++status_.counters["observed"];
        }
    }
    // dnsmasq rewrites the file in place, so a read can see it empty or cut. A lease that is
    // missing is remembered until its expiry has passed, as far as there is room.
    for (const auto& [key, expiry] : expiries_) {
        if (read.size() < kMaxLeases && (expiry == 0 || expiry > now_epoch)) {
            read.emplace(key, expiry);
        }
    }
    expiries_ = std::move(read);
    first_read_ = false;
    status_.last_data = context_->clock.monotonicNow();
}

}  // namespace marmot
