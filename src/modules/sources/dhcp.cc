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

#include "core/address.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/module.h"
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
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] { poll(); });
    ack_timer_ = context.timers.create([this] {
        ack_pending_ = false;
        readLeases();
    });
    poll();
    return {};
}

void DhcpSource::reload(const ModuleConfig& /*config*/) {}

void DhcpSource::stop() {
    ack_timer_.reset();
    timer_.reset();
    subscriber_.reset();
    ack_pending_ = false;
    first_read_ = true;
    expiries_.clear();
    file_message_.clear();
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus DhcpSource::status() const {
    ModuleStatus status = status_;
    status.message = file_message_;
    status.counters["leases"] = expiries_.size();
    return status;
}

void DhcpSource::poll() {
    timer_->start(kPollInterval);
    readLeases();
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
    const auto text = readFile(paths_.leases, kMaxSmallFileBytes);
    if (!text) {
        ++status_.counters["read_failures"];
        file_message_ = "cannot read " + paths_.leases;
        return;
    }
    file_message_.clear();
    const int64_t now_epoch = wallEpochSeconds(context_->clock.wallNow());
    const int64_t horizon =
        now_epoch + std::chrono::duration_cast<std::chrono::seconds>(kInfiniteLease).count();

    std::map<LeaseKey, int64_t> read;
    std::string_view rest = *text;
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
        if (!first_read_ && !changed) {
            continue;
        }
        const int64_t expiry =
            line->expiry_epoch == 0 ? horizon : std::min(line->expiry_epoch, horizon);
        const TimePoint expires =
            context_->clock.fromWall(Clock::WallTime(std::chrono::seconds(expiry)));
        context_->core.inventory.leaseSeen(line->mac, LeaseObservation{.ip = line->ip,
                                                                       .hostname = line->hostname,
                                                                       .client_id = line->client_id,
                                                                       .expires = expires,
                                                                       .observed = !first_read_});
        if (!first_read_) {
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
