#include "modules/sources/wifi.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/series.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

namespace {

/// What the status says when there is no channel load.
constexpr const char* kNoChannelLoad = "no channel load from rpcd iwinfo";

/// Returns the integer member @p name of @p table, or 0 if it is missing or not an integer.
int64_t numberOf(const std::optional<BlobView>& table, std::string_view name) {
    const auto member = table ? table->find(name) : std::nullopt;
    return member ? member->asInt64().value_or(0) : 0;
}

}  // namespace

std::vector<WifiClient> parseClients(const BlobView& reply, size_t max_clients) {
    std::vector<WifiClient> clients;
    const auto table = reply.find("clients");
    if (!table) {
        return clients;
    }
    for (const auto& [key, entry] : table->children()) {
        if (clients.size() >= max_clients) {
            break;
        }
        const auto authorized = entry.find("authorized");
        const std::optional<MacAddr> mac = MacAddr::parse(key);
        if (!mac || !authorized || !authorized->asBool().value_or(false)) {
            continue;
        }
        WifiClient client{.mac = *mac};
        const int64_t signal = numberOf(entry, "signal");
        const int64_t rate = numberOf(entry.find("rate"), "tx") / 100;
        client.signal_dbm = static_cast<int32_t>(signal);
        client.rate_kbps = static_cast<uint32_t>(rate < 0 ? 0 : rate);
        clients.push_back(client);
    }
    return clients;
}

std::optional<WifiChannelTime> parseSurvey(const BlobView& reply, uint32_t freq_mhz) {
    const auto results = reply.find("results");
    if (!results) {
        return std::nullopt;
    }
    for (const auto& [index, entry] : results->children()) {
        if (numberOf(entry, "mhz") != freq_mhz) {
            continue;
        }
        const int64_t active = numberOf(entry, "active_time");
        const int64_t busy = numberOf(entry, "busy_time");
        return WifiChannelTime{.active_ms = static_cast<uint64_t>(std::max<int64_t>(active, 0)),
                               .busy_ms = static_cast<uint64_t>(std::max<int64_t>(busy, 0))};
    }
    return std::nullopt;
}

std::optional<double> busyPercent(const WifiChannelTime& before, const WifiChannelTime& after) {
    if (after.active_ms <= before.active_ms || after.busy_ms < before.busy_ms) {
        return std::nullopt;
    }
    const auto busy = static_cast<double>(after.busy_ms - before.busy_ms);
    const auto active = static_cast<double>(after.active_ms - before.active_ms);
    return std::clamp(100.0 * busy / active, 0.0, 100.0);
}

WifiApStatus parseApStatus(const BlobView& reply) {
    WifiApStatus status;
    if (const auto ssid = reply.find("ssid")) {
        status.ssid = std::string(ssid->asString().value_or(""));
    }
    if (const auto phy = reply.find("phy")) {
        status.phy = std::string(phy->asString().value_or(""));
    }
    const int64_t freq = numberOf(reply, "freq");
    status.freq_mhz = freq < 0 ? 0 : static_cast<uint32_t>(freq);
    return status;
}

std::string WifiSource::netdevOf(const std::string& object) {
    return object.substr(kObjectPrefix.size());
}

std::expected<void, std::string> WifiSource::start(Context& context) {
    auto subscriber =
        UbusSubscriber::create(connection_, std::string(kObjectPrefix),
                               [this](const std::string& object, std::string_view type,
                                      const BlobView& data) { onNotify(object, type, data); });
    if (!subscriber) {
        return std::unexpected(subscriber.error());
    }
    subscriber_ = std::move(*subscriber);
    context_ = &context;
    status_.state = ModuleState::kRunning;
    timer_ = context.timers.create([this] { poll(); });
    authorized_timer_ = context.timers.create([this] {
        authorized_pending_ = false;
        askAll();
    });
    poll();
    return {};
}

void WifiSource::reload(const ModuleConfig& /*config*/) {}

void WifiSource::stop() {
    authorized_timer_.reset();
    timer_.reset();
    subscriber_.reset();
    for (const auto& [object, ap] : aps_) {
        for (const MacAddr& mac : ap.stations) {
            forget(object, mac);
        }
    }
    aps_.clear();
    radios_.clear();
    iwinfo_message_.clear();
    authorized_pending_ = false;
    context_ = nullptr;
    status_.state = ModuleState::kStopped;
}

ModuleStatus WifiSource::status() const {
    ModuleStatus status = status_;
    status.message = iwinfo_message_;
    uint64_t stations = 0;
    for (const auto& [object, ap] : aps_) {
        stations += ap.stations.size();
    }
    status.counters["objects"] = aps_.size();
    status.counters["stations"] = stations;
    return status;
}

std::vector<std::string> WifiSource::seriesIds() const {
    std::vector<std::string> ids;
    ids.reserve(radios_.size());
    for (const auto& [phy, radio] : radios_) {
        if (radio.busy) {
            ids.push_back(phy + "/busy");
        }
    }
    return ids;
}

const Series* WifiSource::series(std::string_view id) const {
    const size_t slash = id.rfind('/');
    if (slash == std::string_view::npos || id.substr(slash + 1) != "busy") {
        return nullptr;
    }
    const auto radio = radios_.find(std::string(id.substr(0, slash)));
    return radio == radios_.end() || !radio->second.busy ? nullptr : &*radio->second.busy;
}

void WifiSource::forget(const std::string& object, const MacAddr& mac) {
    context_->core.inventory.wifiGone(mac, netdevOf(object));
}

void WifiSource::poll() {
    timer_->start(kPollInterval);
    askAll();
    askSurveys();
}

void WifiSource::askAll() {
    const std::vector<std::string> objects = subscriber_->objects();
    // An object that is gone takes its stations with it.
    for (auto it = aps_.begin(); it != aps_.end();) {
        if (std::ranges::binary_search(objects, it->first)) {
            ++it;
            continue;
        }
        for (const MacAddr& mac : it->second.stations) {
            forget(it->first, mac);
        }
        it = aps_.erase(it);
    }
    // A radio without an access point loses its series.
    const auto unused = [this](const auto& radio) {
        return std::ranges::none_of(
            aps_, [&](const auto& ap) { return ap.second.status.phy == radio.first; });
    };
    std::erase_if(radios_, unused);
    if (aps_.empty()) {
        iwinfo_message_.clear();
    }
    for (const std::string& object : objects) {
        if (!aps_.try_emplace(object).first->second.call) {
            askStatus(object);
        }
    }
}

void WifiSource::askStatus(const std::string& object) {
    auto call = connection_.call(object, "get_status", BlobBuilder(), call_timeout_,
                                 [this, object](UbusStatus status, const BlobView& reply) {
                                     onStatus(object, status, reply);
                                 });
    if (!call) {
        ++status_.counters["call_failures"];
        return;
    }
    aps_[object].call = std::move(*call);
}

void WifiSource::onStatus(const std::string& object, UbusStatus status, const BlobView& reply) {
    const auto found = aps_.find(object);
    if (found == aps_.end()) {
        return;
    }
    AccessPoint& ap = found->second;
    ap.call.reset();
    if (status != UbusStatus::kOk) {
        ++status_.counters["call_failures"];
        return;
    }
    ap.status = parseApStatus(reply);
    auto call =
        connection_.call(object, "get_clients", BlobBuilder(), call_timeout_,
                         [this, object](UbusStatus clients_status, const BlobView& clients) {
                             onClients(object, clients_status, clients);
                         });
    if (!call) {
        ++status_.counters["call_failures"];
        return;
    }
    ap.call = std::move(*call);
}

void WifiSource::onClients(const std::string& object, UbusStatus status, const BlobView& reply) {
    const auto found = aps_.find(object);
    if (found == aps_.end()) {
        return;
    }
    AccessPoint& ap = found->second;
    ap.call.reset();
    if (status != UbusStatus::kOk) {
        ++status_.counters["call_failures"];
        return;
    }
    std::set<MacAddr> present;
    for (const WifiClient& client : parseClients(reply, kMaxStations)) {
        present.insert(client.mac);
        context_->core.inventory.wifiStation(client.mac,
                                             WifiStation{.ap_iface = netdevOf(object),
                                                         .ssid = ap.status.ssid,
                                                         .signal_dbm = client.signal_dbm,
                                                         .rate_kbps = client.rate_kbps});
    }
    for (const MacAddr& mac : ap.stations) {
        if (!present.contains(mac)) {
            forget(object, mac);
        }
    }
    ap.stations = std::move(present);
    status_.last_data = context_->clock.monotonicNow();
}

void WifiSource::askSurveys() {
    std::set<std::string> asked;
    for (const auto& [object, ap] : aps_) {
        const WifiApStatus& ap_status = ap.status;
        if (ap_status.phy.empty() || ap_status.freq_mhz == 0 ||
            !asked.insert(ap_status.phy).second) {
            continue;
        }
        // Taken before the call, whose lookup may run a reply that changes the status.
        Radio& radio = radios_[ap_status.phy];
        if (radio.call) {
            continue;
        }
        BlobBuilder arguments;
        arguments.addString("device", netdevOf(object));
        auto call = connection_.call(
            "iwinfo", "survey", arguments, call_timeout_,
            [this, phy = ap_status.phy, freq = ap_status.freq_mhz](
                UbusStatus result, const BlobView& reply) { onSurvey(phy, freq, result, reply); });
        if (!call) {
            // A router without the iwinfo of rpcd has no channel load, which is no failure.
            if (call.error() == UbusStatus::kNotFound) {
                iwinfo_message_ = kNoChannelLoad;
                return;
            }
            ++status_.counters["call_failures"];
            continue;
        }
        radio.call = std::move(*call);
    }
}

void WifiSource::onSurvey(const std::string& phy, uint32_t freq_mhz, UbusStatus status,
                          const BlobView& reply) {
    const auto found = radios_.find(phy);
    if (found == radios_.end()) {
        return;
    }
    Radio& radio = found->second;
    radio.call.reset();
    if (status == UbusStatus::kNotFound) {
        iwinfo_message_ = kNoChannelLoad;
        return;
    }
    if (status != UbusStatus::kOk) {
        ++status_.counters["call_failures"];
        return;
    }
    iwinfo_message_.clear();
    const std::optional<WifiChannelTime> reading = parseSurvey(reply, freq_mhz);
    // A reading of another channel has nothing to compare with.
    const std::optional<WifiChannelTime> before =
        radio.freq_mhz == freq_mhz ? radio.last : std::nullopt;
    radio.freq_mhz = freq_mhz;
    radio.last = reading;
    // The series exists from the first survey on.
    if (!radio.busy) {
        radio.busy.emplace(defaultTiers());
    }
    const auto percent = reading && before ? busyPercent(*before, *reading) : std::nullopt;
    if (percent) {
        radio.busy->add(context_->clock.monotonicNow(), *percent);
        context_->core.bus.publish(RadioSample{.phy = phy, .busy_percent = *percent});
    }
}

void WifiSource::onNotify(const std::string& object, std::string_view type, const BlobView& data) {
    if (type == "sta-authorized") {
        ++status_.counters["notifications"];
        if (!authorized_pending_) {
            authorized_pending_ = true;
            authorized_timer_->start(kAuthorizedDelay);
        }
        return;
    }
    if (type != "disassoc" && type != "deauth" && type != "local-deauth" &&
        type != "inactive-deauth") {
        return;
    }
    ++status_.counters["notifications"];
    const auto address = data.find("address");
    const std::optional<MacAddr> mac =
        MacAddr::parse(address ? address->asString().value_or("") : "");
    if (!mac) {
        return;
    }
    forget(object, *mac);
    if (const auto found = aps_.find(object); found != aps_.end()) {
        found->second.stations.erase(*mac);
    }
}

}  // namespace marmot
