#include "modules/sources/wifi.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "openwrt/blob.h"

namespace marmot {

namespace {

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

}  // namespace marmot
