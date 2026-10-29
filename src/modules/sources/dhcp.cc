#include "modules/sources/dhcp.h"

#include <array>
#include <charconv>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#include "core/address.h"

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

}  // namespace marmot
