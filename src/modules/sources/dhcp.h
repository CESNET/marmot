#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "core/address.h"

namespace marmot {

/// One IPv4 lease of the lease file of dnsmasq.
struct LeaseLine {
    MacAddr mac;               ///< Hardware address of the client.
    IpAddr ip;                 ///< Leased IPv4 address.
    std::string hostname;      ///< Name the client sent, empty if none.
    std::string client_id;     ///< DHCP client ID, empty if none.
    int64_t expiry_epoch = 0;  ///< When the lease runs out in seconds since the epoch, 0 for never.
};

/// Reads a line of the lease file of dnsmasq: `<expiry> <mac> <ip> <hostname> <client id>`.
///
/// A hostname or client ID of `*` is empty. Returns nullopt for anything else that is not an IPv4
/// lease, such as the lines of DHCPv6 leases (which a build with DHCPv6 adds to the file) or a
/// damaged line.
std::optional<LeaseLine> parseLeaseLine(std::string_view line);

}  // namespace marmot
