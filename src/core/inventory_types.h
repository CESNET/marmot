#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/capped.h"
#include "core/clock.h"
#include "core/history.h"
#include "core/link_state.h"
#include "core/subject.h"
#include "core/utf8.h"

namespace marmot {

inline constexpr size_t kMaxTextBytes = 64;          ///< Longest name or other text, in bytes.
inline constexpr size_t kMaxDescriptionBytes = 128;  ///< Longest description of an annotation.
inline constexpr size_t kMaxNames = 8;               ///< Names per device.
inline constexpr size_t kMaxAddrs = 8;               ///< Addresses per device or interface.
inline constexpr size_t kMaxLeases = 4;              ///< Leases per device.
inline constexpr size_t kMaxServices = 32;           ///< Open TCP ports per device.
inline constexpr size_t kMaxOnlineEntries = 16;      ///< Presence changes kept per device.
inline constexpr size_t kMaxAttachedEntries = 8;     ///< Port changes kept per device.
inline constexpr size_t kMaxLinkEntries = 32;        ///< Link state changes kept per port.
inline constexpr size_t kMaxUpEntries = 32;          ///< Up/down changes kept per interface.

/// Returns @p ref with its names cut to a safe length, like every string from the network.
///
/// The Inventory keys its ports and switches by the cut names, so whoever raises an alert about
/// a port or switch uses the same rule.
inline PortRef cutPort(const PortRef& ref) {
    return PortRef{.switch_id = cutUtf8(ref.switch_id, kMaxTextBytes),
                   .name = cutUtf8(ref.name, kMaxTextBytes)};
}

/// Where a device name came from. The order is the display-name priority.
enum class NameSource : uint8_t {
    kDhcp,     ///< DHCP hostname.
    kMdns,     ///< Multicast DNS.
    kNetbios,  ///< NetBIOS.
    kSsdp,     ///< UPnP/SSDP friendly name.
};

/// A name a device announced.
struct Name {
    NameSource source = NameSource::kDhcp;  ///< Where it came from.
    std::string text;                       ///< The name, cut to a safe length.

    /// Compares source and text.
    bool operator==(const Name&) const = default;
};

/// The current DHCPv4 lease of a device.
struct Lease {
    IpAddr ip;          ///< Leased address.
    TimePoint expires;  ///< When the lease runs out.
};

/// A Wi-Fi association.
struct WifiStation {
    std::string ap_iface;    ///< The AP interface, such as `phy0-ap0`. Also the attachment port.
    std::string ssid;        ///< Network name, cut to a safe length.
    int32_t signal_dbm = 0;  ///< Signal strength.
    uint32_t rate_kbps = 0;  ///< Link rate.
};

/// An open TCP port of a device.
struct ServiceInfo {
    TimePoint first_seen;  ///< When the port was first seen open.
    TimePoint last_seen;   ///< When it was last seen open.
    std::string banner;    ///< Service banner, cut to a safe length.
};

/// Interface counters of a port.
struct Counters64 {
    uint64_t rx_bytes = 0;    ///< Received bytes.
    uint64_t tx_bytes = 0;    ///< Sent bytes.
    uint64_t rx_packets = 0;  ///< Received packets.
    uint64_t tx_packets = 0;  ///< Sent packets.
    uint64_t rx_errors = 0;   ///< Receive errors.
    uint64_t tx_errors = 0;   ///< Send errors.
};

/// Everything known about one MAC address.
struct Device {
    /// Creates a device with no observations.
    explicit Device(const MacAddr& address) : mac(address) {}

    MacAddr mac;                                       ///< Identity.
    TimePoint first_seen;                              ///< First presence observation.
    TimePoint last_seen;                               ///< Latest presence observation.
    ChangeLog<bool> online{kMaxOnlineEntries};         ///< Presence timeline.
    History<Name> names{kMaxNames};                    ///< Announced names.
    History<IpAddr> addrs{kMaxAddrs};                  ///< Addresses seen with this device.
    History<IpAddr> leases{kMaxLeases};                ///< Leased addresses.
    std::optional<Lease> lease;                        ///< Current DHCPv4 lease (RAM only).
    std::string client_id;                             ///< DHCP client ID, cut to a safe length.
    ChangeLog<PortRef> attached{kMaxAttachedEntries};  ///< Ports the device was seen on.
    TimePoint attached_seen;                           ///< Last confirmation of the current port.
    std::optional<WifiStation> wifi;                   ///< Current association (RAM only).
    CappedMap<uint16_t, ServiceInfo> services{kMaxServices};  ///< Open TCP ports by number.
    /// Addresses that the device owned when it was saved, read by Inventory::restoreDevice() to
    /// settle two devices that claim the same address. Empty everywhere else.
    std::vector<IpAddr> owned;
};

/// A router netdev or a switch port.
struct Port {
    /// Creates a port with no state.
    explicit Port(PortRef port_ref) : ref(std::move(port_ref)) {}

    PortRef ref;                                 ///< Identity.
    TimePoint last_seen;                         ///< Latest state report.
    ChangeLog<LinkState> link{kMaxLinkEntries};  ///< Link state timeline.
    Counters64 counters;                         ///< Latest counters (RAM only).
};

/// A managed switch.
struct Switch {
    std::string id;        ///< Identifier from the configuration.
    IpAddr addr;           ///< Management address.
    std::string sys_name;  ///< Name the switch reports, cut to a safe length.
};

/// A logical interface of the router, such as `lan` or `wan`.
struct Interface {
    /// Creates an interface with no state.
    explicit Interface(std::string network_name) : network(std::move(network_name)) {}

    std::string network;                 ///< Identity: the network name.
    std::string device;                  ///< Layer 3 netdev (RAM only).
    TimePoint last_seen;                 ///< Latest state report.
    ChangeLog<bool> up{kMaxUpEntries};   ///< Up/down timeline.
    std::vector<IpPrefix> prefixes;      ///< Current prefixes (RAM only).
    History<IpPrefix> addrs{kMaxAddrs};  ///< Prefixes the interface had.
    std::vector<std::string> members;    ///< Bridge member netdevs (RAM only).
};

/// What the user entered about a device.
struct UserAnnotation {
    std::string name;         ///< Display name, empty if the user set none.
    bool important = false;   ///< Whether absence of the device is alerted.
    std::string description;  ///< Free text.
};

}  // namespace marmot
