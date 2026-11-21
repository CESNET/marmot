#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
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
inline constexpr size_t kMaxBannerBytes = 128;       ///< Longest banner of a service, in bytes.
inline constexpr size_t kMaxDescriptionBytes = 128;  ///< Longest description of an annotation.
inline constexpr size_t kMaxNames = 8;               ///< Names per device.
inline constexpr size_t kMaxModels = 4;              ///< Device models per device.
inline constexpr size_t kMaxAddrs = 8;               ///< Addresses per device or interface.
inline constexpr size_t kMaxLeases = 4;              ///< Leases per device.
inline constexpr size_t kMaxServices = 32;           ///< Open TCP ports per device.
inline constexpr size_t kMaxOsLabels = 8;            ///< Labels per source of OS observations.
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

/// What a device announced about its model, with the service that it announced it in.
///
/// It is a text that a human reads, not a finding about the operating system, so it is kept
/// apart from OsFindings.
struct DeviceModel {
    std::string service;  ///< The service type it came with, such as `_airplay._tcp.local`.
    std::string key;      ///< The key of the item, such as `model`.
    std::string text;     ///< The model text, cut to a safe length.

    /// Compares service, key and text.
    bool operator==(const DeviceModel&) const = default;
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

/// Where an observation about the operating system of a device came from.
enum class OsSource : uint8_t {
    kTcp,   ///< The TCP SYN of the device.
    kHttp,  ///< An HTTP user agent.
    kSsh,   ///< An SSH banner.
};

/// The number of OS sources.
inline constexpr size_t kOsSourceCount = 3;

/// How often a device matched one label of one source.
struct OsObservation {
    uint32_t count = 0;  ///< The matching observations since `first`.
    TimePoint first;     ///< The first matching observation.
    TimePoint last;      ///< The latest matching observation.
};

/// What one source observed about the operating system of a device.
///
/// There is no score and no winner, only counts and times per label. The labels are defined by
/// the source, the core does not interpret them.
struct OsFindings {
    /// The observations by label, such as `windows_like`, at most kMaxOsLabels.
    CappedMap<std::string, OsObservation> labels{kMaxOsLabels};
    uint32_t unmatched = 0;   ///< The eligible observations without a label, since `since`.
    TimePoint since;          ///< The first eligible observation, where `unmatched` starts.
    TimePoint last_observed;  ///< The latest eligible observation, with a label or without.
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
    /// Which run of the counters they belong to (RAM only). A source increments it when the
    /// counters started again from zero, such as after a restart of a switch, so that a reader
    /// does not compare counters of two runs. Router ports keep 0.
    uint32_t epoch = 0;
};

/// Everything known about one MAC address.
struct Device {
    /// Creates a device with no observations.
    explicit Device(const MacAddr& address) : mac(address) {}

    MacAddr mac;  ///< Identity.
    /// Fell back to a router port while the switch ports were not reported, until its next switch
    /// port report (RAM only). A real move to a switch port after that report is not alerted.
    bool left_switch = false;
    TimePoint first_seen;                              ///< First presence observation.
    TimePoint last_seen;                               ///< Latest presence observation.
    ChangeLog<bool> online{kMaxOnlineEntries};         ///< Presence timeline.
    History<Name> names{kMaxNames};                    ///< Announced names.
    History<DeviceModel> models{kMaxModels};           ///< Announced device models.
    History<IpAddr> addrs{kMaxAddrs};                  ///< Addresses seen with this device.
    History<IpAddr> leases{kMaxLeases};                ///< Leased addresses.
    std::optional<Lease> lease;                        ///< Current DHCPv4 lease (RAM only).
    std::string client_id;                             ///< DHCP client ID, cut to a safe length.
    ChangeLog<PortRef> attached{kMaxAttachedEntries};  ///< Ports the device was seen on.
    TimePoint attached_seen;                           ///< Last confirmation of the current port.
    std::optional<WifiStation> wifi;                   ///< Current association (RAM only).
    CappedMap<uint16_t, ServiceInfo> services{kMaxServices};  ///< Open TCP ports by number.
    /// Addresses that the device owned when it was saved, read by Inventory::restoreDevice() to
    /// restore the ownership. Empty everywhere else.
    std::vector<IpAddr> owned;
    /// What each source observed about the operating system, by OsSource. A source that never
    /// observed anything, or whose findings expired, has none.
    std::array<std::optional<OsFindings>, kOsSourceCount> os;
};

/// A router netdev or a switch port.
struct Port {
    /// Creates a port with no state.
    explicit Port(PortRef port_ref) : ref(std::move(port_ref)) {}

    PortRef ref;                                 ///< Identity.
    TimePoint last_seen;                         ///< Latest state report.
    ChangeLog<LinkState> link{kMaxLinkEntries};  ///< Link state timeline.
    Counters64 counters;                         ///< Latest counters (RAM only).
    std::string neighbor;  ///< Name of the LLDP neighbor, cut to a safe length (RAM only).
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

/// The largest threshold of the traffic rule in Mbit/s, the smallest is 1.
inline constexpr uint32_t kMaxTrafficMbps = 100000;

/// What the user entered about a device.
struct UserAnnotation {
    std::string name;         ///< Display name, empty if the user set none.
    bool important = false;   ///< Whether absence of the device is alerted.
    std::string description;  ///< Free text.
    /// The thresholds of the rule `device_traffic` of this device in Mbit/s, each from 1 to
    /// kMaxTrafficMbps. One that is set replaces the global one of the module `load_rules`, one
    /// that is not set falls back to it.
    std::optional<uint32_t> download_info_mbps = std::nullopt;      ///< Download, info level.
    std::optional<uint32_t> download_warning_mbps = std::nullopt;   ///< Download, warning level.
    std::optional<uint32_t> download_critical_mbps = std::nullopt;  ///< Download, critical level.
    std::optional<uint32_t> upload_info_mbps = std::nullopt;        ///< Upload, info level.
    std::optional<uint32_t> upload_warning_mbps = std::nullopt;     ///< Upload, warning level.
    std::optional<uint32_t> upload_critical_mbps = std::nullopt;    ///< Upload, critical level.

    /// Tells whether nothing is set, so that there is nothing to keep.
    bool empty() const;
};

/// A threshold of the traffic rule in a UserAnnotation: its name in the API and in `user.jsonl`,
/// and the member.
struct TrafficField {
    std::string_view name;                            ///< The name.
    std::optional<uint32_t> UserAnnotation::* field;  ///< The member.
};

/// The six thresholds of the traffic rule: download then upload, each info, warning, critical.
inline constexpr std::array<TrafficField, 6> kTrafficFields = {{
    {.name = "download_info_mbps", .field = &UserAnnotation::download_info_mbps},
    {.name = "download_warning_mbps", .field = &UserAnnotation::download_warning_mbps},
    {.name = "download_critical_mbps", .field = &UserAnnotation::download_critical_mbps},
    {.name = "upload_info_mbps", .field = &UserAnnotation::upload_info_mbps},
    {.name = "upload_warning_mbps", .field = &UserAnnotation::upload_warning_mbps},
    {.name = "upload_critical_mbps", .field = &UserAnnotation::upload_critical_mbps},
}};

inline bool UserAnnotation::empty() const {
    return name.empty() && description.empty() && !important &&
           std::ranges::none_of(kTrafficFields, [&](const TrafficField& item) {
               return (this->*item.field).has_value();
           });
}

}  // namespace marmot
