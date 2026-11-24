#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace marmot {

/// An Ethernet MAC address.
struct MacAddr {
    std::array<uint8_t, 6> bytes{};  ///< Network order.

    /// Parses `aa:bb:cc:dd:ee:ff`, case-insensitive, in exactly that form.
    static std::optional<MacAddr> parse(std::string_view text);

    /// Formats the address in lower case.
    std::string toString() const;

    /// Tells whether the address is locally administered (typically randomized).
    bool locallyAdministered() const { return (bytes[0] & 0x02U) != 0; }

    /// Orders by the bytes.
    auto operator<=>(const MacAddr&) const = default;
};

/// An IPv4 or IPv6 address.
struct IpAddr {
    std::array<uint8_t, 16> bytes{};  ///< Network order. IPv4 uses the first 4, the rest are zero.
    bool v6 = false;                  ///< Address family.

    /// Parses a dotted IPv4 or a colon IPv6 address.
    ///
    /// A v4-mapped IPv6 address stays IPv6. A text with a NUL is refused.
    static std::optional<IpAddr> parse(std::string_view text);

    /// Formats the address in its canonical text form.
    std::string toString() const;

    /// Tells whether this is an IPv6 link-local address (fe80::/10).
    bool isLinkLocalV6() const { return v6 && bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80; }

    /// Orders by the bytes, then the family flag.
    auto operator<=>(const IpAddr&) const = default;
};

/// An address with a prefix length.
///
/// Host bits are kept, so `192.168.1.1/24` names both the network and the router's own address.
struct IpPrefix {
    IpAddr addr;      ///< Address, host bits included.
    uint8_t len = 0;  ///< Prefix length in bits, at most 32 (IPv4) or 128 (IPv6).

    /// Parses `address/length` (nullopt if the length is missing or out of range).
    static std::optional<IpPrefix> parse(std::string_view text);

    /// Formats as `address/length`.
    std::string toString() const;

    /// Tells whether the first @c len bits of @p ip match (false across address families).
    ///
    /// A @c len above the family maximum is treated as the maximum.
    bool contains(const IpAddr& ip) const;

    /// Orders by address, then length.
    auto operator<=>(const IpPrefix&) const = default;
};

}  // namespace marmot
