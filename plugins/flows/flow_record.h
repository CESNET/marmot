#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "flows/unirec.h"

namespace marmot::flows {

inline constexpr uint8_t kTcpSyn = 0x02;  ///< The SYN bit of the TCP flags.
inline constexpr uint8_t kTcpAck = 0x10;  ///< The ACK bit of the TCP flags.

/// Returns whether the destination of a flow is the server of a TCP connection.
///
/// @p flags are the TCP flags of the packets from source to destination, @p flags_rev the ones
/// of the other direction, each the OR of its packets. Only a SYN on both sides and an ACK from
/// the destination side show that the handshake was seen from the start, so that the source is
/// the client and the destination the server. The source is never taken as the server, not even
/// when it sent SYN and ACK (a missed SYN or a flow split by the timeout), because a capture
/// that dropped the SYN and ACK of the server would otherwise turn the ephemeral port of the
/// client into a service.
bool serverIsDestination(uint8_t flags, uint8_t flags_rev);

/// What the enrichment needs from a flow.
struct FlowRecord {
    IpAddr src_ip;                        ///< Source address.
    IpAddr dst_ip;                        ///< Destination address.
    MacAddr src_mac;                      ///< Source MAC address.
    MacAddr dst_mac;                      ///< Destination MAC address.
    uint16_t src_port = 0;                ///< Source port.
    uint16_t dst_port = 0;                ///< Destination port.
    uint8_t protocol = 0;                 ///< IP protocol number.
    uint8_t tcp_flags = 0;                ///< TCP flags from source to destination.
    uint8_t tcp_flags_rev = 0;            ///< TCP flags from destination to source.
    std::string server_banner;            ///< SSH banner sent by the server, without line end.
    std::vector<std::string> mdns_names;  ///< Host names announced in mDNS, without `.local`.
};

/// The fields of a UniRec format that a flow is read from.
struct FlowLayout {
    /// Resolves the fields in @p format, or returns why a required one is missing or wrong.
    ///
    /// The addresses, ports, protocol and TCP flags are required, the payload fields are not.
    static std::expected<FlowLayout, std::string> create(std::string_view format);

    /// Returns the names of the optional fields that the format lacks.
    std::vector<std::string_view> missingOptional() const;

    UnirecLayout layout;           ///< The layout that the fields are resolved in.
    Field src_ip;                  ///< SRC_IP.
    Field dst_ip;                  ///< DST_IP.
    Field src_mac;                 ///< SRC_MAC.
    Field dst_mac;                 ///< DST_MAC.
    Field src_port;                ///< SRC_PORT.
    Field dst_port;                ///< DST_PORT.
    Field protocol;                ///< PROTOCOL.
    Field tcp_flags;               ///< TCP_FLAGS.
    Field tcp_flags_rev;           ///< TCP_FLAGS_REV.
    std::optional<Field> dnssd;    ///< DNSSD_RESPONSES, if the format has it.
    std::optional<Field> idp_rev;  ///< IDP_CONTENT_REV, if the format has it.
};

/// Decodes @p record in @p layout, or returns why it is malformed.
///
/// The error is a short fixed text, for the log. A record is malformed when a field that is read
/// does not lie inside it. The payload fields are read only when they matter, for a handshake
/// seen from the start (SYN on both sides, ACK from the destination) or for an mDNS announcement.
std::expected<FlowRecord, std::string_view> decodeFlow(const FlowLayout& layout,
                                                       std::span<const std::byte> record);

}  // namespace marmot::flows
