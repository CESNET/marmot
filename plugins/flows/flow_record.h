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
/// @p syn_size is TCP_SYN_SIZE, @p flags_rev TCP_FLAGS_REV (the OR of the flags of the packets
/// from the destination to the source).
///
/// TCP_FLAGS and TCP_FLAGS_REV are ORs over a whole direction, so they cannot tell the client
/// from the server: after a handshake both sides show SYN and ACK. The basicplus plugin of
/// ipfixprobe sets TCP_SYN_SIZE (to the IP length) only for the packet that creates the flow, and
/// only when its flags are exactly SYN. The flow cache makes the sender of the first packet the
/// source of the flow and never swaps the direction. A bare SYN is sent only by a client, so
/// TCP_SYN_SIZE above 0 means that the source is the client and the destination the server, which
/// then answered with SYN and ACK (SYN and ACK in @p flags_rev). A capture that missed the SYN of
/// the client sees the SYN+ACK of the server first, so the server becomes the source, TCP_SYN_SIZE
/// stays 0 and no port is taken from the flow, even if a retransmitted SYN of the client follows.
///
/// The comparison with exactly SYN is strict, so a SYN that carries ECN flags (SYN, ECE and CWR,
/// 0xC2) gives 0 and such flows are skipped. That is the safe side: a service is missed, but
/// the ephemeral port of a client is never invented as one.
bool serverIsDestination(uint16_t syn_size, uint8_t flags_rev);

/// What the enrichment needs from a flow.
struct FlowRecord {
    IpAddr src_ip;                        ///< Source address.
    IpAddr dst_ip;                        ///< Destination address.
    MacAddr src_mac;                      ///< Source MAC address.
    MacAddr dst_mac;                      ///< Destination MAC address.
    uint16_t src_port = 0;                ///< Source port.
    uint16_t dst_port = 0;                ///< Destination port.
    uint8_t protocol = 0;                 ///< IP protocol number.
    uint16_t tcp_syn_size = 0;            ///< TCP_SYN_SIZE, 0 unless the flow starts with a SYN.
    uint8_t tcp_flags_rev = 0;            ///< TCP flags from destination to source.
    std::string server_banner;            ///< SSH banner sent by the server, without line end.
    std::vector<std::string> mdns_names;  ///< Host names announced in mDNS, without `.local`.
};

/// The fields of a UniRec format that a flow is read from.
struct FlowLayout {
    /// Resolves the fields in @p format, or returns why a required one is missing or wrong.
    ///
    /// The addresses, ports, protocol and the TCP flags of the reverse direction are required,
    /// the payload fields and TCP_SYN_SIZE are not. Without TCP_SYN_SIZE no service is learned.
    static std::expected<FlowLayout, std::string> create(std::string_view format);

    /// Returns the names of the optional fields that the format lacks.
    std::vector<std::string_view> missingOptional() const;

    UnirecLayout layout;            ///< The layout that the fields are resolved in.
    Field src_ip;                   ///< SRC_IP.
    Field dst_ip;                   ///< DST_IP.
    Field src_mac;                  ///< SRC_MAC.
    Field dst_mac;                  ///< DST_MAC.
    Field src_port;                 ///< SRC_PORT.
    Field dst_port;                 ///< DST_PORT.
    Field protocol;                 ///< PROTOCOL.
    Field tcp_flags_rev;            ///< TCP_FLAGS_REV.
    std::optional<Field> syn_size;  ///< TCP_SYN_SIZE, if the format has it.
    std::optional<Field> dnssd;     ///< DNSSD_RESPONSES, if the format has it.
    std::optional<Field> idp_rev;   ///< IDP_CONTENT_REV, if the format has it.
};

/// Decodes @p record in @p layout, or returns why it is malformed.
///
/// The error is a short fixed text, for the log. A record is malformed when a field that is read
/// does not lie inside it. The payload fields are read only when they matter, for a server of a
/// connection (see serverIsDestination()) or for an mDNS announcement.
std::expected<FlowRecord, std::string_view> decodeFlow(const FlowLayout& layout,
                                                       std::span<const std::byte> record);

}  // namespace marmot::flows
