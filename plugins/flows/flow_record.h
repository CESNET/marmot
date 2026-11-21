#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/inventory_types.h"
#include "flows/unirec.h"

namespace marmot::flows {

inline constexpr uint8_t kTcp = 6;   ///< The IP protocol number of TCP.
inline constexpr uint8_t kUdp = 17;  ///< The IP protocol number of UDP.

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
/// The basicplus of the ipfixprobe of the feed also sets TCP_SYN_SIZE for a SYN with ECN flags
/// (SYN, ECE and CWR, 0xC2), as it does for any SYN without ACK, RST and FIN. An unpatched
/// ipfixprobe compares with exactly SYN, so it gives 0 for such a SYN and the flow is skipped.
/// That is the safe side: a service is missed, but the ephemeral port of a client is never
/// invented as one.
bool serverIsDestination(uint16_t syn_size, uint8_t flags_rev);

/// The most model texts that a record keeps. It is the bound of the names too, so that an
/// announcement adds no more strings to a record than that.
inline constexpr size_t kMaxMdnsTexts = kMaxNames;

/// A service type and a key of its TXT record that tell what a device is.
struct MdnsTextKey {
    std::string_view service;  ///< The service type.
    std::string_view key;      ///< The key of the item.
};

/// The pairs that are kept from the TXT records, which is also the whitelist that the profile
/// gives to ipfixprobe (`dnssd-txt.conf`). ipfixprobe does not filter by it yet, so the parser
/// does.
inline constexpr std::array<MdnsTextKey, 5> kMdnsTextKeys = {{
    {.service = "_device-info._tcp.local", .key = "model"},
    {.service = "_airplay._tcp.local", .key = "model"},
    {.service = "_ipp._tcp.local", .key = "ty"},
    {.service = "_printer._tcp.local", .key = "ty"},
    {.service = "_ipps._tcp.local", .key = "ty"},
}};

/// A value from the TXT record of an mDNS service that tells what the device is.
struct MdnsText {
    std::string service;  ///< The service type, such as `_airplay._tcp.local`.
    std::string key;      ///< The key of the item, such as `model`.
    std::string value;    ///< The value, printable ASCII cut to kMaxTextBytes.

    /// Compares service, key and value.
    bool operator==(const MdnsText&) const = default;
};

/// What the enrichment needs from a flow.
struct FlowRecord {
    IpAddr src_ip;              ///< Source address.
    IpAddr dst_ip;              ///< Destination address.
    MacAddr src_mac;            ///< Source MAC address.
    MacAddr dst_mac;            ///< Destination MAC address.
    uint16_t src_port = 0;      ///< Source port.
    uint16_t dst_port = 0;      ///< Destination port.
    uint8_t protocol = 0;       ///< IP protocol number.
    uint16_t tcp_syn_size = 0;  ///< TCP_SYN_SIZE, 0 unless the flow starts with a SYN.
    uint8_t tcp_flags_rev = 0;  ///< TCP flags from destination to source.
    uint64_t bytes = 0;         ///< Bytes from source to destination.
    uint64_t bytes_rev = 0;     ///< Bytes from destination to source.
    uint32_t packets = 0;       ///< Packets from source to destination.
    uint32_t packets_rev = 0;   ///< Packets from destination to source.
    uint8_t ip_ttl = 0;         ///< The largest TTL of the packets from the source.
    std::string server_banner;  ///< SSH banner sent by the server, without line end.
    /// TLS server name, printable ASCII, often empty. A name of more than kMaxTextBytes keeps
    /// its last bytes, where the registrable domain is.
    std::string tls_sni;
    std::string http_agent;               ///< HTTP user agent, printable ASCII, often empty.
    std::vector<std::string> mdns_names;  ///< Host names announced in mDNS, without `.local`.
    /// Model texts announced in mDNS (see MdnsText), deduplicated, at most kMaxMdnsTexts.
    std::vector<MdnsText> mdns_texts;
};

/// Returns whether @p flow proves that its source is the client of a TCP connection.
///
/// That is the case when it starts with a client SYN (see serverIsDestination()). A record that
/// starts elsewhere, for example a capture that began late or the next record of a connection that
/// ipfixprobe split, may start at the server, so what only a client sends (the user agent and the
/// server name) is not taken from it.
inline bool sourceIsClient(const FlowRecord& flow) {
    return flow.protocol == kTcp && flow.tcp_syn_size > 0;
}

/// The fields of a UniRec format that a flow is read from.
struct FlowLayout {
    /// Resolves the fields in @p format, or returns why a required one is missing or wrong.
    ///
    /// The addresses, ports, protocol, the byte and packet counts and the TCP flags of the reverse
    /// direction are required, the other fields are not. Without TCP_SYN_SIZE no service is
    /// learned.
    static std::expected<FlowLayout, std::string> create(std::string_view format);

    /// Returns the names of the optional fields that the format lacks.
    std::vector<std::string_view> missingOptional() const;

    UnirecLayout layout;              ///< The layout that the fields are resolved in.
    Field src_ip;                     ///< SRC_IP.
    Field dst_ip;                     ///< DST_IP.
    Field src_mac;                    ///< SRC_MAC.
    Field dst_mac;                    ///< DST_MAC.
    Field src_port;                   ///< SRC_PORT.
    Field dst_port;                   ///< DST_PORT.
    Field protocol;                   ///< PROTOCOL.
    Field tcp_flags_rev;              ///< TCP_FLAGS_REV.
    Field bytes;                      ///< BYTES.
    Field bytes_rev;                  ///< BYTES_REV.
    Field packets;                    ///< PACKETS.
    Field packets_rev;                ///< PACKETS_REV.
    std::optional<Field> syn_size;    ///< TCP_SYN_SIZE, if the format has it.
    std::optional<Field> ip_ttl;      ///< IP_TTL, if the format has it.
    std::optional<Field> tls_sni;     ///< TLS_SNI, if the format has it.
    std::optional<Field> http_agent;  ///< HTTP_REQUEST_AGENT, if the format has it.
    std::optional<Field> dnssd;       ///< DNSSD_RESPONSES, if the format has it.
    std::optional<Field> idp_rev;     ///< IDP_CONTENT_REV, if the format has it.
};

/// Decodes @p record in @p layout, or returns why it is malformed.
///
/// The error is a short fixed text, for the log. A record is malformed when a field that is read
/// does not lie inside it. The payload fields are read only when they matter, for a server of a
/// connection (see serverIsDestination()) or for an mDNS announcement.
///
/// The TLS server name and the user agent are kept only if they are printable ASCII, so that a
/// device cannot put control bytes or other text into what Marmot shows.
std::expected<FlowRecord, std::string_view> decodeFlow(const FlowLayout& layout,
                                                       std::span<const std::byte> record);

}  // namespace marmot::flows
