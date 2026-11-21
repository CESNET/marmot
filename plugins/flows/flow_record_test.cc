#include "flows/flow_record.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/inventory_types.h"
#include "flows/test_record.h"
#include "flows/unirec.h"

namespace marmot::flows {
namespace {

using test::TestRecord;

constexpr std::string_view kBasic =
    "ipaddr SRC_IP,ipaddr DST_IP,macaddr SRC_MAC,macaddr DST_MAC,uint16 SRC_PORT,uint16 "
    "DST_PORT,uint8 PROTOCOL,uint8 TCP_FLAGS_REV,uint64 BYTES,uint64 BYTES_REV,uint32 "
    "PACKETS,uint32 PACKETS_REV";
constexpr std::string_view kOptional =
    ",uint16 TCP_SYN_SIZE,uint8 IP_TTL,string TLS_SNI,string HTTP_REQUEST_AGENT,string "
    "DNSSD_RESPONSES,bytes IDP_CONTENT_REV";
constexpr uint16_t kSynSize = 60;  ///< TCP_SYN_SIZE of a flow that starts with a SYN.
constexpr uint8_t kSynAck = kTcpSyn | kTcpAck;

/// Returns the IPv4 address in the form of libunirec.
std::array<uint8_t, 16> v4(std::array<uint8_t, 4> addr) {
    std::array<uint8_t, 16> raw{};
    std::memcpy(raw.data() + 8, addr.data(), addr.size());
    std::memset(raw.data() + 12, 0xff, 4);
    return raw;
}

/// What a test puts into a flow.
struct Flow {
    std::array<uint8_t, 16> src = v4({192, 168, 1, 10});  ///< SRC_IP.
    std::array<uint8_t, 16> dst = v4({192, 168, 1, 20});  ///< DST_IP.
    uint16_t src_port = 40000;                            ///< SRC_PORT.
    uint16_t dst_port = 22;                               ///< DST_PORT.
    uint8_t protocol = kTcp;                              ///< PROTOCOL.
    uint16_t syn_size = 0;                                ///< TCP_SYN_SIZE.
    uint8_t flags_rev = 0;                                ///< TCP_FLAGS_REV.
    uint64_t bytes = 0;                                   ///< BYTES.
    uint64_t bytes_rev = 0;                               ///< BYTES_REV.
    uint32_t packets = 0;                                 ///< PACKETS.
    uint32_t packets_rev = 0;                             ///< PACKETS_REV.
    uint8_t ip_ttl = 0;                                   ///< IP_TTL.
    std::string tls_sni;                                  ///< TLS_SNI.
    std::string http_agent;                               ///< HTTP_REQUEST_AGENT.
    std::string dnssd;                                    ///< DNSSD_RESPONSES.
    std::string idp_rev;                                  ///< IDP_CONTENT_REV.
};

/// Returns the layout of @p format, which must be valid.
FlowLayout layoutOf(std::string_view format) {
    auto layout = FlowLayout::create(format);
    REQUIRE(layout.has_value());
    return std::move(*layout);
}

/// Writes @p flow with the fields of @p layout, which must be one with the payload fields.
TestRecord recordOf(const FlowLayout& layout, const Flow& flow) {
    TestRecord record(layout.layout);
    record.setBytes(layout.src_ip, flow.src.data(), 16);
    record.setBytes(layout.dst_ip, flow.dst.data(), 16);
    const std::array<uint8_t, 6> src_mac = {0x02, 0xaa, 0, 0, 0, 1};
    const std::array<uint8_t, 6> dst_mac = {0x02, 0xbb, 0, 0, 0, 2};
    record.setBytes(layout.src_mac, src_mac.data(), 6);
    record.setBytes(layout.dst_mac, dst_mac.data(), 6);
    record.setNumber<uint16_t>(layout.src_port, flow.src_port);
    record.setNumber<uint16_t>(layout.dst_port, flow.dst_port);
    record.setNumber<uint8_t>(layout.protocol, flow.protocol);
    record.setNumber<uint8_t>(layout.tcp_flags_rev, flow.flags_rev);
    record.setNumber<uint64_t>(layout.bytes, flow.bytes);
    record.setNumber<uint64_t>(layout.bytes_rev, flow.bytes_rev);
    record.setNumber<uint32_t>(layout.packets, flow.packets);
    record.setNumber<uint32_t>(layout.packets_rev, flow.packets_rev);
    if (layout.syn_size) {
        record.setNumber<uint16_t>(*layout.syn_size, flow.syn_size);
    }
    if (layout.ip_ttl) {
        record.setNumber<uint8_t>(*layout.ip_ttl, flow.ip_ttl);
    }
    if (layout.tls_sni) {
        record.setVariable(*layout.tls_sni, flow.tls_sni);
    }
    if (layout.http_agent) {
        record.setVariable(*layout.http_agent, flow.http_agent);
    }
    if (layout.dnssd) {
        record.setVariable(layout.dnssd.value_or(Field{}), flow.dnssd);
    }
    if (layout.idp_rev) {
        record.setVariable(*layout.idp_rev, flow.idp_rev);
    }
    return record;
}

/// Decodes @p flow, which must be well formed.
FlowRecord decoded(const FlowLayout& layout, const Flow& flow) {
    TestRecord record = recordOf(layout, flow);
    const auto result = decodeFlow(layout, record.bytes());
    REQUIRE(result.has_value());
    return *result;
}

/// Returns one entry of DNSSD_RESPONSES with the SRV target @p target.
std::string entry(std::string_view target) {
    return "inst._x._tcp.local;80;" + std::string(target) + ";;;";
}

TEST_CASE("the destination is the server of a flow that starts with a SYN", "[flow]") {
    constexpr uint8_t kFin = 0x01;
    constexpr uint8_t kPsh = 0x08;
    // The SYN of the client came first and the server answered with SYN and ACK.
    CHECK(serverIsDestination(kSynSize, kSynAck));
    CHECK(serverIsDestination(kSynSize, kSynAck | kPsh | kFin));
    // A flow that starts with something else has no server, even if both sides show SYN and ACK
    // later (the SYN+ACK of the server first, then a retransmitted SYN of the client).
    CHECK_FALSE(serverIsDestination(0, kSynAck));
    CHECK_FALSE(serverIsDestination(0, kSynAck | kPsh | kFin));
    // No answer, a refusal and no handshake at all.
    CHECK_FALSE(serverIsDestination(kSynSize, kTcpSyn));
    CHECK_FALSE(serverIsDestination(kSynSize, kTcpAck));
    CHECK_FALSE(serverIsDestination(kSynSize, kTcpAck | 0x04));
    CHECK_FALSE(serverIsDestination(kSynSize, 0));
    CHECK_FALSE(serverIsDestination(0, 0));
}

TEST_CASE("the basic fields are decoded, for IPv4 and IPv6", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.syn_size = kSynSize;
    flow.flags_rev = kSynAck;
    flow.bytes = 0x1122334455667788;
    flow.bytes_rev = 77;
    flow.packets = 0x01020304;
    flow.packets_rev = 5;
    flow.ip_ttl = 64;
    FlowRecord record = decoded(layout, flow);
    CHECK(record.src_ip == IpAddr::parse("192.168.1.10"));
    CHECK(record.dst_ip == IpAddr::parse("192.168.1.20"));
    CHECK(record.src_mac == MacAddr::parse("02:aa:00:00:00:01"));
    CHECK(record.dst_mac == MacAddr::parse("02:bb:00:00:00:02"));
    CHECK(record.src_port == 40000);
    CHECK(record.dst_port == 22);
    CHECK(record.protocol == kTcp);
    CHECK(record.tcp_syn_size == kSynSize);
    CHECK(record.tcp_flags_rev == kSynAck);
    CHECK(record.bytes == 0x1122334455667788);
    CHECK(record.bytes_rev == 77);
    CHECK(record.packets == 0x01020304);
    CHECK(record.packets_rev == 5);
    CHECK(record.ip_ttl == 64);
    CHECK(record.server_banner.empty());
    CHECK(record.tls_sni.empty());
    CHECK(record.http_agent.empty());
    CHECK(record.mdns_names.empty());
    CHECK(record.mdns_texts.empty());

    const auto six = IpAddr::parse("fe80::1234:5678");
    const auto other = IpAddr::parse("2001:db8::1");
    REQUIRE((six && other));
    flow.src = six.value_or(IpAddr{}).bytes;
    flow.dst = other.value_or(IpAddr{}).bytes;
    record = decoded(layout, flow);
    CHECK(record.src_ip == six.value_or(IpAddr{}));
    CHECK(record.dst_ip == other.value_or(IpAddr{}));
    CHECK(record.src_ip.v6);
}

TEST_CASE("an SSH banner is taken from the server side only", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.idp_rev = "SSH-2.0-dst\n";

    // The source is never taken for the server, even if both sides show SYN and ACK.
    flow.flags_rev = kSynAck;
    CHECK(decoded(layout, flow).server_banner.empty());
    flow.syn_size = kSynSize;
    CHECK(decoded(layout, flow).server_banner == "SSH-2.0-dst");
    flow.flags_rev = kTcpAck;
    CHECK(decoded(layout, flow).server_banner.empty());

    // A payload of the server that is not an SSH banner is no banner.
    flow.flags_rev = kSynAck;
    flow.idp_rev = "GET / HTTP/1.1";
    CHECK(decoded(layout, flow).server_banner.empty());
}

TEST_CASE("a banner is cut at the line end", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.syn_size = kSynSize;
    flow.flags_rev = kSynAck;
    flow.idp_rev = "SSH-";
    CHECK(decoded(layout, flow).server_banner == "SSH-");
    flow.idp_rev = "SSH-2.0-x\r";
    CHECK(decoded(layout, flow).server_banner == "SSH-2.0-x");
    // Any other control byte or a byte above US-ASCII ends it too.
    flow.idp_rev = "SSH-2.0-x\x1b[31my";
    CHECK(decoded(layout, flow).server_banner == "SSH-2.0-x");
    flow.idp_rev = "SSH-2.0-x\x7fy";
    CHECK(decoded(layout, flow).server_banner == "SSH-2.0-x");
    flow.idp_rev = "SSH-2.0-x\xc3\xa9";
    CHECK(decoded(layout, flow).server_banner == "SSH-2.0-x");
}

TEST_CASE("names are read from mDNS announcements to the group only", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst_port = 5353;
    flow.dnssd = entry("Martins-iPhone.local");
    flow.dst = v4({224, 0, 0, 251});
    CHECK(decoded(layout, flow).mdns_names == std::vector<std::string>{"Martins-iPhone"});

    const auto group6 = IpAddr::parse("ff02::fb");
    REQUIRE(group6.has_value());
    flow.dst = group6.value_or(IpAddr{}).bytes;
    CHECK(decoded(layout, flow).mdns_names == std::vector<std::string>{"Martins-iPhone"});

    flow.dst = v4({192, 168, 1, 20});
    CHECK(decoded(layout, flow).mdns_names.empty());
    flow.dst = v4({224, 0, 0, 251});
    flow.src_port = 5354;
    CHECK(decoded(layout, flow).mdns_names.empty());
    flow.src_port = 5353;
    flow.protocol = kTcp;
    CHECK(decoded(layout, flow).mdns_names.empty());
}

TEST_CASE("several entries give deduplicated, bounded and trimmed names", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    flow.dnssd = entry("a.local.") + entry("b.local") + entry("a.local") + entry("plain");
    CHECK(decoded(layout, flow).mdns_names == std::vector<std::string>{"a", "b"});

    flow.dnssd.clear();
    for (size_t i = 0; i < kMaxNames + 5; ++i) {
        flow.dnssd += entry("h" + std::to_string(i) + ".local");
    }
    CHECK(decoded(layout, flow).mdns_names.size() == kMaxNames);
}

TEST_CASE("the texts are cut before they are kept", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.syn_size = kSynSize;
    flow.flags_rev = kSynAck;
    flow.idp_rev = "SSH-2.0-" + std::string(60000, 'a');
    CHECK(decoded(layout, flow).server_banner == flow.idp_rev.substr(0, kMaxBannerBytes));

    flow = Flow{};
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    flow.dnssd = entry(std::string(60000, 'h') + ".local");
    CHECK(decoded(layout, flow).mdns_names ==
          std::vector<std::string>{std::string(kMaxTextBytes, 'h')});

    // The cut falls inside a two-byte character, so the character goes whole.
    const std::string accent = "\xc3\xa9";
    const std::string host = std::string(kMaxTextBytes - 1, 'h') + accent;
    flow.dnssd = entry(host + ".local");
    CHECK(decoded(layout, flow).mdns_names ==
          std::vector<std::string>{std::string(kMaxTextBytes - 1, 'h')});

    // Names that differ only after the cut are one name.
    flow.dnssd = entry(std::string(kMaxTextBytes, 'h') + "1.local") +
                 entry(std::string(kMaxTextBytes, 'h') + "2.local");
    CHECK(decoded(layout, flow).mdns_names.size() == 1);
}

TEST_CASE("a separator inside a text shifts the fields and the entry is not a name", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    // The instance "x;y" shifts the fields, so the port is read as the target.
    flow.dnssd = "x;y._x._tcp.local;80;host.local;;;";
    CHECK(decoded(layout, flow).mdns_names.empty());
}

TEST_CASE("malformed DNS-SD text gives no name or only the complete entries", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    for (const std::string text : {"", ";", "a;b;c;", "a;80;host.local;;", "a;80;host.local"}) {
        flow.dnssd = text;
        CHECK(decoded(layout, flow).mdns_names.empty());
    }
    // An empty target, or one that is only the suffix, is skipped.
    flow.dnssd = entry("") + entry(".local") + entry(".") + entry("ok.local");
    CHECK(decoded(layout, flow).mdns_names == std::vector<std::string>{"ok"});
    // The complete entry before an incomplete one stays.
    flow.dnssd = entry("ok.local") + "a;80;host.local;;";
    CHECK(decoded(layout, flow).mdns_names == std::vector<std::string>{"ok"});
}

TEST_CASE("the TLS server name and the user agent are kept if they are printable", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.tls_sni = "example.org";
    flow.http_agent = "Mozilla/5.0 (X11; Linux x86_64)";
    FlowRecord record = decoded(layout, flow);
    CHECK(record.tls_sni == "example.org");
    CHECK(record.http_agent == "Mozilla/5.0 (X11; Linux x86_64)");

    // A control byte, a byte above US-ASCII and the DEL byte drop the whole value.
    for (const std::string bad : {"a\x1b"
                                  "b",
                                  "caf\xc3\xa9", "a\x7f"}) {
        flow.tls_sni = bad;
        flow.http_agent = bad;
        record = decoded(layout, flow);
        CHECK(record.tls_sni.empty());
        CHECK(record.http_agent.empty());
    }

    // They are cut to their limits.
    // A server name loses its beginning, which keeps the registrable domain.
    flow.tls_sni = std::string(500, 'a') + ".example.org";
    flow.http_agent = std::string(500, 'b');
    record = decoded(layout, flow);
    CHECK(record.tls_sni == std::string(kMaxTextBytes - 12, 'a') + ".example.org");
    CHECK(record.http_agent == std::string(kMaxBannerBytes, 'b'));
}

#ifdef MARMOT_DNSSD_TXT
TEST_CASE("the whitelist of the profile is the table of the parser", "[flow]") {
    std::ifstream file(MARMOT_DNSSD_TXT);
    REQUIRE(file.is_open());
    std::set<std::pair<std::string, std::string>> listed;
    std::string line;
    while (std::getline(file, line)) {
        // A line is the service followed by its keys, separated by commas.
        std::vector<std::string> parts;
        for (size_t begin = 0; begin <= line.size();) {
            const size_t end = std::min(line.find(',', begin), line.size());
            parts.push_back(line.substr(begin, end - begin));
            begin = end + 1;
        }
        REQUIRE(parts.size() >= 2);
        for (size_t i = 1; i < parts.size(); ++i) {
            listed.emplace(parts[0], parts[i]);
        }
    }
    std::set<std::pair<std::string, std::string>> parsed;
    for (const MdnsTextKey& item : kMdnsTextKeys) {
        parsed.emplace(std::string(item.service), std::string(item.key));
    }
    CHECK(listed == parsed);
}
#endif

TEST_CASE("the model texts of mDNS services are read for the wanted keys", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    const auto announce = [](std::string_view instance, std::string_view text) {
        return std::string(instance) + ";80;host.local;;" + std::string(text) + ";";
    };
    flow.dnssd = announce("Living Room._airplay._tcp.local",
                          "deviceid=AA:BB:cc:dd:ee:ff:model=AppleTV6,2:") +
                 announce("Brother HL._ipp._tcp.local", "rp=ipp/print:ty=Brother HL-L2350DW:") +
                 // An entry without a text, and one with a service that is not wanted.
                 announce("Empty._ipps._tcp.local", "") +
                 announce("Mac._ssh._tcp.local", "model=MacBookPro") +
                 // A key that is not wanted for the service, and items that are no pairs.
                 announce("Mac._device-info._tcp.local", "foo=bar:novalue:model=Mac14,2::") +
                 // An instance name that holds a dot shifts the service to something else.
                 announce("my._ipp._tcp.printer._printer._tcp.local.", "ty=Odd:") +
                 // An underscore label inside the instance name, and a name with no service.
                 announce("My._Room._ipps._tcp.local.", "ty=Roomy:") +
                 announce("plain._x", "ty=Never:");
    const std::vector<MdnsText> expected = {
        {"_airplay._tcp.local", "model", "AppleTV6,2"},
        {"_ipp._tcp.local", "ty", "Brother HL-L2350DW"},
        {"_device-info._tcp.local", "model", "Mac14,2"},
        {"_ipps._tcp.local", "ty", "Roomy"},
    };
    CHECK(decoded(layout, flow).mdns_texts == expected);

    // The same text twice is kept once, and only mDNS announcements are read.
    flow.dnssd =
        announce("A._ipp._tcp.local", "ty=X:ty=X:") + announce("B._ipp._tcp.local", "ty=X:");
    CHECK(decoded(layout, flow).mdns_texts.size() == 1);
    flow.dst = v4({192, 168, 1, 20});
    CHECK(decoded(layout, flow).mdns_texts.empty());
}

TEST_CASE("the model texts are bounded, cut and printable", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    flow.dnssd = "A._ipp._tcp.local;1;h.local;;ty=" + std::string(500, 'x') + ":;" +
                 "B._ipp._tcp.local;1;h.local;;ty=caf\xc3\xa9:;";
    const FlowRecord record = decoded(layout, flow);
    REQUIRE(record.mdns_texts.size() == 1);
    CHECK(record.mdns_texts[0].value == std::string(kMaxTextBytes, 'x'));

    flow.dnssd.clear();
    for (size_t i = 0; i < kMaxNames + 5; ++i) {
        flow.dnssd += "A._ipp._tcp.local;1;h.local;;ty=" + std::to_string(i) + ":;";
    }
    CHECK(decoded(layout, flow).mdns_texts.size() == kMaxNames);

    // An incomplete entry ends the list, and the complete one before it stays.
    flow.dnssd = "A._ipp._tcp.local;1;h.local;;ty=x:;B._ipp._tcp.local;1;h.local;;ty=y:";
    CHECK(decoded(layout, flow).mdns_texts.size() == 1);
}

TEST_CASE("a format without the optional fields still decodes", "[flow]") {
    const FlowLayout layout = layoutOf(kBasic);
    CHECK(layout.missingOptional() ==
          std::vector<std::string_view>{"TCP_SYN_SIZE", "IP_TTL", "TLS_SNI", "HTTP_REQUEST_AGENT",
                                        "DNSSD_RESPONSES", "IDP_CONTENT_REV"});
    Flow flow;
    flow.flags_rev = kSynAck;
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    const FlowRecord record = decoded(layout, flow);
    CHECK(record.src_port == 5353);
    CHECK(record.ip_ttl == 0);
    CHECK(record.server_banner.empty());
    CHECK(record.mdns_names.empty());
}

TEST_CASE("a format without TCP_SYN_SIZE learns no server", "[flow]") {
    const FlowLayout layout =
        layoutOf(std::string(kBasic) +
                 ",uint8 IP_TTL,string TLS_SNI,string HTTP_REQUEST_AGENT,string "
                 "DNSSD_RESPONSES,bytes IDP_CONTENT_REV");
    CHECK(layout.missingOptional() == std::vector<std::string_view>{"TCP_SYN_SIZE"});
    Flow flow;
    flow.flags_rev = kSynAck;
    flow.idp_rev = "SSH-2.0-x";
    const FlowRecord record = decoded(layout, flow);
    CHECK(record.tcp_syn_size == 0);
    CHECK(record.server_banner.empty());
}

TEST_CASE("extra fields and the full ipfixprobe format are accepted", "[flow]") {
    const FlowLayout layout = layoutOf(
        "uint64 BYTES,uint64 BYTES_REV,uint64 LINK_BIT_FIELD,time TIME_FIRST,time TIME_LAST,"
        "uint32 PACKETS,uint32 PACKETS_REV,ipaddr DST_IP,ipaddr SRC_IP,macaddr DST_MAC,macaddr "
        "SRC_MAC,uint16 DST_PORT,uint16 SRC_PORT,uint8 DIR_BIT_FIELD,uint8 PROTOCOL,uint8 "
        "TCP_FLAGS,uint8 TCP_FLAGS_REV,uint8 IP_TTL,uint16 TCP_SYN_SIZE,string TLS_SNI,string "
        "HTTP_REQUEST_AGENT,string DNSSD_QUERIES,string DNSSD_RESPONSES,bytes IDP_CONTENT,bytes "
        "IDP_CONTENT_REV");
    CHECK(layout.missingOptional().empty());
    Flow flow;
    flow.syn_size = kSynSize;
    flow.flags_rev = kSynAck;
    flow.idp_rev = "SSH-2.0-x";
    TestRecord record = recordOf(layout, flow);
    // The extra fields are zero in the hand written record.
    const auto result = decodeFlow(layout, record.bytes());
    REQUIRE(result.has_value());
    CHECK(result.value_or(FlowRecord{}).server_banner == "SSH-2.0-x");
}

TEST_CASE("a format without a required field or with a wrong type is refused", "[flow]") {
    const auto without = FlowLayout::create("ipaddr SRC_IP,uint16 SRC_PORT");
    REQUIRE_FALSE(without.has_value());
    CHECK(without.error().find("missing") != std::string::npos);

    std::string wrong(kBasic);
    wrong.replace(wrong.find("uint16 SRC_PORT"), 15, "uint32 SRC_PORT");
    const auto bad = FlowLayout::create(wrong);
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().find("SRC_PORT") != std::string::npos);

    std::string bad_optional = std::string(kBasic) + ",bytes DNSSD_RESPONSES";
    const auto bad_payload = FlowLayout::create(bad_optional);
    REQUIRE_FALSE(bad_payload.has_value());
    CHECK(bad_payload.error().find("DNSSD_RESPONSES") != std::string::npos);

    CHECK_FALSE(FlowLayout::create("garbage").has_value());
}

TEST_CASE("a truncated or inconsistent record is malformed", "[flow]") {
    const FlowLayout layout = layoutOf(std::string(kBasic) + std::string(kOptional));
    Flow flow;
    flow.syn_size = kSynSize;
    flow.flags_rev = kSynAck;
    flow.idp_rev = "SSH-2.0-x";
    const TestRecord good = recordOf(layout, flow);

    TestRecord record = good;
    record.truncate(layout.layout.staticSize() - 1);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());
    record.truncate(0);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());

    // The payload that is used lies outside the record.
    record = good;
    record.truncate(layout.layout.staticSize() + 3);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());
    record = good;
    record.setHeader(layout.idp_rev.value_or(Field{}), 0xfff0, 0x20);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());
    record.setHeader(layout.idp_rev.value_or(Field{}), 0xffff, 0xffff);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());

    // The text of an mDNS announcement lies outside the record.
    flow = Flow{};
    flow.protocol = kUdp;
    flow.src_port = 5353;
    flow.dst = v4({224, 0, 0, 251});
    flow.dnssd = entry("a.local");
    record = recordOf(layout, flow);
    record.setHeader(layout.dnssd.value_or(Field{}), 0, 0xffff);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());

    // The TLS server name and the user agent lie outside the record.
    record = good;
    record.setHeader(layout.tls_sni.value_or(Field{}), 0, 0xffff);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());
    record = good;
    record.setHeader(layout.http_agent.value_or(Field{}), 0xffff, 1);
    CHECK_FALSE(decodeFlow(layout, record.bytes()).has_value());

    // A payload that nothing reads is not checked.
    flow = Flow{};
    record = recordOf(layout, flow);
    record.setHeader(layout.idp_rev.value_or(Field{}), 0xffff, 0xffff);
    CHECK(decodeFlow(layout, record.bytes()).has_value());
}

}  // namespace
}  // namespace marmot::flows
