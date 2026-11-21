#include "flows/flow_record.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/inventory_types.h"
#include "core/utf8.h"
#include "flows/unirec.h"

namespace marmot::flows {

namespace {

constexpr uint16_t kMdnsPort = 5353;  ///< The port of mDNS.

/// The start of the banner of an SSH server.
constexpr std::string_view kSshPrefix = "SSH-";

/// Marks the end of the target in an entry of DNSSD_RESPONSES.
constexpr char kEntryEnd = ';';

/// The fields of an entry of DNSSD_RESPONSES: instance, port, target, cpu and OS, and text.
constexpr size_t kEntryFields = 5;

/// Which of the fields of an entry is the instance name.
constexpr size_t kInstanceField = 0;

/// Which of the fields of an entry is the target of the SRV record.
constexpr size_t kTargetField = 2;

/// Which of the fields of an entry is the text of the TXT record.
constexpr size_t kTextField = 4;

/// Ends an item of the text of a TXT record, which ipfixprobe adds after each of them.
constexpr char kItemEnd = ':';

/// Tells whether @p c is printable US-ASCII.
bool printable(char c) {
    const auto byte = static_cast<unsigned char>(c);
    return byte >= 0x20 && byte < 0x7f;
}

/// Reads the address in the static field @p field, or returns std::nullopt.
std::optional<IpAddr> readIp(const RecordView& view, const Field& field) {
    const auto bytes = view.fixed(field);
    if (!bytes || bytes->size() != 16) {
        return std::nullopt;
    }
    std::array<uint8_t, 16> raw;
    std::memcpy(raw.data(), bytes->data(), raw.size());
    IpAddr ip;
    // An IPv4 address is stored as 8 zero bytes, the address and 4 bytes of 0xff.
    static constexpr std::array<uint8_t, 8> kZero{};
    const bool v4 = std::memcmp(raw.data(), kZero.data(), kZero.size()) == 0 && raw[12] == 0xff &&
                    raw[13] == 0xff && raw[14] == 0xff && raw[15] == 0xff;
    if (v4) {
        std::memcpy(ip.bytes.data(), raw.data() + 8, 4);
    } else {
        ip.bytes = raw;
        ip.v6 = true;
    }
    return ip;
}

/// Reads the MAC address in the static field @p field, or returns std::nullopt.
std::optional<MacAddr> readMac(const RecordView& view, const Field& field) {
    const auto bytes = view.fixed(field);
    if (!bytes || bytes->size() != 6) {
        return std::nullopt;
    }
    MacAddr mac;
    std::memcpy(mac.bytes.data(), bytes->data(), mac.bytes.size());
    return mac;
}

/// Tells whether @p ip is the mDNS group, 224.0.0.251 or ff02::fb.
bool isMdnsGroup(const IpAddr& ip) {
    static constexpr std::array<uint8_t, 4> kGroup4 = {224, 0, 0, 251};
    static constexpr std::array<uint8_t, 16> kGroup6 = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                                                        0,    0,    0, 0, 0, 0, 0, 0xfb};
    return ip.v6 ? ip.bytes == kGroup6
                 : std::equal(kGroup4.begin(), kGroup4.end(), ip.bytes.begin());
}

/// Returns the banner in @p payload, or an empty string if it is not an SSH banner.
std::string sshBanner(std::span<const std::byte> payload) {
    const std::string_view text(reinterpret_cast<const char*>(payload.data()), payload.size());
    if (!text.starts_with(kSshPrefix)) {
        return "";
    }
    // RFC 4253 allows printable US-ASCII only, so the banner ends at the first other byte, which
    // covers the CR and LF at its end.
    const auto* const end = std::ranges::find_if_not(text, printable);
    return cutUtf8({text.begin(), end}, kMaxBannerBytes);
}

/// Returns @p text cut to @p limit bytes, or an empty string if it holds anything but printable
/// US-ASCII. The cut is safe because every byte is a whole character.
std::string printableText(std::string_view text, size_t limit) {
    if (!std::ranges::all_of(text, printable)) {
        return "";
    }
    return std::string(text.substr(0, limit));
}

/// Returns the last kMaxTextBytes of the TLS server name @p text, or an empty string if it holds
/// anything but printable US-ASCII.
///
/// The end of a name is the part that tells the owner, the registrable domain, so a name that is
/// too long loses its beginning.
std::string serverName(std::string_view text) {
    if (!std::ranges::all_of(text, printable)) {
        return "";
    }
    return std::string(text.substr(text.size() > kMaxTextBytes ? text.size() - kMaxTextBytes : 0));
}

/// Returns the host name that the SRV target @p target stands for, without the trailing dot and
/// the `.local`, or an empty string if the target is not a name in the `.local` domain.
///
/// ipfixprobe does not escape the separator in the text of a record, so a `;` in an instance
/// name shifts the fields and the target is then something else. Only a `.local` name counts.
std::string_view hostName(std::string_view target) {
    if (target.ends_with('.')) {
        target.remove_suffix(1);
    }
    constexpr std::string_view kLocal = ".local";
    if (!target.ends_with(kLocal)) {
        return {};
    }
    target.remove_suffix(kLocal.size());
    return target;
}

/// The parts of an entry of DNSSD_RESPONSES that are used.
struct Entry {
    std::string_view instance;  ///< The instance name, such as `Living Room._airplay._tcp.local`.
    std::string_view target;    ///< The target of the SRV record.
    std::string_view text;      ///< The items of the TXT record, each followed by a colon.
};

/// Takes the next entry off the front of @p responses, or returns std::nullopt if what is left
/// is not a complete entry, with fewer fields than expected.
std::optional<Entry> nextEntry(std::string_view& responses) {
    Entry entry;
    for (size_t field = 0; field < kEntryFields; ++field) {
        const size_t end = responses.find(kEntryEnd);
        if (end == std::string_view::npos) {
            return std::nullopt;
        }
        const std::string_view value = responses.substr(0, end);
        if (field == kInstanceField) {
            entry.instance = value;
        } else if (field == kTargetField) {
            entry.target = value;
        } else if (field == kTextField) {
            entry.text = value;
        }
        responses.remove_prefix(end + 1);
    }
    return entry;
}

/// Returns the host names in the SRV targets of @p responses, deduplicated and bounded.
///
/// Each name is cut to kMaxTextBytes before it is compared and kept, so that a record holds
/// no more text than the Inventory keeps.
///
/// An entry that is not complete ends the list.
std::vector<std::string> mdnsNames(std::string_view responses) {
    std::vector<std::string> names;
    while (!responses.empty() && names.size() < kMaxNames) {
        const std::optional<Entry> entry = nextEntry(responses);
        if (!entry) {
            break;
        }
        const std::string_view host = hostName(entry->target);
        if (host.empty()) {
            continue;
        }
        std::string name = cutUtf8(host, kMaxTextBytes);
        if (std::ranges::find(names, name) == names.end()) {
            names.push_back(std::move(name));
        }
    }
    return names;
}

/// Returns the service type in the instance name @p instance, which is what follows the first
/// label that starts a pair such as `_airplay._tcp`, or an empty string if there is none.
///
/// The instance label may hold dots and underscores, so the first `._` is not always the start.
/// A pair counts only if the second label is `_tcp` or `_udp`, which is all that matters here.
std::string_view serviceType(std::string_view instance) {
    for (size_t at = instance.find("._"); at != std::string_view::npos;
         at = instance.find("._", at + 1)) {
        const std::string_view service = instance.substr(at + 1);
        const size_t dot = service.find('.');
        if (dot == std::string_view::npos) {
            return {};
        }
        const std::string_view rest = service.substr(dot + 1);
        if (rest.starts_with("_tcp.") || rest.starts_with("_udp.")) {
            return service;
        }
    }
    return {};
}

/// Returns the values of the wanted keys (see kTextKeys) in the TXT records of @p responses,
/// deduplicated and bounded.
///
/// ipfixprobe does not escape anything in the text, so a colon inside a value ends it early and a
/// shifted entry gives an unknown service, which is skipped like an unknown key. Values that are
/// empty or not printable ASCII are skipped.
///
/// An entry that is not complete ends the list.
std::vector<MdnsText> mdnsTexts(std::string_view responses) {
    std::vector<MdnsText> texts;
    while (!responses.empty() && texts.size() < kMaxMdnsTexts) {
        const std::optional<Entry> entry = nextEntry(responses);
        if (!entry) {
            break;
        }
        std::string_view service = serviceType(entry->instance);
        if (service.ends_with('.')) {
            service.remove_suffix(1);
        }
        std::string_view items = entry->text;
        while (!items.empty() && texts.size() < kMaxMdnsTexts) {
            const size_t end = items.find(kItemEnd);
            const std::string_view item = items.substr(0, end);
            items.remove_prefix(end == std::string_view::npos ? items.size() : end + 1);
            const size_t equals = item.find('=');
            if (equals == std::string_view::npos) {
                continue;
            }
            const std::string_view key = item.substr(0, equals);
            const bool wanted =
                std::ranges::any_of(kMdnsTextKeys, [&](const MdnsTextKey& candidate) {
                    return candidate.service == service && candidate.key == key;
                });
            if (!wanted) {
                continue;
            }
            MdnsText text{.service = std::string(service),
                          .key = std::string(key),
                          .value = printableText(item.substr(equals + 1), kMaxTextBytes)};
            if (!text.value.empty() && std::ranges::find(texts, text) == texts.end()) {
                texts.push_back(std::move(text));
            }
        }
    }
    return texts;
}

}  // namespace

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): the doc names the two fields.
bool serverIsDestination(uint16_t syn_size, uint8_t flags_rev) {
    // See the doc for why TCP_SYN_SIZE tells the client, and for the ECN limitation.
    return syn_size > 0 && (flags_rev & kTcpSyn) != 0 && (flags_rev & kTcpAck) != 0;
}

std::expected<FlowLayout, std::string> FlowLayout::create(std::string_view format) {
    auto layout = UnirecLayout::create(format);
    if (!layout) {
        return std::unexpected(layout.error());
    }
    FlowLayout flow{.layout = std::move(*layout),
                    .src_ip = {},
                    .dst_ip = {},
                    .src_mac = {},
                    .dst_mac = {},
                    .src_port = {},
                    .dst_port = {},
                    .protocol = {},
                    .tcp_flags_rev = {},
                    .bytes = {},
                    .bytes_rev = {},
                    .packets = {},
                    .packets_rev = {},
                    .syn_size = std::nullopt,
                    .ip_ttl = std::nullopt,
                    .tls_sni = std::nullopt,
                    .http_agent = std::nullopt,
                    .dnssd = std::nullopt,
                    .idp_rev = std::nullopt};
    // Each required field is looked up and the first error wins.
    std::string error;
    const auto need = [&](std::string_view name, UrType type) {
        const auto field = flow.layout.require(name, type);
        if (!field && error.empty()) {
            error = field.error();
        }
        return field.value_or(Field{});
    };
    flow.src_ip = need("SRC_IP", UrType::kIp);
    flow.dst_ip = need("DST_IP", UrType::kIp);
    flow.src_mac = need("SRC_MAC", UrType::kMac);
    flow.dst_mac = need("DST_MAC", UrType::kMac);
    flow.src_port = need("SRC_PORT", UrType::kUint16);
    flow.dst_port = need("DST_PORT", UrType::kUint16);
    flow.protocol = need("PROTOCOL", UrType::kUint8);
    flow.tcp_flags_rev = need("TCP_FLAGS_REV", UrType::kUint8);
    flow.bytes = need("BYTES", UrType::kUint64);
    flow.bytes_rev = need("BYTES_REV", UrType::kUint64);
    flow.packets = need("PACKETS", UrType::kUint32);
    flow.packets_rev = need("PACKETS_REV", UrType::kUint32);
    const auto want = [&](std::string_view name, UrType type) {
        auto field = flow.layout.find(name, type);
        if (!field && error.empty()) {
            error = field.error();
        }
        return field.value_or(std::nullopt);
    };
    flow.syn_size = want("TCP_SYN_SIZE", UrType::kUint16);
    flow.ip_ttl = want("IP_TTL", UrType::kUint8);
    flow.tls_sni = want("TLS_SNI", UrType::kString);
    flow.http_agent = want("HTTP_REQUEST_AGENT", UrType::kString);
    flow.dnssd = want("DNSSD_RESPONSES", UrType::kString);
    flow.idp_rev = want("IDP_CONTENT_REV", UrType::kBytes);
    if (!error.empty()) {
        return std::unexpected(std::move(error));
    }
    return flow;
}

std::vector<std::string_view> FlowLayout::missingOptional() const {
    std::vector<std::string_view> missing;
    if (!syn_size) {
        missing.emplace_back("TCP_SYN_SIZE");
    }
    if (!ip_ttl) {
        missing.emplace_back("IP_TTL");
    }
    if (!tls_sni) {
        missing.emplace_back("TLS_SNI");
    }
    if (!http_agent) {
        missing.emplace_back("HTTP_REQUEST_AGENT");
    }
    if (!dnssd) {
        missing.emplace_back("DNSSD_RESPONSES");
    }
    if (!idp_rev) {
        missing.emplace_back("IDP_CONTENT_REV");
    }
    return missing;
}

std::expected<FlowRecord, std::string_view> decodeFlow(const FlowLayout& layout,
                                                       std::span<const std::byte> record) {
    const RecordView view = layout.layout.view(record);
    if (!view.complete()) {
        return std::unexpected("record shorter than the static part");
    }
    const auto src_ip = readIp(view, layout.src_ip);
    const auto dst_ip = readIp(view, layout.dst_ip);
    const auto src_mac = readMac(view, layout.src_mac);
    const auto dst_mac = readMac(view, layout.dst_mac);
    const auto src_port = view.number<uint16_t>(layout.src_port);
    const auto dst_port = view.number<uint16_t>(layout.dst_port);
    const auto protocol = view.number<uint8_t>(layout.protocol);
    // Without the field no flow starts with a SYN, so no server is found.
    const auto syn_size =
        layout.syn_size ? view.number<uint16_t>(*layout.syn_size) : std::optional<uint16_t>(0);
    const auto flags_rev = view.number<uint8_t>(layout.tcp_flags_rev);
    const auto bytes = view.number<uint64_t>(layout.bytes);
    const auto bytes_rev = view.number<uint64_t>(layout.bytes_rev);
    const auto packets = view.number<uint32_t>(layout.packets);
    const auto packets_rev = view.number<uint32_t>(layout.packets_rev);
    const auto ip_ttl =
        layout.ip_ttl ? view.number<uint8_t>(*layout.ip_ttl) : std::optional<uint8_t>(0);
    if (!src_ip || !dst_ip || !src_mac || !dst_mac || !src_port || !dst_port || !protocol ||
        !syn_size || !flags_rev || !bytes || !bytes_rev || !packets || !packets_rev || !ip_ttl) {
        return std::unexpected("a basic field is outside the record");
    }
    FlowRecord flow{.src_ip = *src_ip,
                    .dst_ip = *dst_ip,
                    .src_mac = *src_mac,
                    .dst_mac = *dst_mac,
                    .src_port = *src_port,
                    .dst_port = *dst_port,
                    .protocol = *protocol,
                    .tcp_syn_size = *syn_size,
                    .tcp_flags_rev = *flags_rev,
                    .bytes = *bytes,
                    .bytes_rev = *bytes_rev,
                    .packets = *packets,
                    .packets_rev = *packets_rev,
                    .ip_ttl = *ip_ttl,
                    .server_banner = "",
                    .tls_sni = "",
                    .http_agent = "",
                    .mdns_names = {},
                    .mdns_texts = {}};

    if (layout.idp_rev && serverIsDestination(flow.tcp_syn_size, flow.tcp_flags_rev)) {
        const auto payload = view.variable(*layout.idp_rev);
        if (!payload) {
            return std::unexpected("the payload is outside the record");
        }
        flow.server_banner = sshBanner(*payload);
    }
    if (layout.tls_sni) {
        const auto text = view.text(*layout.tls_sni);
        if (!text) {
            return std::unexpected("the TLS server name is outside the record");
        }
        flow.tls_sni = serverName(*text);
    }
    if (layout.http_agent) {
        const auto text = view.text(*layout.http_agent);
        if (!text) {
            return std::unexpected("the user agent is outside the record");
        }
        flow.http_agent = printableText(*text, kMaxBannerBytes);
    }
    if (layout.dnssd && flow.protocol == kUdp && flow.src_port == kMdnsPort &&
        isMdnsGroup(flow.dst_ip)) {
        const auto text = view.text(*layout.dnssd);
        if (!text) {
            return std::unexpected("the DNS-SD text is outside the record");
        }
        flow.mdns_names = mdnsNames(*text);
        flow.mdns_texts = mdnsTexts(*text);
    }
    return flow;
}

}  // namespace marmot::flows
