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

constexpr uint8_t kUdp = 17;          ///< The IP protocol number of UDP.
constexpr uint16_t kMdnsPort = 5353;  ///< The port of mDNS.

/// The start of the banner of an SSH server.
constexpr std::string_view kSshPrefix = "SSH-";

/// Marks the end of the target in an entry of DNSSD_RESPONSES.
constexpr char kEntryEnd = ';';

/// The fields of an entry of DNSSD_RESPONSES: instance, port, target, cpu and OS, and text.
constexpr size_t kEntryFields = 5;

/// Which of the fields of an entry is the target of the SRV record.
constexpr size_t kTargetField = 2;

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
    const auto* const end = std::ranges::find_if(text, [](char c) {
        const auto byte = static_cast<unsigned char>(c);
        return byte < 0x20 || byte >= 0x7f;
    });
    return cutUtf8({text.begin(), end}, kMaxBannerBytes);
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

/// Returns the host names in the SRV targets of @p responses, deduplicated and bounded.
///
/// Each name is cut to kMaxTextBytes before it is compared and kept, so that a record holds
/// no more text than the Inventory keeps.
///
/// An entry that is not complete, with fewer fields than expected, ends the list.
std::vector<std::string> mdnsNames(std::string_view responses) {
    std::vector<std::string> names;
    while (!responses.empty() && names.size() < kMaxNames) {
        std::string_view target;
        for (size_t field = 0; field < kEntryFields; ++field) {
            const size_t end = responses.find(kEntryEnd);
            if (end == std::string_view::npos) {
                return names;
            }
            if (field == kTargetField) {
                target = responses.substr(0, end);
            }
            responses.remove_prefix(end + 1);
        }
        const std::string_view host = hostName(target);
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
                    .syn_size = std::nullopt,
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
    const auto want = [&](std::string_view name, UrType type) {
        auto field = flow.layout.find(name, type);
        if (!field && error.empty()) {
            error = field.error();
        }
        return field.value_or(std::nullopt);
    };
    flow.syn_size = want("TCP_SYN_SIZE", UrType::kUint16);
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
    if (!src_ip || !dst_ip || !src_mac || !dst_mac || !src_port || !dst_port || !protocol ||
        !syn_size || !flags_rev) {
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
                    .server_banner = "",
                    .mdns_names = {}};

    if (layout.idp_rev && serverIsDestination(flow.tcp_syn_size, flow.tcp_flags_rev)) {
        const auto bytes = view.variable(*layout.idp_rev);
        if (!bytes) {
            return std::unexpected("the payload is outside the record");
        }
        flow.server_banner = sshBanner(*bytes);
    }
    if (layout.dnssd && flow.protocol == kUdp && flow.src_port == kMdnsPort &&
        isMdnsGroup(flow.dst_ip)) {
        const auto text = view.text(*layout.dnssd);
        if (!text) {
            return std::unexpected("the DNS-SD text is outside the record");
        }
        flow.mdns_names = mdnsNames(*text);
    }
    return flow;
}

}  // namespace marmot::flows
