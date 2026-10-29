#include "modules/sources/traffic.h"

#include <endian.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <optional>
#include <span>
#include <vector>

#include "core/address.h"
#include "openwrt/netlink.h"

namespace marmot {

namespace {

/// Returns the attribute of type @p type in @p attrs, or nullptr.
const NetlinkAttr* find(const std::vector<NetlinkAttr>& attrs, uint16_t type) {
    const auto found =
        std::ranges::find_if(attrs, [type](const NetlinkAttr& attr) { return attr.type == type; });
    return found == attrs.end() ? nullptr : &*found;
}

/// Returns the attributes nested in @p attr, or nullopt if @p attr is missing or damaged.
std::optional<std::vector<NetlinkAttr>> nested(const NetlinkAttr* attr) {
    return attr == nullptr ? std::nullopt : parseNetlinkAttrs(attr->data);
}

/// Returns the number in @p bytes, which is in network order, or nullopt if it has another size.
template <typename T>
std::optional<T> bigEndian(std::span<const std::byte> bytes) {
    T value{};
    if (bytes.size() != sizeof(value)) {
        return std::nullopt;
    }
    std::memcpy(&value, bytes.data(), sizeof(value));
    if constexpr (sizeof(T) == sizeof(uint32_t)) {
        return be32toh(value);
    } else {
        return be64toh(value);
    }
}

/// Returns the source address of the tuple of type @p tuple_type in @p attrs, or nullopt if there
/// is none.
std::optional<IpAddr> sourceOf(const std::vector<NetlinkAttr>& attrs, uint16_t tuple_type) {
    const auto tuple = nested(find(attrs, tuple_type));
    const auto ips = tuple ? nested(find(*tuple, CTA_TUPLE_IP)) : std::nullopt;
    const NetlinkAttr* v4 = ips ? find(*ips, CTA_IP_V4_SRC) : nullptr;
    const NetlinkAttr* v6 = ips ? find(*ips, CTA_IP_V6_SRC) : nullptr;
    IpAddr ip;
    if (v4 != nullptr && v4->data.size() == 4) {
        std::memcpy(ip.bytes.data(), v4->data.data(), 4);
        return ip;
    }
    if (v6 != nullptr && v6->data.size() == 16) {
        std::memcpy(ip.bytes.data(), v6->data.data(), 16);
        ip.v6 = true;
        return ip;
    }
    return std::nullopt;
}

/// Returns the bytes of the counters nested in @p attr, or nullopt if they are not all there.
std::optional<uint64_t> bytesOf(const NetlinkAttr* attr) {
    const auto counters = nested(attr);
    const NetlinkAttr* bytes = counters ? find(*counters, CTA_COUNTERS_BYTES) : nullptr;
    return bytes == nullptr ? std::nullopt : bigEndian<uint64_t>(bytes->data);
}

}  // namespace

std::expected<ConntrackEntry, ConntrackReject> parseConntrack(std::span<const std::byte> payload) {
    if (payload.size() < sizeof(nfgenmsg)) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    const auto attrs = parseNetlinkAttrs(payload.subspan(sizeof(nfgenmsg)));
    if (!attrs) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    const NetlinkAttr* id = find(*attrs, CTA_ID);
    const auto id_value = id != nullptr ? bigEndian<uint32_t>(id->data) : std::nullopt;
    const auto orig_src = sourceOf(*attrs, CTA_TUPLE_ORIG);
    const auto reply_src = sourceOf(*attrs, CTA_TUPLE_REPLY);
    if (!id_value || !orig_src || !reply_src || orig_src->v6 != reply_src->v6) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    const NetlinkAttr* orig = find(*attrs, CTA_COUNTERS_ORIG);
    const NetlinkAttr* reply = find(*attrs, CTA_COUNTERS_REPLY);
    if (orig == nullptr || reply == nullptr) {
        return std::unexpected(ConntrackReject::kNoCounters);
    }
    const auto orig_bytes = bytesOf(orig);
    const auto reply_bytes = bytesOf(reply);
    if (!orig_bytes || !reply_bytes) {
        return std::unexpected(ConntrackReject::kMalformed);
    }
    return ConntrackEntry{.id = *id_value,
                          .orig_src = *orig_src,
                          .reply_src = *reply_src,
                          .orig_bytes = *orig_bytes,
                          .reply_bytes = *reply_bytes};
}

}  // namespace marmot
