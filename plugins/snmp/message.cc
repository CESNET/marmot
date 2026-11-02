#include "snmp/message.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <numeric>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "snmp/oid.h"

namespace marmot::snmp {
namespace {

using Bytes = std::vector<uint8_t>;
using Input = std::span<const uint8_t>;
using Error = std::unexpected<std::string>;

constexpr uint8_t kTagInteger = 0x02;
constexpr uint8_t kTagOctetString = 0x04;
constexpr uint8_t kTagNull = 0x05;
constexpr uint8_t kTagObjectId = 0x06;
constexpr uint8_t kTagSequence = 0x30;
constexpr uint8_t kTagIpAddress = 0x40;
constexpr uint8_t kTagCounter32 = 0x41;
constexpr uint8_t kTagGauge32 = 0x42;
constexpr uint8_t kTagTimeTicks = 0x43;
constexpr uint8_t kTagOpaque = 0x44;
constexpr uint8_t kTagCounter64 = 0x46;
constexpr uint8_t kTagNoSuchObject = 0x80;
constexpr uint8_t kTagNoSuchInstance = 0x81;
constexpr uint8_t kTagEndOfMibView = 0x82;
constexpr uint8_t kTagGetRequest = 0xA0;
constexpr uint8_t kTagResponse = 0xA2;
constexpr uint8_t kTagGetBulkRequest = 0xA5;

constexpr int32_t kVersion2c = 1;  ///< The version field of SNMPv2c.

/// The most bytes in the length of a TLV that we accept, which is more than a message needs.
constexpr size_t kMaxLengthBytes = 4;

Error fail(std::string_view reason) { return Error(std::string(reason)); }

/// A tag with the bytes that follow it, which are inside the enclosing data.
struct Tlv {
    uint8_t tag = 0;  ///< The identifier octet.
    Input content;    ///< The bytes of the value.
};

/// Reads one TLV from the front of @p data and moves @p data behind it.
std::expected<Tlv, std::string> readTlv(Input& data) {
    if (data.size() < 2) {
        return fail("truncated header");
    }
    const uint8_t tag = data[0];
    if ((tag & 0x1f) == 0x1f) {
        return fail("multi-byte tag");
    }
    size_t length = data[1];
    size_t pos = 2;
    if (length == 0x80) {
        return fail("indefinite length");
    }
    if (length > 0x80) {
        const size_t count = length & 0x7f;
        if (count > kMaxLengthBytes) {
            return fail("length too long");
        }
        if (data.size() - pos < count) {
            return fail("truncated length");
        }
        length = 0;
        for (size_t i = 0; i < count; ++i) {
            length = (length << 8) | data[pos++];
        }
    }
    if (length > data.size() - pos) {
        return fail("length beyond the data");
    }
    const Tlv tlv{.tag = tag, .content = data.subspan(pos, length)};
    data = data.subspan(pos + length);
    return tlv;
}

/// Reads one TLV that must have @p tag, @p what names it in the error.
std::expected<Input, std::string> readExpected(Input& data, uint8_t tag, std::string_view what) {
    const auto tlv = readTlv(data);
    if (!tlv) {
        return std::unexpected(tlv.error());
    }
    if (tlv->tag != tag) {
        return fail(std::string("unexpected type of ") + std::string(what));
    }
    return tlv->content;
}

/// Returns the big endian number of @p content, behind @p value (the sign bits for a negative one).
uint64_t bigEndian(Input content, uint64_t value) {
    return std::accumulate(content.begin(), content.end(), value,
                           [](uint64_t acc, uint8_t byte) { return (acc << 8) | byte; });
}

/// Returns the signed big endian number of 1 to 4 bytes.
std::expected<int32_t, std::string> parseInt32(Input content) {
    if (content.empty() || content.size() > 4) {
        return fail("bad size of an INTEGER");
    }
    return static_cast<int32_t>(
        static_cast<uint32_t>(bigEndian(content, (content[0] & 0x80) != 0 ? 0xffffffffU : 0)));
}

/// Returns the unsigned big endian number of up to @p size bytes, or of @p size + 1 bytes when
/// the first is zero (the sign byte of a number with the top bit set).
std::expected<uint64_t, std::string> parseUnsigned(Input content, size_t size) {
    if (content.size() == size + 1 && content[0] == 0) {
        content = content.subspan(1);
    }
    if (content.empty() || content.size() > size) {
        return fail("bad size of an unsigned number");
    }
    return bigEndian(content, 0);
}

/// Parses the content of an OBJECT IDENTIFIER. The first byte group holds the first two
/// sub-identifiers as 40 * first + second.
std::expected<Oid, std::string> parseOid(Input content) {
    if (content.empty()) {
        return fail("empty OBJECT IDENTIFIER");
    }
    Oid oid;
    uint64_t id = 0;
    bool first = true;
    for (const uint8_t byte : content) {
        id = (id << 7) | (byte & 0x7f);
        if (id > std::numeric_limits<uint32_t>::max()) {
            return fail("sub-identifier above 32 bits");
        }
        if ((byte & 0x80) != 0) {
            continue;
        }
        if (first) {
            const uint32_t arc = id < 80 ? static_cast<uint32_t>(id) / 40 : 2;
            oid.ids.push_back(arc);
            id -= uint64_t{arc} * 40;
            first = false;
        }
        if (oid.ids.size() == kMaxOidLength) {
            return fail("OBJECT IDENTIFIER too long");
        }
        oid.ids.push_back(static_cast<uint32_t>(id));
        id = 0;
    }
    if ((content.back() & 0x80) != 0) {
        return fail("truncated OBJECT IDENTIFIER");
    }
    return oid;
}

/// Returns the content as text, which is bytes of any value.
std::string toBytes(Input content) { return {content.begin(), content.end()}; }

/// A tag of a value and the type that it stands for.
struct TagType {
    uint8_t tag;     ///< The identifier octet.
    ValueType type;  ///< The type of the value.
};

/// The types of value that are accepted.
constexpr std::array<TagType, 13> kValueTypes{{
    {.tag = kTagInteger, .type = ValueType::kInteger},
    {.tag = kTagOctetString, .type = ValueType::kOctetString},
    {.tag = kTagNull, .type = ValueType::kNull},
    {.tag = kTagObjectId, .type = ValueType::kObjectId},
    {.tag = kTagIpAddress, .type = ValueType::kIpAddress},
    {.tag = kTagCounter32, .type = ValueType::kCounter32},
    {.tag = kTagGauge32, .type = ValueType::kGauge32},
    {.tag = kTagTimeTicks, .type = ValueType::kTimeTicks},
    {.tag = kTagOpaque, .type = ValueType::kOpaque},
    {.tag = kTagCounter64, .type = ValueType::kCounter64},
    {.tag = kTagNoSuchObject, .type = ValueType::kNoSuchObject},
    {.tag = kTagNoSuchInstance, .type = ValueType::kNoSuchInstance},
    {.tag = kTagEndOfMibView, .type = ValueType::kEndOfMibView},
}};

/// Parses the value of a varbind.
std::expected<Value, std::string> parseValue(const Tlv& tlv) {
    const auto* const known = std::ranges::find(kValueTypes, tlv.tag, &TagType::tag);
    if (known == kValueTypes.end()) {
        return fail("unsupported type of a value");
    }
    Value value;
    value.type = known->type;
    switch (value.type) {
        case ValueType::kInteger: {
            const auto number = parseInt32(tlv.content);
            if (!number) {
                return std::unexpected(number.error());
            }
            value.integer = *number;
            break;
        }
        case ValueType::kOctetString:
        case ValueType::kOpaque:
            value.bytes = toBytes(tlv.content);
            break;
        case ValueType::kObjectId: {
            auto oid = parseOid(tlv.content);
            if (!oid) {
                return std::unexpected(oid.error());
            }
            value.oid = std::move(*oid);
            break;
        }
        case ValueType::kIpAddress:
            if (tlv.content.size() != 4) {
                return fail("bad size of an IpAddress");
            }
            value.bytes = toBytes(tlv.content);
            break;
        case ValueType::kCounter32:
        case ValueType::kGauge32:
        case ValueType::kTimeTicks:
        case ValueType::kCounter64: {
            const auto number =
                parseUnsigned(tlv.content, value.type == ValueType::kCounter64 ? 8 : 4);
            if (!number) {
                return std::unexpected(number.error());
            }
            value.number = *number;
            break;
        }
        case ValueType::kNull:
        case ValueType::kNoSuchObject:
        case ValueType::kNoSuchInstance:
        case ValueType::kEndOfMibView:
            if (!tlv.content.empty()) {
                return fail("a value that must be empty is not");
            }
            break;
    }
    return value;
}

/// Parses the content of the varbind list, which holds only varbinds.
std::expected<std::vector<VarBind>, std::string> parseVarBinds(Input list) {
    std::vector<VarBind> varbinds;
    while (!list.empty()) {
        if (varbinds.size() == kMaxVarBinds) {
            return fail("too many varbinds");
        }
        auto content = readExpected(list, kTagSequence, "a varbind");
        if (!content) {
            return std::unexpected(content.error());
        }
        auto oid_content = readExpected(*content, kTagObjectId, "the OID of a varbind");
        if (!oid_content) {
            return std::unexpected(oid_content.error());
        }
        VarBind varbind;
        auto oid = parseOid(*oid_content);
        if (!oid) {
            return std::unexpected(oid.error());
        }
        varbind.oid = std::move(*oid);
        const auto tlv = readTlv(*content);
        if (!tlv) {
            return std::unexpected(tlv.error());
        }
        auto value = parseValue(*tlv);
        if (!value) {
            return std::unexpected(value.error());
        }
        if (!content->empty()) {
            return fail("garbage in a varbind");
        }
        varbind.value = std::move(*value);
        varbinds.push_back(std::move(varbind));
    }
    return varbinds;
}

/// Reads an INTEGER of 32 bits from the front of @p data.
std::expected<int32_t, std::string> readInt32(Input& data, std::string_view what) {
    const auto content = readExpected(data, kTagInteger, what);
    if (!content) {
        return std::unexpected(content.error());
    }
    return parseInt32(*content);
}

/// Appends the length of a TLV, in the short form when it fits and else in the shortest long form.
void appendLength(Bytes& out, size_t length) {
    if (length < 0x80) {
        out.push_back(static_cast<uint8_t>(length));
        return;
    }
    size_t count = 1;
    while (count < sizeof(size_t) && (length >> (8 * count)) != 0) {
        ++count;
    }
    out.push_back(static_cast<uint8_t>(0x80 | count));
    for (size_t i = count; i > 0; --i) {
        out.push_back(static_cast<uint8_t>(length >> (8 * (i - 1))));
    }
}

/// Appends a TLV with @p content.
void appendTlv(Bytes& out, uint8_t tag, const Bytes& content) {
    out.push_back(tag);
    appendLength(out, content.size());
    out.insert(out.end(), content.begin(), content.end());
}

/// Appends an INTEGER in the fewest bytes of two's complement.
void appendInteger(Bytes& out, int32_t number) {
    const auto value = static_cast<uint32_t>(number);
    Bytes content;
    for (int shift = 24; shift >= 0; shift -= 8) {
        content.push_back(static_cast<uint8_t>(value >> shift));
    }
    while (content.size() > 1 && ((content[0] == 0x00 && (content[1] & 0x80) == 0) ||
                                  (content[0] == 0xff && (content[1] & 0x80) != 0))) {
        content.erase(content.begin());
    }
    appendTlv(out, kTagInteger, content);
}

/// Appends @p id in base 128, the high bit of every byte but the last is set.
void appendSubId(Bytes& out, uint32_t id) {
    std::array<uint8_t, 5> groups{};
    size_t count = 0;
    do {
        groups[count++] = id & 0x7f;
        id >>= 7;
    } while (id != 0);
    for (size_t i = count; i > 0; --i) {
        out.push_back(static_cast<uint8_t>(groups[i - 1] | (i > 1 ? 0x80 : 0)));
    }
}

/// Appends the OBJECT IDENTIFIER of @p oid, or returns why it cannot be encoded.
std::expected<void, std::string> appendOid(Bytes& out, const Oid& oid) {
    if (oid.ids.size() < 2 || oid.ids.size() > kMaxOidLength) {
        return fail("bad length of an OID");
    }
    const uint32_t first = oid.ids[0];
    const uint32_t second = oid.ids[1];
    if (first > 2 || (first < 2 && second >= 40)) {
        return fail("bad start of an OID");
    }
    const uint64_t combined = (uint64_t{first} * 40) + second;
    if (combined > std::numeric_limits<uint32_t>::max()) {
        return fail("bad start of an OID");
    }
    Bytes content;
    appendSubId(content, static_cast<uint32_t>(combined));
    for (size_t i = 2; i < oid.ids.size(); ++i) {
        appendSubId(content, oid.ids[i]);
    }
    appendTlv(out, kTagObjectId, content);
    return {};
}

/// Encodes a request PDU with the two numbers in the places of the error status and index.
std::expected<Bytes, std::string> encodeRequest(uint8_t pdu_tag, std::string_view community,
                                                int32_t request_id, int32_t first, int32_t second,
                                                std::span<const Oid> oids) {
    if (community.size() > kMaxMessageBytes) {
        return fail("community too long");
    }
    if (oids.size() > kMaxVarBinds) {
        return fail("too many OIDs");
    }
    Bytes list;
    for (const Oid& oid : oids) {
        Bytes varbind;
        const auto ok = appendOid(varbind, oid);
        if (!ok) {
            return std::unexpected(ok.error());
        }
        appendTlv(varbind, kTagNull, {});
        appendTlv(list, kTagSequence, varbind);
    }
    Bytes pdu;
    appendInteger(pdu, request_id);
    appendInteger(pdu, first);
    appendInteger(pdu, second);
    appendTlv(pdu, kTagSequence, list);
    Bytes message;
    appendInteger(message, kVersion2c);
    appendTlv(message, kTagOctetString, Bytes(community.begin(), community.end()));
    appendTlv(message, pdu_tag, pdu);
    Bytes out;
    appendTlv(out, kTagSequence, message);
    if (out.size() > kMaxMessageBytes) {
        return fail("message too large");
    }
    return out;
}

}  // namespace

std::expected<Bytes, std::string> encodeGet(std::string_view community, int32_t request_id,
                                            std::span<const Oid> oids) {
    return encodeRequest(kTagGetRequest, community, request_id, 0, 0, oids);
}

std::expected<Bytes, std::string> encodeGetBulk(std::string_view community, int32_t request_id,
                                                int32_t non_repeaters, int32_t max_repetitions,
                                                std::span<const Oid> oids) {
    return encodeRequest(kTagGetBulkRequest, community, request_id, non_repeaters, max_repetitions,
                         oids);
}

std::expected<Response, std::string> decodeResponse(Input data) {
    if (data.size() > kMaxMessageBytes) {
        return fail("message too large");
    }
    auto message = readExpected(data, kTagSequence, "the message");
    if (!message) {
        return std::unexpected(message.error());
    }
    if (!data.empty()) {
        return fail("garbage after the message");
    }
    const auto version = readInt32(*message, "the version");
    if (!version) {
        return std::unexpected(version.error());
    }
    if (*version != kVersion2c) {
        return fail("not SNMPv2c");
    }
    if (const auto community = readExpected(*message, kTagOctetString, "the community");
        !community) {
        return std::unexpected(community.error());
    }
    const auto pdu_tlv = readTlv(*message);
    if (!pdu_tlv) {
        return std::unexpected(pdu_tlv.error());
    }
    if (pdu_tlv->tag != kTagResponse) {
        return fail("not a Response");
    }
    if (!message->empty()) {
        return fail("garbage after the PDU");
    }
    Input pdu = pdu_tlv->content;
    Response response;
    const auto request_id = readInt32(pdu, "the request id");
    if (!request_id) {
        return std::unexpected(request_id.error());
    }
    const auto error_status = readInt32(pdu, "the error status");
    if (!error_status) {
        return std::unexpected(error_status.error());
    }
    const auto error_index = readInt32(pdu, "the error index");
    if (!error_index) {
        return std::unexpected(error_index.error());
    }
    const auto list = readExpected(pdu, kTagSequence, "the varbind list");
    if (!list) {
        return std::unexpected(list.error());
    }
    if (!pdu.empty()) {
        return fail("garbage in the PDU");
    }
    auto varbinds = parseVarBinds(*list);
    if (!varbinds) {
        return std::unexpected(varbinds.error());
    }
    response.request_id = *request_id;
    response.error_status = *error_status;
    response.error_index = *error_index;
    response.varbinds = std::move(*varbinds);
    return response;
}

}  // namespace marmot::snmp
