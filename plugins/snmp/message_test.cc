#include "snmp/message.h"

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "snmp/oid.h"

namespace marmot::snmp {
namespace {

using Bytes = std::vector<uint8_t>;

constexpr uint8_t kInteger = 0x02;
constexpr uint8_t kOctetString = 0x04;
constexpr uint8_t kNull = 0x05;
constexpr uint8_t kObjectId = 0x06;
constexpr uint8_t kSequence = 0x30;
constexpr uint8_t kResponse = 0xA2;

/// Returns the bytes of the hex digits in @p text, spaces are ignored.
Bytes hex(std::string_view text) {
    Bytes out;
    int high = -1;
    for (const char c : text) {
        if (c == ' ') {
            continue;
        }
        const int digit = std::isdigit(static_cast<unsigned char>(c)) != 0 ? c - '0' : c - 'A' + 10;
        if (high < 0) {
            high = digit;
        } else {
            out.push_back(static_cast<uint8_t>((high * 16) + digit));
            high = -1;
        }
    }
    return out;
}

Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const Bytes& part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

Bytes text(std::string_view s) { return {s.begin(), s.end()}; }

/// Returns a TLV, the length in the short form or in the minimal long form.
Bytes tlv(uint8_t tag, const Bytes& content) {
    Bytes out{tag};
    if (content.size() < 0x80) {
        out.push_back(static_cast<uint8_t>(content.size()));
    } else if (content.size() < 0x100) {
        out.insert(out.end(), {0x81, static_cast<uint8_t>(content.size())});
    } else {
        out.insert(out.end(), {0x82, static_cast<uint8_t>(content.size() >> 8),
                               static_cast<uint8_t>(content.size())});
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

/// Returns an INTEGER of a small non-negative number.
Bytes small(uint8_t n) { return tlv(kInteger, {n}); }

/// The OID content of 1.3.6.1.2.1.1.5.0.
const Bytes kSysName = hex("2B 06 01 02 01 01 05 00");

Bytes varbind(const Bytes& value) { return tlv(kSequence, cat({tlv(kObjectId, kSysName), value})); }

/// Returns a message around @p pdu_content.
Bytes message(uint8_t pdu_tag, const Bytes& pdu_content, uint8_t version = 1) {
    return tlv(kSequence,
               cat({small(version), tlv(kOctetString, text("public")), tlv(pdu_tag, pdu_content)}));
}

/// Returns a Response with the varbinds @p list (their TLVs one behind the other).
Bytes response(const Bytes& list, uint8_t id = 7, uint8_t status = 0, uint8_t index = 0) {
    return message(kResponse, cat({small(id), small(status), small(index), tlv(kSequence, list)}));
}

/// Returns a Response with one varbind with @p value.
Bytes responseOf(const Bytes& value) { return response(varbind(value)); }

/// Returns the value of the only varbind of a Response with @p value, which must decode.
Value decodeValue(const Bytes& value) {
    const auto decoded = decodeResponse(responseOf(value));
    REQUIRE(decoded.has_value());
    REQUIRE(decoded->varbinds.size() == 1);
    CHECK(decoded->varbinds[0].oid == Oid{{1, 3, 6, 1, 2, 1, 1, 5, 0}});
    return decoded->varbinds[0].value;
}

/// Checks that @p data is rejected.
void checkRejected(const Bytes& data) {
    const auto decoded = decodeResponse(data);
    REQUIRE(!decoded.has_value());
    CHECK(!decoded.error().empty());
}

Oid oid(std::string_view dotted) {
    const auto parsed = Oid::parse(dotted);
    REQUIRE(parsed.has_value());
    return parsed.value_or(Oid{});
}

/// Returns the request turned into a Response by the PDU tag, to read its fields back.
Bytes asResponse(Bytes request) {
    const size_t header = (request[1] & 0x80) != 0 ? 2 + (request[1] & 0x7fU) : 2;
    const size_t pdu = header + 3 + 2 + 6;  // The version and the community "public".
    request[pdu] = kResponse;
    return request;
}

TEST_CASE("a GetRequest has the bytes that net-snmp sends", "[message]") {
    // snmpget -d -v2c -c public 127.0.0.1:1 1.3.6.1.2.1.1.5.0
    const std::vector<Oid> oids{oid("1.3.6.1.2.1.1.5.0")};
    const auto request = encodeGet("public", 0x3F286BE0, oids);
    REQUIRE(request.has_value());
    CHECK(*request == hex("30 29 02 01 01 04 06 70 75 62 6C 69 63 A0 1C 02 04 3F 28 6B E0 02 01 00 "
                          "02 01 00 30 0E 30 0C 06 08 2B 06 01 02 01 01 05 00 05 00"));
}

TEST_CASE("a GetBulkRequest has the bytes that net-snmp sends", "[message]") {
    // snmpbulkget -d -v2c -c public -Cn0 -Cr20 127.0.0.1:1 1.3.6.1.2.1.2.2.1.2
    const std::vector<Oid> oids{oid("1.3.6.1.2.1.2.2.1.2")};
    const auto request = encodeGetBulk("public", 0x291A6C63, 0, 20, oids);
    REQUIRE(request.has_value());
    CHECK(*request == hex("30 2A 02 01 01 04 06 70 75 62 6C 69 63 A5 1D 02 04 29 1A 6C 63 02 01 00 "
                          "02 01 14 30 0F 30 0D 06 09 2B 06 01 02 01 02 02 01 02 05 00"));
}

TEST_CASE("a request with several OIDs keeps their order and sub-identifiers", "[message]") {
    const std::vector<Oid> oids{oid("1.3.6.1.2.1.1.5.0"), oid("0.39"), oid("2.4294967215.3"),
                                oid("1.3.6.1.4.1.4294967295.128.16384.127")};
    const auto request = encodeGet("public", 1, oids);
    REQUIRE(request.has_value());
    const auto response = decodeResponse(asResponse(*request));
    REQUIRE(response.has_value());
    REQUIRE(response->varbinds.size() == oids.size());
    for (size_t i = 0; i < oids.size(); ++i) {
        CHECK(response->varbinds[i].oid == oids[i]);
        CHECK(response->varbinds[i].value.type == ValueType::kNull);
    }
}

TEST_CASE("the numbers of a request survive the encoding", "[message]") {
    constexpr int32_t kMin = std::numeric_limits<int32_t>::min();
    constexpr int32_t kMax = std::numeric_limits<int32_t>::max();
    const std::vector<Oid> oids{oid("1.3.6.1.2.1.1.5.0")};
    for (const int32_t id : {0, 1, 127, 128, 255, 256, 32767, 32768, 65536, 8388608, kMax, -1, -128,
                             -129, -32768, -32769, -8388608, -8388609, kMin}) {
        const auto request = encodeGetBulk("public", id, 3, kMax, oids);
        REQUIRE(request.has_value());
        // The error status and index of a Response are where a request has its two numbers.
        const auto response = decodeResponse(asResponse(*request));
        REQUIRE(response.has_value());
        CHECK(response->request_id == id);
        CHECK(response->error_status == 3);
        CHECK(response->error_index == kMax);
    }
}

TEST_CASE("a request with no OIDs or with the most OIDs is encoded", "[message]") {
    CHECK(encodeGet("public", 1, {}).has_value());
    const std::vector<Oid> oids(kMaxVarBinds, oid("1.3.6.1.2.1.1.5.0"));
    CHECK(encodeGet("public", 1, oids).has_value());
}

TEST_CASE("a request that cannot be built is refused", "[message]") {
    const std::string huge_community(kMaxMessageBytes + 1, 'c');
    CHECK(!encodeGet(huge_community, 1, {}).has_value());
    const auto bad = [](std::span<const Oid> oids) {
        const auto request = encodeGet("public", 1, oids);
        CHECK(!request.has_value());
        CHECK(!encodeGetBulk("public", 1, 0, 20, oids).has_value());
    };
    const std::vector<Oid> many(kMaxVarBinds + 1, oid("1.3.6.1.2.1.1.5.0"));
    bad(many);
    bad(std::vector<Oid>{Oid{}});
    bad(std::vector<Oid>{oid("1")});
    bad(std::vector<Oid>{oid("3.1")});
    bad(std::vector<Oid>{oid("1.40")});
    bad(std::vector<Oid>{oid("0.40")});
    bad(std::vector<Oid>{oid("2.4294967216")});
    Oid long_oid = oid("1.3");
    long_oid.ids.resize(kMaxOidLength + 1, 1);
    bad(std::vector<Oid>{long_oid});
    // 128 OIDs of 128 sub-identifiers of 5 bytes are above the largest message.
    Oid big = oid("1.3");
    big.ids.resize(kMaxOidLength, 4294967295U);
    bad(std::vector<Oid>(kMaxVarBinds, big));
    // The first two sub-identifiers share a byte group, an OID of the longest kind still fits.
    long_oid.ids.resize(kMaxOidLength);
    CHECK(encodeGet("public", 1, std::vector<Oid>{long_oid}).has_value());
}

TEST_CASE("a Response with every type of value is decoded", "[message]") {
    const Bytes list = cat({
        varbind(tlv(kInteger, hex("2A"))),
        varbind(tlv(kOctetString, text("sw-1"))),
        varbind(tlv(kNull, {})),
        varbind(tlv(kObjectId, hex("2B 06 01 04 01 8F FF FF FF 7F"))),
        varbind(tlv(0x40, hex("C0 00 02 01"))),
        varbind(tlv(0x41, hex("00 FF FF FF FF"))),
        varbind(tlv(0x42, hex("01 02"))),
        varbind(tlv(0x43, hex("00 98 96 80"))),
        varbind(tlv(0x44, hex("00 01 FF"))),
        varbind(tlv(0x46, hex("00 FF FF FF FF FF FF FF FF"))),
        varbind(tlv(0x80, {})),
        varbind(tlv(0x81, {})),
        varbind(tlv(0x82, {})),
    });
    const auto decoded = decodeResponse(response(list, 99, 0, 0));
    REQUIRE(decoded.has_value());
    CHECK(decoded->request_id == 99);
    CHECK(decoded->error_status == 0);
    CHECK(decoded->error_index == 0);
    REQUIRE(decoded->varbinds.size() == 13);
    const auto& v = decoded->varbinds;
    CHECK(v[0].value.type == ValueType::kInteger);
    CHECK(v[0].value.integer == 42);
    CHECK(v[1].value.type == ValueType::kOctetString);
    CHECK(v[1].value.bytes == "sw-1");
    CHECK(v[2].value.type == ValueType::kNull);
    CHECK(v[3].value.type == ValueType::kObjectId);
    CHECK(v[3].value.oid == oid("1.3.6.1.4.1.4294967295"));
    CHECK(v[4].value.type == ValueType::kIpAddress);
    CHECK(v[4].value.bytes == std::string("\xC0\x00\x02\x01", 4));
    CHECK(v[5].value.type == ValueType::kCounter32);
    CHECK(v[5].value.number == 0xFFFFFFFFU);
    CHECK(v[6].value.type == ValueType::kGauge32);
    CHECK(v[6].value.number == 0x0102);
    CHECK(v[7].value.type == ValueType::kTimeTicks);
    CHECK(v[7].value.number == 10000000);
    CHECK(v[8].value.type == ValueType::kOpaque);
    CHECK(v[8].value.bytes == std::string("\x00\x01\xFF", 3));
    CHECK(v[9].value.type == ValueType::kCounter64);
    CHECK(v[9].value.number == std::numeric_limits<uint64_t>::max());
    CHECK(v[10].value.type == ValueType::kNoSuchObject);
    CHECK(v[11].value.type == ValueType::kNoSuchInstance);
    CHECK(v[12].value.type == ValueType::kEndOfMibView);
}

TEST_CASE("INTEGER is signed and has at most 4 bytes", "[message]") {
    CHECK(decodeValue(tlv(kInteger, hex("00"))).integer == 0);
    CHECK(decodeValue(tlv(kInteger, hex("7F"))).integer == 127);
    CHECK(decodeValue(tlv(kInteger, hex("00 80"))).integer == 128);
    CHECK(decodeValue(tlv(kInteger, hex("FF"))).integer == -1);
    CHECK(decodeValue(tlv(kInteger, hex("80"))).integer == -128);
    CHECK(decodeValue(tlv(kInteger, hex("FF 7F"))).integer == -129);
    CHECK(decodeValue(tlv(kInteger, hex("7F FF FF FF"))).integer == INT32_MAX);
    CHECK(decodeValue(tlv(kInteger, hex("80 00 00 00"))).integer == INT32_MIN);
    checkRejected(responseOf(tlv(kInteger, {})));
    checkRejected(responseOf(tlv(kInteger, hex("00 80 00 00 00"))));
    checkRejected(responseOf(tlv(kInteger, hex("FF 80 00 00 00"))));
}

TEST_CASE("unsigned types have the bytes of their size and one zero byte more", "[message]") {
    for (const uint8_t tag : std::initializer_list<uint8_t>{0x41, 0x42, 0x43}) {
        CHECK(decodeValue(tlv(tag, hex("00"))).number == 0);
        CHECK(decodeValue(tlv(tag, hex("FF"))).number == 255);
        CHECK(decodeValue(tlv(tag, hex("12 34 56 78"))).number == 0x12345678);
        CHECK(decodeValue(tlv(tag, hex("00 80 00 00 00"))).number == 0x80000000U);
        checkRejected(responseOf(tlv(tag, {})));
        checkRejected(responseOf(tlv(tag, hex("01 00 00 00 00"))));
        checkRejected(responseOf(tlv(tag, hex("00 00 00 00 00 00"))));
    }
    CHECK(decodeValue(tlv(0x46, hex("01 02 03 04 05 06 07 08"))).number == 0x0102030405060708ULL);
    CHECK(decodeValue(tlv(0x46, hex("00 80 00 00 00 00 00 00 00"))).number == 1ULL << 63);
    checkRejected(responseOf(tlv(0x46, {})));
    checkRejected(responseOf(tlv(0x46, hex("01 00 00 00 00 00 00 00 00"))));
    checkRejected(responseOf(tlv(0x46, hex("00 00 00 00 00 00 00 00 00 00"))));
}

TEST_CASE("an empty OCTET STRING and long ones are decoded", "[message]") {
    CHECK(decodeValue(tlv(kOctetString, {})).bytes.empty());
    CHECK(decodeValue(tlv(kOctetString, Bytes(127, 'a'))).bytes == std::string(127, 'a'));
    CHECK(decodeValue(tlv(kOctetString, Bytes(128, 'b'))).bytes == std::string(128, 'b'));
    CHECK(decodeValue(tlv(kOctetString, Bytes(255, 'c'))).bytes == std::string(255, 'c'));
    CHECK(decodeValue(tlv(kOctetString, Bytes(300, 'd'))).bytes == std::string(300, 'd'));
}

TEST_CASE("lengths that are not minimal are accepted", "[message]") {
    // The same sysName value with the length of the octet string in the long forms.
    const std::array<Bytes, 3> forms{hex("04 81 02 68 69"), hex("04 82 00 02 68 69"),
                                     hex("04 84 00 00 00 02 68 69")};
    for (const Bytes& value : forms) {
        CHECK(decodeValue(value).bytes == "hi");
    }
    // The long form in the lengths of the message, the PDU and the varbinds as well.
    const Bytes vb = cat({hex("30 82 00 0C 06 08"), kSysName, hex("05 00")});
    const Bytes list = cat({hex("30 81 10"), vb});
    const Bytes pdu = cat({small(7), small(0), small(0), list});
    const Bytes msg = cat({small(1), tlv(kOctetString, text("public")), hex("A2 82 00"),
                           Bytes{static_cast<uint8_t>(pdu.size())}, pdu});
    const Bytes wire = cat({hex("30 84 00 00 00"), Bytes{static_cast<uint8_t>(msg.size())}, msg});
    const auto decoded = decodeResponse(wire);
    REQUIRE(decoded.has_value());
    CHECK(decoded->varbinds.size() == 1);
}

TEST_CASE("an OBJECT IDENTIFIER is split into its sub-identifiers", "[message]") {
    CHECK(decodeValue(tlv(kObjectId, hex("00"))).oid == oid("0.0"));
    CHECK(decodeValue(tlv(kObjectId, hex("27"))).oid == oid("0.39"));
    CHECK(decodeValue(tlv(kObjectId, hex("28"))).oid == oid("1.0"));
    CHECK(decodeValue(tlv(kObjectId, hex("4F"))).oid == oid("1.39"));
    CHECK(decodeValue(tlv(kObjectId, hex("50"))).oid == oid("2.0"));
    CHECK(decodeValue(tlv(kObjectId, hex("2B 81 00 82 40 00"))).oid == oid("1.3.128.320.0"));
    // The first byte group holds 2.4294967215, the largest second sub-identifier.
    CHECK(decodeValue(tlv(kObjectId, hex("8F FF FF FF 7F"))).oid == oid("2.4294967215"));
}

TEST_CASE("an OID of the most sub-identifiers is decoded and a longer one is not", "[message]") {
    Bytes content{0x2B};
    content.resize(kMaxOidLength - 1, 0x01);  // 1.3 and 126 more.
    const Value ok = decodeValue(tlv(kObjectId, content));
    CHECK(ok.oid.ids.size() == kMaxOidLength);
    content.push_back(0x01);
    checkRejected(responseOf(tlv(kObjectId, content)));
    // The OID of the varbind itself is bound in the same way.
    const Bytes vb = tlv(kSequence, cat({tlv(kObjectId, content), tlv(kNull, {})}));
    checkRejected(response(vb));
}

TEST_CASE("a sub-identifier above 32 bits is rejected", "[message]") {
    CHECK(decodeValue(tlv(kObjectId, hex("2B 8F FF FF FF 7F"))).oid == oid("1.3.4294967295"));
    checkRejected(responseOf(tlv(kObjectId, hex("2B 90 80 80 80 00"))));
    checkRejected(responseOf(tlv(kObjectId, hex("2B 81 80 80 80 80 00"))));
    checkRejected(responseOf(tlv(kObjectId, hex("90 80 80 80 00"))));
    // Groups that are all zero in front of a number add nothing.
    CHECK(decodeValue(tlv(kObjectId, hex("2B 80 80 80 80 05"))).oid == oid("1.3.5"));
}

TEST_CASE("a malformed OBJECT IDENTIFIER is rejected", "[message]") {
    checkRejected(responseOf(tlv(kObjectId, {})));
    checkRejected(responseOf(tlv(kObjectId, hex("2B 81"))));
    checkRejected(responseOf(tlv(kObjectId, hex("81"))));
}

TEST_CASE("a value of the wrong size is rejected", "[message]") {
    checkRejected(responseOf(tlv(0x40, hex("C0 00 02"))));
    checkRejected(responseOf(tlv(0x40, hex("C0 00 02 01 00"))));
    checkRejected(responseOf(tlv(0x40, {})));
    checkRejected(responseOf(tlv(kNull, hex("00"))));
    checkRejected(responseOf(tlv(0x80, hex("00"))));
    checkRejected(responseOf(tlv(0x81, hex("00"))));
    checkRejected(responseOf(tlv(0x82, hex("00"))));
}

TEST_CASE("a value of another type is rejected", "[message]") {
    checkRejected(responseOf(tlv(0x07, {})));
    checkRejected(responseOf(tlv(0x45, hex("01"))));
    checkRejected(responseOf(tlv(0x47, hex("01"))));
    checkRejected(responseOf(tlv(0xA1, {})));
    checkRejected(responseOf(tlv(0x1F, hex("01"))));
    checkRejected(responseOf(tlv(kSequence, {})));
}

TEST_CASE("a value that nests is rejected however deep", "[message]") {
    Bytes nested = tlv(kSequence, {});
    for (int i = 0; i < 100; ++i) {
        nested = tlv(kSequence, nested);
    }
    checkRejected(responseOf(nested));
    // The message wrapped into more sequences is not a message either.
    Bytes wrapped = responseOf(tlv(kNull, {}));
    for (int i = 0; i < 9; ++i) {
        wrapped = tlv(kSequence, wrapped);
    }
    checkRejected(wrapped);
}

TEST_CASE("an error status of a Response is decoded", "[message]") {
    const auto decoded = decodeResponse(response({}, 5, 1, 2));
    REQUIRE(decoded.has_value());
    CHECK(decoded->request_id == 5);
    CHECK(decoded->error_status == 1);
    CHECK(decoded->error_index == 2);
    CHECK(decoded->varbinds.empty());
}

TEST_CASE("the most varbinds are decoded and one more is not", "[message]") {
    Bytes list;
    for (size_t i = 0; i < kMaxVarBinds; ++i) {
        const Bytes vb = varbind(tlv(kNull, {}));
        list.insert(list.end(), vb.begin(), vb.end());
    }
    const auto decoded = decodeResponse(response(list));
    REQUIRE(decoded.has_value());
    CHECK(decoded->varbinds.size() == kMaxVarBinds);
    const Bytes vb = varbind(tlv(kNull, {}));
    list.insert(list.end(), vb.begin(), vb.end());
    checkRejected(response(list));
}

TEST_CASE("the community is any bytes", "[message]") {
    for (const Bytes& community : {Bytes{}, text("x"), Bytes(300, 0xFF)}) {
        const Bytes pdu = cat({small(1), small(0), small(0), tlv(kSequence, {})});
        const Bytes wire =
            tlv(kSequence, cat({small(1), tlv(kOctetString, community), tlv(kResponse, pdu)}));
        CHECK(decodeResponse(wire).has_value());
    }
}

TEST_CASE("a message of the largest size is decoded and a larger one is not", "[message]") {
    // The length of the string is found by trial, its header does not change in this range.
    const auto build = [](size_t length) {
        return responseOf(tlv(kOctetString, Bytes(length, 'x')));
    };
    const size_t length = 60000 + (kMaxMessageBytes - build(60000).size());
    REQUIRE(build(length).size() == kMaxMessageBytes);
    const auto decoded = decodeResponse(build(length));
    REQUIRE(decoded.has_value());
    CHECK(decoded->varbinds[0].value.bytes.size() == length);
    checkRejected(build(length + 1));
    checkRejected(Bytes(kMaxMessageBytes + 1, 0));
}

TEST_CASE("a message that is cut anywhere is rejected", "[message]") {
    const Bytes list = cat({varbind(tlv(kOctetString, text("sw-1"))), varbind(tlv(0x46, hex("05"))),
                            varbind(tlv(kObjectId, hex("2B 06 01"))), varbind(tlv(0x82, {}))});
    const Bytes valid = response(list);
    REQUIRE(decodeResponse(valid).has_value());
    for (size_t size = 0; size < valid.size(); ++size) {
        const Bytes cut(valid.begin(), valid.begin() + static_cast<std::ptrdiff_t>(size));
        checkRejected(cut);
    }
}

TEST_CASE("a message with a bad length is rejected", "[message]") {
    const Bytes valid = responseOf(tlv(kOctetString, text("hi")));
    REQUIRE(decodeResponse(valid).has_value());
    Bytes indefinite = valid;
    indefinite[1] = 0x80;
    checkRejected(indefinite);
    // The length of the message is more than the data and one less than it should be.
    Bytes beyond = valid;
    ++beyond[1];
    checkRejected(beyond);
    Bytes shorter = valid;
    --shorter[1];
    checkRejected(shorter);
    // A length of 5 bytes, an indefinite length inside, and a length beyond the enclosing part.
    checkRejected(cat({hex("30 85 00 00 00 00 05"), Bytes(5, 0)}));
    checkRejected(responseOf(hex("04 80 68 69 00 00")));
    checkRejected(responseOf(hex("04 05 68 69")));
    checkRejected(responseOf(hex("04 84 FF FF FF FF 68")));
    checkRejected(responseOf(hex("04 82 01")));
    checkRejected(responseOf(hex("04")));
}

TEST_CASE("a message that is not a SNMPv2c Response is rejected", "[message]") {
    const Bytes pdu = cat({small(1), small(0), small(0), tlv(kSequence, {})});
    CHECK(decodeResponse(message(kResponse, pdu)).has_value());
    checkRejected(message(kResponse, pdu, 0));
    checkRejected(message(kResponse, pdu, 2));
    checkRejected(message(kResponse, pdu, 3));
    for (const uint8_t tag :
         std::initializer_list<uint8_t>{0xA0, 0xA1, 0xA3, 0xA5, 0xA6, 0xA7, 0xA8, 0x30, 0x02}) {
        checkRejected(message(tag, pdu));
    }
    checkRejected(tlv(kSequence, cat({tlv(kOctetString, text("v")), tlv(kResponse, pdu)})));
    checkRejected(tlv(kSequence, cat({small(1), small(1), tlv(kResponse, pdu)})));
    checkRejected(tlv(kSequence, small(1)));
    checkRejected(tlv(0xA2, pdu));
    checkRejected({});
    checkRejected(hex("30"));
    checkRejected(hex("1F 00"));
    checkRejected(tlv(kSequence, cat({hex("1F 81 00 00"), tlv(kResponse, pdu)})));
}

TEST_CASE("garbage after a part of the message is rejected", "[message]") {
    const Bytes vb = varbind(tlv(kNull, {}));
    const Bytes ok = response(vb);
    REQUIRE(decodeResponse(ok).has_value());
    checkRejected(cat({ok, hex("00")}));
    checkRejected(cat({ok, ok}));
    // In the message after the PDU.
    const Bytes pdu = cat({small(1), small(0), small(0), tlv(kSequence, vb)});
    checkRejected(tlv(kSequence, cat({small(1), tlv(kOctetString, text("public")),
                                      tlv(kResponse, pdu), hex("05 00")})));
    // In the PDU after the varbind list.
    checkRejected(message(kResponse, cat({pdu, hex("05 00")})));
    // In a varbind after the value.
    const Bytes padded = tlv(kSequence, cat({tlv(kObjectId, kSysName), tlv(kNull, {}), hex("00")}));
    checkRejected(response(padded));
    // In the varbind list, a part that is not a varbind.
    checkRejected(response(cat({vb, hex("05 00")})));
    checkRejected(response(cat({vb, hex("00")})));
}

TEST_CASE("a Response with parts of the wrong type or missing is rejected", "[message]") {
    const Bytes list = tlv(kSequence, {});
    checkRejected(message(kResponse, cat({tlv(kOctetString, {}), small(0), small(0), list})));
    checkRejected(message(kResponse, cat({small(1), small(0), list})));
    checkRejected(message(kResponse, cat({small(1), small(0), small(0)})));
    checkRejected(message(kResponse, cat({small(1), small(0), small(0), tlv(kOctetString, {})})));
    checkRejected(
        message(kResponse, cat({small(1), tlv(kInteger, hex("00 80 00 00 00")), small(0), list})));
    // A varbind that is not a sequence, has no value, or an OID that is not one.
    checkRejected(response(tlv(kNull, {})));
    checkRejected(response(tlv(kSequence, tlv(kObjectId, kSysName))));
    checkRejected(response(tlv(kSequence, cat({tlv(kNull, {}), tlv(kNull, {})}))));
    checkRejected(response(tlv(kSequence, {})));
    checkRejected(response(tlv(kSequence, cat({tlv(kObjectId, {}), tlv(kNull, {})}))));
}

TEST_CASE("a Response with a request id of 4 bytes is decoded", "[message]") {
    // The reply to the GetRequest of the first test, with sysName.0 = "sw".
    const auto decoded =
        decodeResponse(hex("30 2B 02 01 01 04 06 70 75 62 6C 69 63 A2 1E 02 04 3F "
                           "28 6B E0 02 01 00 02 01 00 30 10 30 0E 06 08 2B 06 01 "
                           "02 01 01 05 00 04 02 73 77"));
    REQUIRE(decoded.has_value());
    CHECK(decoded->request_id == 0x3F286BE0);
    REQUIRE(decoded->varbinds.size() == 1);
    CHECK(decoded->varbinds[0].oid == oid("1.3.6.1.2.1.1.5.0"));
    CHECK(decoded->varbinds[0].value.bytes == "sw");
}

}  // namespace
}  // namespace marmot::snmp
