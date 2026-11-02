#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "snmp/oid.h"

// The SNMPv2c messages that the client needs, encoded and decoded as BER. A request is built from
// scratch, and a Response is parsed with every length checked against the data that encloses it,
// because the bytes come from the network.

namespace marmot::snmp {

/// The largest message that is encoded or decoded, the most that fits a UDP datagram over IPv4.
inline constexpr size_t kMaxMessageBytes = 65507;

/// The most varbinds in a message.
inline constexpr size_t kMaxVarBinds = 128;

/// The type of a Value.
enum class ValueType : uint8_t {
    kInteger,         ///< INTEGER, a signed 32 bits number.
    kOctetString,     ///< OCTET STRING, bytes.
    kNull,            ///< NULL, no value.
    kObjectId,        ///< OBJECT IDENTIFIER.
    kIpAddress,       ///< IpAddress, 4 bytes.
    kCounter32,       ///< Counter32, an unsigned 32 bits number.
    kGauge32,         ///< Gauge32 and Unsigned32, an unsigned 32 bits number.
    kTimeTicks,       ///< TimeTicks in hundredths of a second, an unsigned 32 bits number.
    kOpaque,          ///< Opaque, bytes.
    kCounter64,       ///< Counter64, an unsigned 64 bits number.
    kNoSuchObject,    ///< The exception noSuchObject, the agent has no such object.
    kNoSuchInstance,  ///< The exception noSuchInstance, the object has no such instance.
    kEndOfMibView,    ///< The exception endOfMibView, there is nothing after the OID.
};

/// The value of a varbind. Only the member that goes with the type is set, the others are empty.
struct Value {
    ValueType type = ValueType::kNull;  ///< Tells which of the members below is set.
    int32_t integer = 0;                ///< kInteger.
    uint64_t number = 0;                ///< kCounter32, kGauge32, kTimeTicks and kCounter64.
    std::string bytes;                  ///< kOctetString and kOpaque, or the 4 bytes of kIpAddress.
    Oid oid;                            ///< kObjectId.

    /// Compares all members.
    bool operator==(const Value&) const = default;
};

/// An OID with its value.
struct VarBind {
    Oid oid;      ///< What the value belongs to.
    Value value;  ///< The value, or an exception.

    /// Compares both members.
    bool operator==(const VarBind&) const = default;
};

/// The parts of a Response PDU. The community is checked to be well formed and then dropped.
struct Response {
    int32_t request_id = 0;         ///< The id of the request that this answers.
    int32_t error_status = 0;       ///< 0 for no error, otherwise the error of the request.
    int32_t error_index = 0;        ///< The varbind that error_status is about, counted from 1.
    std::vector<VarBind> varbinds;  ///< The answers, at most kMaxVarBinds.

    /// Compares all members.
    bool operator==(const Response&) const = default;
};

/// Encodes a GetRequest for @p oids, each with a NULL value.
///
/// @return The message, or the reason why it cannot be built: too many OIDs, an OID that cannot
///         be encoded (it needs at least 2 sub-identifiers, the first at most 2, the second below
///         40 when the first is 0 or 1, and 40 * first + second must fit 32 bits), a community
///         above kMaxMessageBytes, or a message above kMaxMessageBytes.
std::expected<std::vector<uint8_t>, std::string> encodeGet(std::string_view community,
                                                           int32_t request_id,
                                                           std::span<const Oid> oids);

/// Encodes a GetBulkRequest for @p oids, each with a NULL value.
///
/// @param non_repeaters How many of the first OIDs are answered like in a Get.
/// @param max_repetitions How many rows the agent returns for each of the other OIDs.
/// @return The message, or the reason why it cannot be built, see encodeGet().
std::expected<std::vector<uint8_t>, std::string> encodeGetBulk(std::string_view community,
                                                               int32_t request_id,
                                                               int32_t non_repeaters,
                                                               int32_t max_repetitions,
                                                               std::span<const Oid> oids);

/// Decodes a SNMPv2c Response.
///
/// Only definite lengths are accepted, every length must fit the data that encloses it, and
/// nothing may follow the message or any of its parts. The nesting of the message is fixed (the
/// message, the PDU, the list of varbinds and a varbind), so it is never deeper than 4. A value is
/// one of the types of ValueType, anything else is an error. An INTEGER is 1 to 4 bytes, the
/// unsigned types have 1 to 4 bytes (Counter64 1 to 8), with one more leading zero byte allowed.
///
/// @return The Response, or the reason why @p data is not one: it is above kMaxMessageBytes, its
///         version is not 1 (SNMPv2c), its PDU is not a Response, it has more than kMaxVarBinds
///         varbinds or an OID above kMaxOidLength sub-identifiers, or it is malformed.
std::expected<Response, std::string> decodeResponse(std::span<const uint8_t> data);

}  // namespace marmot::snmp
