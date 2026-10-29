#include "modules/sources/traffic.h"

#include <linux/netfilter/nfnetlink_conntrack.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/subject.h"
#include "tests/support/manual_clock.h"

namespace marmot {
namespace {

/// Appends the bytes of @p value in native order.
template <typename T>
void put(std::vector<std::byte>& out, T value) {
    std::array<std::byte, sizeof(T)> bytes{};
    std::memcpy(bytes.data(), &value, sizeof(T));
    out.insert(out.end(), bytes.begin(), bytes.end());
}

/// Appends @p value as @p size bytes in network order.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void putBigEndian(std::vector<std::byte>& out, uint64_t value, size_t size) {
    for (size_t i = size; i > 0; --i) {
        out.push_back(static_cast<std::byte>((value >> (8 * (i - 1))) & 0xffU));
    }
}

/// Returns an attribute of type @p type with the value @p value, padded.
std::vector<std::byte> attr(uint16_t type, const std::vector<std::byte>& value) {
    std::vector<std::byte> out;
    put<uint16_t>(out, static_cast<uint16_t>(4 + value.size()));
    put<uint16_t>(out, type);
    out.insert(out.end(), value.begin(), value.end());
    while (out.size() % 4 != 0) {
        out.push_back(std::byte{0});
    }
    return out;
}

/// Returns an attribute with a number of @p size bytes in network order.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::vector<std::byte> number(uint16_t type, uint64_t value, size_t size) {
    std::vector<std::byte> bytes;
    putBigEndian(bytes, value, size);
    return attr(type, bytes);
}

/// Returns an attribute of the type @p type, flagged as nested, around @p inner.
std::vector<std::byte> nest(uint16_t type, const std::vector<std::byte>& inner) {
    return attr(static_cast<uint16_t>(type | 0x8000U), inner);
}

/// Appends @p more to @p out.
void append(std::vector<std::byte>& out, const std::vector<std::byte>& more) {
    out.insert(out.end(), more.begin(), more.end());
}

/// What a test varies in a message.
struct Message {
    std::optional<uint32_t> id = 0x01020304;  ///< The id, none to leave it out.
    bool v6 = false;                          ///< Whether the tuple holds IPv6 addresses.
    bool tuple = true;                        ///< Whether the original tuple is there.
    bool orig = true;                         ///< Whether the counters of the original are there.
    bool reply = true;                        ///< Whether the counters of the reply are there.
    bool bytes = true;                        ///< Whether the counters hold the bytes.
    size_t bytes_size = 8;                    ///< The size of the bytes number.
    size_t ip_size = 0;                       ///< The size of the source address, 0 for the usual.
    uint8_t src = 0x0a;                       ///< Every byte of the source address.
    uint64_t orig_bytes = 1000;               ///< The bytes of the original direction.
    uint64_t reply_bytes = 5000;              ///< The bytes of the replies.
    bool reply_tuple = true;                  ///< Whether the reply tuple is there.
    uint8_t reply_src = 0x0b;                 ///< Every byte of the source of the replies.
    bool mixed = false;                       ///< Whether the reply tuple has the other family.
};

/// Returns the counters nested in an attribute of type @p type.
std::vector<std::byte> counters(uint16_t type, const Message& message, uint64_t bytes) {
    std::vector<std::byte> inner = number(CTA_COUNTERS_PACKETS, 1, 8);
    if (message.bytes) {
        append(inner, number(CTA_COUNTERS_BYTES, bytes, message.bytes_size));
    }
    return nest(type, inner);
}

/// Returns the tuple with the addresses @p src and @p dst, of IPv6 if @p v6 is set.
std::vector<std::byte> tuple(uint16_t type, bool v6, const std::vector<std::byte>& src,
                             const std::vector<std::byte>& dst) {
    std::vector<std::byte> ips;
    append(ips, attr(v6 ? CTA_IP_V6_SRC : CTA_IP_V4_SRC, src));
    append(ips, attr(v6 ? CTA_IP_V6_DST : CTA_IP_V4_DST, dst));
    std::vector<std::byte> inner = nest(CTA_TUPLE_IP, ips);
    append(inner, nest(CTA_TUPLE_PROTO, number(CTA_PROTO_NUM, 6, 1)));
    return nest(type, inner);
}

/// Returns the payload of a conntrack message from 10.10.10.10 to 11.11.11.11, whose replies
/// come from 11.11.11.11 as without NAT.
std::vector<std::byte> payload(const Message& message) {
    std::vector<std::byte> out(4);
    if (message.tuple) {
        size_t size = message.v6 ? 16 : 4;
        if (message.ip_size != 0) {
            size = message.ip_size;
        }
        const std::vector<std::byte> src(size, static_cast<std::byte>(message.src));
        const std::vector<std::byte> dst(message.v6 ? 16 : 4, std::byte{0x0b});
        append(out, tuple(CTA_TUPLE_ORIG, message.v6, src, dst));
    }
    if (message.reply_tuple) {
        const bool v6 = message.v6 != message.mixed;
        const std::vector<std::byte> src(v6 ? 16 : 4, static_cast<std::byte>(message.reply_src));
        const std::vector<std::byte> dst(v6 ? 16 : 4, static_cast<std::byte>(message.src));
        append(out, tuple(CTA_TUPLE_REPLY, v6, src, dst));
    }
    if (message.id) {
        append(out, number(CTA_ID, *message.id, 4));
    }
    if (message.orig) {
        append(out, counters(CTA_COUNTERS_ORIG, message, message.orig_bytes));
    }
    if (message.reply) {
        append(out, counters(CTA_COUNTERS_REPLY, message, message.reply_bytes));
    }
    return out;
}

TEST_CASE("a message with counters gives the id, the addresses and the bytes", "[traffic]") {
    const auto result = parseConntrack(payload(Message{}));
    REQUIRE(result.has_value());
    const ConntrackEntry entry = result.value_or(ConntrackEntry{});
    CHECK(entry.id == 0x01020304);
    CHECK(entry.orig_src.toString() == "10.10.10.10");
    CHECK(entry.reply_src.toString() == "11.11.11.11");
    CHECK(entry.orig_bytes == 1000);
    CHECK(entry.reply_bytes == 5000);
}

TEST_CASE("an IPv6 tuple gives IPv6 addresses", "[traffic]") {
    const auto result = parseConntrack(payload(Message{.v6 = true}));
    REQUIRE(result.has_value());
    const ConntrackEntry entry = result.value_or(ConntrackEntry{});
    CHECK(entry.orig_src.v6);
    CHECK(entry.reply_src.v6);
    CHECK(entry.orig_src.bytes[15] == 0x0a);
    CHECK(entry.reply_src.bytes[15] == 0x0b);
}

TEST_CASE("a number is read in network order up to 64 bits", "[traffic]") {
    std::vector<std::byte> bytes(4);
    const auto build = [&](uint64_t value) {
        std::vector<std::byte> out = bytes;
        const std::vector<std::byte> one(4, std::byte{1});
        const std::vector<std::byte> two(4, std::byte{2});
        append(out, tuple(CTA_TUPLE_ORIG, false, one, two));
        append(out, tuple(CTA_TUPLE_REPLY, false, two, one));
        append(out, number(CTA_ID, 7, 4));
        for (const uint16_t type : {CTA_COUNTERS_ORIG, CTA_COUNTERS_REPLY}) {
            append(out, nest(type, number(CTA_COUNTERS_BYTES, value, 8)));
        }
        return out;
    };
    const auto result = parseConntrack(build(0x0102030405060708ULL));
    REQUIRE(result.has_value());
    CHECK(result.value_or(ConntrackEntry{}).orig_bytes == 0x0102030405060708ULL);
    CHECK(result.value_or(ConntrackEntry{}).reply_bytes == 0x0102030405060708ULL);
}

TEST_CASE("a message without both counters is not malformed", "[traffic]") {
    for (const Message& message : {Message{.orig = false}, Message{.reply = false},
                                   Message{.orig = false, .reply = false}}) {
        const auto result = parseConntrack(payload(message));
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == ConntrackReject::kNoCounters);
    }
}

TEST_CASE("missing parts and odd sizes are malformed", "[traffic]") {
    for (const Message& message :
         {Message{.id = std::nullopt}, Message{.tuple = false}, Message{.reply_tuple = false},
          Message{.mixed = true}, Message{.bytes = false}, Message{.bytes_size = 4},
          Message{.ip_size = 5}, Message{.ip_size = 16}}) {
        const auto result = parseConntrack(payload(message));
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == ConntrackReject::kMalformed);
    }
}

TEST_CASE("truncation is malformed", "[traffic]") {
    std::vector<std::byte> bytes = payload(Message{});
    SECTION("a payload shorter than the header") { bytes.resize(3); }
    SECTION("an attribute cut in the middle") { bytes.resize(bytes.size() - 3); }
    const auto result = parseConntrack(bytes);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == ConntrackReject::kMalformed);
}

TEST_CASE("a damaged nested attribute is malformed", "[traffic]") {
    std::vector<std::byte> bytes = payload(Message{});
    // After the header and the original tuple comes the length of its first attribute.
    bytes[4 + 4] = std::byte{0xff};
    const auto result = parseConntrack(bytes);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == ConntrackReject::kMalformed);
}

/// Returns the bytes of the device number @p last, none if @p bytes has not got it.
DeviceBytes of(const std::map<MacAddr, DeviceBytes>& bytes, uint8_t last) {
    const auto found = bytes.find(MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}});
    return found == bytes.end() ? DeviceBytes{} : found->second;
}

/// An Inventory on manual time with the monitored network `lan` (br-lan, 192.168.1.1/24).
struct TableFixture {
    /// Creates the Inventory with the devices 1 (192.168.1.10) and 2 (192.168.1.20).
    TableFixture() : inventory(clock, bus, Limits{.max_devices = 100}) {
        inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                           .members = {}});
        inventory.neighborSeen(mac(1), ip("192.168.1.10"), "br-lan");
        inventory.neighborSeen(mac(2), ip("192.168.1.20"), "br-lan");
    }

    /// Parses @p text, which is a valid address.
    static IpAddr ip(std::string_view text) { return IpAddr::parse(text).value_or(IpAddr{}); }

    /// Returns the MAC address number @p last.
    static MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}}; }

    /// Returns the connection @p id from @p src, whose replies come from @p reply_src, with the
    /// given counters.
    static ConntrackEntry entry(uint32_t id, std::string_view src, std::string_view reply_src,
                                uint64_t orig, uint64_t reply) {
        return ConntrackEntry{.id = id,
                              .orig_src = ip(src),
                              .reply_src = ip(reply_src),
                              .orig_bytes = orig,
                              .reply_bytes = reply};
    }

    test::ManualClock clock;  ///< Time of the Inventory.
    EventBus bus;             ///< Receives the events of the Inventory.
    Inventory inventory;      ///< Tells who owns an address.
};

TEST_CASE("the original source sends the original bytes and receives the replies", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1000, 5000), f.inventory);
    table.endDump();
    const auto bytes = table.take();
    REQUIRE(bytes.size() == 1);
    CHECK(of(bytes, 1).tx == 1000);
    CHECK(of(bytes, 1).rx == 5000);
    CHECK(table.take().empty());
}

TEST_CASE("the host that a forwarded port leads to receives the original bytes", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    // The first packet went to the router, which sent it on to 192.168.1.20 (the replies come
    // from there).
    table.dumped(TableFixture::entry(1, "8.8.8.8", "192.168.1.20", 300, 700), f.inventory);
    table.endDump();
    const auto bytes = table.take();
    REQUIRE(bytes.size() == 1);
    CHECK(of(bytes, 2).rx == 300);
    CHECK(of(bytes, 2).tx == 700);
}

TEST_CASE("a connection of two devices counts for the source only", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "192.168.1.20", 10, 20), f.inventory);
    table.endDump();
    const auto bytes = table.take();
    REQUIRE(bytes.size() == 1);
    CHECK(of(bytes, 1).tx == 10);
    CHECK(of(bytes, 1).rx == 20);
}

TEST_CASE("a connection of nobody known counts for nobody", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.99", "8.8.8.8", 10, 20), f.inventory);
    table.endDump();
    CHECK(table.take().empty());
    CHECK(table.size() == 1);
}

TEST_CASE("the next dump counts only what came since", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1000, 5000), f.inventory);
    table.endDump();
    table.take();
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1500, 5000), f.inventory);
    table.endDump();
    const auto bytes = table.take();
    CHECK(of(bytes, 1).tx == 500);
    CHECK(of(bytes, 1).rx == 0);
    // Nothing changed since, so nothing is counted.
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1500, 5000), f.inventory);
    table.endDump();
    CHECK(table.take().empty());
}

TEST_CASE("counters that went back are those of a new connection with the same id", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1000, 5000), f.inventory);
    table.endDump();
    table.take();
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 40, 9000), f.inventory);
    table.endDump();
    const auto bytes = table.take();
    CHECK(of(bytes, 1).tx == 40);
    CHECK(of(bytes, 1).rx == 9000);
    CHECK(table.resets() == 1);
}

TEST_CASE("a connection that two dumps in a row do not list is forgotten", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1, 1), f.inventory);
    table.dumped(TableFixture::entry(2, "192.168.1.10", "8.8.4.4", 1, 1), f.inventory);
    table.endDump();
    CHECK(table.size() == 2);
    // A dump may skip an entry, which then stays.
    table.beginDump();
    table.dumped(TableFixture::entry(2, "192.168.1.10", "8.8.4.4", 1, 1), f.inventory);
    table.endDump();
    CHECK(table.size() == 2);
    // When it is listed again, only what is new counts.
    table.take();
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 4, 1), f.inventory);
    table.dumped(TableFixture::entry(2, "192.168.1.10", "8.8.4.4", 1, 1), f.inventory);
    table.endDump();
    CHECK(of(table.take(), 1).tx == 3);

    // Missed by two dumps, it is gone and counts in full when it comes back.
    for (int i = 0; i < 2; ++i) {
        table.beginDump();
        table.dumped(TableFixture::entry(2, "192.168.1.10", "8.8.4.4", 1, 1), f.inventory);
        table.endDump();
    }
    CHECK(table.size() == 1);
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 4, 1), f.inventory);
    table.endDump();
    CHECK(of(table.take(), 1).tx == 4);
}

TEST_CASE("a destroyed connection gives its final bytes and is forgotten", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1000, 5000), f.inventory);
    table.endDump();
    table.take();
    table.destroyed(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1200, 5300), f.inventory);
    const auto bytes = table.take();
    CHECK(of(bytes, 1).tx == 200);
    CHECK(of(bytes, 1).rx == 300);
    CHECK(table.size() == 0);
}

TEST_CASE("a destroyed connection that was not seen gives all its bytes", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.destroyed(TableFixture::entry(9, "192.168.1.10", "8.8.8.8", 70, 80), f.inventory);
    const auto bytes = table.take();
    CHECK(of(bytes, 1).tx == 70);
    CHECK(of(bytes, 1).rx == 80);
    CHECK(table.size() == 0);
}

TEST_CASE("the bytes of one period add up per device", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 10, 1), f.inventory);
    table.dumped(TableFixture::entry(2, "192.168.1.10", "8.8.4.4", 20, 2), f.inventory);
    table.dumped(TableFixture::entry(3, "192.168.1.20", "8.8.4.4", 5, 5), f.inventory);
    table.endDump();
    const auto bytes = table.take();
    REQUIRE(bytes.size() == 2);
    CHECK(of(bytes, 1).tx == 30);
    CHECK(of(bytes, 1).rx == 3);
    CHECK(of(bytes, 2).tx == 5);
}

TEST_CASE("a new connection over the capacity is dropped and counted", "[traffic]") {
    TableFixture f;
    ConnectionTable table(2);
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 1, 1), f.inventory);
    table.dumped(TableFixture::entry(2, "192.168.1.10", "8.8.8.8", 1, 1), f.inventory);
    table.dumped(TableFixture::entry(3, "192.168.1.10", "8.8.8.8", 1, 1), f.inventory);
    table.endDump();
    CHECK(table.size() == 2);
    CHECK(table.dropped() == 1);
    CHECK(of(table.take(), 1).tx == 2);
    // A known connection still counts when the table is full, a destroyed unknown one does too.
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "8.8.8.8", 4, 1), f.inventory);
    table.dumped(TableFixture::entry(2, "192.168.1.10", "8.8.8.8", 1, 1), f.inventory);
    table.endDump();
    table.destroyed(TableFixture::entry(3, "192.168.1.10", "8.8.8.8", 7, 0), f.inventory);
    CHECK(of(table.take(), 1).tx == 3 + 7);
    CHECK(table.dropped() == 1);
}

}  // namespace
}  // namespace marmot
