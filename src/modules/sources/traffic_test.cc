#include "modules/sources/traffic.h"

#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>  // NOLINT(misc-include-cleaner)

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/series.h"
#include "core/subject.h"
#include "openwrt/netlink.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/netlink_socket_test.h"
#include "tests/support/run_loop.h"

namespace marmot {

/// Gives the tests the message handler of the source.
struct TrafficSourceTest {
    /// Starts @p source without the multicast groups, which need the right to administer the
    /// network. A dump request is then refused by the kernel for the same reason.
    static std::expected<void, std::string> start(TrafficSource& source, Context& context) {
        return source.startWith(context, {});
    }

    /// Hands the source a message as if the kernel had sent it, as a reply to the running request
    /// unless @p seq says otherwise.
    static void feed(TrafficSource& source, uint16_t type, const std::vector<std::byte>& bytes,
                     std::optional<uint32_t> seq = std::nullopt) {
        source.onMessage(
            NetlinkMessage{.type = type, .payload = bytes, .seq = seq.value_or(source.dump_seq_)});
    }

    /// Returns the sequence number of the running request.
    static uint32_t dumpSeq(const TrafficSource& source) { return source.dump_seq_; }

    /// Makes the requests of the source fail.
    static void breakSending(TrafficSource& source) {
        NetlinkSocketTest::breakSending(*source.socket_);
    }

    /// Hands the socket of the source a datagram as if the kernel had sent it.
    static void receive(TrafficSource& source, const std::vector<std::byte>& bytes) {
        NetlinkSocketTest::receive(*source.socket_, bytes);
    }
};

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

TEST_CASE("a connection of two devices counts for both", "[traffic]") {
    TableFixture f;
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "192.168.1.20", 10, 20), f.inventory);
    table.endDump();
    const auto bytes = table.take();
    REQUIRE(bytes.size() == 2);
    CHECK(of(bytes, 1).tx == 10);
    CHECK(of(bytes, 1).rx == 20);
    CHECK(of(bytes, 2).rx == 10);
    CHECK(of(bytes, 2).tx == 20);
}

TEST_CASE("a connection between two addresses of one device counts once", "[traffic]") {
    TableFixture f;
    f.inventory.neighborSeen(TableFixture::mac(1), TableFixture::ip("192.168.1.11"), "br-lan");
    ConnectionTable table;
    table.beginDump();
    table.dumped(TableFixture::entry(1, "192.168.1.10", "192.168.1.11", 10, 20), f.inventory);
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

/// The types of the messages of conntrack.
constexpr uint16_t kNew = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW;
constexpr uint16_t kDelete = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;

/// A Core on manual time with the device 1 (10.10.10.10) in it, for the source to run in.
struct Env {
    /// Creates the loop, the Core and the device.
    Env()
        : loop(Uloop::create().value()),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()),
          context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}} {
        core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        core.inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("10.0.0.0/8").value_or(IpPrefix{})},
                           .members = {}});
        core.inventory.neighborSeen(TableFixture::mac(1), TableFixture::ip("10.10.10.10"),
                                    "br-lan");
    }

    /// Feeds a connection of the device 1 to @p source as part of a dump.
    static void dumped(TrafficSource& source, uint32_t id, uint64_t orig, uint64_t reply) {
        TrafficSourceTest::feed(
            source, kNew, payload(Message{.id = id, .orig_bytes = orig, .reply_bytes = reply}));
    }

    /// Ends the dump of @p source.
    static void done(TrafficSource& source) { TrafficSourceTest::feed(source, NLMSG_DONE, {}); }

    /// Ends the dump of @p source as the request with the sequence number @p seq.
    static void done(TrafficSource& source, uint32_t seq) {
        TrafficSourceTest::feed(source, NLMSG_DONE, {}, seq);
    }

    /// Ends the dump of @p source with an error of the kernel.
    static void failed(TrafficSource& source) {
        std::vector<std::byte> error;
        put<int32_t>(error, -ENOMEM);
        TrafficSourceTest::feed(source, NLMSG_DONE, error);
    }

    std::unique_ptr<Uloop> loop;             ///< Global in libubox.
    test::ManualClock clock;                 ///< Time of the Core and the source.
    test::ManualTimerFactory timers{clock};  ///< Timers of the Core and the source.
    Core core;                               ///< Receives the observations.
    Context context;                         ///< What the source runs with.
};

/// Returns a datagram of the kernel with one message of the type @p type, the sequence number
/// @p seq and the payload @p body.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::vector<std::byte> datagram(uint16_t type, uint32_t seq, const std::vector<std::byte>& body) {
    nlmsghdr header{};
    header.nlmsg_len = NLMSG_LENGTH(static_cast<uint32_t>(body.size()));
    header.nlmsg_type = type;
    header.nlmsg_seq = seq;
    std::vector<std::byte> out(NLMSG_ALIGN(header.nlmsg_len));
    std::memcpy(out.data(), &header, sizeof(header));
    std::ranges::copy(body, out.begin() + NLMSG_HDRLEN);
    return out;
}

/// Returns the last value of the series @p id of @p source, or -1 if there is none.
double lastOf(const TrafficSource& source, std::string_view id) {
    const Series* series = source.series(id);
    const auto last = series != nullptr ? series->last() : std::nullopt;
    return last ? last->value : -1;
}

TEST_CASE("the kernel answers the first dump or refuses it, and a tick says so", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    CHECK(source.status().state == ModuleState::kRunning);
    CHECK(source.status().counters["dumps"] == 1);
    REQUIRE(test::runUntil([&] {
        ModuleStatus status = source.status();
        return status.counters["dumps_done"] == 1 || status.counters["kernel_errors"] >= 1;
    }));
    if (source.status().counters["dumps_done"] == 0) {
        // Without the right to dump, the kernel refuses and the dump never ends.
        CHECK(source.status().message.empty());
        env.timers.advance(TrafficSource::kDumpInterval);
        CHECK(source.status().counters["dumps"] == 2);
        CHECK(source.status().message.contains("kmod-nf-conntrack-netlink"));
    }
    CHECK(source.status().counters["malformed"] == 0);
}

TEST_CASE("the source starts or says that it needs the netlink of conntrack", "[traffic]") {
    Env env;
    TrafficSource source;
    // Joining the group of the destroyed connections needs the right to administer the network.
    const auto started = source.start(env.context);
    if (started) {
        CHECK(source.status().state == ModuleState::kRunning);
        source.stop();
    } else {
        CHECK(started.error().contains("kmod-nf-conntrack-netlink"));
        CHECK(source.status().state == ModuleState::kStopped);
    }
}

TEST_CASE("the first dump seeds the table and gives no rates", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    CHECK(source.status().counters["connections"] == 1);
    CHECK(source.status().counters["dumps_done"] == 1);
    CHECK(source.status().last_data.has_value());
    CHECK(source.seriesIds().empty());
}

TEST_CASE("the next dump gives the rates of the bytes per second", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);

    env.timers.advance(TrafficSource::kDumpInterval);
    CHECK(source.status().counters["dumps"] == 2);
    Env::dumped(source, 1, 7000, 11000);
    Env::done(source);
    const std::string mac = TableFixture::mac(1).toString();
    CHECK(source.seriesIds() == std::vector<std::string>{mac + "/rx", mac + "/tx"});
    CHECK(lastOf(source, mac + "/tx") == 100);
    CHECK(lastOf(source, mac + "/rx") == 100);
    const Series* series = source.series(mac + "/rx");
    REQUIRE(series != nullptr);
    // One tier of a day at 5 min.
    const auto day = series->query(env.clock.monotonicNow() - std::chrono::hours{24},
                                   env.clock.monotonicNow(), 1000);
    CHECK(day.step == std::chrono::minutes{5});
}

TEST_CASE("the first dump publishes nothing and the next one the rates", "[traffic]") {
    Env env;
    std::vector<TrafficSample> samples;
    const Subscription sub = env.core.bus.subscribe<TrafficSample>(
        [&](const TrafficSample& sample) { samples.push_back(sample); });
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    CHECK(samples.empty());

    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 7000, 11000);
    Env::done(source);
    REQUIRE(samples.size() == 1);
    CHECK(samples[0].seconds == 60);
    const std::vector<DeviceRate>& devices = samples[0].devices;
    REQUIRE(devices.size() == 1);
    CHECK((devices[0].mac == TableFixture::mac(1) && devices[0].tx_bytes_per_s == 100 &&
           devices[0].rx_bytes_per_s == 100));
}

TEST_CASE("a quiet device is in the sample with a 0", "[traffic]") {
    Env env;
    std::vector<TrafficSample> samples;
    const Subscription sub = env.core.bus.subscribe<TrafficSample>(
        [&](const TrafficSample& sample) { samples.push_back(sample); });
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 7000, 11000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 7000, 11000);
    Env::done(source);
    REQUIRE(samples.size() == 2);
    REQUIRE(samples[1].devices.size() == 1);
    CHECK(samples[1].devices[0].tx_bytes_per_s == 0);
}

TEST_CASE("a quiet minute is a 0 and not a gap", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 7000, 5000);
    Env::done(source);
    const std::string mac = TableFixture::mac(1).toString();
    CHECK(lastOf(source, mac + "/tx") == 100);
    CHECK(lastOf(source, mac + "/rx") == 0);

    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 7000, 5000);
    Env::done(source);
    CHECK(lastOf(source, mac + "/tx") == 0);

    // Counters that went back are those of a reused id, and count as a reset.
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 10, 10);
    Env::done(source);
    CHECK(source.status().counters["resets"] == 1);
}

TEST_CASE("a connection that ends adds its last bytes to the minute", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::dumped(source, 2, 10, 10);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    TrafficSourceTest::feed(source, kDelete,
                            payload(Message{.id = 1, .orig_bytes = 4000, .reply_bytes = 5000}));
    CHECK(source.status().counters["destroy_events"] == 1);
    Env::dumped(source, 2, 10, 10);
    Env::done(source);
    CHECK(source.status().counters["connections"] == 1);
    CHECK(lastOf(source, TableFixture::mac(1).toString() + "/tx") == 50);
}

TEST_CASE("a device that left the Inventory loses its series", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 2000, 5000);
    Env::done(source);
    REQUIRE(source.seriesIds().size() == 2);

    env.core.inventory.forgetDevice(TableFixture::mac(1));
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 3000, 5000);
    Env::done(source);
    CHECK(source.seriesIds().empty());
    CHECK(source.series(TableFixture::mac(1).toString() + "/tx") == nullptr);
}

TEST_CASE("only the series of the devices are found", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 2000, 5000);
    Env::done(source);
    const std::string mac = TableFixture::mac(1).toString();
    CHECK(source.series(mac + "/rx") != nullptr);
    CHECK(source.series(mac + "/up") == nullptr);
    CHECK(source.series(mac) == nullptr);
    CHECK(source.series("02:00:00:00:00:09/rx") == nullptr);
    CHECK(source.series("nonsense/rx") == nullptr);
}

TEST_CASE("messages without counters are counted and the status says accounting is off",
          "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    TrafficSourceTest::feed(source, kNew, payload(Message{.orig = false, .reply = false}));
    Env::done(source);
    CHECK(source.status().counters["no_counters"] == 1);
    CHECK(source.status().counters["malformed"] == 0);
    CHECK(source.status().message.contains("nf_conntrack_acct"));

    // The next dump has counters again.
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 1, 1);
    Env::done(source);
    CHECK(source.status().message.empty());
}

TEST_CASE("damaged messages and other types are not counted as connections", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    TrafficSourceTest::feed(source, kNew, std::vector<std::byte>(2));
    TrafficSourceTest::feed(source, kDelete, {});
    TrafficSourceTest::feed(source, NLMSG_ERROR, std::vector<std::byte>(8));
    CHECK(source.status().counters["malformed"] == 2);
    CHECK(source.status().counters["connections"] == 0);
    CHECK(source.status().counters["destroy_events"] == 1);
}

TEST_CASE("a tick before the end of a dump asks again and forgets nothing", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::dumped(source, 2, 10, 10);
    Env::done(source);

    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 2000, 5000);
    // The dump has not ended, so the next tick asks for it again and says so.
    env.timers.advance(TrafficSource::kDumpInterval);
    CHECK(source.status().counters["dumps"] == 3);
    CHECK(source.status().message.contains("did not answer"));
    Env::dumped(source, 2, 10, 10);
    Env::done(source);
    CHECK(source.status().message.empty());
    CHECK(source.status().counters["connections"] == 2);
    CHECK(source.status().counters["resets"] == 0);
    // The 1000 bytes since the first dump over its 120 seconds.
    CHECK(lastOf(source, TableFixture::mac(1).toString() + "/tx") == 1000.0 / 120);

    // The next dump counts from the last sight, not from zero.
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 3000, 5000);
    Env::done(source);
    CHECK(lastOf(source, TableFixture::mac(1).toString() + "/tx") == 1000.0 / 60);
}

TEST_CASE("a failed dump takes no rate and the next one covers the whole time", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);

    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 1600, 5000);
    Env::failed(source);
    CHECK(source.status().message == "the conntrack dump failed");
    CHECK(source.status().counters["dumps_done"] == 1);
    CHECK(source.seriesIds().empty());

    // The 2000 bytes since the first dump are counted once, over its 120 seconds.
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 3000, 5000);
    CHECK(source.status().message == "the conntrack dump failed");
    Env::done(source);
    CHECK(source.status().message.empty());
    CHECK(source.status().counters["dumps_done"] == 2);
    CHECK(lastOf(source, TableFixture::mac(1).toString() + "/tx") == 2000.0 / 120);
}

TEST_CASE("repeated failures forget no connection and a good dump recovers", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::dumped(source, 2, 10, 10);
    Env::done(source);

    // The dumps do not list the connection 2, which a complete dump drops after the second miss.
    for (int i = 0; i < 3; ++i) {
        env.timers.advance(TrafficSource::kDumpInterval);
        Env::dumped(source, 1, 1000, 5000);
        Env::failed(source);
        CHECK(source.status().message == "the conntrack dump failed");
    }
    CHECK(source.status().counters["connections"] == 2);

    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    CHECK(source.status().message.empty());
    // That was the first miss of the generation that the failures kept open.
    CHECK(source.status().counters["connections"] == 2);
    CHECK(source.status().counters["resets"] == 0);
}

TEST_CASE("the rate is over the time that really passed", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    env.clock.advance(std::chrono::seconds{30});
    Env::dumped(source, 1, 10000, 5000);
    Env::done(source);
    CHECK(lastOf(source, TableFixture::mac(1).toString() + "/tx") == 100);
}

TEST_CASE("a connection that ends during a dump is counted once", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 2000, 5000);
    TrafficSourceTest::feed(source, kDelete,
                            payload(Message{.id = 1, .orig_bytes = 4000, .reply_bytes = 5000}));
    Env::done(source);
    CHECK(source.status().counters["connections"] == 0);
    CHECK(lastOf(source, TableFixture::mac(1).toString() + "/tx") == 50);
}

TEST_CASE("the replies of a request that was asked for again are stale", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    const std::string tx = TableFixture::mac(1).toString() + "/tx";

    // The next request is not answered in time and is made again.
    env.timers.advance(TrafficSource::kDumpInterval);
    const uint32_t old_seq = TrafficSourceTest::dumpSeq(source);
    env.clock.advance(std::chrono::seconds{20});
    env.timers.advance(TrafficSource::kDumpInterval);
    const uint32_t seq = TrafficSourceTest::dumpSeq(source);
    REQUIRE(seq != old_seq);

    // A late entry of the old request and its end change nothing.
    TrafficSourceTest::feed(
        source, kNew, payload(Message{.id = 1, .orig_bytes = 90000, .reply_bytes = 5000}), old_seq);
    Env::done(source, old_seq);
    CHECK(source.status().counters["dumps_done"] == 1);
    CHECK(source.seriesIds().empty());

    Env::dumped(source, 1, 2000, 5000);
    Env::done(source);
    CHECK(source.status().counters["dumps_done"] == 2);
    // The 1000 bytes since the first dump over its 140 seconds.
    CHECK(lastOf(source, tx) == 1000.0 / 140);

    // A second end of either request is ignored, though the time went on.
    env.clock.advance(std::chrono::seconds{5});
    Env::done(source, seq);
    Env::done(source, old_seq);
    CHECK(source.status().counters["dumps_done"] == 2);
    CHECK(lastOf(source, tx) == 1000.0 / 140);
}

TEST_CASE("a connection that ended is counted whatever request is running", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    // No request runs, and the event of an ended connection still counts.
    TrafficSourceTest::feed(source, kDelete,
                            payload(Message{.id = 1, .orig_bytes = 4000, .reply_bytes = 5000}), 0);
    CHECK(source.status().counters["destroy_events"] == 1);
    CHECK(source.status().counters["connections"] == 0);
}

TEST_CASE("a request that cannot be sent keeps the one that is pending", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);

    env.timers.advance(TrafficSource::kDumpInterval);
    const uint32_t seq = TrafficSourceTest::dumpSeq(source);
    Env::dumped(source, 1, 2000, 5000);
    TrafficSourceTest::breakSending(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    CHECK(source.status().message.contains("cannot send"));
    CHECK(TrafficSourceTest::dumpSeq(source) == seq);

    // The end of the pending request is still handled.
    Env::done(source, seq);
    CHECK(source.status().counters["dumps_done"] == 2);
    CHECK(source.status().message.empty());
}

TEST_CASE("an error reply to a request does not end its dump", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    const uint32_t seq = TrafficSourceTest::dumpSeq(source);

    // The kernel answers with ENOBUFS when the first fill hits a full buffer, and the dump
    // stays pending. The socket counts the error and does not pass it on.
    std::vector<std::byte> error;
    put<int32_t>(error, -ENOBUFS);
    nlmsghdr request{};
    request.nlmsg_seq = seq;
    put<nlmsghdr>(error, request);
    TrafficSourceTest::receive(source, datagram(NLMSG_ERROR, seq, error));
    const uint64_t errors = source.status().counters["kernel_errors"];
    CHECK(errors >= 1);
    CHECK(source.status().counters["dumps_done"] == 0);

    TrafficSourceTest::receive(source, datagram(kNew, seq, payload(Message{})));
    TrafficSourceTest::receive(source, datagram(NLMSG_DONE, seq, {}));
    CHECK(source.status().counters["dumps_done"] == 1);
    CHECK(source.status().counters["connections"] == 1);
    CHECK(source.status().counters["kernel_errors"] == errors);
}

TEST_CASE("a stopped source is empty and has no timer", "[traffic]") {
    Env env;
    TrafficSource source;
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    CHECK(source.alertTypes().empty());
    source.reload(ModuleConfig{});
    Env::dumped(source, 1, 1000, 5000);
    Env::done(source);
    env.timers.advance(TrafficSource::kDumpInterval);
    Env::dumped(source, 1, 2000, 5000);
    Env::done(source);
    source.stop();
    CHECK(source.status().state == ModuleState::kStopped);
    CHECK(source.seriesIds().empty());
    CHECK(source.status().counters["connections"] == 0);
    env.timers.advance(TrafficSource::kDumpInterval);
    CHECK(source.status().counters["dumps"] == 2);
    // It starts afresh: the first dump seeds again.
    REQUIRE(TrafficSourceTest::start(source, env.context).has_value());
    Env::dumped(source, 1, 3000, 5000);
    Env::done(source);
    CHECK(source.seriesIds().empty());
}

TEST_CASE("the source provides the traffic samples", "[traffic]") {
    const TrafficSource source;
    CHECK(source.inputs() == std::vector<Input>{Input::kTrafficSamples});
}

}  // namespace
}  // namespace marmot
