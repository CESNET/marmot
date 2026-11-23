#include "modules/sources/neighbors.h"

#include <linux/neighbour.h>
#include <linux/netlink.h>    // NOLINT(misc-include-cleaner)
#include <linux/rtnetlink.h>  // NOLINT(misc-include-cleaner)
#include <net/if.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "core/tuning.h"
#include "openwrt/netlink.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/run_loop.h"

namespace marmot {

/// Gives the tests the message handler of the source.
struct NeighborsSourceTest {
    /// Hands the source a message as if the kernel had sent it.
    static void feed(NeighborsSource& source, uint16_t type, const std::vector<std::byte>& bytes,
                     uint32_t seq = 0) {
        source.onMessage(NetlinkMessage{.type = type, .payload = bytes, .seq = seq});
    }

    /// Returns the sequence number of the request of the running dump.
    static uint32_t dumpSeq(const NeighborsSource& source) { return source.dump_seq_; }
};

namespace {

using std::chrono::milliseconds;

/// Appends the bytes of @p value in native order.
template <typename T>
void put(std::vector<std::byte>& out, T value) {
    std::array<std::byte, sizeof(T)> bytes{};
    std::memcpy(bytes.data(), &value, sizeof(T));
    out.insert(out.end(), bytes.begin(), bytes.end());
}

/// Appends an attribute of type @p type with @p size bytes of value, padded.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void attr(std::vector<std::byte>& out, uint16_t type, size_t size, uint8_t fill) {
    put<uint16_t>(out, static_cast<uint16_t>(4 + size));
    put<uint16_t>(out, type);
    out.insert(out.end(), size, static_cast<std::byte>(fill));
    while (out.size() % 4 != 0) {
        out.push_back(std::byte{0});
    }
}

/// The address family of the entries that the bridge announces (AF_BRIDGE of Linux).
constexpr uint8_t kAfBridge = 7;

/// Half of the default offline time of the Inventory less one dump interval, from when a device
/// is probed.
constexpr Duration kDefaultProbeAfter = std::chrono::minutes{4};

/// What a test varies in an entry.
struct Entry {
    uint16_t state = NUD_REACHABLE;  ///< The state of the entry.
    int32_t ifindex = 2;             ///< The interface.
    size_t mac_size = 6;             ///< Size of the link-layer address, 0 for none.
    uint8_t mac_first = 0x02;        ///< First byte of the MAC, the others are 0x11.
    size_t dst_size = 4;             ///< Size of the network-layer address, 0 for none.
    uint8_t family = AF_INET;        ///< The address family of the entry.
};

/// Returns the payload of an RTM_NEWNEIGH message for @p entry.
std::vector<std::byte> payload(const Entry& entry) {
    std::vector<std::byte> bytes;
    put<uint8_t>(bytes, entry.family);
    put<uint8_t>(bytes, 0);
    put<uint16_t>(bytes, 0);
    put<int32_t>(bytes, entry.ifindex);
    put<uint16_t>(bytes, entry.state);
    put<uint8_t>(bytes, 0);
    put<uint8_t>(bytes, 1);
    if (entry.dst_size != 0) {
        attr(bytes, NDA_DST, entry.dst_size, 0x0a);
    }
    if (entry.mac_size != 0) {
        const size_t start = bytes.size() + 4;
        attr(bytes, NDA_LLADDR, entry.mac_size, 0x11);
        bytes[start] = static_cast<std::byte>(entry.mac_first);
    }
    return bytes;
}

TEST_CASE("a reachable entry gives an observation", "[neighbors]") {
    const auto bytes = payload(Entry{});
    const auto result = parseNeighbor(bytes);
    REQUIRE(result.has_value());
    const NeighborObservation observation = result.value_or(NeighborObservation{});
    CHECK(observation.mac.bytes == std::array<uint8_t, 6>{0x02, 0x11, 0x11, 0x11, 0x11, 0x11});
    CHECK(observation.ip.toString() == "10.10.10.10");
    CHECK(observation.ifindex == 2);
}

TEST_CASE("an IPv6 entry gives an IPv6 address", "[neighbors]") {
    const auto bytes = payload(Entry{.dst_size = 16, .family = AF_INET6});
    const auto result = parseNeighbor(bytes);
    REQUIRE(result.has_value());
    const NeighborObservation observation = result.value_or(NeighborObservation{});
    CHECK(observation.ip.v6);
    CHECK(observation.ip.bytes[15] == 0x0a);
}

TEST_CASE("only reachable counts, the other states do not", "[neighbors]") {
    const std::array<uint16_t, 2> live = {NUD_REACHABLE, NUD_REACHABLE | NUD_PERMANENT};
    for (const uint16_t state : live) {
        CHECK(parseNeighbor(payload(Entry{.state = state})).has_value());
    }
    // DELAY and PROBE are what the probe of a watched device leaves behind, not a reply.
    const std::array<uint16_t, 8> dead = {NUD_DELAY,      NUD_PROBE, NUD_STALE,     NUD_FAILED,
                                          NUD_INCOMPLETE, NUD_NOARP, NUD_PERMANENT, NUD_NONE};
    for (const uint16_t state : dead) {
        const auto result = parseNeighbor(payload(Entry{.state = state}));
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == NeighborReject::kIgnored);
    }
}

TEST_CASE("an entry of the bridge is ignored", "[neighbors]") {
    // The bridge announces its FDB entries to the same group, even with a destination.
    const auto result = parseNeighbor(payload(Entry{.family = kAfBridge}));
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == NeighborReject::kIgnored);
    CHECK(parseNeighbor(payload(Entry{.dst_size = 0, .family = AF_UNSPEC})).error() ==
          NeighborReject::kIgnored);
}

TEST_CASE("a multicast or zero MAC address is ignored", "[neighbors]") {
    const auto multicast = parseNeighbor(payload(Entry{.mac_first = 0x01}));
    REQUIRE_FALSE(multicast.has_value());
    CHECK(multicast.error() == NeighborReject::kIgnored);

    // All bytes zero: the first byte is the one that the helper sets, the rest are 0x11.
    std::vector<std::byte> zero = payload(Entry{});
    std::fill(zero.end() - 8, zero.end(), std::byte{0});
    const auto result = parseNeighbor(zero);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == NeighborReject::kIgnored);
}

TEST_CASE("odd sizes and truncation are malformed", "[neighbors]") {
    for (const Entry& entry :
         {Entry{.mac_size = 8}, Entry{.mac_size = 5}, Entry{.mac_size = 0}, Entry{.dst_size = 5},
          Entry{.dst_size = 0}, Entry{.ifindex = 0}, Entry{.ifindex = -3}, Entry{.dst_size = 16},
          Entry{.dst_size = 4, .family = AF_INET6}}) {
        const auto result = parseNeighbor(payload(entry));
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == NeighborReject::kMalformed);
    }
    std::vector<std::byte> bytes = payload(Entry{});
    SECTION("a payload shorter than the header") { bytes.resize(7); }
    SECTION("an attribute cut in the middle") { bytes.resize(bytes.size() - 3); }
    const auto result = parseNeighbor(bytes);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == NeighborReject::kMalformed);
}

/// What a test varies in an FDB entry.
struct Fdb {
    uint16_t state = NUD_REACHABLE;  ///< The state of the entry.
    int32_t ifindex = 3;             ///< The port.
    size_t mac_size = 6;             ///< Size of the link-layer address, 0 for none.
    uint8_t mac_first = 0x02;        ///< First byte of the MAC, the others are 0x11.
    size_t master_size = 4;          ///< Size of the master, 0 for none.
    uint8_t master = 9;              ///< Every byte of the index of the master, 0x09090909.
    uint8_t family = kAfBridge;      ///< The address family of the entry.
    uint8_t flags = 0;               ///< The flags, none for an entry learned by the bridge.
};

/// Returns the payload of an RTM_NEWNEIGH message of the bridge for @p fdb.
std::vector<std::byte> fdbPayload(const Fdb& fdb) {
    std::vector<std::byte> bytes;
    put<uint8_t>(bytes, fdb.family);
    put<uint8_t>(bytes, 0);
    put<uint16_t>(bytes, 0);
    put<int32_t>(bytes, fdb.ifindex);
    put<uint16_t>(bytes, fdb.state);
    put<uint8_t>(bytes, fdb.flags);
    put<uint8_t>(bytes, 0);
    if (fdb.mac_size != 0) {
        const size_t start = bytes.size() + 4;
        attr(bytes, NDA_LLADDR, fdb.mac_size, 0x11);
        bytes[start] = static_cast<std::byte>(fdb.mac_first);
    }
    if (fdb.master_size != 0) {
        attr(bytes, NDA_MASTER, fdb.master_size, fdb.master);
    }
    return bytes;
}

TEST_CASE("a reachable entry of the bridge gives the MAC and the port", "[neighbors]") {
    const auto result = parseFdb(fdbPayload(Fdb{}));
    REQUIRE(result.has_value());
    const FdbObservation observation = result.value_or(FdbObservation{});
    CHECK(observation.mac.bytes == std::array<uint8_t, 6>{0x02, 0x11, 0x11, 0x11, 0x11, 0x11});
    CHECK(observation.ifindex == 3);
    // The master is optional.
    CHECK(parseFdb(fdbPayload(Fdb{.master_size = 0})).has_value());
    // An entry that the hardware learned and the bridge took over.
    CHECK(parseFdb(fdbPayload(Fdb{.flags = NTF_EXT_LEARNED | NTF_OFFLOADED})).has_value());
}

TEST_CASE("only a reachable entry of the bridge counts", "[neighbors]") {
    const std::array<uint16_t, 5> others = {NUD_PERMANENT, NUD_NOARP, NUD_STALE, NUD_NONE,
                                            NUD_DELAY};
    for (const uint16_t state : others) {
        const auto result = parseFdb(fdbPayload(Fdb{.state = state}));
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == NeighborReject::kIgnored);
    }
    // An entry of the hardware table of a port is not the one of the bridge.
    const auto hardware = parseFdb(fdbPayload(Fdb{.flags = NTF_SELF}));
    REQUIRE_FALSE(hardware.has_value());
    CHECK(hardware.error() == NeighborReject::kIgnored);
    // An entry of the family of IP is not for this parser.
    const auto ip = parseFdb(payload(Entry{}));
    REQUIRE_FALSE(ip.has_value());
    CHECK(ip.error() == NeighborReject::kIgnored);
}

TEST_CASE("an entry on the bridge device itself is ignored", "[neighbors]") {
    const auto own = parseFdb(fdbPayload(Fdb{.ifindex = 0x09090909}));
    REQUIRE_FALSE(own.has_value());
    CHECK(own.error() == NeighborReject::kIgnored);
    // A master of an odd size says nothing.
    CHECK(parseFdb(fdbPayload(Fdb{.ifindex = 3, .master_size = 2})).has_value());
}

TEST_CASE("a multicast or zero MAC address of the bridge is ignored", "[neighbors]") {
    const auto multicast = parseFdb(fdbPayload(Fdb{.mac_first = 0x01}));
    REQUIRE_FALSE(multicast.has_value());
    CHECK(multicast.error() == NeighborReject::kIgnored);
    std::vector<std::byte> zero = fdbPayload(Fdb{.master_size = 0});
    std::fill(zero.end() - 8, zero.end(), std::byte{0});
    const auto result = parseFdb(zero);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == NeighborReject::kIgnored);
}

TEST_CASE("odd sizes and truncation of the bridge are malformed", "[neighbors]") {
    for (const Fdb& fdb : {Fdb{.mac_size = 8}, Fdb{.mac_size = 5}, Fdb{.mac_size = 0},
                           Fdb{.ifindex = 0}, Fdb{.ifindex = -3}}) {
        const auto result = parseFdb(fdbPayload(fdb));
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == NeighborReject::kMalformed);
    }
    std::vector<std::byte> bytes = fdbPayload(Fdb{});
    SECTION("a payload shorter than the header") { bytes.resize(7); }
    SECTION("an attribute cut in the middle") { bytes.resize(bytes.size() - 3); }
    const auto result = parseFdb(bytes);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == NeighborReject::kMalformed);
}

/// An Inventory on manual time with the monitored network `lan` (br-lan, 192.168.1.1/24 and
/// fd00::1/64).
struct ProbeFixture {
    /// Creates the Inventory.
    ProbeFixture() : inventory(clock, bus, Limits{.max_devices = 100}) {
        inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {prefix("192.168.1.1/24"), prefix("fd00::1/64")},
                           .members = {}});
    }

    /// Parses @p text, which is a valid prefix.
    static IpPrefix prefix(std::string_view text) {
        return IpPrefix::parse(text).value_or(IpPrefix{});
    }

    /// Parses @p text, which is a valid address.
    static IpAddr ip(std::string_view text) { return IpAddr::parse(text).value_or(IpAddr{}); }

    /// Returns the MAC address number @p last.
    static MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}}; }

    /// Sees device @p last with the address @p address and annotates it.
    void see(uint8_t last, std::string_view address, bool watched = true) {
        seen(last, address);
        inventory.annotate(mac(last),
                           UserAnnotation{.name = "", .watched = watched, .description = ""});
    }

    /// Sees device @p last with the address @p address on the bridge.
    void seen(uint8_t last, std::string_view address) {
        inventory.neighborSeen(mac(last), ip(address), "br-lan");
    }

    /// Returns what is probed now.
    std::vector<ProbeTarget> targets() const {
        return probeTargets(inventory, clock.monotonicNow());
    }

    test::ManualClock clock;  ///< Time of the Inventory.
    EventBus bus;             ///< Receives the events of the Inventory.
    Inventory inventory;      ///< What is probed.
};

TEST_CASE("a watched device that was not seen for a while is probed", "[neighbors]") {
    ProbeFixture f;
    f.see(1, "192.168.1.20");
    CHECK(f.targets().empty());
    f.clock.advance(kDefaultProbeAfter);
    CHECK(f.targets().empty());
    f.clock.advance(std::chrono::seconds{1});
    const auto targets = f.targets();
    REQUIRE(targets.size() == 1);
    CHECK(targets[0].ip.toString() == "192.168.1.20");
    CHECK(targets[0].netdev == "br-lan");

    // A new observation starts the time again.
    f.seen(1, "192.168.1.20");
    CHECK(f.targets().empty());
}

TEST_CASE("only a watched device that exists is probed", "[neighbors]") {
    ProbeFixture f;
    f.see(1, "192.168.1.20", false);
    // An annotation without a device.
    f.inventory.annotate(ProbeFixture::mac(2),
                         UserAnnotation{.name = "", .watched = true, .description = ""});
    f.clock.advance(std::chrono::hours{1});
    CHECK(f.targets().empty());
}

TEST_CASE("the newest address in a monitored prefix that the device owns is probed",
          "[neighbors]") {
    ProbeFixture f;
    f.see(1, "192.168.1.20");
    // Outside the prefixes of the interface, so it is not probed even though it is the newest.
    f.seen(1, "fe80::1");
    f.clock.advance(std::chrono::hours{1});
    auto targets = f.targets();
    REQUIRE(targets.size() == 1);
    CHECK(targets[0].ip.toString() == "192.168.1.20");

    // A newer address that another device has taken is not owned any more.
    f.seen(1, "192.168.1.21");
    f.seen(2, "192.168.1.21");
    f.clock.advance(std::chrono::hours{1});
    targets = f.targets();
    REQUIRE(targets.size() == 1);
    CHECK(targets[0].ip.toString() == "192.168.1.20");

    // IPv6 works the same way, and the newest address wins.
    f.seen(1, "fd00::20");
    f.clock.advance(std::chrono::hours{1});
    targets = f.targets();
    REQUIRE(targets.size() == 1);
    CHECK(targets[0].ip.toString() == "fd00::20");
}

TEST_CASE("a device with no usable address is not probed", "[neighbors]") {
    ProbeFixture f;
    f.see(1, "192.168.1.20");
    // The address leaves the prefixes, for example when the network gets another one.
    f.inventory.interfaceState(InterfaceState{.network = "lan",
                                              .device = "br-lan",
                                              .up = true,
                                              .prefixes = {ProbeFixture::prefix("10.0.0.1/24")},
                                              .members = {}});
    f.clock.advance(std::chrono::hours{1});
    CHECK(f.targets().empty());
}

TEST_CASE("the time of a loaded device counts from the process start", "[neighbors]") {
    test::ManualClock clock;
    clock.advance(std::chrono::hours{10});
    EventBus bus;
    Inventory inventory(clock, bus, Limits{.max_devices = 100});
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(InterfaceState{.network = "lan",
                                            .device = "br-lan",
                                            .up = true,
                                            .prefixes = {ProbeFixture::prefix("192.168.1.1/24")},
                                            .members = {}});
    // The device was last seen long before this process started.
    Device loaded(ProbeFixture::mac(1));
    loaded.last_seen = clock.monotonicNow() - std::chrono::hours{5};
    loaded.addrs.restore(ProbeFixture::ip("192.168.1.20"), loaded.last_seen, loaded.last_seen);
    loaded.owned = {ProbeFixture::ip("192.168.1.20")};
    const bool restored = inventory.restoreDevice(std::move(loaded));
    REQUIRE(restored);
    inventory.annotate(ProbeFixture::mac(1),
                       UserAnnotation{.name = "", .watched = true, .description = ""});
    CHECK(probeTargets(inventory, clock.monotonicNow()).empty());
    clock.advance(kDefaultProbeAfter + std::chrono::seconds{1});
    CHECK(probeTargets(inventory, clock.monotonicNow()).size() == 1);
}

TEST_CASE("every watched device that was not seen is probed, however many", "[neighbors]") {
    ProbeFixture f;
    for (uint8_t i = 1; i <= 33; ++i) {
        f.see(i, "192.168.1." + std::to_string(i));
    }
    f.clock.advance(std::chrono::hours{1});
    const auto targets = f.targets();
    REQUIRE(targets.size() == 33);
    // The device that comes last in the annotations is not starved by the ones before it.
    CHECK(targets.back().ip.toString() == "192.168.1.33");
}

TEST_CASE("the probe comes at least one dump before the offline time", "[neighbors]") {
    ProbeFixture f;
    f.inventory.setTuning(Tuning{.offline_after = std::chrono::minutes{2}});
    f.see(1, "192.168.1.20");
    CHECK(f.targets().empty());
    // Probed at once, so a dump of 60 seconds still fits before the 2 minutes.
    f.clock.advance(std::chrono::seconds{1});
    CHECK(f.targets().size() == 1);

    f.inventory.setTuning(Tuning{.offline_after = std::chrono::minutes{10}});
    f.seen(2, "192.168.1.21");
    f.inventory.annotate(ProbeFixture::mac(2),
                         UserAnnotation{.name = "", .watched = true, .description = ""});
    f.clock.advance(std::chrono::minutes{4});
    CHECK(f.targets().size() == 1);
    f.clock.advance(std::chrono::seconds{1});
    CHECK(f.targets().size() == 2);
}

/// Returns the attributes in the body @p body of a probe, which follow the header.
std::vector<NetlinkAttr> probeAttrs(const std::vector<std::byte>& body) {
    return parseNetlinkAttrs(std::span(body).subspan(sizeof(ndmsg)))
        .value_or(std::vector<NetlinkAttr>{});
}

TEST_CASE("the probe asks the kernel to resolve the address on the interface", "[neighbors]") {
    const auto v4 = probeRequest(ProbeFixture::ip("192.168.1.20"), 7);
    REQUIRE(v4.size() == sizeof(ndmsg) + 8);
    ndmsg header{};
    std::memcpy(&header, v4.data(), sizeof(header));
    CHECK(header.ndm_family == AF_INET);
    CHECK(header.ndm_ifindex == 7);
    CHECK(header.ndm_state == NUD_NONE);
    CHECK(header.ndm_flags == NTF_USE);
    const auto attrs = probeAttrs(v4);
    REQUIRE(attrs.size() == 1);
    CHECK(attrs[0].type == NDA_DST);
    REQUIRE(attrs[0].data.size() == 4);
    CHECK(static_cast<uint8_t>(attrs[0].data[3]) == 20);

    const auto v6 = probeRequest(ProbeFixture::ip("fd00::20"), 9);
    REQUIRE(v6.size() == sizeof(ndmsg) + 20);
    std::memcpy(&header, v6.data(), sizeof(header));
    CHECK(header.ndm_family == AF_INET6);
    CHECK(header.ndm_ifindex == 9);
    const auto attrs6 = probeAttrs(v6);
    REQUIRE(attrs6.size() == 1);
    REQUIRE(attrs6[0].data.size() == 16);
    CHECK(static_cast<uint8_t>(attrs6[0].data[15]) == 0x20);
}

/// A Core on manual time, for a source to run in.
struct Env {
    /// Creates the loop and the Core.
    Env()
        : loop(Uloop::create().value()),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()),
          context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}} {}

    std::unique_ptr<Uloop> loop;             ///< Global in libubox.
    test::ManualClock clock;                 ///< Time of the Core and the source.
    test::ManualTimerFactory timers{clock};  ///< Timers of the Core and the source.
    Core core;                               ///< Receives the observations.
    Context context;                         ///< What the source runs with.
};

TEST_CASE("the source dumps the table at the start and every minute", "[neighbors]") {
    Env env;
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());
    CHECK(source.status().state == ModuleState::kRunning);
    CHECK(source.status().counters["dumps"] == 1);
    test::runFor(milliseconds{100});
    CHECK(source.status().message.empty());
    // The IPv6 dump followed the IPv4 one, and nothing was damaged.
    CHECK(source.status().counters["dumps_done"] == 1);
    CHECK(source.status().counters["malformed"] == 0);
    CHECK(source.status().counters["kernel_errors"] == 0);
    env.timers.advance(NeighborsSource::kDumpInterval);
    CHECK(source.status().counters["dumps"] == 2);
}

/// Runs the loop until the source has finished @p done dumps, or a second passed. Returns whether
/// it got there.
bool runUntilDone(const NeighborsSource& source, uint64_t done) {
    return test::runUntil([&] { return source.status().counters["dumps_done"] >= done; },
                          std::chrono::seconds{1});
}

/// Reports the state of the interface `lan` on `lo` to the Inventory of @p core.
void setLan(Core& core, bool up) {
    core.inventory.interfaceState(
        InterfaceState{.network = "lan", .device = "lo", .up = up, .prefixes = {}, .members = {}});
}

TEST_CASE("an interface that comes up makes the source dump the table", "[neighbors]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());
    REQUIRE(runUntilDone(source, 1));
    REQUIRE(source.status().counters["dumps_done"] == 1);

    setLan(env.core, true);
    CHECK(source.status().counters["dumps"] == 2);
    REQUIRE(runUntilDone(source, 2));
    CHECK(source.status().counters["dumps_done"] == 2);

    // Going down, or staying up, asks for nothing.
    setLan(env.core, true);
    setLan(env.core, false);
    CHECK(source.status().counters["dumps"] == 2);

    source.stop();
    setLan(env.core, true);
    CHECK(source.status().counters["dumps"] == 2);
}

TEST_CASE("a dump requested while one runs follows it once", "[neighbors]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());

    // The first dump has not ended, so the requests wait and make one more dump.
    setLan(env.core, true);
    setLan(env.core, false);
    setLan(env.core, true);
    CHECK(source.status().counters["dumps"] == 1);
    REQUIRE(runUntilDone(source, 2));
    CHECK(source.status().counters["dumps"] == 2);
    CHECK(source.status().counters["dumps_done"] == 2);
    test::runFor(milliseconds{100});
    CHECK(source.status().counters["dumps"] == 2);
}

TEST_CASE("the end of another dump does not move the running one on", "[neighbors]") {
    Env env;
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());
    const uint32_t seq = NeighborsSourceTest::dumpSeq(source);

    NeighborsSourceTest::feed(source, NLMSG_DONE, {}, seq + 1);
    NeighborsSourceTest::feed(source, NLMSG_DONE, {}, 0);
    CHECK(NeighborsSourceTest::dumpSeq(source) == seq);

    // An event of the kernel (sequence 0) is still a true observation.
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH, {}, 0);
    CHECK(source.status().counters["events"] == 1);
}

TEST_CASE("every dump step ends on its own reply and the last one ends the dump", "[neighbors]") {
    Env env;
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());
    uint32_t current = NeighborsSourceTest::dumpSeq(source);
    for (int step = 0; step < 2; ++step) {
        NeighborsSourceTest::feed(source, NLMSG_DONE, {}, current);
        // The end of the step that was answered already is not that of the new one.
        const uint32_t next = NeighborsSourceTest::dumpSeq(source);
        NeighborsSourceTest::feed(source, NLMSG_DONE, {}, current);
        CHECK(next != current);
        CHECK(NeighborsSourceTest::dumpSeq(source) == next);
        current = next;
    }
    CHECK(source.status().counters["dumps_done"] == 0);
    NeighborsSourceTest::feed(source, NLMSG_DONE, {}, current);
    CHECK(source.status().counters["dumps_done"] == 1);
}

TEST_CASE("a bridge entry on a port attaches the device to it", "[neighbors]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    setLan(env.core, true);
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());
    REQUIRE(runUntilDone(source, 1));
    const auto lo = static_cast<int32_t>(if_nametoindex("lo"));
    REQUIRE(lo != 0);
    const MacAddr mac{.bytes = {0x02, 0x11, 0x11, 0x11, 0x11, 0x11}};
    // The dump brought the bridge entries of the host, so only the change is checked.
    const uint64_t fdb = source.status().counters["fdb_entries"];
    const uint64_t malformed = source.status().counters["malformed"];

    // The entries that say nothing, and a truncated one.
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH,
                              fdbPayload(Fdb{.state = NUD_PERMANENT, .ifindex = lo}));
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH, std::vector<std::byte>{std::byte{kAfBridge}});
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH, {});
    CHECK(env.core.inventory.device(mac) == nullptr);
    CHECK(source.status().counters["fdb_entries"] == fdb);
    CHECK(source.status().counters["malformed"] == malformed + 2);

    NeighborsSourceTest::feed(source, RTM_NEWNEIGH,
                              fdbPayload(Fdb{.ifindex = lo, .master_size = 0}));
    const Device* dev = env.core.inventory.device(mac);
    REQUIRE(dev != nullptr);
    const std::optional<PortRef> port = dev->attached.current();
    REQUIRE(port.has_value());
    CHECK(port.value_or(PortRef{}) == PortRef{.switch_id = "", .name = "lo"});
    CHECK(source.status().counters["fdb_entries"] == fdb + 1);

    // A port that has no name any more is skipped.
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH, fdbPayload(Fdb{.ifindex = 0x7ffffff0}));
    CHECK(source.status().counters["fdb_entries"] == fdb + 1);
}

TEST_CASE("the timer probes a watched device that was not seen for a while", "[neighbors]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.core.inventory.interfaceState(
        InterfaceState{.network = "lan",
                       .device = "lo",
                       .up = true,
                       .prefixes = {IpPrefix::parse("127.0.0.0/8").value_or(IpPrefix{})},
                       .members = {}});
    const MacAddr mac{.bytes = {0x02, 0x11, 0x11, 0x11, 0x11, 0x11}};
    env.core.inventory.neighborSeen(mac, IpAddr::parse("127.0.0.2").value_or(IpAddr{}), "lo");
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());

    // Nobody is watched yet, so nothing is probed.
    env.timers.advance(std::chrono::minutes{7});
    CHECK(source.status().counters["probes"] == 0);

    env.core.inventory.annotate(mac,
                                UserAnnotation{.name = "", .watched = true, .description = ""});
    env.timers.advance(NeighborsSource::kDumpInterval);
    CHECK(source.status().counters["probes"] == 1);
    env.timers.advance(NeighborsSource::kDumpInterval);
    CHECK(source.status().counters["probes"] == 2);
}

TEST_CASE("the probe of a device that left does not keep it seen", "[neighbors]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.core.inventory.interfaceState(
        InterfaceState{.network = "lan",
                       .device = "lo",
                       .up = true,
                       .prefixes = {IpPrefix::parse("127.0.0.0/8").value_or(IpPrefix{})},
                       .members = {}});
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());
    const auto lo = static_cast<int32_t>(if_nametoindex("lo"));
    const MacAddr mac{.bytes = {0x02, 0x11, 0x11, 0x11, 0x11, 0x11}};
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH,
                              payload(Entry{.state = NUD_REACHABLE, .ifindex = lo}));
    const Device* dev = env.core.inventory.device(mac);
    REQUIRE(dev != nullptr);
    const TimePoint seen = dev->last_seen;

    // The probe of a watched device moves its stale entry to delay and probe, the device
    // never replies.
    env.timers.advance(std::chrono::minutes{10});
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH,
                              payload(Entry{.state = NUD_DELAY, .ifindex = lo}));
    NeighborsSourceTest::feed(source, RTM_NEWNEIGH,
                              payload(Entry{.state = NUD_PROBE, .ifindex = lo}));
    CHECK(dev->last_seen == seen);
}

TEST_CASE("a stopped source dumps no more", "[neighbors]") {
    Env env;
    NeighborsSource source;
    REQUIRE(source.start(env.context).has_value());
    CHECK(source.alertTypes().empty());
    source.reload(ModuleConfig{});
    source.stop();
    CHECK(source.status().state == ModuleState::kStopped);
    env.timers.advance(NeighborsSource::kDumpInterval);
    CHECK(source.status().counters["dumps"] == 1);
}

}  // namespace
}  // namespace marmot
