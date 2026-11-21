#include "modules/sources/links.h"

#include <linux/if.h>  // NOLINT(misc-include-cleaner)
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>  // NOLINT(misc-include-cleaner)
#include <sys/socket.h>
#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/input.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/series.h"
#include "core/subject.h"
#include "openwrt/blob.h"
#include "openwrt/netlink.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/deferred_ubus_object.h"
#include "tests/support/event_recorder.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/netlink_socket_test.h"
#include "tests/support/notifying_ubus_object.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot {

/// Gives the tests the message handler of the source.
struct LinksSourceTest {
    /// Hands the source a message as if the kernel had sent it, as a reply to the running dump
    /// (or an event without a sequence number if none runs) unless @p seq says otherwise.
    static void feed(LinksSource& source, uint16_t type, const std::vector<std::byte>& payload,
                     uint16_t flags = 0, std::optional<uint32_t> seq = std::nullopt) {
        source.onMessage(
            NetlinkMessage{.type = type,
                           .payload = payload,
                           .flags = flags,
                           .seq = seq.value_or(source.dumping_ ? source.dump_seq_ : 0)});
    }

    /// Makes the requests of the source fail.
    static void breakSending(LinksSource& source) {
        NetlinkSocketTest::breakSending(*source.socket_);
    }

    /// Returns the sequence number of the request of the running dump.
    static uint32_t dumpSeq(const LinksSource& source) { return source.dump_seq_; }

    /// Tells the source that the kernel dropped events.
    static void overrun(LinksSource& source) { source.onOverrun(); }

    /// Makes the source see a damaged datagram since its dump started, which the real socket
    /// counts when one is too long or truncated.
    static void damage(LinksSource& source) { --source.dump_damaged_; }

    /// Asks the source for a dump, as the loss of events does.
    static void dump(LinksSource& source) { source.dump(); }
};

namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// The relevant part of a real `network.interface dump`, with the interface `lan` and `wan`.
constexpr const char* kDump = R"({"interface":[
  {"interface":"lan","up":true,"l3_device":"br-lan","proto":"static","device":"br-lan",
   "ipv4-address":[{"address":"192.168.1.1","mask":24}],"ipv6-address":[],
   "ipv6-prefix-assignment":[{"address":"fdb9:6ea:f38d::","mask":60,
     "local-address":{"address":"fdb9:6ea:f38d::1","mask":60}}],
   "neighbors":[],"data":{}},
  {"interface":"wan","up":false,"device":"eth1","proto":"dhcp",
   "ipv4-address":[{"address":"10.78.0.73","mask":24}],
   "ipv6-address":[{"address":"fd10:100:78::71b","mask":128,"preferred":0,"valid":0}]}
]})";

/// Parses @p json, which the test knows to be valid JSON, and reads the interfaces from it.
std::optional<std::vector<InterfaceState>> parse(const std::string& json) {
    const auto built = BlobBuilder::fromJson(json);
    REQUIRE(built.has_value());
    return parseInterfaceDump(built->view());
}

/// Like parse(), and empty for a dump that is malformed.
std::vector<InterfaceState> statesOf(const std::string& json) {
    return parse(json).value_or(std::vector<InterfaceState>{});
}

IpPrefix prefix(const char* text) { return IpPrefix::parse(text).value_or(IpPrefix{}); }

TEST_CASE("the interfaces of a real dump are read", "[links]") {
    const std::vector<InterfaceState> states = statesOf(kDump);
    REQUIRE(states.size() == 2);
    CHECK(states[0].network == "lan");
    CHECK(states[0].device == "br-lan");
    CHECK(states[0].up);
    CHECK(states[0].members.empty());
    REQUIRE(states[0].prefixes.size() == 2);
    CHECK(states[0].prefixes[0] == prefix("192.168.1.1/24"));
    CHECK(states[0].prefixes[1] == prefix("fdb9:6ea:f38d::/60"));
    // No l3_device: the device is used. A down interface is reported as down.
    CHECK(states[1].network == "wan");
    CHECK(states[1].device == "eth1");
    CHECK_FALSE(states[1].up);
    CHECK(states[1].prefixes.size() == 2);
}

TEST_CASE("a malformed dump is refused and an empty one is valid", "[links]") {
    CHECK_FALSE(parse("{}").has_value());
    CHECK_FALSE(parse(R"({"interface":5})").has_value());
    CHECK_FALSE(parse(R"({"interface":[42]})").has_value());
    CHECK_FALSE(parse(R"({"interface":[{"up":true,"device":"x"}]})").has_value());
    CHECK_FALSE(parse(R"({"interface":[{"interface":"","up":true}]})").has_value());
    CHECK_FALSE(parse(R"({"interface":[{"interface":"b"}]})").has_value());
    CHECK_FALSE(parse(R"({"interface":[{"interface":"b","up":"yes"}]})").has_value());
    CHECK(parse(R"({"interface":[]})").has_value());
    CHECK(statesOf(R"({"interface":[]})").empty());
}

TEST_CASE("a prefix that is not valid is skipped", "[links]") {
    // No mask, a bad address, a bad mask and an item that is no table.
    const std::vector<InterfaceState> states = statesOf(R"({"interface":[
        {"interface":"b","device":"eth9","up":false,
         "ipv4-address":[{"address":"10.0.0.1"},{"address":"nonsense","mask":8},
                         {"address":"10.0.0.2","mask":99},5,{"address":"10.0.0.3","mask":8}]}]})");
    REQUIRE(states.size() == 1);
    CHECK(states[0].network == "b");
    CHECK_FALSE(states[0].up);
    REQUIRE(states[0].prefixes.size() == 1);
    CHECK(states[0].prefixes[0] == prefix("10.0.0.3/8"));
}

/// Appends the bytes of @p value in native order.
template <typename T>
void put(std::vector<std::byte>& out, T value) {
    std::array<std::byte, sizeof(T)> bytes{};
    std::memcpy(bytes.data(), &value, sizeof(T));
    out.insert(out.end(), bytes.begin(), bytes.end());
}

/// Appends an attribute of type @p type with the value @p value, padded.
void attr(std::vector<std::byte>& out, uint16_t type, const std::vector<std::byte>& value) {
    put<uint16_t>(out, static_cast<uint16_t>(4 + value.size()));
    put<uint16_t>(out, type);
    out.insert(out.end(), value.begin(), value.end());
    while (out.size() % 4 != 0) {
        out.push_back(std::byte{0});
    }
}

/// Returns the bytes of @p value.
template <typename T>
std::vector<std::byte> bytesOf(T value) {
    std::vector<std::byte> bytes;
    put(bytes, value);
    return bytes;
}

/// Returns the bytes of the text @p text with its terminating zero.
std::vector<std::byte> nameOf(const std::string& text) {
    std::vector<std::byte> bytes;
    for (const char letter : text) {
        bytes.push_back(static_cast<std::byte>(letter));
    }
    bytes.push_back(std::byte{0});
    return bytes;
}

/// What a test varies in a link message.
struct Link {
    int32_t ifindex = 3;                     ///< The index of the device.
    uint32_t flags = IFF_UP | IFF_LOWER_UP;  ///< The flags of the device.
    std::string name = "lan1";               ///< The name, empty for none.
    uint32_t master = 0;                     ///< The bridge, 0 for none.
    bool stats = true;                       ///< Whether the message carries IFLA_STATS64.
    uint16_t family = 0;                     ///< The address family, AF_UNSPEC for the links.
    uint64_t rx_bytes = 1000;                ///< The received bytes in the statistics.
    uint64_t tx_bytes = 2000;                ///< The sent bytes in the statistics.
};

/// Returns the payload of an RTM_NEWLINK message for @p link.
std::vector<std::byte> linkPayload(const Link& link) {
    std::vector<std::byte> bytes;
    put<uint8_t>(bytes, static_cast<uint8_t>(link.family));
    put<uint8_t>(bytes, 0);
    put<uint16_t>(bytes, 1);
    put<int32_t>(bytes, link.ifindex);
    put<uint32_t>(bytes, link.flags);
    put<uint32_t>(bytes, 0);
    if (!link.name.empty()) {
        attr(bytes, IFLA_IFNAME, nameOf(link.name));
    }
    if (link.master != 0) {
        attr(bytes, IFLA_MASTER, bytesOf(link.master));
    }
    if (link.stats) {
        rtnl_link_stats64 stats{};
        stats.rx_bytes = link.rx_bytes;
        stats.tx_bytes = link.tx_bytes;
        stats.rx_packets = 10;
        stats.tx_packets = 20;
        stats.rx_errors = 1;
        stats.tx_errors = 2;
        std::vector<std::byte> value(sizeof(stats));
        std::memcpy(value.data(), &stats, sizeof(stats));
        attr(bytes, IFLA_STATS64, value);
    }
    return bytes;
}

TEST_CASE("a link message is read", "[links]") {
    const auto parsed = parseLink(linkPayload(Link{.master = 7}));
    REQUIRE(parsed.has_value());
    const LinkObservation link = parsed.value_or(LinkObservation{});
    CHECK(link.ifindex == 3);
    CHECK(link.name == "lan1");
    CHECK(link.carrier);
    CHECK(link.master == 7);
    const Counters64& counters = link.counters;
    CHECK(counters.rx_bytes == 1000);
    CHECK(counters.tx_bytes == 2000);
    CHECK(counters.rx_packets == 10);
    CHECK(counters.tx_packets == 20);
    CHECK(counters.rx_errors == 1);
    CHECK(counters.tx_errors == 2);
}

TEST_CASE("a link without a bridge and without the carrier is read", "[links]") {
    const auto parsed = parseLink(linkPayload(Link{.flags = IFF_UP}));
    REQUIRE(parsed.has_value());
    const LinkObservation link = parsed.value_or(LinkObservation{});
    CHECK_FALSE(link.carrier);
    CHECK(link.master == 0);
}

TEST_CASE("statistics of the first six counters are enough", "[links]") {
    std::vector<std::byte> bytes = linkPayload(Link{.stats = false});
    std::vector<std::byte> value;
    for (const uint64_t counter : {10UL, 20UL, 1000UL, 2000UL, 1UL, 2UL}) {
        put<uint64_t>(value, counter);
    }
    attr(bytes, IFLA_STATS64, value);
    const auto parsed = parseLink(bytes);
    REQUIRE(parsed.has_value());
    CHECK(parsed.value_or(LinkObservation{}).counters.rx_bytes == 1000);
}

TEST_CASE("a message of the bridge family is not read and not malformed", "[links]") {
    const auto parsed = parseLink(linkPayload(Link{.stats = false, .family = AF_BRIDGE}));
    REQUIRE_FALSE(parsed.has_value());
    CHECK(parsed.error() == LinkError::kForeign);
    const auto damaged = parseLink(linkPayload(Link{.name = ""}));
    REQUIRE_FALSE(damaged.has_value());
    CHECK(damaged.error() == LinkError::kMalformed);
}

TEST_CASE("a damaged link message is refused", "[links]") {
    std::vector<std::byte> bytes = linkPayload(Link{.master = 7});
    SECTION("a payload shorter than the header") { bytes.resize(11); }
    SECTION("an attribute cut in the middle") { bytes.resize(bytes.size() - 3); }
    SECTION("no index") { bytes = linkPayload(Link{.ifindex = 0}); }
    SECTION("no name") { bytes = linkPayload(Link{.name = ""}); }
    SECTION("a name that is too long") { bytes = linkPayload(Link{.name = "0123456789abcdef"}); }
    SECTION("a name that is only the zero byte") {
        bytes = linkPayload(Link{.name = ""});
        attr(bytes, IFLA_IFNAME, std::vector<std::byte>(1, std::byte{0}));
    }
    SECTION("no statistics") { bytes = linkPayload(Link{.stats = false}); }
    SECTION("a master of the wrong size") {
        bytes = linkPayload(Link{});
        attr(bytes, IFLA_MASTER, std::vector<std::byte>(2, std::byte{1}));
    }
    SECTION("statistics that are too short") {
        bytes = linkPayload(Link{.stats = false});
        attr(bytes, IFLA_STATS64, std::vector<std::byte>(8, std::byte{1}));
    }
    CHECK_FALSE(parseLink(bytes).has_value());
}

TEST_CASE("a name without the zero byte is read when it fits", "[links]") {
    std::vector<std::byte> bytes = linkPayload(Link{.name = ""});
    attr(bytes, IFLA_IFNAME, std::vector<std::byte>(15, std::byte{'a'}));
    const auto link = parseLink(bytes);
    REQUIRE(link.has_value());
    CHECK(link.value_or(LinkObservation{}).name == std::string(15, 'a'));
}

/// Parses @p json, which the test knows to be valid, and reads the ports from it.
std::vector<std::string> boardPorts(const std::string& json) {
    const auto built = BlobBuilder::fromJson(json);
    REQUIRE(built.has_value());
    return parseBoardPorts(built->view());
}

TEST_CASE("the ports of a board are the ports or the device of each role", "[links]") {
    // The VM has devices, a switch has ports.
    CHECK(boardPorts(R"({"network":{"lan":{"device":"eth0","protocol":"static"},
                                    "wan":{"device":"eth1","protocol":"dhcp"}}})") ==
          std::vector<std::string>{"eth0", "eth1"});
    CHECK(boardPorts(R"({"model":{"id":"x"},"network":{"lan":{"ports":["lan1","lan2"]},
                                                       "wan":{"device":"wan"}}})") ==
          std::vector<std::string>{"lan1", "lan2", "wan"});
    // The ports win over the device, and a repeat counts once.
    CHECK(boardPorts(R"({"network":{"lan":{"ports":["a"],"device":"b"},
                                    "wan":{"ports":["a","c"]}}})") ==
          std::vector<std::string>{"a", "c"});
}

TEST_CASE("odd members of a board are skipped", "[links]") {
    CHECK(boardPorts("{}").empty());
    CHECK(boardPorts(R"({"network":[]})").empty());
    CHECK(boardPorts(R"({"network":{"lan":5,"wan":{"device":7},"x":{"ports":"lan1"},
                                    "y":{"ports":[1,"","0123456789abcdef",null,"ok"]}}})") ==
          std::vector<std::string>{"ok"});
}

TEST_CASE("the list of ports is capped", "[links]") {
    std::string json = R"({"network":{"lan":{"ports":[)";
    for (size_t i = 0; i < kMaxBoardPorts + 10; ++i) {
        json += (i == 0 ? "\"p" : ",\"p") + std::to_string(i) + "\"";
    }
    json += "]}}}";
    const std::vector<std::string> ports = boardPorts(json);
    REQUIRE(ports.size() == kMaxBoardPorts);
    CHECK(ports.front() == "p0");
    CHECK(ports.back() == "p63");
}

/// Creates the directory @p path, which may exist.
void makeDir(const std::string& path) {
    if (mkdir(path.c_str(), 0700) != 0) {
        REQUIRE(errno == EEXIST);
    }
}

/// Writes the file @p name of the netdev `eth0` in the sysfs at @p dir.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void writeSysfs(const test::TempDir& dir, const std::string& name, const std::string& content) {
    makeDir(dir.file("class"));
    makeDir(dir.file("class/net"));
    makeDir(dir.file("class/net/eth0"));
    dir.write("class/net/eth0/" + name, content);
}

TEST_CASE("the speed and the duplex come from sysfs", "[links]") {
    const test::TempDir dir;
    writeSysfs(dir, "speed", "1000\n");
    writeSysfs(dir, "duplex", "full\n");
    const LinkState state = readLinkState(dir.path(), "eth0", true);
    CHECK(state == LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull});
}

TEST_CASE("a link without carrier has no speed", "[links]") {
    const test::TempDir dir;
    writeSysfs(dir, "speed", "1000\n");
    writeSysfs(dir, "duplex", "full\n");
    CHECK(readLinkState(dir.path(), "eth0", false) == LinkState{});
}

TEST_CASE("an unknown or unreadable speed and duplex are left out", "[links]") {
    const test::TempDir dir;
    SECTION("unknown values") {
        writeSysfs(dir, "speed", "-1\n");
        writeSysfs(dir, "duplex", "unknown\n");
    }
    SECTION("nonsense") {
        writeSysfs(dir, "speed", "fast\n");
        writeSysfs(dir, "duplex", "both\n");
    }
    SECTION("no files") { makeDir(dir.file("class")); }
    CHECK(readLinkState(dir.path(), "eth0", true) == LinkState{.carrier = true});
}

TEST_CASE("the duplex half is read", "[links]") {
    const test::TempDir dir;
    writeSysfs(dir, "speed", "100\n");
    writeSysfs(dir, "duplex", "half\n");
    const LinkState state = readLinkState(dir.path(), "eth0", true);
    CHECK(state == LinkState{.carrier = true, .speed_mbps = 100, .duplex = Duplex::kHalf});
}

/// How long the source waits for netifd in the tests, in real time.
constexpr milliseconds kTestTimeout{200};

/// A private ubusd, a server that may serve `network.interface`, and a running source on manual
/// time.
struct Env {
    /// Starts everything, or fails the test.
    Env()
        : loop(Uloop::create().value()),
          ubusd(test::PrivateUbusd::start().value()),
          server(UbusConnection::connect(ubusd->socketPath()).value()),
          client(UbusConnection::connect(ubusd->socketPath()).value()),
          core(
              clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()),
          context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}},
          source(*client, LinksPaths{.board = dir.file("board.json"), .sys = dir.file("sys")},
                 kTestTimeout) {
        // A port that the host has no netdev of, so that the real links never match it.
        dir.write("board.json", R"({"network":{"lan":{"ports":["lan1"]}}})");
    }

    /// Stops the source and removes the fake netifd, then lets the loop deliver what that queued.
    ~Env() {
        source.stop();
        object.reset();
        silent.reset();
        test::settleUbus();
    }
    Env(const Env&) = delete;
    Env& operator=(const Env&) = delete;

    /// Serves `network.interface dump` with @p json, and counts the calls.
    ///
    /// The reply can be changed later through dump_json. A notification in before_reply is sent
    /// just before the reply, as netifd does when an interface changes while it is asked.
    void serve(const std::string& json) {
        dump_json = json;
        object =
            test::NotifyingUbusObject::add(
                *server, "network.interface",
                [&] {
                    std::vector<UbusObject::Method> methods;
                    methods.push_back({"dump", [this](const BlobView&, BlobBuilder& reply) {
                                           ++calls;
                                           if (before_reply) {
                                               notify(before_reply->first, before_reply->second);
                                           }
                                           auto built = BlobBuilder::fromJson(dump_json);
                                           reply = std::move(built).value_or(BlobBuilder());
                                           return UbusStatus::kOk;
                                       }});
                    return methods;
                }())
                .value_or(nullptr);
        REQUIRE(object != nullptr);
    }

    /// Sends the notification @p type with the payload @p json from the fake netifd.
    void notify(const std::string& type, const std::string& json) const {
        auto built = BlobBuilder::fromJson(json);
        REQUIRE(built.has_value());
        object->notify(type, *built);
    }

    std::unique_ptr<Uloop> loop;                        ///< Lives longest.
    std::unique_ptr<test::PrivateUbusd> ubusd;          ///< The bus.
    std::unique_ptr<UbusConnection> server;             ///< Serves netifd.
    std::unique_ptr<UbusConnection> client;             ///< Asks.
    test::TempDir dir;                                  ///< The board and the sysfs of the source.
    test::ManualClock clock;                            ///< Time of the Core and the source.
    test::ManualTimerFactory timers{clock};             ///< Timers of the Core and the source.
    Core core;                                          ///< Receives the observations.
    Context context;                                    ///< What the source runs with.
    LinksSource source;                                 ///< Under test.
    std::unique_ptr<test::NotifyingUbusObject> object;  ///< The fake netifd.
    std::optional<std::pair<std::string, std::string>> before_reply;  ///< See serve().
    std::unique_ptr<test::DeferredUbusObject> silent;  ///< A fake netifd that never answers.
    std::string dump_json;                             ///< The reply of the fake netifd.
    int calls = 0;                                     ///< How often the dump was asked for.
};

/// Makes the source poll netifd and waits for the reply.
void pollNetifd(Env& env) {
    env.timers.advance(LinksSource::kPollInterval);
    test::runFor(milliseconds{200});
}

TEST_CASE("the source reports the interfaces at the start and every minute", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});

    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    CHECK(lan->device == "br-lan");
    CHECK(env.calls == 1);
    ModuleStatus status = env.source.status();
    CHECK(status.state == ModuleState::kRunning);
    CHECK(status.last_data.has_value());
    CHECK(status.message.empty());
    CHECK(status.counters["interfaces"] == 2);

    env.timers.advance(LinksSource::kPollInterval);
    test::runFor(milliseconds{200});
    CHECK(env.calls == 2);

    env.source.stop();
    CHECK(env.source.status().state == ModuleState::kStopped);
    env.timers.advance(LinksSource::kPollInterval);
    test::runFor(milliseconds{100});
    CHECK(env.calls == 2);
}

TEST_CASE("an interface without a device is kept with an empty device", "[links]") {
    const std::vector<InterfaceState> states =
        statesOf(R"({"interface":[{"interface":"wan","up":false,"proto":"pppoe"}]})");
    REQUIRE(states.size() == 1);
    CHECK(states[0].network == "wan");
    CHECK(states[0].device.empty());
    CHECK_FALSE(states[0].up);
}

TEST_CASE("an interface that goes down without a device is reported down", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});
    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    CHECK(lan->up.current() == true);

    env.dump_json = R"({"interface":[{"interface":"lan","up":false}]})";
    pollNetifd(env);
    CHECK(lan->up.current() == false);
    CHECK(lan->device.empty());
}

TEST_CASE("an interface that left the dump is down and matches nothing", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});
    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    const IpAddr ip = IpAddr::parse("192.168.1.7").value_or(IpAddr{});
    const MacAddr mac = MacAddr::parse("02:5a:11:22:33:44").value_or(MacAddr{});

    env.dump_json = R"({"interface":[{"interface":"wan","up":true,"l3_device":"eth1"}]})";
    pollNetifd(env);
    CHECK(env.source.status().counters["interfaces"] == 1);
    CHECK(lan->up.current() == false);
    CHECK(lan->device.empty());
    CHECK(lan->prefixes.empty());
    CHECK(lan->members.empty());
    env.core.inventory.neighborSeen(mac, ip, "br-lan");
    CHECK(env.core.inventory.device(mac) == nullptr);

    // It is not reported again, and it is up again when it returns.
    pollNetifd(env);
    CHECK(lan->up.current() == false);
    env.dump_json = kDump;
    pollNetifd(env);
    CHECK(lan->up.current() == true);
    CHECK(lan->device == "br-lan");
    env.core.inventory.neighborSeen(mac, ip, "br-lan");
    CHECK(env.core.inventory.device(mac) != nullptr);
}

TEST_CASE("a reply without the list of interfaces changes nothing", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});

    env.dump_json = "{}";
    pollNetifd(env);
    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    CHECK(lan->up.current() == true);
    CHECK(lan->device == "br-lan");
    CHECK(env.source.status().counters["failures"] == 1);
    CHECK(env.source.status().counters["interfaces"] == 2);
    CHECK_FALSE(env.source.status().message.empty());

    env.dump_json = R"({"interface":5})";
    pollNetifd(env);
    CHECK(lan->up.current() == true);
    CHECK(env.source.status().counters["failures"] == 2);

    // The next valid dump is compared with the last valid one.
    env.dump_json = kDump;
    pollNetifd(env);
    CHECK(lan->up.current() == true);
    CHECK(env.source.status().message.empty());
}

/// Makes netifd reply @p json and checks that the network `lan` stays as it is.
void checkRefused(Env& env, const char* json) {
    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    env.dump_json = json;
    pollNetifd(env);
    CHECK(lan->up.current() == true);
    CHECK(lan->device == "br-lan");
    CHECK(env.source.status().message == "network.interface dump is malformed");
}

TEST_CASE("a dump with an invalid entry changes nothing", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});

    // An entry that is not valid refuses the whole dump, so no network goes down.
    checkRefused(env, R"({"interface":[42]})");
    checkRefused(env, R"({"interface":[{"up":true}]})");
    checkRefused(env, R"({"interface":[{"interface":"lan","up":"yes"}]})");
    CHECK(env.source.status().counters["failures"] == 3);
    CHECK(env.source.status().counters["interfaces"] == 2);

    env.dump_json = kDump;
    pollNetifd(env);
    CHECK(env.source.status().message.empty());
}

TEST_CASE("an empty snapshot marks the networks down and a later one recovers", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});
    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);

    env.dump_json = R"({"interface":[]})";
    pollNetifd(env);
    CHECK(lan->up.current() == false);
    CHECK(env.source.status().counters["interfaces"] == 0);
    CHECK(env.source.status().counters["failures"] == 0);

    env.dump_json = kDump;
    pollNetifd(env);
    CHECK(lan->up.current() == true);
    CHECK(env.source.status().counters["interfaces"] == 2);
}

/// The notification payload that says the network `lan` is @p up, as netifd sends it.
std::string lanNotification(bool up) {
    return std::string(R"({"interface":"lan","up":)") + (up ? "true" : "false") +
           R"(,"pending":false,"available":true,"proto":"static","device":"br-lan"})";
}

/// Starts the source on the dump kDump and waits until it follows the notifications of netifd.
const Interface* startFollowing(Env& env) {
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});
    REQUIRE(test::runUntil([&] { return env.object->hasSubscribers(); }));
    const Interface* lan = env.core.inventory.interfaces().find("lan");
    REQUIRE(lan != nullptr);
    return lan;
}

TEST_CASE("a notification that comes before the dump reply is applied and the dump agrees",
          "[links]") {
    Env env;
    const Interface* lan = startFollowing(env);
    env.before_reply = {"interface.down", lanNotification(false)};
    env.dump_json = R"({"interface":[{"interface":"lan","up":false,"device":"br-new"}]})";
    pollNetifd(env);
    CHECK(lan->up.current() == false);
    // The dump was applied after the notification, which said br-lan.
    CHECK(lan->device == "br-new");
    CHECK(lan->up.size() == 2);
    CHECK(env.source.status().counters["notifications"] == 1);
}

TEST_CASE("a down notification after the dump takes the network down", "[links]") {
    Env env;
    const Interface* lan = startFollowing(env);
    CHECK(lan->up.current() == true);
    env.notify("interface.down", lanNotification(false));
    test::runFor(milliseconds{100});
    CHECK(lan->up.current() == false);
    CHECK(env.source.status().counters["notifications"] == 1);
    CHECK(env.source.status().counters["interfaces"] == 2);
}

TEST_CASE("an outage between two polls is recorded", "[links]") {
    Env env;
    const Interface* lan = startFollowing(env);
    env.clock.advance(seconds{10});
    env.notify("interface.down", lanNotification(false));
    test::runFor(milliseconds{100});
    env.clock.advance(seconds{20});
    // An update says by its flag whether the network is up.
    env.notify("interface.update", lanNotification(true));
    test::runFor(milliseconds{100});
    CHECK(lan->up.current() == true);
    REQUIRE(lan->up.size() == 3);
    std::vector<bool> values;
    for (const auto& entry : lan->up) {
        values.push_back(entry.value);
    }
    CHECK(values == std::vector<bool>{true, false, true});
    CHECK(lan->up.newest()->since - std::next(lan->up.begin())->since == seconds{20});
}

TEST_CASE("a notification is applied after netifd restarted", "[links]") {
    Env env;
    const Interface* lan = startFollowing(env);
    env.object.reset();
    test::runFor(milliseconds{100});
    env.serve(kDump);
    REQUIRE(test::runUntil([&] { return env.object->hasSubscribers(); }));
    env.notify("interface.down", lanNotification(false));
    test::runFor(milliseconds{100});
    CHECK(lan->up.current() == false);
}

TEST_CASE("another notification and a malformed one change nothing", "[links]") {
    Env env;
    const Interface* lan = startFollowing(env);
    env.notify("interface.remove", lanNotification(false));
    test::runFor(milliseconds{100});
    CHECK(lan->up.current() == true);
    CHECK(env.source.status().counters["notifications"] == 0);

    env.notify("interface.update", R"({"interface":"lan"})");
    env.notify("interface.down", R"({"up":false})");
    test::runFor(milliseconds{100});
    CHECK(lan->up.current() == true);
    CHECK(env.source.status().counters["notifications"] == 2);
    CHECK(env.source.status().counters["failures"] == 2);
}

TEST_CASE("a notification adds a network that the dump did not have", "[links]") {
    Env env;
    const Interface* lan = startFollowing(env);
    env.notify("interface.update",
               R"({"interface":"wwan","up":true,"l3_device":"wwan0","device":"wwan0"})");
    test::runFor(milliseconds{100});
    const Interface* wwan = env.core.inventory.interfaces().find("wwan");
    REQUIRE(wwan != nullptr);
    CHECK(wwan->up.current() == true);
    CHECK(lan->up.current() == true);
    CHECK(env.source.status().counters["interfaces"] == 3);
    // The next dump is the truth, and a network that it lacks is down.
    pollNetifd(env);
    CHECK(wwan->up.current() == false);
}

TEST_CASE("an interface with a name that is too long is refused and reported", "[links]") {
    Env env;
    const std::string name(65, 'n');
    env.serve(R"({"interface":[{"interface":"lan","up":true,"l3_device":"br-lan"},
                               {"interface":")" +
              name + R"(","up":true,"l3_device":"eth9"}]})");
    REQUIRE(env.source.start(env.context).has_value());
    test::runFor(milliseconds{200});

    ModuleStatus status = env.source.status();
    CHECK(status.counters["rejected"] == 1);
    // The counter is the one of the last dump, not a sum.
    env.timers.advance(LinksSource::kPollInterval);
    test::runFor(milliseconds{200});
    CHECK(env.source.status().counters["rejected"] == 1);
    CHECK(status.counters["interfaces"] == 2);
    CHECK(status.message.starts_with("network name longer than 64 bytes: nnnn"));
    CHECK(status.message.size() < 100);
    CHECK(env.core.inventory.interfaces().size() == 1);
}

TEST_CASE("the source says so when netifd is not there and recovers", "[links]") {
    Env env;
    REQUIRE(env.source.start(env.context).has_value());
    CHECK(env.source.status().state == ModuleState::kRunning);
    CHECK_FALSE(env.source.status().message.empty());
    CHECK_FALSE(env.source.status().last_data.has_value());
    CHECK(env.source.status().counters["failures"] == 1);

    env.serve(kDump);
    env.timers.advance(LinksSource::kPollInterval);
    test::runFor(milliseconds{200});
    CHECK(env.source.status().message.empty());
    CHECK(env.source.status().last_data.has_value());
    CHECK(env.source.alertTypes().empty());
    CHECK(env.source.inputs() == std::vector<Input>{Input::kRouterLinks});
    env.source.reload(ModuleConfig{});
}

TEST_CASE("a stopped source has no message", "[links]") {
    Env env;
    REQUIRE(env.source.start(env.context).has_value());
    CHECK_FALSE(env.source.status().message.empty());
    env.source.stop();
    CHECK(env.source.status().message.empty());
}

TEST_CASE("an unanswered question is a failure after the timeout and is asked again", "[links]") {
    Env env;
    env.silent =
        test::DeferredUbusObject::add(*env.server, "network.interface", "dump").value_or(nullptr);
    REQUIRE(env.silent != nullptr);
    REQUIRE(env.source.start(env.context).has_value());
    REQUIRE(test::runUntil([&] { return env.silent->pending() >= 1; }));
    CHECK(env.silent->pending() == 1);
    CHECK(env.source.status().counters["failures"] == 0);

    test::runFor(kTestTimeout * 2);
    ModuleStatus status = env.source.status();
    CHECK(status.counters["failures"] == 1);
    CHECK(status.message == "netifd did not answer network.interface dump");

    env.timers.advance(LinksSource::kPollInterval);
    REQUIRE(test::runUntil([&] { return env.silent->pending() >= 2; }));
    CHECK(env.source.status().counters["polls"] == 2);
    CHECK(env.silent->pending() == 2);
}

/// Hands the source an RTM_NEWLINK message for @p link.
void feedLink(Env& env, const Link& link) {
    LinksSourceTest::feed(env.source, RTM_NEWLINK, linkPayload(link));
}

/// Returns the members of the interface `lan`, none if it is not known.
std::vector<std::string> lanMembers(const Env& env) {
    const Interface* lan = env.core.inventory.interfaces().find("lan");
    return lan != nullptr ? lan->members : std::vector<std::string>{};
}

/// Runs the loop until netifd answered and the first dump of the links ended.
void runUntilStarted(Env& env) {
    REQUIRE(test::runUntil([&] {
        return env.source.status().counters["dumps_done"] == 1 && env.calls == 1 &&
               env.source.status().counters["interfaces"] == 2;
    }));
}

/// Starts the source and feeds the netdevs br-lan, lan1 and lan2, the last two in the bridge.
void startWithLan(Env& env) {
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    runUntilStarted(env);
    feedLink(env, Link{.ifindex = 1001, .name = "br-lan"});
    feedLink(env, Link{.ifindex = 1002, .name = "lan1", .master = 1001});
    feedLink(env, Link{.ifindex = 1003, .name = "lan2", .master = 1001});
}

TEST_CASE("the members of a network are the netdevs of its bridge", "[links]") {
    Env env;
    env.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    runUntilStarted(env);
    test::EventRecorder events(env.core.bus);
    CHECK(lanMembers(env).empty());

    feedLink(env, Link{.ifindex = 1001, .name = "br-lan"});
    feedLink(env, Link{.ifindex = 1002, .name = "lan1", .master = 1001});
    feedLink(env, Link{.ifindex = 1003, .name = "phy0-ap0", .master = 1001});
    feedLink(env, Link{.ifindex = 1004, .name = "eth1"});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "phy0-ap0"});
    // The bridge ports are monitored now, which the entries of the bridge depend on.
    env.core.inventory.fdbEntry(MacAddr{.bytes = {2, 0, 0, 0, 0, 1}},
                                PortRef{.switch_id = "", .name = "phy0-ap0"});
    CHECK(env.core.inventory.devices().size() == 1);
    // Reporting the interface again is no event.
    CHECK(events.interface.empty());

    feedLink(env, Link{.ifindex = 1002, .name = "lan1"});
    CHECK(lanMembers(env) == std::vector<std::string>{"phy0-ap0"});
    CHECK(events.interface.empty());
}

TEST_CASE("the members change at the end of a dump, not during it", "[links]") {
    Env env;
    startWithLan(env);
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});

    // The next dump reports lan1 only, and lan2 is gone at its end.
    env.timers.advance(LinksSource::kDumpInterval);
    feedLink(env, Link{.ifindex = 1001, .name = "br-lan"});
    feedLink(env, Link{.ifindex = 1002, .name = "lan1", .master = 1001});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});
}

/// Starts a dump the way the timer does and feeds the netdevs br-lan and lan1 as its replies.
void startDumpWith(Env& env, uint16_t flags) {
    env.timers.advance(LinksSource::kDumpInterval);
    LinksSourceTest::feed(env.source, RTM_NEWLINK,
                          linkPayload(Link{.ifindex = 1001, .name = "br-lan"}), flags);
    LinksSourceTest::feed(env.source, RTM_NEWLINK,
                          linkPayload(Link{.ifindex = 1002, .name = "lan1", .master = 1001}));
}

TEST_CASE("a dump that ended complete drops the netdevs it did not report", "[links]") {
    Env env;
    startWithLan(env);

    startDumpWith(env, 0);
    LinksSourceTest::feed(env.source, NLMSG_DONE, std::vector<std::byte>(sizeof(int)));
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 0);
}

TEST_CASE("an interrupted dump keeps the netdevs it did not report and is repeated", "[links]") {
    Env env;
    startWithLan(env);
    const uint64_t dumps = env.source.status().counters["dumps"];

    startDumpWith(env, NLM_F_DUMP_INTR);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
    // The retry delay of an incomplete dump.
    env.timers.advance(seconds{1});
    CHECK(env.source.status().counters["dumps"] == dumps + 2);

    // The repeated dump is complete.
    startDumpWith(env, 0);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
}

TEST_CASE("a dump that ends with an error keeps the netdevs and is repeated", "[links]") {
    Env env;
    startWithLan(env);
    const uint64_t dumps = env.source.status().counters["dumps"];

    startDumpWith(env, 0);
    std::vector<std::byte> error;
    put<int32_t>(error, -ENOMEM);
    LinksSourceTest::feed(env.source, NLMSG_DONE, error);
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
    // The retry delay of an incomplete dump.
    env.timers.advance(seconds{1});
    CHECK(env.source.status().counters["dumps"] == dumps + 2);
}

TEST_CASE("a dump that lost events to an overrun keeps the netdevs and is repeated", "[links]") {
    Env env;
    startWithLan(env);
    const uint64_t dumps = env.source.status().counters["dumps"];

    startDumpWith(env, 0);
    LinksSourceTest::overrun(env.source);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
    // The overrun asked for a dump, which starts at the end of this one.
    CHECK(env.source.status().counters["dumps"] == dumps + 2);

    // The next dump is complete.
    startDumpWith(env, 0);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
}

TEST_CASE("a dump with a damaged datagram keeps the netdevs and is repeated", "[links]") {
    Env env;
    startWithLan(env);
    const uint64_t dumps = env.source.status().counters["dumps"];

    startDumpWith(env, 0);
    LinksSourceTest::damage(env.source);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
    env.timers.advance(seconds{1});
    CHECK(env.source.status().counters["dumps"] == dumps + 2);

    startDumpWith(env, 0);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
}

TEST_CASE("a dump with a damaged link message keeps the netdevs", "[links]") {
    Env env;
    startWithLan(env);

    startDumpWith(env, 0);
    LinksSourceTest::feed(env.source, RTM_NEWLINK, std::vector<std::byte>(5));
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 1);
}

TEST_CASE("the end of a dump that was given up on does not prune the netdevs", "[links]") {
    Env env;
    startWithLan(env);

    // The dump does not end in time, and the next interval asks again.
    env.timers.advance(LinksSource::kDumpInterval);
    const uint32_t old_seq = LinksSourceTest::dumpSeq(env.source);
    env.timers.advance(LinksSource::kDumpInterval);
    const uint32_t seq = LinksSourceTest::dumpSeq(env.source);
    REQUIRE(seq != old_seq);
    // The new dump reports lan1 only, and the old one ends before it has more.
    feedLink(env, Link{.ifindex = 1001, .name = "br-lan"});
    feedLink(env, Link{.ifindex = 1002, .name = "lan1", .master = 1001});
    LinksSourceTest::feed(env.source, NLMSG_DONE, {}, NLM_F_MULTI, old_seq);
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan2"});
    CHECK(env.source.status().counters["dumps_done"] == 1);

    LinksSourceTest::feed(env.source, NLMSG_DONE, {}, NLM_F_MULTI, seq);
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});
    CHECK(env.source.status().counters["dumps_done"] == 2);
    CHECK(env.source.status().counters["dumps_incomplete"] == 0);
}

TEST_CASE("a link of a dump that was given up on is ignored, an event is not", "[links]") {
    Env env;
    startWithLan(env);

    env.timers.advance(LinksSource::kDumpInterval);
    const uint32_t old_seq = LinksSourceTest::dumpSeq(env.source);
    env.timers.advance(LinksSource::kDumpInterval);
    REQUIRE(LinksSourceTest::dumpSeq(env.source) != old_seq);
    // The old dump still delivers lan2, which the new one does not report.
    LinksSourceTest::feed(env.source, RTM_NEWLINK,
                          linkPayload(Link{.ifindex = 1003, .name = "lan2", .master = 1001}), 0,
                          old_seq);
    feedLink(env, Link{.ifindex = 1001, .name = "br-lan"});
    feedLink(env, Link{.ifindex = 1002, .name = "lan1", .master = 1001});
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});

    // An event of the kernel has no sequence number and is applied during a dump.
    env.timers.advance(LinksSource::kDumpInterval);
    LinksSourceTest::feed(env.source, RTM_NEWLINK,
                          linkPayload(Link{.ifindex = 1004, .name = "lan3", .master = 1001}), 0, 0);
    feedLink(env, Link{.ifindex = 1001, .name = "br-lan"});
    feedLink(env, Link{.ifindex = 1002, .name = "lan1", .master = 1001});
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1", "lan3"});
}

TEST_CASE("a dump that cannot be requested keeps the one that is pending", "[links]") {
    Env env;
    startWithLan(env);

    startDumpWith(env, 0);
    const uint32_t seq = LinksSourceTest::dumpSeq(env.source);
    const uint64_t dumps = env.source.status().counters["dumps"];
    LinksSourceTest::breakSending(env.source);
    env.timers.advance(LinksSource::kDumpInterval);
    CHECK(env.source.status().counters["dumps"] == dumps);
    CHECK(env.source.status().message.contains("cannot send"));
    CHECK(LinksSourceTest::dumpSeq(env.source) == seq);

    // The pending dump ends as it would have, with the generation it began with.
    LinksSourceTest::feed(env.source, NLMSG_DONE, {}, 0, seq);
    CHECK(lanMembers(env) == std::vector<std::string>{"lan1"});
    CHECK(env.source.status().counters["dumps_incomplete"] == 0);
}

TEST_CASE("a dump requested while one runs follows it once", "[links]") {
    Env env;
    REQUIRE(env.source.start(env.context).has_value());
    CHECK(env.source.status().counters["dumps"] == 1);
    LinksSourceTest::dump(env.source);
    LinksSourceTest::dump(env.source);
    CHECK(env.source.status().counters["dumps"] == 1);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(env.source.status().counters["dumps"] == 2);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    CHECK(env.source.status().counters["dumps"] == 2);
}

TEST_CASE("the netdevs that are remembered are bounded", "[links]") {
    Env env;
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    runUntilStarted(env);
    feedLink(env, Link{.ifindex = 1, .name = "br-lan"});
    for (int32_t i = 0; i < static_cast<int32_t>(LinksSource::kMaxNetdevs) + 5; ++i) {
        feedLink(env, Link{.ifindex = 100 + i, .name = "d" + std::to_string(i), .master = 1});
    }
    // The netdevs of the real dump took some room.
    const std::vector<std::string> members = lanMembers(env);
    CHECK(members.size() < LinksSource::kMaxNetdevs);
    CHECK(members.size() > LinksSource::kMaxNetdevs - 100);
    CHECK(std::ranges::find(members, "d" + std::to_string(LinksSource::kMaxNetdevs + 4)) ==
          members.end());
}

TEST_CASE("a router port is reported with its link state and counters", "[links]") {
    Env env;
    env.dir.write("board.json", R"({"network":{"lan":{"ports":["lan1","lan2"]}}})");
    REQUIRE(env.source.start(env.context).has_value());
    CHECK(env.source.status().counters["ports"] == 2);
    CHECK_FALSE(env.source.status().last_data.has_value());
    test::EventRecorder events(env.core.bus);

    feedLink(env, Link{.ifindex = 11, .name = "lan1", .stats = true});
    feedLink(env, Link{.ifindex = 12, .name = "wan9", .stats = true});
    const Port* port = env.core.inventory.ports().find(PortRef{.switch_id = "", .name = "lan1"});
    REQUIRE(port != nullptr);
    CHECK(port->counters.rx_bytes == 1000);
    CHECK(port->counters.tx_errors == 2);
    // Without sysfs files there is the carrier only.
    CHECK(port->link.current() == LinkState{.carrier = true});
    CHECK(env.core.inventory.ports().size() == 1);
    CHECK(env.source.status().last_data.has_value());
    CHECK(events.link.size() == 1);
}

TEST_CASE("a changed speed is picked up by the next report", "[links]") {
    Env env;
    REQUIRE(env.source.start(env.context).has_value());
    makeDir(env.dir.file("sys"));
    makeDir(env.dir.file("sys/class"));
    makeDir(env.dir.file("sys/class/net"));
    makeDir(env.dir.file("sys/class/net/lan1"));
    env.dir.write("sys/class/net/lan1/speed", "100\n");
    env.dir.write("sys/class/net/lan1/duplex", "full\n");
    feedLink(env, Link{.ifindex = 11, .name = "lan1"});
    env.dir.write("sys/class/net/lan1/speed", "1000\n");
    feedLink(env, Link{.ifindex = 11, .name = "lan1"});
    const Port* port = env.core.inventory.ports().find(PortRef{.switch_id = "", .name = "lan1"});
    REQUIRE(port != nullptr);
    CHECK(port->link.current() ==
          LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull});
    // The carrier is gone, and so are the speed and the duplex.
    feedLink(env, Link{.ifindex = 11, .flags = IFF_UP, .name = "lan1"});
    CHECK(port->link.current() == LinkState{});
}

TEST_CASE("a damaged link message is counted", "[links]") {
    Env env;
    REQUIRE(env.source.start(env.context).has_value());
    LinksSourceTest::feed(env.source, RTM_NEWLINK, std::vector<std::byte>(5));
    CHECK(env.source.status().counters["malformed"] == 1);
    CHECK(env.source.status().counters["events"] == 1);
    // A removed link says nothing.
    LinksSourceTest::feed(env.source, RTM_DELLINK, linkPayload(Link{.name = "lan1"}));
    CHECK(env.source.status().counters["events"] == 1);
    CHECK(env.core.inventory.ports().size() == 0);
}

TEST_CASE("the board is read again with every dump", "[links]") {
    Env env;
    env.serve(kDump);
    REQUIRE(env.source.start(env.context).has_value());
    runUntilStarted(env);
    CHECK(env.source.status().counters["ports"] == 1);
    CHECK(env.source.status().message.empty());

    env.dir.write("board.json",
                  R"({"network":{"lan":{"ports":["lan1","lan2"]},"wan":{"device":"wan"}}})");
    env.timers.advance(LinksSource::kDumpInterval);
    CHECK(env.source.status().counters["ports"] == 3);

    env.dir.write("board.json", "{");
    env.timers.advance(LinksSource::kDumpInterval);
    CHECK(env.source.status().counters["ports"] == 0);
    CHECK(env.source.status().message ==
          "board.json is not valid JSON, so there are no router ports");

    REQUIRE(std::remove(env.dir.file("board.json").c_str()) == 0);
    env.timers.advance(LinksSource::kDumpInterval);
    CHECK(env.source.status().message == "cannot read board.json, so there are no router ports");
    CHECK(env.source.status().state == ModuleState::kRunning);
}

TEST_CASE("the router ports come from a real dump of the kernel", "[links]") {
    Env env;
    env.dir.write("board.json", R"({"network":{"lan":{"device":"lo"}}})");
    makeDir(env.dir.file("sys"));
    makeDir(env.dir.file("sys/class"));
    makeDir(env.dir.file("sys/class/net"));
    makeDir(env.dir.file("sys/class/net/lo"));
    env.dir.write("sys/class/net/lo/speed", "1000\n");
    env.dir.write("sys/class/net/lo/duplex", "full\n");
    REQUIRE(env.source.start(env.context).has_value());
    REQUIRE(test::runUntil([&] { return env.source.status().counters["dumps_done"] == 1; }));

    const Port* port = env.core.inventory.ports().find(PortRef{.switch_id = "", .name = "lo"});
    REQUIRE(port != nullptr);
    CHECK(port->link.current() ==
          LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull});
    ModuleStatus status = env.source.status();
    CHECK(status.counters["malformed"] == 0);
    CHECK(status.counters["dumps"] == 1);
    CHECK(status.counters["events"] >= 1);
    CHECK(status.last_data.has_value());
}

/// Returns the latest value of the series @p id of the source, or -1 if there is none.
double latest(const LinksSource& source, std::string_view id) {
    const Series* series = source.series(id);
    const auto sample = series != nullptr ? series->last() : std::nullopt;
    return sample ? sample->value : -1;
}

/// Starts a dump and hands the source the statistics of `lan1`.
void dumpWithTraffic(Env& env, uint64_t rx_bytes, uint64_t tx_bytes) {
    env.timers.advance(LinksSource::kDumpInterval);
    feedLink(env, Link{.ifindex = 11,
                       .name = "lan1",
                       .stats = true,
                       .rx_bytes = rx_bytes,
                       .tx_bytes = tx_bytes});
}

TEST_CASE("the series of a port are the bytes per second between two dumps", "[links]") {
    Env env;
    REQUIRE(env.source.start(env.context).has_value());
    CHECK(env.source.seriesIds().empty());

    // The first dump has nothing to compare with.
    dumpWithTraffic(env, 1000, 2000);
    CHECK(env.source.seriesIds() == std::vector<std::string>{"lan1/rx", "lan1/tx"});
    CHECK(latest(env.source, "lan1/rx") == -1);

    dumpWithTraffic(env, 11000, 2500);
    CHECK(latest(env.source, "lan1/rx") == 1000);
    CHECK(latest(env.source, "lan1/tx") == 50);

    // A counter that went back was reset, and the sample is skipped.
    dumpWithTraffic(env, 500, 100);
    CHECK(latest(env.source, "lan1/rx") == 1000);
    dumpWithTraffic(env, 10500, 100);
    CHECK(latest(env.source, "lan1/rx") == 1000);
    CHECK(latest(env.source, "lan1/tx") == 0);

    // An event soon after a dump adds nothing and leaves the dump as the reference.
    env.clock.advance(std::chrono::seconds{3});
    feedLink(env, Link{.ifindex = 11, .name = "lan1", .stats = true, .rx_bytes = 90000});
    CHECK(latest(env.source, "lan1/rx") == 1000);
    dumpWithTraffic(env, 23500, 100);
    CHECK(latest(env.source, "lan1/rx") == 1000);
}

TEST_CASE("only the ports of the board have series, and a port that leaves loses them", "[links]") {
    Env env;
    env.dir.write("board.json", R"({"network":{"lan":{"ports":["lan1","lan2"]}}})");
    REQUIRE(env.source.start(env.context).has_value());
    env.timers.advance(LinksSource::kDumpInterval);
    feedLink(env, Link{.ifindex = 11, .name = "lan1", .stats = true});
    feedLink(env, Link{.ifindex = 12, .name = "lan2", .stats = true});
    feedLink(env, Link{.ifindex = 13, .name = "wan9", .stats = true});
    CHECK(env.source.seriesIds() ==
          std::vector<std::string>{"lan1/rx", "lan1/tx", "lan2/rx", "lan2/tx"});
    CHECK(env.source.series("lan1/rx") != nullptr);
    CHECK(env.source.series("lan1/tx") != nullptr);
    CHECK(env.source.series("lan1") == nullptr);
    CHECK(env.source.series("lan1/x") == nullptr);
    CHECK(env.source.series("wan9/rx") == nullptr);

    env.dir.write("board.json", R"({"network":{"lan":{"ports":["lan2"]}}})");
    env.timers.advance(LinksSource::kDumpInterval);
    CHECK(env.source.seriesIds() == std::vector<std::string>{"lan2/rx", "lan2/tx"});
    CHECK(env.source.series("lan1/rx") == nullptr);
    env.source.stop();
    CHECK(env.source.seriesIds().empty());
}

/// Collects the WanSample events of a Core.
struct WanSamples {
    /// Subscribes to the bus of @p env.
    explicit WanSamples(Env& env)
        : subscription(env.core.bus.subscribe<WanSample>(
              [this](const WanSample& sample) { samples.push_back(sample); })) {}

    std::vector<WanSample> samples;  ///< What was published.
    Subscription subscription;       ///< Keeps the subscription alive.
};

/// Runs a whole dump, a minute after the last, that reports the netdev @p link (and ends with
/// the flags @p flags).
void wanDump(Env& env, const Link& link, uint16_t flags = 0) {
    env.timers.advance(seconds{60});
    feedLink(env, link);
    LinksSourceTest::feed(env.source, NLMSG_DONE, {}, flags);
}

/// Returns the netdev `eth1`, the device of the interface `wan` of kDump, with the counters that
/// make @p rx_bytes and @p tx_bytes per second after a minute.
Link wanLink(uint64_t rx_bytes, uint64_t tx_bytes, int32_t ifindex = 21) {
    return Link{
        .ifindex = ifindex, .name = "eth1", .rx_bytes = rx_bytes * 60, .tx_bytes = tx_bytes * 60};
}

TEST_CASE("the rate of the WAN device is published at the end of a complete dump", "[links]") {
    Env env;
    startWithLan(env);
    const WanSamples wan(env);

    // The first dump with the device has nothing to compare with.
    wanDump(env, wanLink(1000, 2000));
    CHECK(wan.samples.empty());
    wanDump(env, wanLink(11000, 2500));
    REQUIRE(wan.samples.size() == 1);
    CHECK(wan.samples[0].rx_bytes_per_s == 10000);
    CHECK(wan.samples[0].tx_bytes_per_s == 500);

    // The device is no router port, and other netdevs make no sample.
    CHECK(env.source.series("eth1/rx") == nullptr);
    wanDump(env, Link{.ifindex = 22, .name = "lan1", .rx_bytes = 1});
    CHECK(wan.samples.size() == 1);
    test::runFor(milliseconds{200});
}

TEST_CASE("an event of the kernel does not count for the WAN rate", "[links]") {
    Env env;
    startWithLan(env);
    const WanSamples wan(env);
    wanDump(env, wanLink(1000, 0));
    env.timers.advance(seconds{60});
    LinksSourceTest::feed(env.source, RTM_NEWLINK, linkPayload(wanLink(900000, 0)), 0, 0);
    feedLink(env, wanLink(11000, 0));
    LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    REQUIRE(wan.samples.size() == 1);
    CHECK(wan.samples[0].rx_bytes_per_s == 10000);
    test::runFor(milliseconds{200});
}

TEST_CASE("a changed, missing or reset WAN device makes no sample and the next dump starts afresh",
          "[links]") {
    Env env;
    startWithLan(env);
    const WanSamples wan(env);
    wanDump(env, wanLink(1000, 1000));

    // Another index, as after a reconnect of PPPoE.
    wanDump(env, wanLink(2000, 2000, 99));
    CHECK(wan.samples.empty());
    // Counters that went back.
    wanDump(env, wanLink(100, 3000, 99));
    CHECK(wan.samples.empty());
    // A dump without the device.
    wanDump(env, Link{.ifindex = 22, .name = "lan1"});
    wanDump(env, wanLink(5000, 5000, 99));
    CHECK(wan.samples.empty());
    // An incomplete dump neither makes a sample nor serves as the reference.
    wanDump(env, wanLink(6000, 6000, 99), NLM_F_DUMP_INTR);
    wanDump(env, wanLink(7000, 7000, 99));
    CHECK(wan.samples.empty());
    wanDump(env, wanLink(17000, 7000, 99));
    REQUIRE(wan.samples.size() == 1);
    CHECK(wan.samples[0].rx_bytes_per_s == 10000);
    // The minute of the dumps made the source ask netifd, which answers.
    test::runFor(milliseconds{200});
}

TEST_CASE("the WAN device is that of the interface of the option", "[links]") {
    Env env;
    env.context.config.wan_interface = "lan";
    startWithLan(env);
    const WanSamples wan(env);
    wanDump(env, wanLink(1000, 1000));
    wanDump(env, wanLink(2000, 1000));
    CHECK(wan.samples.empty());
    wanDump(env, Link{.ifindex = 1001, .name = "br-lan", .rx_bytes = 6000});
    wanDump(env, Link{.ifindex = 1001, .name = "br-lan", .rx_bytes = 606000});
    REQUIRE(wan.samples.size() == 1);
    CHECK(wan.samples[0].rx_bytes_per_s == 10000);

    // A reload to another interface starts afresh.
    env.source.reload(ModuleConfig{.options = {}, .wan_interface = "wan"});
    wanDump(env, wanLink(1000, 1000));
    CHECK(wan.samples.size() == 1);
    wanDump(env, wanLink(2000, 1000));
    CHECK(wan.samples.size() == 2);
    test::runFor(milliseconds{200});
}

TEST_CASE("the WAN rate is the average of a window, not of one dump", "[links]") {
    Env env;
    startWithLan(env);
    const WanSamples wan(env);
    // The traffic comes in bursts: 1 MB in two dumps of three, and nothing in the third.
    uint64_t bytes = 0;
    for (int i = 0; i < 18; ++i) {
        env.timers.advance(LinksSource::kDumpInterval);
        bytes += i % 3 == 2 ? uint64_t{0} : uint64_t{1000000};
        feedLink(env, Link{.ifindex = 21, .name = "eth1", .rx_bytes = bytes});
        LinksSourceTest::feed(env.source, NLMSG_DONE, {});
    }
    REQUIRE(wan.samples.size() >= 2);
    for (const WanSample& sample : wan.samples) {
        // Never the 0 of a quiet dump, always about 2 MB in 30 s.
        CHECK(sample.rx_bytes_per_s > 50000);
        CHECK(sample.rx_bytes_per_s < 100000);
    }
    // Only about one sample a minute, not one for each of the 17 dumps.
    CHECK(wan.samples.size() <= 4);
    test::runFor(milliseconds{200});
}

}  // namespace
}  // namespace marmot
