#include "modules/sources/links.h"

#include <linux/if.h>  // NOLINT(misc-include-cleaner)
#include <linux/if_link.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/subject.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/counting_ids.h"
#include "tests/support/deferred_ubus_object.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot {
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

/// Parses @p json, which the test knows to be valid, and reads the interfaces from it.
std::vector<InterfaceState> parse(const std::string& json) {
    const auto built = BlobBuilder::fromJson(json);
    REQUIRE(built.has_value());
    return parseInterfaceDump(built->view());
}

IpPrefix prefix(const char* text) { return IpPrefix::parse(text).value_or(IpPrefix{}); }

TEST_CASE("the interfaces of a real dump are read", "[links]") {
    const std::vector<InterfaceState> states = parse(kDump);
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

TEST_CASE("odd members of a dump are skipped", "[links]") {
    CHECK(parse("{}").empty());
    CHECK(parse(R"({"interface":5})").empty());
    // No name, no device, a prefix without a mask or with a bad address.
    const std::vector<InterfaceState> states = parse(R"({"interface":[
        {"up":true,"device":"x"},
        {"interface":"a","up":true},
        {"interface":"b","device":"eth9","up":"yes",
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
        stats.rx_bytes = 1000;
        stats.tx_bytes = 2000;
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
              clock, timers, Limits{.max_devices = 10}, [](const Alert&) {}, test::countingIds()),
          context{.core = core, .timers = timers, .clock = clock, .config = ModuleConfig{}},
          source(*client, kTestTimeout) {}

    /// Serves `network.interface dump` with @p json, and counts the calls.
    void serve(const std::string& json) {
        object =
            UbusObject::add(
                *server, "network.interface",
                [&] {
                    std::vector<UbusObject::Method> methods;
                    methods.push_back({"dump", [this, json](const BlobView&, BlobBuilder& reply) {
                                           ++calls;
                                           auto built = BlobBuilder::fromJson(json);
                                           reply = std::move(built).value_or(BlobBuilder());
                                           return UbusStatus::kOk;
                                       }});
                    return methods;
                }())
                .value_or(nullptr);
        REQUIRE(object != nullptr);
    }

    std::unique_ptr<Uloop> loop;                       ///< Lives longest.
    std::unique_ptr<test::PrivateUbusd> ubusd;         ///< The bus.
    std::unique_ptr<UbusConnection> server;            ///< Serves netifd.
    std::unique_ptr<UbusConnection> client;            ///< Asks.
    test::ManualClock clock;                           ///< Time of the Core and the source.
    test::ManualTimerFactory timers{clock};            ///< Timers of the Core and the source.
    Core core;                                         ///< Receives the observations.
    Context context;                                   ///< What the source runs with.
    LinksSource source;                                ///< Under test.
    std::unique_ptr<UbusObject> object;                ///< The fake netifd.
    std::unique_ptr<test::DeferredUbusObject> silent;  ///< A fake netifd that never answers.
    int calls = 0;                                     ///< How often the dump was asked for.
};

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
    env.source.reload(ModuleConfig{});
    env.source.stop();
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

}  // namespace
}  // namespace marmot
