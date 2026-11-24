#include "daemon/api.h"

extern "C" {
#include <libubox/blob.h>
#include <libubox/blobmsg_json.h>
#include <libubus.h>
#include <ubusmsg.h>
}

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <fstream>
#include <ios>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/series.h"
#include "core/subject.h"
#include "core/tuning.h"
#include "daemon/persistence.h"
#include "daemon/serialize.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"
#include "openwrt/uloop.h"
#include "tests/support/blob_path.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;
using test::flagAt;
using test::hasAt;
using test::itemsAt;
using test::numberAt;
using test::realAt;
using test::stringAt;

MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}}; }

/// Returns the settings of a persistence in @p dir.
PersistenceConfig storageIn(const std::string& dir) {
    return PersistenceConfig{.dir = dir,
                             .fstab_targets = {},
                             .inventory_max_kib = std::nullopt,
                             .alerts_max_kib = std::nullopt};
}

/// Parses the JSON object @p text, which the test knows to be valid.
BlobBuilder json(const std::string& text) {
    auto parsed = BlobBuilder::fromJson(text);
    REQUIRE(parsed.has_value());
    return std::move(parsed).value_or(BlobBuilder());
}

/// What a call returned: the ubus status and the reply as a table.
struct Reply {
    int status = -1;   ///< UBUS_STATUS_*, -1 while the call runs.
    std::string text;  ///< The reply as JSON, empty if there was none.
    BlobBuilder body;  ///< The reply as a table, empty if there was none.

    /// Returns the reply as a view.
    BlobView view() const { return body.view(); }
};

/// Receives the data of a call.
void onData(ubus_request* request, int /*type*/, blob_attr* message) {
    char* text = blobmsg_format_json(message, true);
    static_cast<Reply*>(request->priv)->text = text;
    free(text);
}

/// Receives the end of a call.
void onComplete(ubus_request* request, int status) {
    static_cast<Reply*>(request->priv)->status = status;
}

/// A module that has two series, one with samples and one without.
class SeriesModule final : public Module {
  public:
    std::string_view name() const override { return "fake"; }
    std::expected<void, std::string> start(Context& /*context*/) override { return {}; }
    void reload(const ModuleConfig& /*config*/) override {}
    void stop() override {}
    ModuleStatus status() const override { return ModuleStatus{}; }
    std::vector<AlertType> alertTypes() const override { return {}; }
    void deviceDetail(const MacAddr& mac, BlobBuilder& reply) const override {
        reply.addString("fake_mac", mac.toString());
    }
    void deviceQuery(const MacAddr& mac, BlobBuilder& reply) const override {
        reply.addString("query_mac", mac.toString());
    }
    std::vector<std::string> seriesIds() const override { return {"cpu", "idle"}; }
    const Series* series(std::string_view id) const override {
        if (id == "cpu") {
            return &cpu;
        }
        return id == "idle" ? &idle : nullptr;
    }

    Series cpu{{{seconds{10}, 360}, {std::chrono::minutes{5}, 288}}};  ///< Has samples.
    Series idle{{{seconds{10}, 6}}};                                   ///< Has none.
};

/// The API on a private ubusd, with a client that calls it, all on one loop.
struct Env {
    /// Starts everything, or returns why it failed. Call only if ubusd is available.
    static std::expected<std::unique_ptr<Env>, std::string> create(
        const std::string& user_file = "") {
        auto env = std::make_unique<Env>();
        auto loop = Uloop::create();
        auto ubusd = test::PrivateUbusd::start();
        if (!loop || !ubusd) {
            return std::unexpected(loop ? ubusd.error() : loop.error());
        }
        env->loop = std::move(*loop);
        env->ubusd = std::move(*ubusd);
        auto server = UbusConnection::connect(env->ubusd->socketPath());
        auto client = UbusConnection::connect(env->ubusd->socketPath());
        if (!server || !client) {
            return std::unexpected(server ? client.error() : server.error());
        }
        env->server = std::move(*server);
        env->client = std::move(*client);
        if (!user_file.empty()) {
            env->dir.write("user.jsonl", user_file);
        }
        env->persistence.start([] {});
        auto api = MarmotApi::create(*env->server, env->services());
        if (!api) {
            return std::unexpected(api.error());
        }
        env->api = std::move(*api);
        return env;
    }

    /// Returns what the API needs.
    ApiServices services() {
        return ApiServices{
            .core = core,
            .persistence = persistence,
            .clock = clock,
            .status = [](BlobBuilder& out) { out.addString("version", "test"); },
            .reload =
                [this] {
                    ++reloads;
                    return ReloadResult{.accepted = reload_accepted, .warnings = {"a warning"}};
                },
            .test_notification =
                [this](const std::string& channel) {
                    tested.push_back(channel);
                    if (channel == "busy") {
                        return TestStart::kBusy;
                    }
                    return channel == "chat" ? TestStart::kStarted : TestStart::kNoChannel;
                },
            .discard_notifications = [this] { ++discards; },
            .module = [this](std::string_view name) { return name == "fake" ? &fake : nullptr; },
            .modules = [this] { return std::vector<const Module*>{&fake}; }};
    }

    /// Calls @p method with the arguments @p arguments and runs the loop until it ends.
    Reply call(const std::string& method, const BlobBuilder& arguments) const {
        Reply reply;
        uint32_t id = 0;
        ubus_context* context = client->context();
        reply.status = ubus_lookup_id(context, "marmot", &id);
        if (reply.status != 0) {
            return reply;
        }
        ubus_request request{};
        reply.status = ubus_invoke_async(context, id, method.c_str(),
                                         const_cast<blob_attr*>(arguments.head()), &request);
        if (reply.status != 0) {
            return reply;
        }
        reply.status = -1;
        request.priv = &reply;
        request.data_cb = onData;
        request.complete_cb = onComplete;
        ubus_complete_request_async(context, &request);
        test::runUntil([&] { return reply.status != -1; });
        if (reply.status == -1) {
            ubus_abort_request(context, &request);
        }
        reply.body = json(reply.text.empty() ? "{}" : reply.text);
        return reply;
    }

    /// Calls @p method without arguments.
    Reply call(const std::string& method) const { return call(method, BlobBuilder()); }

    /// Calls @p method with the arguments written as the JSON object @p arguments.
    Reply callWith(const std::string& method, const std::string& arguments) const {
        return call(method, json(arguments));
    }

    test::TempDir dir;                          ///< The storage.
    test::ManualClock clock;                    ///< Time of the core.
    std::unique_ptr<Uloop> loop;                ///< Lives longest of the loop users.
    std::unique_ptr<test::PrivateUbusd> ubusd;  ///< The bus.
    UloopTimerFactory timers;                   ///< Timers of the core and persistence.
    Core core{clock, timers, Limits{.max_devices = 100}, [](const Alert&, AlertEvent) {},
              test::fallingIds()};
    Persistence persistence{core, clock, timers, storageIn(dir.path())};
    std::unique_ptr<UbusConnection> server;  ///< Serves the object.
    std::unique_ptr<UbusConnection> client;  ///< Makes the calls.
    std::unique_ptr<MarmotApi> api;          ///< Under test.
    int reloads = 0;                         ///< How often reload was called.
    bool reload_accepted = true;             ///< What reload says about the configuration.
    std::vector<std::string> tested;         ///< The channels that were tested.
    int discards = 0;                        ///< How often the waiting messages were dropped.
    SeriesModule fake;                       ///< The module that `metrics` finds.
};

/// Starts the environment of a test, and fails the test if ubusd does not work.
std::unique_ptr<Env> startEnv(const std::string& user_file = "") {
    auto env = Env::create(user_file);
    if (!env) {
        FAIL(env.error());
    }
    return std::move(env).value_or(nullptr);
}

/// Reads the whole file at @p path.
std::string slurp(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

/// Adds the devices 1 to @p count, which are known by their MAC address only.
void addDevices(Env& env, uint8_t count) {
    for (uint8_t i = 1; i <= count; ++i) {
        Device device(mac(i));
        device.last_seen = env.clock.monotonicNow();
        const bool added = env.core.inventory.restoreDevice(device);
        REQUIRE(added);
    }
}

TEST_CASE("status returns what the daemon fills in", "[api]") {
    const auto env = startEnv();
    const Reply reply = env->call("status");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(stringAt(reply.view(), {"version"}) == "test");
}

TEST_CASE("reload calls the daemon and returns its warnings", "[api]") {
    const auto env = startEnv();
    const Reply reply = env->call("reload");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(env->reloads == 1);
    CHECK(flagAt(reply.view(), {"ok"}));
    CHECK(itemsAt(reply.view(), {"warnings"}).size() == 1);
}

TEST_CASE("reload says so when the configuration was rejected", "[api]") {
    const auto env = startEnv();
    env->reload_accepted = false;
    const Reply reply = env->call("reload");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK_FALSE(flagAt(reply.view(), {"ok"}));
}

TEST_CASE("devices pages the list in MAC order and counts the total", "[api]") {
    const auto env = startEnv();
    addDevices(*env, 5);
    const Reply reply = env->callWith("devices", R"({"offset":1,"limit":2})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(numberAt(reply.view(), {"total"}) == 5);
    CHECK(numberAt(reply.view(), {"offset"}) == 1);
    const auto items = itemsAt(reply.view(), {"devices"});
    REQUIRE(items.size() == 2);
    CHECK(stringAt(items[0], {"mac"}) == "02:00:00:00:00:02");
    CHECK(stringAt(items[1], {"mac"}) == "02:00:00:00:00:03");
}

TEST_CASE("devices limits a page", "[api]") {
    const auto env = startEnv();
    addDevices(*env, 3);
    const Reply reply = env->callWith("devices", R"({"limit":100000})");
    CHECK(numberAt(reply.view(), {"limit"}) == static_cast<int64_t>(kMaxListLimit));
    const Reply beyond = env->callWith("devices", R"({"offset":50})");
    CHECK(numberAt(beyond.view(), {"total"}) == 3);
    CHECK(itemsAt(beyond.view(), {"devices"}).empty());
}

TEST_CASE("devices refuses a bad count", "[api]") {
    const auto env = startEnv();
    CHECK(env->callWith("devices", R"({"offset":-1})").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("devices", R"({"limit":"many"})").status == UBUS_STATUS_INVALID_ARGUMENT);
}

/// Returns a device with every list full, which is the largest that the Inventory holds.
Device worstCaseDevice(const Env& env, uint8_t last) {
    Device device(mac(last));
    device.first_seen = env.clock.monotonicNow();
    device.last_seen = env.clock.monotonicNow();
    for (uint8_t i = 0; i < kMaxNames; ++i) {
        device.names.restore(Name{.source = NameSource::kMdns,
                                  .text = std::string(60, 'n') + static_cast<char>('a' + i)},
                             env.clock.monotonicNow(), env.clock.monotonicNow());
    }
    for (uint8_t i = 0; i < kMaxAddrs; ++i) {
        const IpAddr ip = IpAddr::parse("10.0.0." + std::to_string(i + 1)).value_or(IpAddr{});
        device.addrs.restore(ip, env.clock.monotonicNow(), env.clock.monotonicNow());
        device.leases.restore(ip, env.clock.monotonicNow(), env.clock.monotonicNow());
    }
    for (uint16_t port = 1; port <= kMaxServices; ++port) {
        device.services.insert(port, ServiceInfo{.first_seen = env.clock.monotonicNow(),
                                                 .last_seen = env.clock.monotonicNow(),
                                                 .banner = std::string(120, 'b')});
    }
    return device;
}

TEST_CASE("a page of the largest devices stays far below the limit of a reply", "[api]") {
    const auto env = startEnv();
    for (int i = 1; i <= 100; ++i) {
        const bool added =
            env->core.inventory.restoreDevice(worstCaseDevice(*env, static_cast<uint8_t>(i)));
        REQUIRE(added);
    }
    const Reply page = env->callWith("devices", R"({"limit":100})");
    CHECK(page.status == UBUS_STATUS_OK);
    CHECK(itemsAt(page.view(), {"devices"}).size() == 100);
    // The guard of a reply is about 1 MiB, a page of summaries needs a fraction of that.
    CHECK(page.text.size() < 200000);
    // The whole record is one call away.
    const Reply one = env->callWith("device", R"({"mac":"02:00:00:00:00:01"})");
    CHECK(itemsAt(one.view(), {"services"}).size() == kMaxServices);
}

TEST_CASE("a device in a list is a summary", "[api]") {
    const auto env = startEnv();
    Device device = worstCaseDevice(*env, 1);
    device.attached.restore(PortRef{.switch_id = "sw", .name = "p1"}, env->clock.monotonicNow());
    const bool added = env->core.inventory.restoreDevice(device);
    REQUIRE(added);
    const Reply reply = env->call("devices");
    const auto items = itemsAt(reply.view(), {"devices"});
    REQUIRE(items.size() == 1);
    CHECK(stringAt(items[0], {"mac"}) == "02:00:00:00:00:01");
    CHECK(flagAt(items[0], {"randomized"}));
    CHECK(itemsAt(items[0], {"addresses"}).size() == kMaxAddrs);
    CHECK(stringAt(items[0], {"attached", "port"}) == "p1");
    CHECK_FALSE(hasAt(items[0], {"services"}));
    CHECK_FALSE(hasAt(items[0], {"names"}));
}

TEST_CASE("a device in a list has the network name of its Wi-Fi association", "[api]") {
    const auto env = startEnv();
    Inventory& inventory = env->core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = true, .prefixes = {}, .members = {"phy0-ap0"}});
    inventory.wifiStation(mac(1),
                          WifiStation{.ap_iface = "phy0-ap0", .ssid = "home", .signal_dbm = -55});
    const Reply reply = env->call("devices");
    const auto items = itemsAt(reply.view(), {"devices"});
    REQUIRE(items.size() == 1);
    CHECK(stringAt(items[0], {"ssid"}) == "home");
}

TEST_CASE("device returns the lease and the Wi-Fi association", "[api]") {
    const auto env = startEnv();
    Inventory& inventory = env->core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = true, .prefixes = {}, .members = {"phy0-ap0"}});
    inventory.wifiStation(
        mac(1),
        WifiStation{.ap_iface = "phy0-ap0", .ssid = "home", .signal_dbm = -55, .rate_kbps = 300});
    const Reply reply = env->callWith("device", R"({"mac":"02:00:00:00:00:01"})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(stringAt(reply.view(), {"wifi", "ssid"}) == "home");
    CHECK(numberAt(reply.view(), {"wifi", "signal_dbm"}) == -55);
    CHECK(stringAt(reply.view(), {"attached_now", "port"}) == "phy0-ap0");
}

TEST_CASE("device returns the record, the name and the current state", "[api]") {
    const auto env = startEnv();
    Inventory& inventory = env->core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(
        InterfaceState{.network = "lan",
                       .device = "br-lan",
                       .up = true,
                       .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                       .members = {}});
    inventory.leaseSeen(
        mac(1), LeaseObservation{.ip = IpAddr::parse("192.168.1.20").value_or(IpAddr{}),
                                 .hostname = "laptop",
                                 .client_id = "",
                                 .expires = env->clock.monotonicNow() + std::chrono::hours{1}});
    inventory.annotate(mac(1), {.name = "Mine", .watched = true, .description = "d"});

    const Reply reply = env->callWith("device", R"({"mac":"02:00:00:00:00:01"})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(stringAt(reply.view(), {"mac"}) == "02:00:00:00:00:01");
    CHECK(stringAt(reply.view(), {"name"}) == "Mine");
    CHECK(stringAt(reply.view(), {"lease", "ip"}) == "192.168.1.20");
    CHECK(stringAt(reply.view(), {"annotation", "description"}) == "d");
    CHECK(stringAt(reply.view(), {"modules", "fake", "fake_mac"}) == "02:00:00:00:00:01");
}

TEST_CASE("device returns the OS findings of the sources that have some", "[api]") {
    const auto env = startEnv();
    Inventory& inventory = env->core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(
        InterfaceState{.network = "lan",
                       .device = "br-lan",
                       .up = true,
                       .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                       .members = {}});
    inventory.neighborSeen(mac(1), IpAddr::parse("192.168.1.20").value_or(IpAddr{}), "br-lan");
    REQUIRE(env->callWith("device", R"({"mac":"02:00:00:00:00:01"})").status == UBUS_STATUS_OK);
    CHECK_FALSE(hasAt(env->callWith("device", R"({"mac":"02:00:00:00:00:01"})").view(), {"os"}));

    inventory.modelSeen(mac(1),
                        DeviceModel{.service = "_ipp._tcp.local", .key = "ty", .text = "X1"});
    inventory.osObserved(mac(1), OsSource::kHttp, "windows_like");
    inventory.osObserved(mac(1), OsSource::kHttp, std::nullopt);
    const Reply reply = env->callWith("device", R"({"mac":"02:00:00:00:00:01"})");
    const auto models = itemsAt(reply.view(), {"models"});
    REQUIRE(models.size() == 1);
    CHECK(stringAt(models[0], {"service"}) == "_ipp._tcp.local");
    CHECK(stringAt(models[0], {"key"}) == "ty");
    CHECK(stringAt(models[0], {"text"}) == "X1");
    CHECK(hasAt(models[0], {"first"}));
    CHECK(numberAt(reply.view(), {"os", "http", "unmatched"}) == 1);
    CHECK(hasAt(reply.view(), {"os", "http", "since"}));
    CHECK(hasAt(reply.view(), {"os", "http", "last_observed"}));
    const auto labels = itemsAt(reply.view(), {"os", "http", "labels"});
    REQUIRE(labels.size() == 1);
    CHECK(stringAt(labels[0], {"label"}) == "windows_like");
    CHECK(numberAt(labels[0], {"count"}) == 1);
    CHECK(hasAt(labels[0], {"first"}));
    CHECK(hasAt(labels[0], {"last"}));
    CHECK_FALSE(hasAt(reply.view(), {"os", "tcp"}));
}

TEST_CASE("device answers an unknown or bad MAC address", "[api]") {
    const auto env = startEnv();
    const Reply unknown = env->callWith("device", R"({"mac":"02:00:00:00:00:09"})");
    CHECK(unknown.status == UBUS_STATUS_NOT_FOUND);
    CHECK(stringAt(unknown.view(), {"error"}) == "no such device");
    CHECK(env->callWith("device", R"({"mac":"nonsense"})").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->call("device").status == UBUS_STATUS_INVALID_ARGUMENT);
}

TEST_CASE("device knows an annotation of a device that was never seen", "[api]") {
    const auto env = startEnv();
    env->core.inventory.annotate(mac(7), {.name = "Later", .watched = false, .description = ""});
    const Reply reply = env->callWith("device", R"({"mac":"02:00:00:00:00:07"})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(stringAt(reply.view(), {"mac"}) == "02:00:00:00:00:07");
    CHECK_FALSE(hasAt(reply.view(), {"modules", "fake", "fake_mac"}));
    CHECK(stringAt(reply.view(), {"annotation", "name"}) == "Later");
}

TEST_CASE("ports shows the current link and the counters", "[api]") {
    const auto env = startEnv();
    Counters64 counters;
    counters.rx_bytes = 42;
    env->core.inventory.portState(
        PortRef{.switch_id = "sw", .name = "p1"},
        LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull}, counters);
    const Reply reply = env->call("ports");
    const auto items = itemsAt(reply.view(), {"ports"});
    REQUIRE(items.size() == 1);
    CHECK(flagAt(items[0], {"link_now", "carrier"}));
    CHECK(numberAt(items[0], {"link_now", "speed_mbps"}) == 1000);
    CHECK(stringAt(items[0], {"link_now", "duplex"}) == "full");
    CHECK(numberAt(items[0], {"counters", "rx_bytes"}) == 42);
}

TEST_CASE("ports shows the LLDP neighbor of a port that has one", "[api]") {
    const auto env = startEnv();
    const LinkState up_link{.carrier = true};
    env->core.inventory.portState(PortRef{.switch_id = "sw", .name = "p1"}, up_link, Counters64{},
                                  "ap-1");
    env->core.inventory.portState(PortRef{.switch_id = "sw", .name = "p2"}, up_link, Counters64{});
    const Reply reply = env->call("ports");
    const auto items = itemsAt(reply.view(), {"ports"});
    REQUIRE(items.size() == 2);
    CHECK(stringAt(items[0], {"neighbor"}) == "ap-1");
    CHECK_FALSE(hasAt(items[1], {"neighbor"}));
}

TEST_CASE("ports lists the ports with their counters", "[api]") {
    const auto env = startEnv();
    Port port(PortRef{.switch_id = "sw", .name = "p1"});
    port.last_seen = env->clock.monotonicNow();
    const bool added = env->core.inventory.restorePort(port);
    REQUIRE(added);
    const Reply reply = env->call("ports");
    CHECK(numberAt(reply.view(), {"total"}) == 1);
    const auto items = itemsAt(reply.view(), {"ports"});
    REQUIRE(items.size() == 1);
    CHECK(stringAt(items[0], {"port"}) == "p1");
    CHECK(hasAt(items[0], {"counters"}));
}

TEST_CASE("ports lists only the port that is asked for", "[api]") {
    const auto env = startEnv();
    const LinkState up_link{.carrier = true};
    env->core.inventory.portState(PortRef{.switch_id = "sw", .name = "p1"}, up_link, Counters64{});
    env->core.inventory.portState(PortRef{.switch_id = "sw", .name = "p2"}, up_link, Counters64{});
    env->core.inventory.portState(PortRef{.switch_id = "", .name = "p1"}, up_link, Counters64{});
    const Reply one = env->callWith("ports", R"({"switch":"sw","port":"p2"})");
    CHECK(numberAt(one.view(), {"total"}) == 1);
    const auto items = itemsAt(one.view(), {"ports"});
    REQUIRE(items.size() == 1);
    CHECK(stringAt(items[0], {"switch"}) == "sw");
    CHECK(stringAt(items[0], {"port"}) == "p2");
    const Reply router = env->callWith("ports", R"({"port":"p1"})");
    CHECK(numberAt(router.view(), {"total"}) == 1);
    CHECK(stringAt(itemsAt(router.view(), {"ports"})[0], {"switch"}).empty());
    const Reply none = env->callWith("ports", R"({"switch":"sw","port":"p3"})");
    CHECK(numberAt(none.view(), {"total"}) == 0);
    CHECK(itemsAt(none.view(), {"ports"}).empty());
    CHECK(env->callWith("ports", R"({"switch":"sw"})").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("ports", R"({"port":3})").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("ports", "{\"port\":\"a\\u0001\"}").status == UBUS_STATUS_INVALID_ARGUMENT);
}

TEST_CASE("ports lists the online devices that are attached now", "[api]") {
    const auto env = startEnv();
    Inventory& inventory = env->core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = true, .prefixes = {}, .members = {"p1", "p2"}});
    inventory.portState(PortRef{.switch_id = "", .name = "p1"}, LinkState{.carrier = true},
                        Counters64{});
    inventory.portState(PortRef{.switch_id = "", .name = "p2"}, LinkState{.carrier = true},
                        Counters64{});
    // Attached now, but not seen for so long that it is offline.
    inventory.wifiStation(mac(4), WifiStation{.ap_iface = "p1", .ssid = "home"});
    env->clock.advance(std::chrono::minutes{11});
    inventory.wifiStation(mac(1), WifiStation{.ap_iface = "p1", .ssid = "home"});
    inventory.wifiStation(mac(3), WifiStation{.ap_iface = "p2", .ssid = "home"});
    inventory.expire();
    // Known from the last run only, so it is neither online nor attached now.
    Device restored(mac(2));
    restored.attached.restore(PortRef{.switch_id = "", .name = "p1"}, TimePoint{});
    const bool added = inventory.restoreDevice(restored);
    REQUIRE(added);
    const Reply reply = env->call("ports");
    const auto items = itemsAt(reply.view(), {"ports"});
    REQUIRE(items.size() == 2);
    const auto first = itemsAt(items[0], {"devices"});
    REQUIRE(first.size() == 1);
    CHECK(stringAt(first[0], {"mac"}) == "02:00:00:00:00:01");
    CHECK(itemsAt(items[1], {"devices"}).size() == 1);
}

TEST_CASE("ports lists the switches with their address and name", "[api]") {
    const auto env = startEnv();
    Inventory& inventory = env->core.inventory;
    inventory.switchState(Switch{
        .id = "sw2", .addr = IpAddr::parse("2001:db8::2").value_or(IpAddr{}), .sys_name = ""});
    inventory.switchState(Switch{
        .id = "sw1", .addr = IpAddr::parse("192.0.2.1").value_or(IpAddr{}), .sys_name = "core"});
    const Reply reply = env->call("ports");
    const auto items = itemsAt(reply.view(), {"switches"});
    REQUIRE(items.size() == 2);
    CHECK(stringAt(items[0], {"id"}) == "sw1");
    CHECK(stringAt(items[0], {"address"}) == "192.0.2.1");
    CHECK(stringAt(items[0], {"name"}) == "core");
    CHECK(stringAt(items[1], {"id"}) == "sw2");
    CHECK(stringAt(items[1], {"address"}) == "2001:db8::2");
    CHECK(stringAt(items[1], {"name"}).empty());
}

TEST_CASE("ports has no switches when there are none", "[api]") {
    const auto env = startEnv();
    const Reply reply = env->call("ports");
    CHECK(itemsAt(reply.view(), {"switches"}).empty());
}

TEST_CASE("ports lists the interfaces with their state and change log", "[api]") {
    const auto env = startEnv();
    Inventory& inventory = env->core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = true, .prefixes = {}, .members = {}});
    inventory.interfaceState(InterfaceState{
        .network = "wan", .device = "eth1", .up = true, .prefixes = {}, .members = {}});
    env->clock.advance(std::chrono::minutes{1});
    inventory.interfaceState(InterfaceState{
        .network = "wan", .device = "eth1", .up = false, .prefixes = {}, .members = {}});
    const Reply reply = env->call("ports");
    const auto items = itemsAt(reply.view(), {"interfaces"});
    REQUIRE(items.size() == 2);
    CHECK(stringAt(items[0], {"network"}) == "lan");
    CHECK(flagAt(items[0], {"monitored"}));
    CHECK(flagAt(items[0], {"up_now"}));
    CHECK(itemsAt(items[0], {"up"}).size() == 1);
    CHECK(stringAt(items[1], {"network"}) == "wan");
    CHECK_FALSE(flagAt(items[1], {"monitored"}));
    CHECK_FALSE(flagAt(items[1], {"up_now"}));
    CHECK(itemsAt(items[1], {"up"}).size() == 2);
}

/// Opens an alert for device 1 (id 1000) and resolves it, opens one for device 2 (id 999) and fires
/// a one-off one (id 998), a second apart, and resolves the first a second later. The ids fall, so
/// the order by age is not the id order.
void openAlerts(Env& env) {
    env.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    env.clock.advance(seconds{1});
    env.core.alerts.set(AlertType::kDeviceGone, mac(2), "", true);
    env.clock.advance(seconds{1});
    env.core.alerts.fire(AlertType::kScan, mac(3), "", "", {});
    env.clock.advance(seconds{1});
    env.core.alerts.set(AlertType::kDeviceGone, mac(1), "", false);
    env.clock.advance(Tuning{}.flap_window + seconds{1});
    env.core.alerts.expire();
}

TEST_CASE("alerts lists the alert with the latest activity first", "[api]") {
    const auto env = startEnv();
    openAlerts(*env);
    const Reply all = env->call("alerts");
    CHECK(numberAt(all.view(), {"total"}) == 3);
    const auto items = itemsAt(all.view(), {"alerts"});
    REQUIRE(items.size() == 3);
    // The first device alert resolved last, the scan opened after the second one.
    CHECK(numberAt(items[0], {"id"}) == 1000);
    CHECK(numberAt(items[1], {"id"}) == 998);
    CHECK(numberAt(items[2], {"id"}) == 999);
    CHECK(std::ranges::count_if(items,
                                [](const BlobView& item) { return flagAt(item, {"open"}); }) == 1);
}

TEST_CASE("an old incident that closes after many newer events is first among the resolved",
          "[api]") {
    const auto env = startEnv();
    env->core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    for (int i = 0; i < 60; ++i) {
        env->clock.advance(seconds{1});
        env->core.alerts.fire(AlertType::kScan, mac(2), std::to_string(i), "", {});
    }
    env->clock.advance(seconds{1});
    env->core.alerts.set(AlertType::kDeviceGone, mac(1), "", false);
    env->clock.advance(Tuning{}.flap_window + seconds{1});
    env->core.alerts.expire();
    const Reply reply = env->callWith("alerts", R"({"state":"resolved","limit":10})");
    const auto items = itemsAt(reply.view(), {"alerts"});
    REQUIRE(items.size() == 10);
    CHECK(numberAt(items[0], {"id"}) == 1000);
    CHECK(stringAt(items[0], {"alert_type"}) == "device_gone");
}

TEST_CASE("test_notification asks the daemon to test a channel", "[api]") {
    const auto env = startEnv();
    CHECK(env->callWith("test_notification", R"({"channel":"chat"})").status == UBUS_STATUS_OK);
    REQUIRE(env->tested.size() == 1);
    CHECK(env->tested[0] == "chat");
    const Reply unknown = env->callWith("test_notification", R"({"channel":"other"})");
    CHECK(unknown.status == UBUS_STATUS_NOT_FOUND);
    CHECK(stringAt(unknown.view(), {"error"}).find("no such channel") != std::string::npos);
    const Reply busy = env->callWith("test_notification", R"({"channel":"busy"})");
    CHECK(busy.status == UBUS_STATUS_NOT_SUPPORTED);
    CHECK(stringAt(busy.view(), {"error"}).find("still running") != std::string::npos);
}

TEST_CASE("notifications_mute mutes for a time or until it is lifted, and saves it", "[api]") {
    const auto env = startEnv();
    env->clock.setWallTime(Clock::WallTime{std::chrono::seconds{1'800'000'000}});
    CHECK(env->callWith("notifications_mute", R"({"mute":true,"minutes":60})").status ==
          UBUS_STATUS_OK);
    CHECK(env->core.mute == Mute{.until = Clock::WallTime{std::chrono::seconds{1'800'003'600}}});
    CHECK(env->discards == 1);
    CHECK(slurp(env->dir.file("user.jsonl")).find(R"("type":"mute","until":1800003600)") !=
          std::string::npos);

    CHECK(env->callWith("notifications_mute", R"({"mute":true})").status == UBUS_STATUS_OK);
    CHECK(env->core.mute == Mute{.until = std::nullopt});

    // Lifting it drops nothing and leaves no record.
    CHECK(env->callWith("notifications_mute", R"({"mute":false})").status == UBUS_STATUS_OK);
    CHECK_FALSE(env->core.mute.has_value());
    CHECK(env->discards == 2);
    CHECK(slurp(env->dir.file("user.jsonl")).find("mute") == std::string::npos);
}

TEST_CASE("notifications_mute checks its arguments", "[api]") {
    const auto env = startEnv();
    for (const char* bad : {"{}", R"({"mute":"yes"})", R"({"mute":true,"minutes":0})",
                            R"({"mute":true,"minutes":1441})", R"({"mute":true,"minutes":"5"})",
                            R"({"mute":false,"minutes":5})"}) {
        CAPTURE(bad);
        CHECK(env->callWith("notifications_mute", bad).status == UBUS_STATUS_INVALID_ARGUMENT);
    }
    CHECK(env->core.mute == std::nullopt);
    CHECK(env->discards == 0);
}

TEST_CASE("test_notification checks its argument", "[api]") {
    const auto env = startEnv();
    CHECK(env->call("test_notification").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("test_notification", R"({"channel":5})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("test_notification", "{\"channel\":\"a\\nb\"}").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->tested.empty());
}

TEST_CASE("alerts returns the summary and details", "[api]") {
    const auto env = startEnv();
    env->core.alerts.fire(AlertType::kScan, mac(3), "", "Scan from device",
                          {{"ip", "192.168.1.23"}});
    const Reply reply = env->call("alerts");
    const auto items = itemsAt(reply.view(), {"alerts"});
    REQUIRE(items.size() == 1);
    CHECK(stringAt(items[0], {"summary"}) == "Scan from device");
    CHECK(stringAt(items[0], {"details", "ip"}) == "192.168.1.23");
}

TEST_CASE("alerts filters by state", "[api]") {
    const auto env = startEnv();
    openAlerts(*env);
    CHECK(numberAt(env->callWith("alerts", R"({"state":"open"})").view(), {"total"}) == 1);
    CHECK(numberAt(env->callWith("alerts", R"({"state":"resolved"})").view(), {"total"}) == 2);
    CHECK(numberAt(env->callWith("alerts", R"({"state":"all"})").view(), {"total"}) == 3);
    CHECK(env->callWith("alerts", R"({"state":"other"})").status == UBUS_STATUS_INVALID_ARGUMENT);
}

TEST_CASE("alerts filters by subject", "[api]") {
    const auto env = startEnv();
    openAlerts(*env);
    const Reply one = env->callWith(
        "alerts", R"({"subject":{"kind":"mac","mac":"02:00:00:00:00:02"},"limit":1})");
    CHECK(numberAt(one.view(), {"total"}) == 1);
    CHECK(itemsAt(one.view(), {"alerts"}).size() == 1);
    CHECK(numberAt(env->callWith("alerts", R"({"subject":{"kind":"mac","mac":"02:00:00:00:00:02"},)"
                                           R"("state":"resolved"})")
                       .view(),
                   {"total"}) == 0);
    CHECK(
        numberAt(env->callWith("alerts", R"({"subject":{"kind":"mac","mac":"02:00:00:00:00:09"}})")
                     .view(),
                 {"total"}) == 0);
    CHECK(env->callWith("alerts", R"({"subject":{"kind":"other"}})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("alerts", R"({"subject":"mac"})").status == UBUS_STATUS_INVALID_ARGUMENT);
}

TEST_CASE("alert_disregard closes an alert and publishes the event", "[api]") {
    const auto env = startEnv();
    std::vector<AlertDisregarded> events;
    bool closed = false;
    const Subscription subscription =
        env->core.bus.subscribe<AlertDisregarded>([&](const AlertDisregarded& event) {
            // The alert is closed already when the analyzers hear of it.
            closed = !isOpen(*env->core.alerts.find(1000));
            events.push_back(event);
        });
    const PortRef port{.switch_id = "sw1", .name = "port1"};
    env->core.alerts.set(AlertType::kPortDown, port, "", true);

    CHECK(env->callWith("alert_disregard", R"({"id":1000})").status == UBUS_STATUS_OK);
    CHECK_FALSE(isOpen(*env->core.alerts.find(1000)));
    CHECK(env->core.alerts.find(1000)->closure == Closure::kDisregarded);
    REQUIRE(events.size() == 1);
    CHECK(closed);
    CHECK(events[0].type == AlertType::kPortDown);
    CHECK(events[0].subject == Subject{port});
}

TEST_CASE("alerts says which open alerts can be disregarded", "[api]") {
    const auto env = startEnv();
    env->core.alerts.set(AlertType::kPortDown, PortRef{.switch_id = "", .name = "lan1"}, "", true);
    env->core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    env->core.alerts.set(AlertType::kPortDown, PortRef{.switch_id = "", .name = "lan2"}, "", true);
    env->clock.advance(seconds{1});
    REQUIRE(env->callWith("alert_disregard", R"({"id":998})").status == UBUS_STATUS_OK);

    const Reply reply = env->call("alerts");
    const auto items = itemsAt(reply.view(), {"alerts"});
    REQUIRE(items.size() == 3);
    // The disregarded alert closed last, the others opened together and the higher id is later.
    CHECK(numberAt(items[0], {"id"}) == 998);
    CHECK_FALSE(flagAt(items[0], {"disregardable"}));
    CHECK(stringAt(items[0], {"closure"}) == "disregarded");
    CHECK(numberAt(items[1], {"id"}) == 1000);
    CHECK(flagAt(items[1], {"disregardable"}));
    CHECK(numberAt(items[2], {"id"}) == 999);
    CHECK_FALSE(flagAt(items[2], {"disregardable"}));
}

TEST_CASE(
    "alert_disregard refuses an unknown alert, one that is not open and a type that cannot "
    "be disregarded",
    "[api]") {
    const auto env = startEnv();
    std::vector<AlertDisregarded> events;
    const Subscription subscription = env->core.bus.subscribe<AlertDisregarded>(
        [&](const AlertDisregarded& event) { events.push_back(event); });
    env->core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    env->core.alerts.fire(AlertType::kScan, mac(2), "", "", {});
    env->core.alerts.set(AlertType::kPortDown, PortRef{.switch_id = "", .name = "lan1"}, "", true);
    env->core.alerts.set(AlertType::kPortDown, PortRef{.switch_id = "", .name = "lan1"}, "", false);
    env->clock.advance(Tuning{}.flap_window + seconds{1});
    env->core.alerts.expire();

    CHECK(env->callWith("alert_disregard", R"({"id":5})").status == UBUS_STATUS_NOT_FOUND);
    // The device alert, the one-off and the resolved port alert.
    CHECK(env->callWith("alert_disregard", R"({"id":1000})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("alert_disregard", R"({"id":999})").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("alert_disregard", R"({"id":998})").status == UBUS_STATUS_INVALID_ARGUMENT);
    for (const char* bad : {"{}", R"({"id":"1"})", R"({"id":-1})"}) {
        CAPTURE(bad);
        CHECK(env->callWith("alert_disregard", bad).status == UBUS_STATUS_INVALID_ARGUMENT);
    }
    CHECK(events.empty());
    CHECK(isOpen(*env->core.alerts.find(1000)));
}

TEST_CASE("device_set annotates a device and persists it at once", "[api]") {
    const auto env = startEnv();
    const Reply reply = env->callWith(
        "device_set", R"({"mac":"02:00:00:00:00:01","name":"Laptop","watched":true})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(env->core.inventory.displayName(mac(1)) == "Laptop");
    CHECK(env->core.inventory.watched(mac(1)));
    CHECK(slurp(env->dir.file("user.jsonl")).find("Laptop") != std::string::npos);
}

TEST_CASE("device_set changes only what it is given", "[api]") {
    const auto env = startEnv();
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"Laptop","watched":true})");
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","description":"hall"})");
    const auto& annotations = env->core.inventory.annotations();
    const auto found = annotations.find(mac(1));
    REQUIRE(found != annotations.end());
    CHECK(found->second.name == "Laptop");
    CHECK(found->second.watched);
    CHECK(found->second.description == "hall");
}

TEST_CASE("device_set checks the arguments", "[api]") {
    const auto env = startEnv();
    CHECK(env->callWith("device_set", R"({"name":"x"})").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("device_set", R"({"mac":"02:00:00:00:00:01"})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":5})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","watched":"yes"})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->core.inventory.annotations().empty());
}

TEST_CASE("device_set removes the annotation when nothing is left in it", "[api]") {
    const auto env = startEnv();
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"Laptop","watched":true})");
    CHECK(env->core.inventory.annotations().size() == 1);
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"","watched":false})");
    CHECK(env->core.inventory.annotations().empty());
}

TEST_CASE("device_set sets, replaces and clears the traffic settings", "[api]") {
    const auto env = startEnv();
    const Reply set = env->callWith(
        "device_set", R"({"mac":"02:00:00:00:00:01","download_mbps":50,"upload_mbps":100000,)"
                      R"("traffic_severity":"critical"})");
    CHECK(set.status == UBUS_STATUS_OK);
    auto found = env->core.inventory.annotations().find(mac(1));
    REQUIRE(found != env->core.inventory.annotations().end());
    CHECK(found->second.download_mbps == 50);
    CHECK(found->second.upload_mbps == 100000);
    CHECK(found->second.traffic_severity == Severity::kCritical);
    const std::string saved = slurp(env->dir.file("user.jsonl"));
    CHECK(saved.find("download_mbps") != std::string::npos);
    CHECK(saved.find("traffic_severity") != std::string::npos);

    const Reply detail = env->callWith("device", R"({"mac":"02:00:00:00:00:01"})");
    CHECK(numberAt(detail.view(), {"annotation", "download_mbps"}) == 50);
    CHECK(numberAt(detail.view(), {"annotation", "upload_mbps"}) == 100000);
    CHECK(stringAt(detail.view(), {"annotation", "traffic_severity"}) == "critical");

    // Another field leaves them alone, 0 or an empty string clears one, and an empty annotation
    // is removed.
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"Camera"})");
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","download_mbps":0})");
    found = env->core.inventory.annotations().find(mac(1));
    REQUIRE(found != env->core.inventory.annotations().end());
    CHECK_FALSE(found->second.download_mbps.has_value());
    CHECK(found->second.upload_mbps == 100000);
    CHECK(found->second.traffic_severity == Severity::kCritical);
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","traffic_severity":""})");
    found = env->core.inventory.annotations().find(mac(1));
    REQUIRE(found != env->core.inventory.annotations().end());
    CHECK_FALSE(found->second.traffic_severity.has_value());
    env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"","upload_mbps":0})");
    CHECK(env->core.inventory.annotations().empty());
}

TEST_CASE("device_set refuses a traffic setting out of range", "[api]") {
    const auto env = startEnv();
    for (const char* bad : {R"({"mac":"02:00:00:00:00:01","upload_mbps":100001})",
                            R"({"mac":"02:00:00:00:00:01","upload_mbps":-1})",
                            R"({"mac":"02:00:00:00:00:01","upload_mbps":"5"})",
                            R"({"mac":"02:00:00:00:00:01","traffic_severity":"urgent"})",
                            R"({"mac":"02:00:00:00:00:01","traffic_severity":1})"}) {
        CHECK(env->callWith("device_set", bad).status == UBUS_STATUS_INVALID_ARGUMENT);
    }
    CHECK(env->core.inventory.annotations().empty());
}

TEST_CASE("device_set refuses control characters", "[api]") {
    const auto env = startEnv();
    const Reply reply =
        env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"a\u0001b"})");
    CHECK(reply.status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(stringAt(reply.view(), {"error"}).find("control") != std::string::npos);
    CHECK(env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","description":"a\u007fb"})")
              .status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->core.inventory.annotations().empty());
}

TEST_CASE("a failed call replies with the error and nothing else", "[api]") {
    const auto env = startEnv();
    const Reply reply = env->callWith("device_set", R"({"mac":"02:00:00:00:00:01"})");
    CHECK(reply.status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(reply.text == R"({"error":"nothing to set"})");
}

TEST_CASE("device_set refuses a name that is too long and says so", "[api]") {
    const auto env = startEnv();
    const std::string request =
        R"({"mac":"02:00:00:00:00:01","name":")" + std::string(65, 'x') + "\"}";
    const Reply reply = env->callWith("device_set", request);
    CHECK(reply.status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(stringAt(reply.view(), {"error"}).find("64") != std::string::npos);
    CHECK(env->core.inventory.annotations().empty());
}

TEST_CASE("device_set counts bytes, not characters, and takes well-formed UTF-8", "[api]") {
    const auto env = startEnv();
    // 33 characters of 2 bytes are 66 bytes, over the limit of 64.
    std::string accents = R"({"mac":"02:00:00:00:00:01","name":")";
    for (int i = 0; i < 33; ++i) {
        accents += "\xC3\xA9";
    }
    accents += "\"}";
    CHECK(env->callWith("device_set", accents).status == UBUS_STATUS_INVALID_ARGUMENT);
    const Reply fine = env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"café"})");
    CHECK(fine.status == UBUS_STATUS_OK);
    CHECK(env->core.inventory.displayName(mac(1)) == "caf\xC3\xA9");
}

/// Makes the next write of the file @p name fail, by putting a directory where its temporary
/// file goes.
void breakWritesOf(const Env& env, const std::string& name) {
    REQUIRE(mkdir(env.dir.file(name + ".tmp").c_str(), 0755) == 0);
}

TEST_CASE("device_set that cannot write says the change is not saved", "[api]") {
    const auto env = startEnv();
    breakWritesOf(*env, "user.jsonl");
    const Reply reply =
        env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"Laptop"})");
    CHECK(reply.status == UBUS_STATUS_UNKNOWN_ERROR);
    CHECK(stringAt(reply.view(), {"error"}).starts_with("changed in memory, not saved: "));
    // The change stays in RAM and is written by the next try.
    CHECK(env->core.inventory.displayName(mac(1)) == "Laptop");
    REQUIRE(rmdir(env->dir.file("user.jsonl.tmp").c_str()) == 0);
    env->persistence.flush();
    CHECK(slurp(env->dir.file("user.jsonl")).find("Laptop") != std::string::npos);
}

TEST_CASE("the ignore rule and forget calls say when the change is not saved", "[api]") {
    const auto env = startEnv();
    addDevices(*env, 1);
    const Reply added = env->callWith("ignore_add", R"({"alert_type":"scan"})");
    REQUIRE(added.status == UBUS_STATUS_OK);
    breakWritesOf(*env, "user.jsonl");

    const Reply forgotten = env->callWith("forget_device", R"({"mac":"02:00:00:00:00:01"})");
    CHECK(forgotten.status == UBUS_STATUS_UNKNOWN_ERROR);
    CHECK(env->core.inventory.device(mac(1)) == nullptr);
    const Reply removed = env->callWith(
        "ignore_del", "{\"id\":" + std::to_string(numberAt(added.view(), {"id"})) + "}");
    CHECK(removed.status == UBUS_STATUS_UNKNOWN_ERROR);
    CHECK(env->core.alerts.ignoreRules().empty());
    const Reply more = env->callWith("ignore_add", R"({"alert_type":"scan"})");
    CHECK(more.status == UBUS_STATUS_UNKNOWN_ERROR);
    CHECK(stringAt(more.view(), {"error"}).starts_with("changed in memory, not saved: "));
    CHECK(env->core.alerts.ignoreRules().size() == 1);
}

TEST_CASE("ignore_add can be retried after a failed save", "[api]") {
    const auto env = startEnv();
    breakWritesOf(*env, "user.jsonl");
    const Reply failed = env->callWith("ignore_add", R"({"alert_type":"scan"})");
    CHECK(failed.status == UBUS_STATUS_UNKNOWN_ERROR);
    REQUIRE(rmdir(env->dir.file("user.jsonl.tmp").c_str()) == 0);

    const Reply retried = env->callWith("ignore_add", R"({"alert_type":"scan"})");
    CHECK(retried.status == UBUS_STATUS_OK);
    CHECK(env->core.alerts.ignoreRules().size() == 1);
    CHECK(numberAt(retried.view(), {"id"}) == env->core.alerts.ignoreRules().front().id);
    CHECK(slurp(env->dir.file("user.jsonl")).find("scan") != std::string::npos);
}

TEST_CASE("a damaged user file blocks the calls that change user data", "[api]") {
    const std::string damaged = "{\"type\":\"header\",\"version\":1}\nbroken\n";
    const auto env = startEnv(damaged);
    addDevices(*env, 1);
    env->core.onWallTimeUsable();
    openAlerts(*env);
    REQUIRE(env->persistence.health().user.load == LoadState::kCorrupt);

    const Reply set = env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"x"})");
    CHECK(set.status == UBUS_STATUS_NOT_SUPPORTED);
    CHECK(
        stringAt(set.view(), {"error"}).starts_with("user data could not be completely restored"));
    CHECK(env->callWith("ignore_add", R"({"alert_type":"scan"})").status ==
          UBUS_STATUS_NOT_SUPPORTED);
    CHECK(env->callWith("ignore_del", R"({"id":1})").status == UBUS_STATUS_NOT_SUPPORTED);
    CHECK(env->callWith("forget_device", R"({"mac":"02:00:00:00:00:01"})").status ==
          UBUS_STATUS_NOT_SUPPORTED);
    CHECK(env->callWith("notifications_mute", R"({"mute":true})").status ==
          UBUS_STATUS_NOT_SUPPORTED);
    CHECK_FALSE(env->core.mute.has_value());
    // Nothing changed, in memory or in the file.
    CHECK(env->core.inventory.annotations().empty());
    CHECK(env->core.alerts.ignoreRules().empty());
    CHECK(env->core.inventory.device(mac(1)) != nullptr);
    CHECK(slurp(env->dir.file("user.jsonl")) == damaged);
}

TEST_CASE("ignore_add makes a rule and ignore_del removes it", "[api]") {
    const auto env = startEnv();
    const Reply added = env->callWith("ignore_add", R"({"alert_type":"scan"})");
    CHECK(added.status == UBUS_STATUS_OK);
    CHECK(env->core.alerts.ignoreRules().size() == 1);
    CHECK(slurp(env->dir.file("user.jsonl")).find("\"scan\"") != std::string::npos);

    const std::string args = "{\"id\":" + std::to_string(numberAt(added.view(), {"id"})) + "}";
    CHECK(env->callWith("ignore_del", args).status == UBUS_STATUS_OK);
    CHECK(env->core.alerts.ignoreRules().empty());
    CHECK(env->callWith("ignore_del", args).status == UBUS_STATUS_NOT_FOUND);
}

TEST_CASE("ignore_add takes a subject", "[api]") {
    const auto env = startEnv();
    const Reply reply =
        env->callWith("ignore_add", R"({"subject":{"kind":"mac","mac":"02:00:00:00:00:05"}})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(env->core.alerts.ignoreRules().size() == 1);
}

TEST_CASE("ignore_list lists the rules with the type and the subject they match on", "[api]") {
    const auto env = startEnv();
    CHECK(itemsAt(env->call("ignore_list").view(), {"rules"}).empty());
    REQUIRE(env->callWith("ignore_add", R"({"alert_type":"scan"})").status == UBUS_STATUS_OK);
    REQUIRE(
        env->callWith(
               "ignore_add",
               R"({"alert_type":"new_device","subject":{"kind":"mac","mac":"02:00:00:00:00:05"}})")
            .status == UBUS_STATUS_OK);
    const Reply reply = env->call("ignore_list");
    CHECK(reply.status == UBUS_STATUS_OK);
    const auto rules = itemsAt(reply.view(), {"rules"});
    REQUIRE(rules.size() == 2);
    CHECK(stringAt(rules[0], {"alert_type"}) == "scan");
    CHECK_FALSE(hasAt(rules[0], {"subject"}));
    CHECK(stringAt(rules[1], {"alert_type"}) == "new_device");
    CHECK(stringAt(rules[1], {"subject", "mac"}) == "02:00:00:00:00:05");
}

/// Calls ignore_add with a port subject whose switch and name are the given bytes, which JSON
/// could not carry.
Reply ignorePort(const Env& env, const std::string& switch_id, const std::string& name) {
    BlobBuilder arguments;
    {
        const auto subject = arguments.openTable("subject");
        arguments.addString("kind", "port");
        arguments.addString("switch", switch_id);
        arguments.addString("port", name);
    }
    return env.call("ignore_add", arguments);
}

TEST_CASE("ignore_add checks the strings of a subject like any user text", "[api]") {
    const auto env = startEnv();
    CHECK(ignorePort(*env, "sw", std::string(65, 'x')).status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(ignorePort(*env, "s\x01w", "p1").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(ignorePort(*env, "sw", "\xED\xA0\x80").status == UBUS_STATUS_INVALID_ARGUMENT);
    const std::string network =
        R"({"subject":{"kind":"network","network":")" + std::string(3000, 'n') + "\"}}";
    CHECK(env->callWith("ignore_add", network).status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->core.alerts.ignoreRules().empty());
    CHECK(ignorePort(*env, "sw", "p1").status == UBUS_STATUS_OK);
}

TEST_CASE("ignore_add refuses what it does not understand", "[api]") {
    const auto env = startEnv();
    CHECK(env->call("ignore_add").status == UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("ignore_add", R"({"alert_type":"nonsense"})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("ignore_add", R"({"subject":{"kind":"mac"}})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->callWith("ignore_add", R"({"subject":{"kind":"none"}})").status ==
          UBUS_STATUS_INVALID_ARGUMENT);
    CHECK(env->core.alerts.ignoreRules().empty());
}

TEST_CASE("forget_device removes the device with its annotation", "[api]") {
    const auto env = startEnv();
    addDevices(*env, 1);
    env->core.inventory.annotate(mac(1), {.name = "Gone", .watched = false, .description = ""});
    CHECK(env->callWith("forget_device", R"({"mac":"02:00:00:00:00:01"})").status ==
          UBUS_STATUS_OK);
    CHECK(env->core.inventory.device(mac(1)) == nullptr);
    CHECK(env->core.inventory.annotations().empty());
    CHECK(env->callWith("forget_device", R"({"mac":"02:00:00:00:00:01"})").status ==
          UBUS_STATUS_NOT_FOUND);
}

/// The distance of the samples that fillCpu() adds.
constexpr seconds kStep(10);

/// Fills the series `cpu` of @p env with a value every 10 s for the last @p count intervals.
void fillCpu(Env& env, int count) {
    const TimePoint now = env.clock.monotonicNow();
    for (int i = count; i > 0; --i) {
        env.fake.cpu.add(now - kStep * i, i % 2 == 0 ? 10.0 : 20.125);
    }
}

TEST_CASE("metrics lists the series with their last value", "[api]") {
    const auto env = startEnv();
    env->clock.advance(seconds{1000});
    fillCpu(*env, 3);
    const Reply reply = env->callWith("metrics", R"({"module":"fake"})");
    CHECK(reply.status == UBUS_STATUS_OK);
    const auto items = itemsAt(reply.view(), {"series"});
    REQUIRE(items.size() == 2);
    CHECK(stringAt(items[0], {"id"}) == "cpu");
    CHECK(realAt(items[0], {"last"}) == 20.125);
    CHECK(numberAt(items[0], {"time"}) ==
          toEpochSeconds(env->clock, env->clock.monotonicNow()) - 10);
    CHECK(stringAt(items[1], {"id"}) == "idle");
    CHECK_FALSE(hasAt(items[1], {"last"}));
    CHECK_FALSE(hasAt(items[1], {"time"}));
}

TEST_CASE("metrics returns the points of a series", "[api]") {
    const auto env = startEnv();
    env->clock.advance(seconds{1000});
    fillCpu(*env, 30);
    const Reply reply =
        env->callWith("metrics", R"({"module":"fake","series":"cpu","period":3600,"points":10})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(stringAt(reply.view(), {"id"}) == "cpu");
    // An hour of 10 s buckets merged to 10 points has a step of 6 minutes, so the last 5 minutes
    // fall into one or two of them.
    CHECK(numberAt(reply.view(), {"step"}) == 360);
    const auto points = itemsAt(reply.view(), {"points"});
    REQUIRE(!points.empty());
    CHECK(points.size() <= 2);
    const auto pair = points[0].children();
    REQUIRE(pair.size() == 2);
    CHECK(pair[0].second.asInt64().has_value());
    CHECK(pair[1].second.asDouble().has_value());
    const Reply all = env->callWith("metrics", R"({"module":"fake","series":"cpu","points":360})");
    CHECK(numberAt(all.view(), {"step"}) == 10);
    CHECK(itemsAt(all.view(), {"points"}).size() == 30);
    CHECK(
        itemsAt(env->callWith("metrics", R"({"module":"fake","series":"idle"})").view(), {"points"})
            .empty());
}

TEST_CASE("metrics merges to a step that depends on the period only", "[api]") {
    const auto env = startEnv();
    env->clock.advance(seconds{1000});
    fillCpu(*env, 30);
    const Reply reply = env->callWith("metrics", R"({"module":"fake","series":"cpu"})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(numberAt(reply.view(), {"step"}) == 30);
}

TEST_CASE("metrics answers an unknown module or series", "[api]") {
    const auto env = startEnv();
    const Reply module = env->callWith("metrics", R"({"module":"nope"})");
    CHECK(module.status == UBUS_STATUS_NOT_FOUND);
    CHECK(hasAt(module.view(), {"error"}));
    const Reply series = env->callWith("metrics", R"({"module":"fake","series":"nope"})");
    CHECK(series.status == UBUS_STATUS_NOT_FOUND);
    CHECK(hasAt(series.view(), {"error"}));
}

TEST_CASE("metrics refuses bad arguments", "[api]") {
    const auto env = startEnv();
    for (const char* arguments : {R"({})", R"({"module":5})", R"({"module":"fake","series":5})",
                                  R"({"module":"fake","series":"cpu","period":59})",
                                  R"({"module":"fake","series":"cpu","period":86401})",
                                  R"({"module":"fake","series":"cpu","period":-1})",
                                  R"({"module":"fake","series":"cpu","points":0})",
                                  R"({"module":"fake","series":"cpu","points":361})",
                                  R"({"module":"fake","series":"cpu","points":"x"})"}) {
        const Reply reply = env->callWith("metrics", arguments);
        CHECK(reply.status == UBUS_STATUS_INVALID_ARGUMENT);
        CHECK(hasAt(reply.view(), {"error"}));
    }
    CHECK(env->callWith("metrics", R"({"module":"fake","series":"cpu","period":60,"points":1})")
              .status == UBUS_STATUS_OK);
}

/// Lets the Inventory of @p env know the device 1 on a monitored network.
void addDevice(Env& env) {
    Inventory& inventory = env.core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(InterfaceState{
        .network = "lan", .device = "br-lan", .up = true, .prefixes = {}, .members = {}});
    inventory.neighborSeen(mac(1), IpAddr::parse("192.168.1.20").value_or(IpAddr{}), "br-lan");
}

TEST_CASE("module_device returns what the module answers about a device", "[api]") {
    const auto env = startEnv();
    addDevice(*env);
    const Reply reply =
        env->callWith("module_device", R"({"module":"fake","mac":"02:00:00:00:00:01"})");
    CHECK(reply.status == UBUS_STATUS_OK);
    CHECK(stringAt(reply.view(), {"query_mac"}) == "02:00:00:00:00:01");
}

TEST_CASE("module_device answers an unknown module or device", "[api]") {
    const auto env = startEnv();
    addDevice(*env);
    const Reply module =
        env->callWith("module_device", R"({"module":"nope","mac":"02:00:00:00:00:01"})");
    CHECK(module.status == UBUS_STATUS_NOT_FOUND);
    CHECK(hasAt(module.view(), {"error"}));
    const Reply device =
        env->callWith("module_device", R"({"module":"fake","mac":"02:00:00:00:00:09"})");
    CHECK(device.status == UBUS_STATUS_NOT_FOUND);
    CHECK(hasAt(device.view(), {"error"}));
    CHECK_FALSE(hasAt(device.view(), {"query_mac"}));
}

TEST_CASE("module_device refuses bad arguments", "[api]") {
    const auto env = startEnv();
    for (const char* arguments :
         {R"({})", R"({"module":"fake"})", R"({"mac":"02:00:00:00:00:01"})",
          R"({"module":5,"mac":"02:00:00:00:00:01"})", R"({"module":"fake","mac":"nope"})",
          R"({"module":"fake","mac":5})"}) {
        const Reply reply = env->callWith("module_device", arguments);
        CHECK(reply.status == UBUS_STATUS_INVALID_ARGUMENT);
        CHECK(hasAt(reply.view(), {"error"}));
    }
}

/// Replaces the API of @p env with one on @p idle, a persistence that was never started and so
/// cannot write.
void useIdlePersistence(Env& env, Persistence& idle) {
    env.api.reset();
    auto api = MarmotApi::create(
        *env.server,
        ApiServices{.core = env.core,
                    .persistence = idle,
                    .clock = env.clock,
                    .status = [](BlobBuilder&) {},
                    .reload = [] { return ReloadResult{.accepted = true, .warnings = {}}; },
                    .test_notification = [](const std::string&) { return TestStart::kNoChannel; },
                    .discard_notifications = [] {},
                    .module = [](std::string_view) { return nullptr; },
                    .modules = [] { return std::vector<const Module*>{}; }});
    REQUIRE(api.has_value());
    env.api = std::move(*api);
}

TEST_CASE("device_set fails with storage unavailable while the storage is not there", "[api]") {
    const auto env = startEnv();
    Persistence idle(env->core, env->clock, env->timers, storageIn(env->dir.path()));
    useIdlePersistence(*env, idle);
    const Reply set = env->callWith("device_set", R"({"mac":"02:00:00:00:00:01","name":"x"})");
    CHECK(set.status == UBUS_STATUS_NOT_SUPPORTED);
    CHECK(stringAt(set.view(), {"error"}) == "storage unavailable");
    CHECK(env->core.inventory.annotations().empty());
    CHECK(env->call("devices").status == UBUS_STATUS_OK);
}

TEST_CASE("the other writes fail while the storage is unavailable too", "[api]") {
    const auto env = startEnv();
    Persistence idle(env->core, env->clock, env->timers, storageIn(env->dir.path()));
    useIdlePersistence(*env, idle);
    CHECK(env->callWith("ignore_add", R"({"alert_type":"scan"})").status ==
          UBUS_STATUS_NOT_SUPPORTED);
    CHECK(env->callWith("ignore_del", R"({"id":1})").status == UBUS_STATUS_NOT_SUPPORTED);
    CHECK(env->callWith("forget_device", R"({"mac":"02:00:00:00:00:01"})").status ==
          UBUS_STATUS_NOT_SUPPORTED);
    CHECK(env->callWith("notifications_mute", R"({"mute":true})").status ==
          UBUS_STATUS_NOT_SUPPORTED);
    CHECK_FALSE(env->core.mute.has_value());
}

}  // namespace
}  // namespace marmot
