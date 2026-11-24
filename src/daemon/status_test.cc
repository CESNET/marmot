#include "daemon/status.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/subject.h"
#include "daemon/config.h"
#include "daemon/module_manager.h"
#include "daemon/persistence.h"
#include "daemon/time_sync.h"
#include "modules/sinks/notifier.h"
#include "openwrt/blob.h"
#include "tests/support/blob_path.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"

namespace marmot {
namespace {

using test::flagAt;
using test::hasAt;
using test::itemsAt;
using test::numberAt;
using test::stringAt;

MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}}; }

/// Everything that a status needs, with a Core that has a device and an alert.
struct Fixture {
    Fixture() {
        core.inventory.restoreDevice(Device(mac(1)));
        core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
        config.warnings = {"option storage ignored"};
        health.storage = StorageState::kReady;
        modules.modules.push_back(ModuleReport{.name = "probe",
                                               .enabled = true,
                                               .state = ModuleState::kRunning,
                                               .status = ModuleStatus{.failed = false,
                                                                      .last_data = std::nullopt,
                                                                      .message = "",
                                                                      .counters = {{"seen", 3}}}});
    }

    /// Builds the status.
    BlobBuilder build(TimeState time = TimeState::kSynced,
                      std::optional<std::string> time_warning = std::nullopt) const {
        const StatusInput input{.version = "1.2.3",
                                .core = core,
                                .config = config,
                                .load_error = load_error,
                                .persistence = health,
                                .modules = modules,
                                .channels = channels,
                                .channel_types = channel_types,
                                .time = time,
                                .time_warning = std::move(time_warning),
                                .device_limit = 500,
                                .annotation_limit = 250,
                                .rss_bytes = 4096,
                                .storage_dir = dir};
        BlobBuilder out;
        toBlob(input, clock, out);
        return out;
    }

    std::vector<ChannelStatus> channels;                            ///< The notification channels.
    std::vector<std::string> channel_types = {"discord", "email"};  ///< The registered types.
    test::ManualClock clock;
    test::ManualTimerFactory timers{clock};
    Core core{clock, timers, Limits{.max_devices = 10}, [](const Alert&, AlertEvent) {},
              test::countingIds()};
    Config config;
    std::string load_error;  ///< Why the last reload was rejected.
    PersistenceHealth health;
    ManagerStatus modules;
    std::string dir = "/mnt/marmot";
};

TEST_CASE("the status names the version, the API and the size of the process", "[status]") {
    const Fixture f;
    const BlobBuilder status = f.build();
    CHECK(stringAt(status.view(), {"version"}) == "1.2.3");
    CHECK(numberAt(status.view(), {"api_version"}) == kApiVersion);
    CHECK(numberAt(status.view(), {"rss_bytes"}) == 4096);
}

TEST_CASE("the status names the WAN interface", "[status]") {
    Fixture f;
    f.config.wan_interface = "wan2";
    const BlobBuilder status = f.build();
    CHECK(stringAt(status.view(), {"config", "wan_interface"}) == "wan2");
}

TEST_CASE("the status counts what the Core holds", "[status]") {
    const Fixture f;
    const BlobBuilder built = f.build();
    const BlobView status = built.view();
    CHECK(numberAt(status, {"counters", "devices"}) == 1);
    CHECK(numberAt(status, {"counters", "device_limit"}) == 500);
    CHECK(numberAt(status, {"counters", "annotation_limit"}) == 250);
    CHECK(numberAt(status, {"counters", "alerts"}) == 1);
    CHECK(numberAt(status, {"counters", "open_alerts"}) == 1);
    CHECK(numberAt(status, {"counters", "alerts_opened"}) == 1);
    CHECK(numberAt(status, {"counters", "alerts_dropped"}) == 0);
    CHECK(numberAt(status, {"counters", "ignore_rules"}) == 0);
}

TEST_CASE("the status counts the devices that are online now", "[status]") {
    Fixture f;
    Inventory& inventory = f.core.inventory;
    inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
    inventory.interfaceState(
        InterfaceState{.network = "lan",
                       .device = "br-lan",
                       .up = true,
                       .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                       .members = {}});
    inventory.neighborSeen(mac(2), IpAddr::parse("192.168.1.20").value_or(IpAddr{}), "br-lan");
    f.timers.advance(std::chrono::hours{2});
    inventory.expire();
    inventory.neighborSeen(mac(3), IpAddr::parse("192.168.1.21").value_or(IpAddr{}), "br-lan");
    const Device* device = inventory.device(mac(2));
    REQUIRE(device != nullptr);
    CHECK_FALSE(device->online.current().value_or(true));
    const BlobBuilder built = f.build();
    CHECK(numberAt(built.view(), {"counters", "devices"}) == 3);
    CHECK(numberAt(built.view(), {"counters", "devices_online"}) == 1);
}

TEST_CASE("the status shows a mute while it holds", "[status]") {
    Fixture f;
    CHECK_FALSE(f.build().view().find("mute").has_value());
    f.core.mute = Mute{.until = std::nullopt};
    const BlobBuilder forever = f.build();
    CHECK(forever.view().find("mute").has_value());
    CHECK_FALSE(forever.view().find("mute").and_then(
        [](const BlobView& mute) { return mute.find("until"); }));

    f.clock.setWallTime(Clock::WallTime{std::chrono::seconds{1'800'000'000}});
    f.core.mute = Mute{.until = Clock::WallTime{std::chrono::seconds{1'800'000'900}}};
    CHECK(numberAt(f.build().view(), {"mute", "until"}) == 1'800'000'900);
    f.clock.setWallTime(Clock::WallTime{std::chrono::seconds{1'800'000'900}});
    CHECK_FALSE(f.build().view().find("mute").has_value());
}

TEST_CASE("the status shows the time and the storage", "[status]") {
    Fixture f;
    f.health.storage = StorageState::kUnavailable;
    f.health.last_error = "not mounted";
    const BlobBuilder built = f.build(TimeState::kFallback);
    const BlobView status = built.view();
    CHECK(stringAt(status, {"time", "state"}) == "fallback");
    CHECK(stringAt(status, {"storage", "state"}) == "unavailable");
    CHECK(stringAt(status, {"storage", "dir"}) == "/mnt/marmot");
    CHECK(stringAt(status, {"storage", "last_error"}) == "not mounted");
}

TEST_CASE("every state of the time, the storage and a module has a name", "[status]") {
    Fixture f;
    const std::array<std::pair<TimeState, const char*>, 4> times = {
        {{TimeState::kSynced, "synced"},
         {TimeState::kWaiting, "waiting"},
         {TimeState::kFallback, "fallback"},
         {TimeState::kUnusable, "unusable"}}};
    for (const auto& [state, name] : times) {
        const BlobBuilder built = f.build(state);
        CHECK(stringAt(built.view(), {"time", "state"}) == name);
    }
    const std::array<std::pair<StorageState, const char*>, 4> storages = {
        {{StorageState::kIdle, "idle"},
         {StorageState::kWaiting, "waiting"},
         {StorageState::kReady, "ready"},
         {StorageState::kUnavailable, "unavailable"}}};
    for (const auto& [state, name] : storages) {
        f.health.storage = state;
        const BlobBuilder built = f.build();
        CHECK(stringAt(built.view(), {"storage", "state"}) == name);
    }
}

TEST_CASE("every load state and module state has a name", "[status]") {
    Fixture f;
    f.health.user.load = LoadState::kNew;
    f.health.inventory.load = LoadState::kLoaded;
    f.modules.modules.push_back(ModuleReport{
        .name = "idle",
        .enabled = false,
        .state = ModuleState::kStopped,
        .status = ModuleStatus{
            .failed = false, .last_data = std::nullopt, .message = "", .counters = {}}});
    f.modules.modules.push_back(
        ModuleReport{.name = "bad",
                     .enabled = true,
                     .state = ModuleState::kError,
                     .status = ModuleStatus{.failed = false,
                                            .last_data = f.clock.monotonicNow(),
                                            .message = "oops",
                                            .counters = {}}});
    const BlobBuilder built = f.build();
    CHECK(stringAt(built.view(), {"persistence", "user", "load"}) == "new");
    CHECK(stringAt(built.view(), {"persistence", "inventory", "load"}) == "loaded");
    const auto modules = itemsAt(built.view(), {"modules"});
    REQUIRE(modules.size() == 3);
    CHECK(stringAt(modules[1], {"state"}) == "stopped");
    CHECK(stringAt(modules[2], {"state"}) == "error");
    CHECK(hasAt(modules[2], {"last_data"}));
}

TEST_CASE("the status shows how the files were loaded", "[status]") {
    Fixture f;
    f.health.inventory.load = LoadState::kCorrupt;
    f.health.inventory.detail = "line 2: bad";
    f.health.alerts.load = LoadState::kLoaded;
    const BlobBuilder built = f.build();
    const BlobView status = built.view();
    CHECK(stringAt(status, {"persistence", "inventory", "load"}) == "corrupt");
    CHECK(stringAt(status, {"persistence", "inventory", "detail"}) == "line 2: bad");
    CHECK(stringAt(status, {"persistence", "alerts", "load"}) == "loaded");
    CHECK(stringAt(status, {"persistence", "user", "load"}) == "not_loaded");
}

TEST_CASE("the status lists the modules with their counters", "[status]") {
    const Fixture f;
    const BlobBuilder built = f.build();
    const BlobView status = built.view();
    const auto modules = itemsAt(status, {"modules"});
    REQUIRE(modules.size() == 1);
    CHECK(stringAt(modules[0], {"name"}) == "probe");
    CHECK(stringAt(modules[0], {"state"}) == "running");
    CHECK(flagAt(modules[0], {"enabled"}));
    CHECK(numberAt(modules[0], {"counters", "seen"}) == 3);
}

/// Adds a channel that is sending its test message and one that sent it.
void addTestChannels(std::vector<ChannelStatus>& channels) {
    for (const TestState state : {TestState::kSending, TestState::kSent}) {
        ChannelStatus channel;
        channel.name = "test";
        channel.test_state = state;
        channels.push_back(channel);
    }
}

/// Checks the test states of the four channels of the status test.
void checkTestStates(const std::vector<BlobView>& items) {
    CHECK(stringAt(items[0], {"test_state"}) == "failed");
    CHECK(stringAt(items[0], {"test_error"}) == "HTTP 404");
    CHECK(stringAt(items[1], {"test_state"}) == "none");
    CHECK(stringAt(items[2], {"test_state"}) == "sending");
    CHECK(stringAt(items[3], {"test_state"}) == "sent");
}

TEST_CASE("the status reports the channels and never their URL", "[status]") {
    Fixture f;
    f.config.notifiers = {
        ChannelConfig{.name = "chat",
                      .type = "discord",
                      .enabled = true,
                      .min_severity = Severity::kWarning,
                      .detail_level = DetailLevel::kFull,
                      .options = {{"url", {"https://hook.example/secret-token"}}}}};
    f.channels = {ChannelStatus{.name = "chat",
                                .type = "discord",
                                .enabled = true,
                                .min_severity = Severity::kWarning,
                                .queued = 2,
                                .sent = 5,
                                .dropped = 1,
                                .last_success = f.clock.monotonicNow(),
                                .last_error = "HTTP 503",
                                .last_error_time = std::nullopt,
                                .test_state = TestState::kFailed,
                                .test_error = "HTTP 404"},
                  ChannelStatus{.name = "log",
                                .type = "discord",
                                .enabled = false,
                                .min_severity = Severity::kInfo,
                                .queued = 0,
                                .sent = 0,
                                .dropped = 0,
                                .last_success = std::nullopt,
                                .last_error = "",
                                .last_error_time = std::nullopt,
                                .test_state = TestState::kNone,
                                .test_error = ""}};
    addTestChannels(f.channels);
    const BlobBuilder built = f.build();
    const auto items = itemsAt(built.view(), {"channels"});
    REQUIRE(items.size() == 4);
    CHECK(stringAt(items[0], {"name"}) == "chat");
    CHECK(stringAt(items[0], {"type"}) == "discord");
    CHECK(stringAt(items[0], {"min_severity"}) == "warning");
    CHECK(numberAt(items[0], {"queued"}) == 2);
    CHECK(numberAt(items[0], {"sent"}) == 5);
    CHECK(numberAt(items[0], {"dropped"}) == 1);
    CHECK(hasAt(items[0], {"last_success"}));
    CHECK(stringAt(items[0], {"last_error"}) == "HTTP 503");
    CHECK_FALSE(hasAt(items[0], {"last_error_time"}));
    checkTestStates(items);
    CHECK_FALSE(flagAt(items[1], {"enabled"}));
    CHECK_FALSE(hasAt(items[1], {"last_success"}));
    CHECK(built.toJson().find("secret-token") == std::string::npos);
}

TEST_CASE("the status lists the channel types", "[status]") {
    const Fixture f;
    const BlobBuilder built = f.build();
    const auto types = itemsAt(built.view(), {"channel_types"});
    REQUIRE(types.size() == 2);
    CHECK(stringAt(types[0], {}) == "discord");
    CHECK(stringAt(types[1], {}) == "email");
}

TEST_CASE("the warnings gather time, storage, configuration and plugin problems", "[status]") {
    Fixture f;
    f.health.storage = StorageState::kUnavailable;
    f.modules.errors = {"plugin x.so: no entry"};
    const BlobBuilder status = f.build(TimeState::kWaiting, "time not synced yet");
    CHECK(itemsAt(status.view(), {"warnings"}).size() == 4);
    const std::string text = status.toJson();
    CHECK(text.find("time not synced yet") != std::string::npos);
    CHECK(text.find("storage unavailable") != std::string::npos);
    CHECK(text.find("option storage ignored") != std::string::npos);
    CHECK(text.find("plugin x.so") != std::string::npos);
}

TEST_CASE("a file that cannot be written or was damaged is a warning", "[status]") {
    Fixture f;
    f.config.warnings.clear();
    f.health.inventory.write_error = "not enough free space for inventory.jsonl";
    f.health.alerts.load = LoadState::kCorrupt;
    f.health.user.load = LoadState::kCorrupt;
    const BlobBuilder status = f.build();
    CHECK(stringAt(status.view(), {"persistence", "inventory", "write_error"}) ==
          "not enough free space for inventory.jsonl");
    CHECK(stringAt(status.view(), {"persistence", "alerts", "write_error"}).empty());
    const std::string text = status.toJson();
    CHECK(itemsAt(status.view(), {"warnings"}).size() == 3);
    CHECK(text.find("cannot save inventory.jsonl: not enough free space") != std::string::npos);
    CHECK(text.find("alerts.jsonl was damaged, what could be read is kept") != std::string::npos);
    CHECK(text.find("user.jsonl is damaged and kept for recovery") != std::string::npos);
}

TEST_CASE("a damaged inventory file is a warning", "[status]") {
    Fixture f;
    f.config.warnings.clear();
    f.health.inventory.load = LoadState::kCorrupt;
    const BlobBuilder status = f.build();
    CHECK(itemsAt(status.view(), {"warnings"}).size() == 1);
    CHECK(status.toJson().find("inventory.jsonl was damaged, what could be read is kept") !=
          std::string::npos);
}

TEST_CASE("the error of a rejected reload is the first warning", "[status]") {
    Fixture f;
    f.load_error = "cannot load marmot, the running configuration is kept";
    const BlobBuilder status = f.build(TimeState::kWaiting, "time not synced yet");
    const auto warnings = itemsAt(status.view(), {"warnings"});
    REQUIRE(warnings.size() == 3);
    CHECK(stringAt(warnings[0], {}) == f.load_error);
    CHECK(status.toJson().find("option storage ignored") != std::string::npos);
}

TEST_CASE("a healthy daemon has no warnings", "[status]") {
    Fixture f;
    f.config.warnings.clear();
    const BlobBuilder status = f.build();
    CHECK(hasAt(status.view(), {"warnings"}));
    CHECK(itemsAt(status.view(), {"warnings"}).empty());
}

}  // namespace
}  // namespace marmot
