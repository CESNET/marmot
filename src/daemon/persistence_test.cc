#include "daemon/persistence.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <expected>
#include <format>
#include <fstream>
#include <ios>
#include <iterator>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/events.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/link_state.h"
#include "core/module.h"
#include "core/random_id.h"
#include "core/subject.h"
#include "daemon/jsonl.h"
#include "daemon/serialize.h"
#include "modules/analyzers/link_rules.h"
#include "openwrt/blob.h"
#include "openwrt/file.h"
#include "tests/support/counting_ids.h"
#include "tests/support/manual_clock.h"
#include "tests/support/manual_timer.h"
#include "tests/support/stored_alert.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;

constexpr int64_t kWallStart = 1'800'000'000;  ///< Epoch seconds of the test clocks.
constexpr uint64_t kGiB = 1024ULL * 1024 * 1024;

/// Returns the header of a file with times that was saved at kWallStart.
std::string timedHeader() {
    return R"({"type":"header","version":1,"saved":)" + std::to_string(kWallStart) + "}\n";
}

MacAddr mac(uint8_t last) { return MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}}; }

/// Returns whether the file at @p path exists.
bool exists(const std::string& path) { return std::ifstream(path).good(); }

/// Returns the content of the file at @p path.
std::string slurp(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

/// What a test chooses about one process. Members without a default value get an explicit one,
/// to keep -Wmissing-field-initializers quiet for designated initializers.
struct Options {
    size_t max_devices = 100;               ///< Device limit.
    size_t max_annotations = SIZE_MAX;      ///< Limit of new annotations.
    size_t restore_annotations = SIZE_MAX;  ///< Limit of restored annotations.
    /// Budget override of the inventory file.
    std::optional<uint64_t> inventory_kib = std::nullopt;
    /// Budget override of the alerts file.
    std::optional<uint64_t> alerts_kib = std::nullopt;
    FsStats fs{.total_bytes = kGiB, .free_bytes = kGiB};  ///< What the filesystem reports.
    bool time_usable = true;          ///< Whether start() makes the time usable.
    int64_t wall_start = kWallStart;  ///< Epoch seconds of the clock at start.
    /// Mount points of the system.
    std::vector<std::string> fstab_targets = {};  // NOLINT(readability-redundant-member-init)
    /// Storage directory below the temp directory.
    std::string subdir = "";   // NOLINT(readability-redundant-string-init)
    bool fs_fails = false;     ///< Makes the filesystem lookup fail.
    bool falling_ids = false;  ///< Gives later alerts lower ids.
    Duration mount_wait = PersistenceConfig{}.mount_wait;  ///< How long to wait for the mount.
    ReadJsonlFn read_jsonl = readJsonl;                    ///< Reads the state files.
};

/// One "process": clock, timers, Core and Persistence on a directory that outlives it.
struct Node {
    Node(const test::TempDir& dir, Options opts)
        : options(std::move(opts)),
          clock(TimePoint{hours{10}}, Clock::WallTime{seconds{options.wall_start}}),
          core(
              clock, timers,
              Limits{.max_devices = options.max_devices,
                     .max_annotations = options.max_annotations,
                     .restore_annotations = options.restore_annotations},
              [this](const Alert& alert, AlertEvent event) {
                  if (event == AlertEvent::kResolved) {
                      resolutions.push_back(alert);
                  }
              },
              options.falling_ids ? test::fallingIds() : test::countingIds()),
          persistence(
              core, clock, timers,
              PersistenceConfig{.dir = dir.path() + options.subdir,
                                .fstab_targets = options.fstab_targets,
                                .inventory_max_kib = options.inventory_kib,
                                .alerts_max_kib = options.alerts_kib,
                                .mount_wait = options.mount_wait},
              PersistenceSeams{
                  .read_jsonl = options.read_jsonl,
                  .fs_stat = [this](const std::string&) -> std::expected<FsStats, std::string> {
                      if (options.fs_fails) {
                          return std::unexpected("statvfs failed");
                      }
                      return options.fs;
                  },
                  .mounts_path = dir.file("mounts")}) {}

    /// Starts the persistence and returns whether it called back at once.
    bool start() {
        persistence.start([this] { ++ready_calls; });
        if (options.time_usable) {
            core.onWallTimeUsable();
        }
        return ready_calls > 0;
    }

    /// Adds a device that was last seen @p ago before now.
    void addDevice(uint8_t last, Duration ago) {
        Device device(mac(last));
        device.first_seen = clock.monotonicNow() - ago - hours{1};
        device.last_seen = clock.monotonicNow() - ago;
        device.online.restore(true, device.last_seen);
        const bool added = core.inventory.restoreDevice(device);
        REQUIRE(added);
    }

    Options options;                         ///< What the test chose.
    test::ManualClock clock;                 ///< Time of this process.
    test::ManualTimerFactory timers{clock};  ///< Its timers.
    Core core;                               ///< The state.
    Persistence persistence;                 ///< Under test.
    std::vector<Alert> resolutions;          ///< The closings that the Core handed to the sinks.
    int ready_calls = 0;                     ///< How often start() called back.
};

/// Returns the content of the inventory file in @p dir.
std::string inventoryText(const test::TempDir& dir) { return slurp(dir.file("inventory.jsonl")); }

TEST_CASE("the state survives a restart", "[persistence]") {
    const test::TempDir dir;
    int64_t last_seen = 0;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        node.addDevice(1, minutes{5});
        node.addDevice(2, hours{2});
        last_seen = toEpochSeconds(node.clock, node.core.inventory.device(mac(1))->last_seen);
        node.core.inventory.annotate(mac(2),
                                     {.name = "Printer", .important = true, .description = "hall"});
        node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
        node.core.alerts.addIgnore(AlertType::kScan, std::nullopt);
        node.core.onWallTimeUsable();
        CHECK(node.persistence.userChanged().has_value());
        node.persistence.flush();
    }
    // The next start is later than the save, as a real one is.
    Options later;
    later.wall_start = kWallStart + 3600;
    Node node(dir, later);
    REQUIRE(node.start());
    CHECK(node.persistence.health().inventory.load == LoadState::kLoaded);
    CHECK(node.persistence.health().alerts.load == LoadState::kLoaded);
    CHECK(node.persistence.health().user.load == LoadState::kLoaded);
    REQUIRE(node.core.inventory.device(mac(1)) != nullptr);
    CHECK(toEpochSeconds(node.clock, node.core.inventory.device(mac(1))->last_seen) == last_seen);
    CHECK(node.core.inventory.devices().size() == 2);
    CHECK(node.core.inventory.displayName(mac(2)) == "Printer");
    CHECK(node.core.inventory.important(mac(2)));
    CHECK(node.core.alerts.alerts().size() == 1);
    CHECK(node.core.alerts.ignoreRules().size() == 1);
    // The loaded alert keeps its id, a new one has another id.
    node.core.alerts.set(AlertType::kDeviceGone, mac(2), "", true);
    CHECK(node.core.alerts.alerts().size() == 2);
}

TEST_CASE("alerts are stored without counters", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    node.persistence.flush();

    const std::string text = slurp(dir.file("alerts.jsonl"));
    CHECK(text.find("\"id\":1") != std::string::npos);
    CHECK(text.find("next_id") == std::string::npos);
    CHECK_FALSE(exists(dir.file("counters.jsonl")));
}

TEST_CASE("an alert with an id out of range is skipped, and old counters are ignored",
          "[persistence]") {
    const test::TempDir dir;
    const std::string alert = R"({"type":"alert","alert_type":"scan","subject":{"kind":"none"},)";
    dir.write("alerts.jsonl", R"({"type":"header","version":1,"saved":)" +
                                  std::to_string(kWallStart) +
                                  R"(,"next_id":50,"next_seq":9})"
                                  "\n" +
                                  alert +
                                  R"("id":-3})"
                                  "\n" +
                                  alert +
                                  R"("id":0})"
                                  "\n" +
                                  alert +
                                  R"("id":9007199254740992})"
                                  "\n" +
                                  alert +
                                  R"("id":9007199254740991,"seq":7})"
                                  "\n" +
                                  alert +
                                  R"("id":6,"seq":7})"
                                  "\n");
    Node node(dir, Options());
    REQUIRE(node.start());

    CHECK(node.persistence.health().alerts.records_skipped == 3);
    CHECK(node.core.alerts.alerts().size() == 2);
    CHECK(node.core.alerts.find(6) != nullptr);
    CHECK(node.core.alerts.find(kIdEnd - 1) != nullptr);
}

TEST_CASE("a shutdown does not rewrite the user file when nothing changed", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.inventory.annotate(mac(1), {.name = "A", .important = false, .description = ""});
    CHECK(node.persistence.userChanged().has_value());
    node.core.onWallTimeUsable();
    const uint64_t writes = node.persistence.health().writes;
    node.persistence.flush();
    // The inventory and the alerts, not the user file.
    CHECK(node.persistence.health().writes == writes + 2);
}

/// Returns the lines of @p text that are records of one of the @p types.
std::vector<std::string> recordsOf(const std::string& text, const std::vector<std::string>& types) {
    std::vector<std::string> records;
    size_t begin = 0;
    while (begin < text.size()) {
        const size_t end = text.find('\n', begin);
        const std::string line = text.substr(begin, end - begin);
        for (const std::string& type : types) {
            if (line.starts_with(R"({"type":")" + type + R"(")")) {
                records.push_back(line);
            }
        }
        begin = end == std::string::npos ? text.size() : end + 1;
    }
    return records;
}

/// Sets the modification time of the file @p path to @p epoch_seconds.
void setMtime(const std::string& path, int64_t epoch_seconds) {
    const timespec stamp{.tv_sec = epoch_seconds, .tv_nsec = 0};
    const std::array<timespec, 2> times = {stamp, stamp};
    REQUIRE(utimensat(AT_FDCWD, path.c_str(), times.data(), 0) == 0);
}

/// Fills a process with devices, a port, an interface and alerts of every state, and saves.
void saveAllKinds(const test::TempDir& dir) {
    Node node(dir, Options());
    REQUIRE(node.start());
    node.addDevice(1, minutes{5});
    node.addDevice(2, hours{2});
    Interface lan("lan");
    lan.last_seen = node.clock.monotonicNow() - minutes{3};
    lan.up.restore(true, lan.last_seen);
    REQUIRE(node.core.inventory.restoreInterface(lan));
    Port port(PortRef{.switch_id = "sw", .name = "p1"});
    port.last_seen = node.clock.monotonicNow() - minutes{4};
    port.link.restore(LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull},
                      port.last_seen);
    REQUIRE(node.core.inventory.restorePort(port));
    node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    node.core.alerts.set(AlertType::kDeviceGone, mac(2), "", true);
    node.timers.advance(minutes{1});
    node.core.alerts.set(AlertType::kDeviceGone, mac(2), "", false);
    node.timers.advance(minutes{6});
    node.core.onWallTimeUsable();
    node.persistence.flush();
}

/// Returns the records of the devices, ports, interfaces and alerts that the files in @p dir hold.
std::vector<std::string> timedRecords(const test::TempDir& dir) {
    std::vector<std::string> records =
        recordsOf(inventoryText(dir), {"device", "port", "interface"});
    for (std::string& alert : recordsOf(slurp(dir.file("alerts.jsonl")), {"alert"})) {
        records.push_back(std::move(alert));
    }
    return records;
}

/// Tells whether the loaded device, port and alert lie before the start of @p node.
bool loadedBeforeStart(const Node& node) {
    const TimePoint start = node.clock.monotonicNow();
    const Port* port = node.core.inventory.ports().find(PortRef{.switch_id = "sw", .name = "p1"});
    REQUIRE(port != nullptr);
    return node.core.inventory.device(mac(1))->last_seen < start && port->last_seen < start &&
           test::storedAlert(node.core.alerts, 1).first < start;
}

TEST_CASE("times loaded while the clock is behind the state are right after the sync",
          "[persistence]") {
    const test::TempDir dir;
    saveAllKinds(dir);
    const std::vector<std::string> saved = timedRecords(dir);
    REQUIRE(saved.size() == 6);
    // The run saved a few minutes after kWallStart. The next one starts with a clock that is
    // far behind that, as a router without a battery clock does. The files were copied, so
    // their modification time is older than what they hold.
    for (const char* name : {"inventory.jsonl", "alerts.jsonl"}) {
        setMtime(dir.file(name), kWallStart - 100000);
    }

    Node node(dir, Options{.time_usable = false, .wall_start = kWallStart - 5000});
    REQUIRE(node.start());
    // Whatever the clock says, what was loaded is in the past.
    CHECK(loadedBeforeStart(node));

    // The sync steps the clock forward, and the Core corrects what was loaded.
    node.clock.setWallTime(Clock::WallTime{seconds{kWallStart + 7200}});
    node.core.onWallTimeUsable();
    REQUIRE(node.core.wallTimeUsable());
    node.persistence.flush();

    CHECK(timedRecords(dir) == saved);
}

TEST_CASE("state loaded after the time became usable is converted with the clock as it is",
          "[persistence]") {
    const test::TempDir dir;
    saveAllKinds(dir);
    Node node(dir, Options{.time_usable = false, .wall_start = kWallStart - 5000});
    // The mount wait was long enough for the sync to come before the load.
    node.core.onWallTimeUsable();
    REQUIRE(node.start());

    // Device 1 was last seen 5 minutes before the first wall time of the saved run.
    CHECK(toEpochSeconds(node.clock, node.core.inventory.device(mac(1))->last_seen) ==
          kWallStart - 300);
}

TEST_CASE("a file with times whose header has no save time is damaged", "[persistence]") {
    const test::TempDir dir;
    const std::string header = "{\"type\":\"header\",\"version\":1,\"started\":5}\n";
    dir.write("inventory.jsonl", header + "{\"type\":\"device\",\"mac\":\"02:00:00:00:00:02\"}\n");
    dir.write("alerts.jsonl", header);
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().inventory.load == LoadState::kCorrupt);
    CHECK(node.persistence.health().inventory.detail.find("no save time") != std::string::npos);
    CHECK(node.persistence.health().alerts.load == LoadState::kCorrupt);
    CHECK(node.core.inventory.devices().size() == 0);
}

TEST_CASE("a save time out of range is clamped and the newest of the files counts",
          "[persistence]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", R"({"type":"header","version":1,"saved":9000000000000000000})"
                                 "\n");
    dir.write("alerts.jsonl", R"({"type":"header","version":1,"started":-5,"saved":-7})"
                              "\n");
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().inventory.load == LoadState::kLoaded);
    CHECK(node.persistence.health().previous_saved == Clock::WallTime{seconds{kMaxEpochSeconds}});
    CHECK(node.persistence.health().previous_started == Clock::WallTime{seconds{0}});
}

TEST_CASE("a time after the save is read as the save, and times keep their value",
          "[persistence]") {
    const test::TempDir dir;
    const std::string saved = std::to_string(kWallStart - 1000);
    dir.write("inventory.jsonl", R"({"type":"header","version":1,"started":5,"saved":)" + saved +
                                     "}\n"
                                     R"({"type":"device","mac":"02:00:00:00:00:01","last_seen":)" +
                                     std::to_string(kWallStart - 1300) +
                                     "}\n"
                                     R"({"type":"device","mac":"02:00:00:00:00:02","last_seen":)" +
                                     std::to_string(kWallStart + 5000) + "}\n");
    // The clock is ahead of the save, so the times show right before the sync.
    Node node(dir, Options());
    REQUIRE(node.start());
    REQUIRE(node.core.inventory.device(mac(1)) != nullptr);
    REQUIRE(node.core.inventory.device(mac(2)) != nullptr);
    CHECK(toEpochSeconds(node.clock, node.core.inventory.device(mac(1))->last_seen) ==
          kWallStart - 1300);
    CHECK(toEpochSeconds(node.clock, node.core.inventory.device(mac(2))->last_seen) ==
          kWallStart - 1000);
    CHECK(node.persistence.health().previous_saved == Clock::WallTime{seconds{kWallStart - 1000}});
    CHECK(node.persistence.health().previous_started == Clock::WallTime{seconds{5}});
}

/// Runs a process in which the devices 1 and 2 take the same address in the same second, device
/// @p last the later of the two, and saves. The devices are then loaded again.
void checkOwnerSurvives(uint8_t last, bool annotate_first) {
    const test::TempDir dir;
    const IpAddr address = IpAddr::parse("192.168.1.10").value_or(IpAddr{});
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        node.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        node.core.inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                           .members = {}});
        node.core.inventory.neighborSeen(mac(3 - last), address, "br-lan");
        node.core.inventory.neighborSeen(mac(last), address, "br-lan");
        REQUIRE(node.core.inventory.owner(address) == mac(last));
        if (annotate_first) {
            node.core.inventory.annotate(mac(1),
                                         {.name = "A", .important = false, .description = ""});
        }
        node.core.onWallTimeUsable();
        node.persistence.flush();
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.core.inventory.owner(address) == mac(last));
}

TEST_CASE("the owner of an address is the same after a restart, whatever the order of loading",
          "[persistence]") {
    checkOwnerSurvives(1, false);
    checkOwnerSurvives(2, false);
    checkOwnerSurvives(1, true);
    checkOwnerSurvives(2, true);
}

TEST_CASE("an address whose owner was forgotten has no owner after a restart", "[persistence]") {
    const test::TempDir dir;
    const IpAddr address = IpAddr::parse("192.168.1.10").value_or(IpAddr{});
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        node.core.inventory.setMonitoredNetworks({NetworkName{.name = "lan"}});
        node.core.inventory.interfaceState(
            InterfaceState{.network = "lan",
                           .device = "br-lan",
                           .up = true,
                           .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{})},
                           .members = {}});
        node.core.inventory.neighborSeen(mac(1), address, "br-lan");
        node.core.inventory.neighborSeen(mac(2), address, "br-lan");
        REQUIRE(node.core.inventory.forgetDevice(mac(2)));
        node.core.onWallTimeUsable();
        node.persistence.flush();
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    REQUIRE(node.core.inventory.device(mac(1)) != nullptr);
    CHECK_FALSE(node.core.inventory.owner(address).has_value());
}

TEST_CASE("ports and interfaces are stored too", "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        Interface lan("lan");
        lan.last_seen = node.clock.monotonicNow();
        lan.up.restore(true, node.clock.monotonicNow());
        const bool lan_added = node.core.inventory.restoreInterface(lan);
        REQUIRE(lan_added);
        Port port(PortRef{.switch_id = "sw", .name = "p1"});
        port.last_seen = node.clock.monotonicNow();
        port.link.restore(LinkState{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull},
                          node.clock.monotonicNow());
        const bool port_added = node.core.inventory.restorePort(port);
        REQUIRE(port_added);
        node.core.onWallTimeUsable();
        node.persistence.flush();
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.core.inventory.interfaces().find("lan") != nullptr);
    const Port* port = node.core.inventory.ports().find(PortRef{.switch_id = "sw", .name = "p1"});
    CHECK((port != nullptr && port->link.size() == 1));
}

/// Returns an inventory file with more interfaces and ports than fit, and a device whose
/// strings are far longer than the live state allows.
std::string oversizedInventory() {
    const std::string longer(300, 'x');
    std::string text = timedHeader();
    for (size_t i = 0; i < Inventory::kMaxInterfaces + 3; ++i) {
        text += R"({"type":"interface","network":"net)" + std::to_string(i) + "\"}\n";
    }
    for (size_t i = 0; i < Inventory::kMaxPorts + 5; ++i) {
        text += R"({"type":"port","port":"p)" + std::to_string(i) + "\"}\n";
    }
    text += R"({"type":"device","mac":"02:00:00:00:00:01","client_id":")" + longer +
            R"(","names":[{"source":"dhcp","text":")" + longer +
            R"("}],"services":[{"port":80,"banner":")" + longer + "\"}]}\n";
    return text;
}

TEST_CASE("a valid file with more ports and interfaces than fit is cut and says so",
          "[persistence]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", oversizedInventory());
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.core.inventory.interfaces().size() == Inventory::kMaxInterfaces);
    CHECK(node.core.inventory.ports().size() == Inventory::kMaxPorts);
    CHECK(node.persistence.health().interfaces_truncated);
    CHECK(node.persistence.health().ports_truncated);
    CHECK_FALSE(node.persistence.health().devices_truncated);
}

TEST_CASE("a valid file with strings that are too long is cut like live input", "[persistence]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", oversizedInventory());
    Node node(dir, Options());
    REQUIRE(node.start());
    const Device* device = node.core.inventory.device(mac(1));
    REQUIRE(device != nullptr);
    CHECK(device->client_id.size() == kMaxTextBytes);
    CHECK(device->names.begin()->value.text.size() == kMaxTextBytes);
    const ServiceInfo* service = device->services.find(80);
    REQUIRE(service != nullptr);
    CHECK(service->banner.size() == 128);
}

TEST_CASE("the previous run is reported from the header", "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        node.core.onWallTimeUsable();
        node.timers.advance(minutes{30});
        node.persistence.flush();
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    const PersistenceHealth& health = node.persistence.health();
    const Clock::WallTime never{};
    const Clock::WallTime started = health.previous_started.value_or(never);
    const Clock::WallTime saved = health.previous_saved.value_or(never);
    CHECK(started != never);
    CHECK(saved - started >= minutes{30});
}

TEST_CASE("a first start has nothing to load", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().inventory.load == LoadState::kNew);
    CHECK(node.persistence.health().user.load == LoadState::kNew);
    CHECK(node.persistence.health().alerts.load == LoadState::kNew);
    CHECK(node.persistence.storageAvailable());
    CHECK(node.core.inventory.devices().size() == 0);
}

TEST_CASE("user data is written at once but files with times wait for the wall time",
          "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options{.time_usable = false});
    REQUIRE(node.start());
    node.core.inventory.annotate(mac(1), {.name = "A", .important = false, .description = ""});
    CHECK(node.persistence.userChanged().has_value());
    CHECK(exists(dir.file("user.jsonl")));

    node.addDevice(1, minutes{1});
    node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    node.persistence.importantChange();
    node.persistence.flush();
    node.timers.advance(hours{5});
    CHECK_FALSE(exists(dir.file("inventory.jsonl")));
    CHECK_FALSE(exists(dir.file("alerts.jsonl")));

    node.core.onWallTimeUsable();
    node.timers.advance(minutes{1});
    CHECK(node.core.wallTimeUsable());
    CHECK(exists(dir.file("inventory.jsonl")));
    CHECK(exists(dir.file("alerts.jsonl")));
}

TEST_CASE("a snapshot follows an important change after 15 minutes at most", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    node.addDevice(1, minutes{1});
    node.persistence.importantChange();
    node.timers.advance(minutes{14});
    CHECK_FALSE(exists(dir.file("inventory.jsonl")));
    node.timers.advance(minutes{1});
    CHECK(exists(dir.file("inventory.jsonl")));
    CHECK(exists(dir.file("alerts.jsonl")));
}

TEST_CASE("without changes a snapshot comes every four hours", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    node.timers.advance(hours{3} + minutes{59});
    CHECK_FALSE(exists(dir.file("inventory.jsonl")));
    node.timers.advance(minutes{1});
    CHECK(exists(dir.file("inventory.jsonl")));
    // The inventory and the alerts.
    CHECK(node.persistence.health().writes == 2);
}

TEST_CASE("changed intervals apply from the next run and keep a pending snapshot",
          "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    node.persistence.importantChange();
    node.timers.advance(PersistenceConfig{}.important_interval - minutes{3});
    CHECK_FALSE(exists(dir.file("inventory.jsonl")));

    node.persistence.setIntervals(hours{8}, minutes{2});
    node.timers.advance(minutes{1});
    CHECK(exists(dir.file("inventory.jsonl")));

    // The longer snapshot interval holds the next one back.
    const uint64_t writes = node.persistence.health().writes;
    node.timers.advance(hours{8} - minutes{1});
    CHECK(node.persistence.health().writes == writes);
    node.timers.advance(minutes{1});
    CHECK(node.persistence.health().writes > writes);
}

TEST_CASE("a snapshot is not repeated before it is due", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    node.persistence.importantChange();
    node.timers.advance(minutes{15});
    const uint64_t writes = node.persistence.health().writes;
    node.timers.advance(minutes{10});
    CHECK(node.persistence.health().writes == writes);
}

/// Writes 30 devices into a 4 KiB budget. Device 1 is the oldest and annotated, 2 to 30 get newer.
/// Returns how many devices the write left out.
uint64_t writeOverBudget(const test::TempDir& dir) {
    Node node(dir, Options{.inventory_kib = 4});
    REQUIRE(node.start());
    for (uint8_t i = 1; i <= 30; ++i) {
        node.addDevice(i, minutes{100 - i});
    }
    node.core.inventory.annotate(mac(1), {.name = "Keep", .important = false, .description = ""});
    node.core.onWallTimeUsable();
    node.persistence.flush();
    return node.persistence.health().devices_left_out;
}

TEST_CASE("a full budget counts what it leaves out", "[persistence]") {
    const test::TempDir dir;
    const uint64_t left_out = writeOverBudget(dir);
    CHECK(left_out > 0);
    CHECK(left_out < 30);
}

TEST_CASE("a full budget keeps the most important records", "[persistence]") {
    const test::TempDir dir;
    writeOverBudget(dir);
    Node node(dir, Options());
    REQUIRE(node.start());
    const size_t kept = node.core.inventory.devices().size();
    CHECK(kept > 3);
    CHECK(kept < 30);
    CHECK(node.core.inventory.device(mac(1)) != nullptr);
    CHECK(node.core.inventory.device(mac(30)) != nullptr);
    CHECK(node.core.inventory.device(mac(2)) == nullptr);
}

TEST_CASE("a full alerts budget keeps the open alerts and leaves out the oldest others",
          "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options{.alerts_kib = 1, .falling_ids = true});
    REQUIRE(node.start());
    for (uint8_t i = 1; i <= 20; ++i) {
        node.core.alerts.fire(AlertType::kNewDevice, mac(i), "", "", {});
        node.clock.advance(seconds{1});
    }
    node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    node.core.onWallTimeUsable();
    node.persistence.flush();

    const std::string text = slurp(dir.file("alerts.jsonl"));
    CHECK(text.find("device_gone") != std::string::npos);
    CHECK(text.find("02:00:00:00:00:14") != std::string::npos);
    CHECK(text.find("02:00:00:00:00:02") == std::string::npos);
    CHECK(node.persistence.health().alerts_left_out > 0);
    // The header is outside the budget.
    CHECK(text.find("\"header\"") != std::string::npos);
}

TEST_CASE("a device limit lower than before cuts the inventory and keeps the annotations",
          "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        for (uint8_t i = 1; i <= 5; ++i) {
            node.addDevice(i, minutes{10 * i});
        }
        // The annotated devices are not the newest.
        node.core.inventory.annotate(mac(4),
                                     {.name = "Four", .important = false, .description = ""});
        node.core.inventory.annotate(mac(5),
                                     {.name = "Five", .important = false, .description = ""});
        node.core.onWallTimeUsable();
        CHECK(node.persistence.userChanged().has_value());
        node.persistence.flush();
    }
    Node node(dir, Options{.max_devices = 2});
    REQUIRE(node.start());
    CHECK(node.core.inventory.devices().size() == 2);
    CHECK(node.core.inventory.device(mac(4)) != nullptr);
    CHECK(node.core.inventory.device(mac(5)) != nullptr);
    CHECK(node.core.inventory.annotations().size() == 2);
    CHECK(node.persistence.health().devices_truncated);
}

TEST_CASE("annotations load completely even for devices that did not fit", "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        for (uint8_t i = 1; i <= 3; ++i) {
            node.core.inventory.annotate(mac(i),
                                         {.name = "N", .important = false, .description = ""});
        }
        CHECK(node.persistence.userChanged().has_value());
    }
    Node node(dir, Options{.max_devices = 1});
    REQUIRE(node.start());
    CHECK(node.core.inventory.annotations().size() == 3);
}

TEST_CASE("a full disk skips the write and keeps the files", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.addDevice(1, minutes{1});
    node.core.onWallTimeUsable();
    node.persistence.flush();
    const std::string before = inventoryText(dir);
    REQUIRE_FALSE(before.empty());

    node.addDevice(2, minutes{1});
    node.options.fs.free_bytes = 1000;
    const uint64_t skipped = node.persistence.health().writes_skipped;
    node.persistence.flush();
    CHECK(node.persistence.health().writes_skipped > skipped);
    CHECK(node.persistence.health().last_error.find("free space") != std::string::npos);
    CHECK(inventoryText(dir) == before);
    CHECK_FALSE(exists(dir.file("inventory.jsonl.tmp")));
}

TEST_CASE("the files tell why their last write failed until one succeeds", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    node.persistence.flush();
    CHECK(node.persistence.health().inventory.write_error.empty());
    CHECK(node.persistence.health().alerts.write_error.empty());

    node.options.fs.free_bytes = 1000;
    node.persistence.flush();
    CHECK(node.persistence.health().inventory.write_error.find("free space") != std::string::npos);
    CHECK(node.persistence.health().alerts.write_error.find("free space") != std::string::npos);

    node.options.fs.free_bytes = kGiB;
    node.persistence.flush();
    CHECK(node.persistence.health().inventory.write_error.empty());
    CHECK(node.persistence.health().alerts.write_error.empty());
    // The counters and the last error are cumulative.
    CHECK(node.persistence.health().writes_skipped == 2);
    CHECK_FALSE(node.persistence.health().last_error.empty());
}

TEST_CASE("a write that fails for one file is not hidden by the success of another",
          "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    // The temporary file of the alerts cannot be created.
    REQUIRE(mkdir(dir.file("alerts.jsonl.tmp").c_str(), 0755) == 0);
    node.persistence.flush();
    CHECK(node.persistence.health().inventory.write_error.empty());
    CHECK_FALSE(node.persistence.health().alerts.write_error.empty());
    CHECK(node.persistence.health().write_failures == 1);
    CHECK(node.persistence.health().user.write_error.empty());

    REQUIRE(rmdir(dir.file("alerts.jsonl.tmp").c_str()) == 0);
    node.persistence.flush();
    CHECK(node.persistence.health().alerts.write_error.empty());
}

TEST_CASE("room for the new file and the current one is needed, not for the whole budget",
          "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.core.onWallTimeUsable();
    // A first write wants 64 KiB, which is available.
    node.options.fs.free_bytes = uint64_t{64} * 1024;
    node.persistence.flush();
    CHECK(node.persistence.health().writes_skipped == 0);
    CHECK(exists(dir.file("inventory.jsonl")));
}

TEST_CASE("a write that fails leaves the files alone and is counted", "[persistence]") {
    if (geteuid() == 0) {
        SKIP("a directory cannot be made unwritable for root");
    }
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    node.addDevice(1, minutes{1});
    node.core.onWallTimeUsable();
    node.persistence.flush();
    const std::string before = inventoryText(dir);
    REQUIRE_FALSE(before.empty());

    chmod(dir.path().c_str(), 0555);
    node.persistence.flush();
    chmod(dir.path().c_str(), 0755);
    CHECK(node.persistence.health().write_failures > 0);
    CHECK(inventoryText(dir) == before);
}

TEST_CASE("a storage directory that cannot be made means no persistence", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options{.subdir = "/missing/child"});
    CHECK(node.start());
    CHECK_FALSE(node.persistence.storageAvailable());
    CHECK(node.persistence.health().storage == StorageState::kUnavailable);
    CHECK(node.persistence.health().last_error.find("cannot use") != std::string::npos);
}

TEST_CASE("a filesystem lookup that fails is reported and no file is written", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options{.fs_fails = true});
    REQUIRE(node.start());
    CHECK(node.persistence.health().last_error == "statvfs failed");
    node.core.onWallTimeUsable();
    node.persistence.flush();
    CHECK(node.persistence.health().write_failures > 0);
    CHECK_FALSE(exists(dir.file("inventory.jsonl")));
}

TEST_CASE("a missing mount point holds the start back and then gives up", "[persistence]") {
    const test::TempDir dir;
    dir.write("mounts", "proc /proc proc rw 0 0\n");
    Node node(dir, Options{.fstab_targets = {dir.path()}, .subdir = "/state"});
    CHECK_FALSE(node.start());
    CHECK(node.persistence.health().storage == StorageState::kWaiting);

    node.timers.advance(minutes{1});
    CHECK(node.ready_calls == 0);
    node.timers.advance(minutes{1} + seconds{5});
    CHECK(node.ready_calls == 1);
    CHECK(node.persistence.health().storage == StorageState::kUnavailable);
    CHECK_FALSE(node.persistence.storageAvailable());
    CHECK_FALSE(node.persistence.health().last_error.empty());

    node.core.inventory.annotate(mac(1), {.name = "A", .important = false, .description = ""});
    CHECK_FALSE(node.persistence.userChanged().has_value());
    node.persistence.flush();
    CHECK_FALSE(exists(dir.file("state/user.jsonl")));
}

TEST_CASE("the wait for the mount point follows the configured time", "[persistence]") {
    const test::TempDir dir;
    dir.write("mounts", "proc /proc proc rw 0 0\n");
    Node node(
        dir, Options{.fstab_targets = {dir.path()}, .subdir = "/state", .mount_wait = seconds{20}});
    CHECK_FALSE(node.start());
    node.timers.advance(seconds{15});
    CHECK(node.ready_calls == 0);
    node.timers.advance(seconds{5});
    CHECK(node.ready_calls == 1);
}

TEST_CASE("a mount wait of zero gives up at once", "[persistence]") {
    const test::TempDir dir;
    dir.write("mounts", "proc /proc proc rw 0 0\n");
    Node node(
        dir,
        Options{.fstab_targets = {dir.path()}, .subdir = "/state", .mount_wait = Duration::zero()});
    CHECK(node.start());
    CHECK(node.persistence.health().storage == StorageState::kUnavailable);
}

TEST_CASE("a mount point that shows up while waiting lets the start go on", "[persistence]") {
    const test::TempDir dir;
    dir.write("mounts", "proc /proc proc rw 0 0\n");
    Node node(dir, Options{.fstab_targets = {dir.path()}, .subdir = "/state"});
    CHECK_FALSE(node.start());
    node.timers.advance(seconds{30});
    CHECK(node.ready_calls == 0);

    dir.write("mounts", "proc /proc proc rw 0 0\n/dev/sda1 " + dir.path() + " ext4 rw 0 0\n");
    node.timers.advance(seconds{5});
    CHECK(node.ready_calls == 1);
    CHECK(node.persistence.storageAvailable());
    CHECK(node.persistence.health().inventory.load == LoadState::kNew);
}

TEST_CASE("a storage outside the mount points of the system starts at once", "[persistence]") {
    const test::TempDir dir;
    dir.write("mounts", "proc /proc proc rw 0 0\n");
    Node node(dir, Options{.fstab_targets = {"/mnt/elsewhere"}});
    CHECK(node.start());
    CHECK(node.persistence.storageAvailable());
}

TEST_CASE("storageMounted compares paths by component and decodes spaces", "[persistence]") {
    const std::string mounts =
        "/dev/sda1 /mnt/usb ext4 rw 0 0\n/dev/sdb1 /mnt/my\\040disk ext4 rw 0 0\n";
    CHECK(storageMounted("/mnt/usb/marmot", {"/mnt/usb"}, mounts));
    CHECK(storageMounted("/mnt/usb", {"/mnt/usb/"}, mounts));
    CHECK(storageMounted("/mnt/my disk/x", {"/mnt/my disk"}, mounts));
    CHECK_FALSE(storageMounted("/mnt/other/marmot", {"/mnt/other"}, mounts));
    CHECK_FALSE(storageMounted("/mnt/usb2/x", {"/mnt/usb2"}, mounts));
    // A mount point that merely starts with the same letters is not the storage's.
    CHECK(storageMounted("/mnt/usb2/x", {"/mnt/usb"}, mounts));
    CHECK(storageMounted("/etc/marmot", {"/"}, mounts));
    CHECK(storageMounted("/etc/marmot", {}, mounts));
}

/// Saves an inventory of two devices.
void saveDevices(const test::TempDir& dir) {
    Node node(dir, Options());
    REQUIRE(node.start());
    node.addDevice(1, minutes{1});
    node.addDevice(2, minutes{2});
    node.core.onWallTimeUsable();
    node.persistence.flush();
}

TEST_CASE("a damaged inventory file is reported and the next write replaces it", "[persistence]") {
    const test::TempDir dir;
    saveDevices(dir);
    dir.write("inventory.jsonl", timedHeader() + R"({"type":"device","mac":"02:00:00:00:00:01"})"
                                                 "\n"
                                                 R"({"type":"device")"
                                                 "\n"
                                                 R"({"type":"device","mac":"02:00:00:00:00:02"})"
                                                 "\n");
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        const FileHealth& health = node.persistence.health().inventory;
        CHECK(health.load == LoadState::kCorrupt);
        CHECK(health.detail.find("line 3") != std::string::npos);
        CHECK(health.records_skipped == 1);
        // The lines around the bad one are restored.
        CHECK(node.core.inventory.devices().size() == 2);
        // The other files are not affected.
        CHECK(node.persistence.health().alerts.load == LoadState::kLoaded);
        node.core.onWallTimeUsable();
        node.persistence.flush();
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().inventory.load == LoadState::kLoaded);
    CHECK(node.core.inventory.devices().size() == 2);
}

TEST_CASE("a line over the limit is skipped and the others are restored", "[persistence]") {
    const test::TempDir dir;
    const std::string big(kMaxJsonlLineBytes, 'x');
    const std::string alert = R"({"type":"alert","alert_type":"scan","subject":{"kind":"none"},)"
                              R"("id":)";
    dir.write("alerts.jsonl", timedHeader() + alert + "1}\n" + R"({"type":"alert","x":")" + big +
                                  "\"}\n" + alert + "2}\n");
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().alerts.load == LoadState::kCorrupt);
    CHECK(node.persistence.health().alerts.records_skipped == 1);
    CHECK(node.core.alerts.alerts().size() == 2);
}

TEST_CASE("a user file with many annotations restores at most the limit", "[persistence]") {
    const test::TempDir dir;
    const auto annotation = [](const std::string& mac, const std::string& name) {
        return std::format(R"({{"type":"annotation","mac":"{}","name":"{}"}})"
                           "\n",
                           mac, name);
    };
    std::string text = "{\"type\":\"header\",\"version\":1}\n";
    for (int i = 0; i < 5000; ++i) {
        text += annotation("02:00:00:00:00:01", i == 4999 ? "last" : "x");
    }
    for (int i = 0; i < 1000; ++i) {
        text += annotation(std::format("02:00:00:00:{:02x}:{:02x}", 1 + (i / 256), i % 256), "n");
    }
    dir.write("user.jsonl", text);
    Node node(dir, Options{.max_annotations = 10, .restore_annotations = 500});
    REQUIRE(node.start());

    const auto& annotations = node.core.inventory.annotations();
    CHECK(annotations.size() == 500);
    const auto duplicate = annotations.find(mac(1));
    REQUIRE(duplicate != annotations.end());
    CHECK(duplicate->second.name == "last");
    CHECK(node.persistence.health().user.records_skipped == 1001 - 500);
}

TEST_CASE("lowered limits keep the loaded annotations and refuse new ones", "[persistence]") {
    const test::TempDir dir;
    dir.write("user.jsonl",
              "{\"type\":\"header\",\"version\":1}\n"
              "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:01\",\"name\":\"A\"}\n"
              "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:02\",\"name\":\"B\"}\n"
              "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:03\",\"name\":\"C\"}\n");
    // The device limit and the annotation limit are below what the file holds.
    Node node(dir, Options{.max_devices = 2, .max_annotations = 1, .restore_annotations = 500});
    REQUIRE(node.start());
    CHECK(node.core.inventory.annotations().size() == 3);
    CHECK(node.persistence.health().user.records_skipped == 0);
    CHECK_FALSE(
        node.core.inventory.annotate(mac(4), {.name = "D", .important = false, .description = ""}));
}

TEST_CASE("an annotation with an invalid traffic threshold is skipped", "[persistence]") {
    const test::TempDir dir;
    dir.write("user.jsonl",
              "{\"type\":\"header\",\"version\":1}\n"
              "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:01\",\"download_info_mbps\":5}\n"
              "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:02\",\"download_info_mbps\":0}\n");
    Node node(dir, Options{});
    REQUIRE(node.start());
    CHECK(node.core.inventory.annotations().size() == 1);
    CHECK(node.persistence.health().user.records_skipped == 1);
}

TEST_CASE("a mute is restored as it was saved, whatever the wall clock says", "[persistence]") {
    const test::TempDir dir;
    dir.write("user.jsonl",
              "{\"type\":\"header\",\"version\":1}\n"
              "{\"type\":\"mute\",\"until\":1800003600}\n");
    Node node(dir, Options{.time_usable = false});
    REQUIRE(node.start());
    CHECK(node.core.mute == Mute{.until = Clock::WallTime{std::chrono::seconds{1'800'003'600}}});
    CHECK(node.persistence.health().user.load == LoadState::kLoaded);

    // A mute without an end, and one that ended, which is not written again.
    node.core.mute = Mute{.until = std::nullopt};
    REQUIRE(node.persistence.userChanged().has_value());
    CHECK(slurp(dir.file("user.jsonl")).find(R"({"type":"mute"})") != std::string::npos);
    node.core.mute = Mute{.until = node.clock.wallNow()};
    REQUIRE(node.persistence.userChanged().has_value());
    CHECK(slurp(dir.file("user.jsonl")).find("mute") == std::string::npos);
}

TEST_CASE("a mute without an end is restored", "[persistence]") {
    const test::TempDir dir;
    dir.write("user.jsonl",
              "{\"type\":\"header\",\"version\":1}\n"
              "{\"type\":\"mute\"}\n");
    Node node(dir, Options{});
    REQUIRE(node.start());
    CHECK(node.core.mute == Mute{.until = std::nullopt});
}

TEST_CASE("a mute with an invalid end damages the user file", "[persistence]") {
    for (const char* until : {R"("soon")", "-1", "9999999999999"}) {
        CAPTURE(until);
        const test::TempDir dir;
        dir.write("user.jsonl", std::string(R"({"type":"header","version":1})") + "\n" +
                                    R"({"type":"mute","until":)" + until + "}\n");
        Node node(dir, Options{});
        REQUIRE(node.start());
        CHECK_FALSE(node.core.mute.has_value());
        CHECK(node.persistence.health().user.load == LoadState::kCorrupt);
        CHECK(node.persistence.health().user.detail == "a mute is not valid");
    }
}

TEST_CASE("invalid and surplus ignore rules are skipped", "[persistence]") {
    const test::TempDir dir;
    std::string text = R"({"type":"header","version":1})"
                       "\n";
    text += R"({"type":"ignore","id":900,"alert_type":"nonsense"})"
            "\n";
    for (size_t i = 0; i < AlertManager::kMaxIgnoreRules + 1; ++i) {
        text += R"({"type":"ignore","id":)" + std::to_string(i + 1) +
                R"(,"alert_type":"scan"})"
                "\n";
    }
    dir.write("user.jsonl", text);
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.core.alerts.ignoreRules().size() == AlertManager::kMaxIgnoreRules);
    CHECK(node.persistence.health().user.records_skipped == 2);
}

TEST_CASE("an alerts file with more alerts than the history holds is read up to its size",
          "[persistence]") {
    const test::TempDir dir;
    std::string text = timedHeader();
    for (int i = 1; i <= 1001; ++i) {
        text += R"({"type":"alert","alert_type":"scan","subject":{"kind":"none"},"id":)" +
                std::to_string(i) + "}\n";
    }
    dir.write("alerts.jsonl", text);
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.core.alerts.alerts().size() == 1000);
    CHECK(node.persistence.health().alerts.load == LoadState::kLoaded);
}

TEST_CASE("an alert with an id that is there already is skipped and counted", "[persistence]") {
    const test::TempDir dir;
    const std::string alert = R"({"type":"alert","alert_type":"scan","subject":{"kind":"none"},)"
                              R"("id":1})"
                              "\n";
    dir.write("alerts.jsonl", timedHeader() + alert + alert);
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.core.alerts.alerts().size() == 1);
    CHECK(node.persistence.health().alerts.records_skipped == 1);
}

TEST_CASE("an alert with a key or a subject that is too long is skipped and counted",
          "[persistence]") {
    const test::TempDir dir;
    const std::string start = R"({"type":"alert","alert_type":"scan","id":)";
    dir.write("alerts.jsonl", timedHeader() + start + R"(1,"subject":{"kind":"none"},"key":")" +
                                  std::string(65, 'k') + "\"}\n" + start +
                                  R"(2,"subject":{"kind":"switch","switch":")" +
                                  std::string(65, 's') + "\"}}\n" + start +
                                  R"(3,"subject":{"kind":"none"}})"
                                  "\n");
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.core.alerts.alerts().size() == 1);
    CHECK(node.persistence.health().alerts.records_skipped == 2);
}

TEST_CASE("a restored alert keeps no more details than the limit, and no memory for more",
          "[persistence]") {
    const test::TempDir dir;
    std::string details;
    for (int i = 0; i < 3000; ++i) {
        details += std::format(R"("k{}":"v",)", i);
    }
    details.pop_back();
    dir.write("alerts.jsonl", timedHeader() + std::format(R"({{"type":"alert","alert_type":"scan",)"
                                                          R"("subject":{{"kind":"none"}},"id":1,)"
                                                          R"("details":{{{}}}}})"
                                                          "\n",
                                                          details));
    Node node(dir, Options());
    REQUIRE(node.start());
    const Alert* alert = node.core.alerts.find(1);
    REQUIRE(alert != nullptr);
    CHECK(alert->details.size() == AlertManager::kMaxDetails);
    CHECK(alert->details.capacity() == AlertManager::kMaxDetails);
}

TEST_CASE("a restored alert is cut to the limits of its content", "[persistence]") {
    const test::TempDir dir;
    std::string details;
    for (size_t i = 0; i < AlertManager::kMaxDetails + 5; ++i) {
        details +=
            std::format(R"("{}{}":"{}",)", std::string(AlertManager::kMaxDetailKeyBytes, 'k'), i,
                        std::string(AlertManager::kMaxDetailValueBytes + 50, 'v'));
    }
    details.pop_back();
    dir.write("alerts.jsonl",
              timedHeader() +
                  std::format(R"({{"type":"alert","alert_type":"scan","subject":{{"kind":"none"}},)"
                              R"("id":1,"summary":"{}","details":{{{}}}}})"
                              "\n",
                              std::string(AlertManager::kMaxSummaryBytes + 100, 's'), details));
    Node node(dir, Options());
    REQUIRE(node.start());
    const Alert* alert = node.core.alerts.find(1);
    REQUIRE(alert != nullptr);
    CHECK(alert->summary.size() == AlertManager::kMaxSummaryBytes);
    REQUIRE(alert->details.size() == AlertManager::kMaxDetails);
    CHECK(alert->details[0].key.size() == AlertManager::kMaxDetailKeyBytes);
    CHECK(alert->details[0].value.size() == AlertManager::kMaxDetailValueBytes);
}

TEST_CASE("a bad line in each file is skipped and counted, the rest is restored", "[persistence]") {
    const test::TempDir dir;
    const std::string header = "{\"type\":\"header\",\"version\":1}\n";
    dir.write("user.jsonl", header +
                                "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:01\","
                                "\"name\":\"A\"}\nbroken\n"
                                "{\"type\":\"ignore\",\"id\":1,\"alert_type\":\"scan\"}\n");
    dir.write("inventory.jsonl", timedHeader() +
                                     "{\"type\":\"device\",\"mac\":\"02:00:00:00:00:02\"}\nbroken\n"
                                     "{\"type\":\"device\",\"mac\":\"02:00:00:00:00:03\"}\n");
    dir.write("alerts.jsonl",
              timedHeader() +
                  "broken\n"
                  R"({"type":"alert","alert_type":"scan","subject":{"kind":"none"},)"
                  R"("id":1})"
                  "\n");
    Node node(dir, Options());
    REQUIRE(node.start());
    const PersistenceHealth& health = node.persistence.health();
    CHECK(health.user.load == LoadState::kCorrupt);
    CHECK(health.inventory.load == LoadState::kCorrupt);
    CHECK(health.alerts.load == LoadState::kCorrupt);
    CHECK(health.user.records_skipped + health.inventory.records_skipped +
              health.alerts.records_skipped ==
          3);
    CHECK(health.user.detail.find("line 3") != std::string::npos);
    CHECK(health.alerts.detail.find("line 2") != std::string::npos);
    CHECK(node.core.inventory.annotations().size() == 1);
    CHECK(node.core.alerts.ignoreRules().size() == 1);
    CHECK(node.core.inventory.devices().size() == 2);
    CHECK(node.core.alerts.alerts().size() == 1);
}

TEST_CASE("a damaged user file is kept as it is and never written", "[persistence]") {
    const test::TempDir dir;
    const std::string damaged = "{\"type\":\"header\",\"version\":1}\nbroken\n";
    dir.write("user.jsonl", damaged);
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().user.load == LoadState::kCorrupt);
    CHECK(node.persistence.health().user.records_skipped == 1);
    CHECK(node.persistence.storageAvailable());
    CHECK_FALSE(node.persistence.userWritable());

    node.core.inventory.annotate(mac(1), {.name = "A", .important = false, .description = ""});
    CHECK_FALSE(node.persistence.userChanged().has_value());
    node.core.onWallTimeUsable();
    node.persistence.flush();
    node.timers.advance(minutes{2});
    CHECK(slurp(dir.file("user.jsonl")) == damaged);
    CHECK_FALSE(exists(dir.file("user.jsonl.corrupt")));
    CHECK_FALSE(exists(dir.file("user.jsonl.tmp")));
    // The other files are still written.
    CHECK(exists(dir.file("inventory.jsonl")));
}

/// Checks that the good records of the user file in @p node are restored and that the file is
/// corrupt for @p detail.
void checkUserRestored(const Node& node, const std::string& detail) {
    const FileHealth& user = node.persistence.health().user;
    CHECK(user.load == LoadState::kCorrupt);
    CHECK(user.detail == detail);
    CHECK(user.records_skipped == 1);
    CHECK(node.core.inventory.annotations().size() == 1);
    CHECK_FALSE(node.core.alerts.ignoreRules().empty());
}

/// Loads a `user.jsonl` of two good records and @p records, with room for @p restore_annotations
/// annotations, and checks that what is good is restored, the file is corrupt for @p detail and
/// it is kept as it is.
void checkUserKept(const std::string& records, size_t restore_annotations,
                   const std::string& detail) {
    const test::TempDir dir;
    const std::string text =
        "{\"type\":\"header\",\"version\":1}\n"
        "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:01\",\"name\":\"A\"}\n"
        "{\"type\":\"ignore\",\"id\":1,\"alert_type\":\"scan\"}\n" +
        records;
    dir.write("user.jsonl", text);
    Node node(dir, Options{.restore_annotations = restore_annotations});
    REQUIRE(node.start());
    checkUserRestored(node, detail);

    const auto refused = node.persistence.userChanged();
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == "user data could not be completely restored");
    node.core.onWallTimeUsable();
    node.persistence.flush();
    CHECK(slurp(dir.file("user.jsonl")) == text);
}

TEST_CASE("a user record that cannot be restored keeps the file as it is", "[persistence]") {
    checkUserKept(R"({"type":"annotation","mac":"nonsense"})"
                  "\n",
                  500, "an annotation is not valid");
    checkUserKept(R"({"type":"annotation","mac":"02:00:00:00:00:02","name":"B"})"
                  "\n",
                  1, "an annotation cannot be restored");
    checkUserKept(R"({"type":"ignore","id":9,"alert_type":"nonsense"})"
                  "\n",
                  500, "an ignore rule is not valid");
    checkUserKept(R"({"type":"ignore","id":9,"subject":{"kind":"network","network":")" +
                      std::string(65, 'n') +
                      R"("}})"
                      "\n",
                  500, "an ignore rule is not valid");
    checkUserKept(R"({"type":"mystery"})"
                  "\n",
                  500, "a record has an unknown type");
    checkUserKept(R"({"id":1})"
                  "\n",
                  500, "a record has an unknown type");
    // The good rule and these fill the limit, and the last one is over it.
    std::string rules;
    for (size_t i = 0; i < AlertManager::kMaxIgnoreRules; ++i) {
        rules += R"({"type":"ignore","id":)" + std::to_string(i + 2) +
                 R"(,"alert_type":"scan"})"
                 "\n";
    }
    checkUserKept(rules, 500, "an ignore rule cannot be restored");
}

/// Returns a reader that fails the read of the file @p name after it handed over @p records
/// records (none means a failure to open), and reads the other files as usual.
ReadJsonlFn failingReader(const std::string& name, size_t records) {
    return [name, records](const std::string& path, const JsonlHandler& handler) {
        if (!path.ends_with("/" + name)) {
            return readJsonl(path, handler);
        }
        size_t seen = 0;
        readJsonl(path,
                  [&](const BlobView& record) { return seen++ < records && handler(record); });
        return JsonlResult{.status = JsonlStatus::kCorrupt, .detail = "cannot read " + name};
    };
}

/// Starts a process whose read of `user.jsonl` fails after @p records records, and checks that
/// the file is reported damaged, what was read is kept and nothing writes the file.
void checkUserReadError(size_t records) {
    const std::string text =
        "{\"type\":\"header\",\"version\":1}\n"
        "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:01\",\"name\":\"A\"}\n"
        "{\"type\":\"annotation\",\"mac\":\"02:00:00:00:00:02\",\"name\":\"B\"}\n";
    const test::TempDir dir;
    dir.write("user.jsonl", text);
    Node node(dir, Options{.read_jsonl = failingReader("user.jsonl", records)});
    REQUIRE(node.start());
    CHECK(node.persistence.health().user.load == LoadState::kCorrupt);
    // The header is the first record, the annotations come after it.
    const size_t annotations = records == 0 ? 0 : records - 1;
    CHECK(node.core.inventory.annotations().size() == annotations);
    CHECK_FALSE(node.persistence.userWritable());
    node.core.inventory.annotate(mac(3), {.name = "C", .important = false, .description = ""});
    CHECK_FALSE(node.persistence.userChanged().has_value());
    node.persistence.flush();
    CHECK(slurp(dir.file("user.jsonl")) == text);
}

TEST_CASE("a read error on the user file reports it and blocks writes", "[persistence]") {
    checkUserReadError(0);  // On open.
    checkUserReadError(2);  // After the header and one annotation.
}

TEST_CASE("a file that is gone after its header was read is damaged", "[persistence]") {
    const test::TempDir dir;
    saveDevices(dir);
    int reads = 0;
    Node node(dir, Options{.read_jsonl = [&](const std::string& path, const JsonlHandler& handler) {
                  if (path.ends_with("/inventory.jsonl") && ++reads == 2) {
                      return JsonlResult{.status = JsonlStatus::kMissing, .detail = ""};
                  }
                  return readJsonl(path, handler);
              }});
    REQUIRE(node.start());
    CHECK(node.persistence.health().inventory.load == LoadState::kCorrupt);
}

TEST_CASE("new budgets apply from the next write", "[persistence]") {
    const test::TempDir dir;
    Node node(dir, Options());
    REQUIRE(node.start());
    for (uint8_t i = 1; i <= 30; ++i) {
        node.addDevice(i, minutes{i});
    }
    node.core.onWallTimeUsable();
    node.persistence.setBudgets(2, std::nullopt);
    node.persistence.flush();
    CHECK(node.persistence.health().devices_left_out > 0);
    node.persistence.setBudgets(std::nullopt, std::nullopt);
    node.persistence.flush();
    CHECK(node.persistence.health().devices_left_out == 0);
}

TEST_CASE("a file from a newer version is not loaded", "[persistence]") {
    const test::TempDir dir;
    dir.write("alerts.jsonl", "{\"type\":\"header\",\"version\":99}\n");
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().alerts.load == LoadState::kCorrupt);
}

TEST_CASE("invalid records are dropped and counted", "[persistence]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl",
              timedHeader() +
                  "{\"type\":\"device\",\"mac\":\"bad\"}\n"
                  "{\"type\":\"device\",\"mac\":\"02:00:00:00:00:09\"}\n{\"type\":\"future\"}\n"
                  "{\"type\":\"device\",\"mac\":\"02:00:00:00:00:09\"}\n");
    Node node(dir, Options());
    REQUIRE(node.start());
    // Only the invalid one counts, the repeat of a known device is not damage.
    CHECK(node.persistence.health().inventory.records_skipped == 1);
    CHECK(node.core.inventory.devices().size() == 1);
}

TEST_CASE("invalid ports and interfaces are dropped and counted", "[persistence]") {
    const test::TempDir dir;
    dir.write("inventory.jsonl", timedHeader() + R"({"type":"port"})"
                                                 "\n"
                                                 R"({"type":"interface"})"
                                                 "\n"
                                                 R"({"type":"port","port":"p1"})"
                                                 "\n"
                                                 R"({"type":"interface","network":"lan"})"
                                                 "\n");
    Node node(dir, Options());
    REQUIRE(node.start());
    CHECK(node.persistence.health().inventory.records_skipped == 2);
    CHECK(node.core.inventory.ports().size() == 1);
    CHECK(node.core.inventory.interfaces().size() == 1);
}

/// Tells whether every alert in @p closed was closed as untracked.
bool allUntracked(const std::vector<Alert>& closed) {
    return std::ranges::all_of(
        closed, [](const Alert& alert) { return alert.closure == Closure::kUntracked; });
}

TEST_CASE("orphan alerts are resolved after the load, the others stay open", "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        node.addDevice(1, minutes{1});
        node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
        // A device that is not in the inventory.
        node.core.alerts.set(AlertType::kDeviceGone, mac(9), "", true);
        node.core.alerts.set(AlertType::kPortDown, PortRef{.switch_id = "sw", .name = "p"}, "",
                             true);
        node.core.alerts.set(AlertType::kCpuHigh, Subject{}, "", true);
        node.core.alerts.set(AlertType::kWanDown, NetworkName{.name = "wan"}, "", true);
        node.core.onWallTimeUsable();
        node.persistence.flush();
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    node.persistence.resolveOrphans(
        {AlertType::kDeviceGone, AlertType::kPortDown, AlertType::kWanDown});
    std::set<AlertType> open;
    std::vector<MacAddr> open_devices;
    node.core.alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        if (isOpen(alert)) {
            open.insert(alert.type);
            if (const auto* device = std::get_if<MacAddr>(&alert.subject)) {
                open_devices.push_back(*device);
            }
        }
    });
    // Not listed: cpu_high. Subject not loaded: device 9 and the port.
    CHECK(open == std::set<AlertType>{AlertType::kDeviceGone, AlertType::kWanDown});
    CHECK(open_devices == std::vector<MacAddr>{mac(1)});
    CHECK(node.persistence.health().orphan_alerts_resolved == 3);
}

TEST_CASE("orphan alerts are closed as untracked and the closings are sent", "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        node.core.alerts.set(AlertType::kDeviceGone, mac(9), "", true);
        node.core.alerts.set(AlertType::kCpuHigh, Subject{}, "", true);
        node.core.onWallTimeUsable();
        node.persistence.flush();
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    node.persistence.resolveOrphans({AlertType::kDeviceGone});
    // The user saw these alerts open, so they get the closing message.
    CHECK(node.resolutions.size() == 2);
    CHECK(allUntracked(node.resolutions));
}

TEST_CASE("an alert that a saved rule matches is resolved after the load", "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
        node.core.onWallTimeUsable();
        node.persistence.flush();
        // The rule is saved at once, the alerts only at the next snapshot, which a crash misses.
        node.core.alerts.addIgnore(AlertType::kDeviceGone, mac(1));
        REQUIRE(node.persistence.userChanged().has_value());
    }
    Node node(dir, Options());
    REQUIRE(node.start());
    const Alert& alert = test::storedAlert(node.core.alerts, 1);
    CHECK_FALSE(isOpen(alert));
    const uint32_t count = alert.count;
    node.core.alerts.set(AlertType::kDeviceGone, mac(1), "", true);
    CHECK(node.core.alerts.alerts().size() == 1);
    CHECK(test::storedAlert(node.core.alerts, 1).count == count);
    CHECK_FALSE(isOpen(test::storedAlert(node.core.alerts, 1)));
}

constexpr LinkState kUp1000{.carrier = true, .speed_mbps = 1000, .duplex = Duplex::kFull};
constexpr LinkState kUp100{.carrier = true, .speed_mbps = 100, .duplex = Duplex::kFull};
constexpr LinkState kDown{.carrier = false, .speed_mbps = 0, .duplex = Duplex::kUnknown};

/// The analyzer `link_rules` running on the Core of a node.
struct Rules {
    /// Starts the analyzer on the Core of @p node.
    explicit Rules(Node& node)
        : context{.core = node.core,
                  .timers = node.timers,
                  .clock = node.clock,
                  .config = ModuleConfig{}} {
        REQUIRE(analyzer.start(context).has_value());
    }

    Context context;     ///< What the analyzer runs with.
    LinkRules analyzer;  ///< Under test.
};

/// Reports the link of the router port `lan1`.
void report(Node& node, const LinkState& link) {
    node.core.inventory.portState(PortRef{.switch_id = "", .name = "lan1"}, link, Counters64{});
}

/// Disregards alert 1, which is about `lan1`, as the API does.
void disregardFirst(Node& node) {
    REQUIRE(node.core.alerts.disregard(1));
    node.core.bus.publish(AlertDisregarded{.type = AlertType::kSpeedChanged,
                                           .subject = PortRef{.switch_id = "", .name = "lan1"}});
    node.persistence.importantChange();
}

/// Returns how many speed_changed alerts the Core of @p node holds.
size_t speedAlerts(const Node& node) {
    size_t count = 0;
    node.core.alerts.alerts().forEach([&](uint64_t, const Alert& alert) {
        count += alert.type == AlertType::kSpeedChanged ? 1 : 0;
    });
    return count;
}

/// Returns a configuration of a later start than the save.
Options laterStart() {
    Options later;
    later.wall_start = kWallStart + 3600;
    return later;
}

TEST_CASE("a disregarded speed change is not an alert again after a restart", "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        const Rules rules(node);
        report(node, kUp1000);
        report(node, kUp100);
        REQUIRE(isOpen(test::storedAlert(node.core.alerts, 1)));
        disregardFirst(node);
        // The snapshot follows the important change.
        node.timers.advance(minutes{15});
    }
    Node node(dir, laterStart());
    REQUIRE(node.start());
    CHECK(test::storedAlert(node.core.alerts, 1).closure == Closure::kDisregarded);
    const Rules rules(node);
    report(node, kUp100);
    CHECK(node.resolutions.empty());
    CHECK(node.core.alerts.alerts().size() == 1);
    // The accepted speed is the baseline, the former one alerts.
    report(node, kUp1000);
    CHECK(node.core.alerts.alerts().size() == 2);
}

TEST_CASE("a disregard while the link is down is a restart away from the deviating speed",
          "[persistence]") {
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        const Rules rules(node);
        report(node, kUp1000);
        report(node, kUp100);
        report(node, kDown);
        disregardFirst(node);
        node.timers.advance(minutes{15});
    }
    Node node(dir, laterStart());
    REQUIRE(node.start());
    const Rules rules(node);
    // The newest valid saved speed is the baseline, which is the deviating one.
    report(node, kUp100);
    CHECK(speedAlerts(node) == 1);
    report(node, kUp1000);
    CHECK(speedAlerts(node) == 2);
}

TEST_CASE("a crash before the snapshot brings the disregarded alert back with its speed",
          "[persistence]") {
    const test::TempDir saved;
    const test::TempDir dir;
    {
        Node node(dir, Options());
        REQUIRE(node.start());
        const Rules rules(node);
        report(node, kUp1000);
        report(node, kUp100);
        node.persistence.flush();
        // What the files hold before the disregard.
        saved.write("inventory.jsonl", slurp(dir.file("inventory.jsonl")));
        saved.write("alerts.jsonl", slurp(dir.file("alerts.jsonl")));
        disregardFirst(node);
        // A normal stop flushes the disregard.
        node.persistence.flush();
    }
    {
        Node node(dir, laterStart());
        REQUIRE(node.start());
        CHECK_FALSE(isOpen(test::storedAlert(node.core.alerts, 1)));
    }
    // A crash leaves the files of the earlier snapshot.
    Node node(saved, laterStart());
    REQUIRE(node.start());
    CHECK(isOpen(test::storedAlert(node.core.alerts, 1)));
    const Rules rules(node);
    report(node, kUp100);
    CHECK(isOpen(test::storedAlert(node.core.alerts, 1)));
    report(node, kUp1000);
    node.timers.advance(minutes{6});
    CHECK_FALSE(isOpen(test::storedAlert(node.core.alerts, 1)));
}

}  // namespace
}  // namespace marmot
