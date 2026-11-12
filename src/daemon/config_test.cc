#include "daemon/config.h"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/core.h"
#include "core/tuning.h"
#include "daemon/persistence.h"
#include "modules/sinks/notifier.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;

constexpr uint64_t kMiB = uint64_t{1024} * 1024;

/// Returns the first module with the name, or an empty setting that is not enabled.
ModuleSetting moduleNamed(const Config& config, const std::string& name) {
    for (const ModuleSetting& module : config.modules) {
        if (module.name == name) {
            return module;
        }
    }
    return ModuleSetting{.name = "", .enabled = false, .options = {}};
}

/// Returns whether some warning contains @p text.
bool warned(const Config& config, const std::string& text) {
    return std::ranges::any_of(config.warnings, [&](const std::string& warning) {
        return warning.find(text) != std::string::npos;
    });
}

TEST_CASE("a missing configuration gives the defaults without a warning", "[config]") {
    const test::TempDir dir;
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.storage == Config::kDefaultStorage);
    CHECK(config.networks == std::vector<std::string>{"lan"});
    CHECK(config.hold == minutes{15});
    CHECK_FALSE(config.max_devices.has_value());
    CHECK(config.modules.empty());
    CHECK(config.warnings.empty());
}

TEST_CASE("the main section is read", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main 'main'\n"
              "\toption storage '/mnt/usb/marmot'\n"
              "\tlist network 'lan'\n\tlist network 'guest'\n"
              "\toption hold_min '20'\n"
              "\toption max_devices '300'\n"
              "\toption inventory_max_kib '512'\n"
              "\toption alerts_max_kib '128'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.storage == "/mnt/usb/marmot");
    CHECK(config.networks == std::vector<std::string>{"lan", "guest"});
    CHECK(config.hold == minutes{20});
    CHECK(config.max_devices == 300);
    CHECK(config.inventory_max_kib == 512);
    CHECK(config.alerts_max_kib == 128);
    CHECK(config.warnings.empty());
}

TEST_CASE("bad options are skipped and reported", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main\n"
              "\toption storage 'relative/path'\n"
              "\toption hold_min '0'\n"
              "\toption max_devices 'many'\n"
              "\toption inventory_max_kib '10'\n"
              "\toption alerts_max_kib '-5'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.storage == Config::kDefaultStorage);
    CHECK(config.hold == minutes{15});
    CHECK_FALSE(config.max_devices.has_value());
    CHECK_FALSE(config.inventory_max_kib.has_value());
    CHECK_FALSE(config.alerts_max_kib.has_value());
    CHECK(config.warnings.size() == 5);
}

TEST_CASE("a main option is read from a one-value list and refused with several", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main 'main'\n"
              "\tlist hold_min '20'\n"
              "\tlist max_devices '300'\n"
              "\tlist max_devices '400'\n"
              "\tlist wan_interface 'wan6'\n"
              "\tlist wan_interface 'wan7'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.hold == minutes{20});
    CHECK_FALSE(config.max_devices.has_value());
    CHECK(config.wan_interface == Config{}.wan_interface);
    CHECK(config.warnings.size() == 2);
    CHECK(warned(config, "option max_devices must be given once, ignored"));
    CHECK(warned(config, "option wan_interface must be given once, ignored"));
}

TEST_CASE("the size options stop where their value in bytes still fits", "[config]") {
    constexpr uint64_t kMaxKib = UINT64_MAX / 1024;
    const test::TempDir dir;
    const std::string accepted = "\toption inventory_max_kib '" + std::to_string(kMaxKib) + "'\n";
    const std::string rejected = "\toption alerts_max_kib '" + std::to_string(kMaxKib + 1) + "'\n";
    dir.write("marmot", "config main 'main'\n" + accepted + rejected);
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.inventory_max_kib == kMaxKib);
    CHECK(inventoryBudgetBytes(config.inventory_max_kib, 0) == kMaxKib * 1024);
    CHECK_FALSE(config.alerts_max_kib.has_value());
    CHECK(config.warnings.size() == 1);
}

TEST_CASE("the advanced options have defaults and are read when given", "[config]") {
    const test::TempDir dir;
    const Config unset = loadConfig(dir.path()).config;
    CHECK(unset.offline_after == Tuning{}.offline_after);
    CHECK(unset.max_alerts == Core::kDefaultMaxAlerts);
    CHECK_FALSE(unset.max_annotations.has_value());
    CHECK(unset.max_ignore_rules == AlertManager::kDefaultIgnoreRules);
    CHECK(tuningOf(unset).offline_after == Tuning{}.offline_after);
    CHECK(tuningOf(unset).forget_after == Tuning{}.forget_after);
    CHECK(tuningOf(unset).flap_window == Tuning{}.flap_window);

    dir.write("marmot",
              "config main 'main'\n"
              "\toption offline_after_min '30'\n"
              "\toption forget_after_days '7'\n"
              "\toption snapshot_interval_min '60'\n"
              "\toption important_snapshot_interval_min '5'\n"
              "\toption flap_window_min '0'\n"
              "\toption max_alerts '200'\n"
              "\toption max_annotations '40'\n"
              "\toption max_ignore_rules '1000'\n"
              "\toption mount_wait_s '30'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.warnings.empty());
    CHECK(config.offline_after == minutes{30});
    CHECK(config.forget_after == hours{24 * 7});
    CHECK(config.snapshot_interval == minutes{60});
    CHECK(config.important_snapshot_interval == minutes{5});
    CHECK(config.flap_window == Duration::zero());
    CHECK(config.max_alerts == 200);
    CHECK(config.max_annotations == 40);
    CHECK(config.max_ignore_rules == 1000);
    CHECK(config.mount_wait == seconds{30});
    const Tuning tuning = tuningOf(config);
    CHECK(tuning.offline_after == minutes{30});
    CHECK(tuning.forget_after == hours{24 * 7});
    CHECK(tuning.flap_window == Duration::zero());
}

TEST_CASE("advanced options out of bounds or not numbers are skipped and reported", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main 'main'\n"
              "\toption offline_after_min '1'\n"
              "\toption forget_after_days '3651'\n"
              "\toption snapshot_interval_min '14'\n"
              "\toption important_snapshot_interval_min '0'\n"
              "\toption flap_window_min '61'\n"
              "\toption max_alerts '10001'\n"
              "\toption max_annotations '0'\n"
              "\toption max_ignore_rules '1001'\n"
              "\toption mount_wait_s 'soon'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.warnings.size() == 9);
    CHECK(warned(config, "offline_after_min must be a number from 2 to 1440"));
    CHECK(config.offline_after == Tuning{}.offline_after);
    CHECK(config.forget_after == Tuning{}.forget_after);
    CHECK(config.snapshot_interval == PersistenceConfig{}.snapshot_interval);
    CHECK(config.important_snapshot_interval == PersistenceConfig{}.important_interval);
    CHECK(config.flap_window == Tuning{}.flap_window);
    CHECK(config.max_alerts == Core::kDefaultMaxAlerts);
    CHECK_FALSE(config.max_annotations.has_value());
    CHECK(config.max_ignore_rules == AlertManager::kDefaultIgnoreRules);
    CHECK(config.mount_wait == PersistenceConfig{}.mount_wait);
}

TEST_CASE("the important snapshot interval is lowered to the snapshot interval", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main 'main'\n"
              "\toption snapshot_interval_min '30'\n"
              "\toption important_snapshot_interval_min '45'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(warned(config, "important_snapshot_interval_min"));
    CHECK(config.important_snapshot_interval == minutes{30});

    // Without a snapshot interval the default is the limit.
    dir.write("marmot", "config main 'main'\n\toption important_snapshot_interval_min '1440'\n");
    const Config defaulted = loadConfig(dir.path()).config;
    CHECK(warned(defaulted, "important_snapshot_interval_min"));
    CHECK(defaulted.important_snapshot_interval == PersistenceConfig{}.snapshot_interval);
}

TEST_CASE("options that need a restart keep the running value and warn on a change", "[config]") {
    Config running;
    running.max_alerts = 500;
    Config same = running;
    keepRestartOnly(running, same);
    CHECK(same.warnings.empty());

    // Setting an option to its default changes nothing.
    Config defaulted;
    defaulted.max_alerts = Core::kDefaultMaxAlerts;
    defaulted.mount_wait = PersistenceConfig{}.mount_wait;
    keepRestartOnly(Config{}, defaulted);
    CHECK(defaulted.warnings.empty());

    Config next;
    next.max_alerts = 2000;
    next.mount_wait = seconds{10};
    keepRestartOnly(running, next);
    CHECK(next.max_alerts == 500);
    CHECK(next.mount_wait == PersistenceConfig{}.mount_wait);
    CHECK(warned(next, "max_alerts changed"));
    CHECK(warned(next, "mount_wait_s changed"));
}

TEST_CASE("bad network names are skipped and the rest are kept", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main\n\tlist network 'lan'\n\tlist network 'bad name'\n"
              "\tlist network 'wan6.1'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.networks == std::vector<std::string>{"lan", "wan6.1"});
    CHECK(warned(config, "bad name"));
}

TEST_CASE("a network name above 64 bytes is skipped with a warning", "[config]") {
    const test::TempDir dir;
    dir.write("marmot", "config main\n\tlist network '" + std::string(64, 'n') +
                            "'\n\tlist network '" + std::string(65, 'n') + "'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.networks == std::vector<std::string>{std::string(64, 'n')});
    CHECK(warned(config, "longer than 64 bytes"));
}

TEST_CASE("module sections give the settings of the modules", "[config]") {
    const test::TempDir dir;
    dir.write(
        "marmot",
        "config module 'flows'\n\toption enabled '0'\n"
        "config module 'snmp'\n\toption interval '30'\n\tlist target 'a'\n\tlist target 'b'\n");
    const Config config = loadConfig(dir.path()).config;
    REQUIRE(config.modules.size() == 2);
    CHECK_FALSE(moduleNamed(config, "flows").enabled);
    const ModuleSetting snmp = moduleNamed(config, "snmp");
    CHECK(snmp.enabled);
    CHECK(snmp.options.size() == 2);
    const auto interval = snmp.options.find("interval");
    const auto target = snmp.options.find("target");
    REQUIRE(interval != snmp.options.end());
    REQUIRE(target != snmp.options.end());
    CHECK(interval->second == std::vector<std::string>{"30"});
    CHECK(target->second == std::vector<std::string>{"a", "b"});
    CHECK(config.warnings.empty());
}

TEST_CASE("an anonymous module section and a bad flag are reported", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config module\n\toption enabled '1'\n"
              "config module 'a'\n\toption enabled 'sometimes'\n");
    const Config config = loadConfig(dir.path()).config;
    REQUIRE(config.modules.size() == 1);
    CHECK(config.modules[0].enabled);
    CHECK(config.warnings.size() == 2);
}

TEST_CASE("the WAN interface is a plain network name", "[config]") {
    const test::TempDir dir;
    CHECK(loadConfig(dir.path()).config.wan_interface == "wan");

    dir.write("marmot", "config main 'main'\n\toption wan_interface 'wan_fiber2'\n");
    Config config = loadConfig(dir.path()).config;
    CHECK(config.wan_interface == "wan_fiber2");
    CHECK(config.warnings.empty());

    const std::string too_long(65, 'a');
    for (const std::string& bad : {std::string("wan-1"), std::string("a b"), too_long}) {
        dir.write("marmot", "config main 'main'\n\toption wan_interface '" + bad + "'\n");
        config = loadConfig(dir.path()).config;
        CHECK(config.wan_interface == "wan");
        CHECK(config.warnings.size() == 1);
    }
}

TEST_CASE("a second main section is ignored", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main 'one'\n\toption hold_min '5'\n"
              "config main 'two'\n\toption hold_min '30'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.hold == minutes{5});
    CHECK(warned(config, "second main section"));
}

TEST_CASE("sections of other types are kept by type and in file order", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config main 'main'\n"
              "config thing 'a'\n\toption x '1'\n\tlist y 'p'\n\tlist y 'q'\n"
              "config module 'm'\n"
              "config other 'o'\n"
              "config thing 'b'\n"
              "config notifier 'n'\n\toption type 'webhook'\n");
    Config config = loadConfig(dir.path()).config;
    CHECK(config.warnings.empty());
    REQUIRE(config.sections.size() == 2);
    const auto& things = config.sections["thing"];
    REQUIRE(things.size() == 2);
    CHECK(things[0].name == "a");
    CHECK(things[0].options == Options{{"x", {"1"}}, {"y", {"p", "q"}}});
    CHECK(things[1].name == "b");
    CHECK(things[1].options.empty());
    CHECK(config.sections["other"].size() == 1);
}

TEST_CASE("an anonymous section of another type is ignored with a warning", "[config]") {
    const test::TempDir dir;
    dir.write("marmot", "config thing\n\toption x '1'\nconfig thing 'named'\n");
    Config config = loadConfig(dir.path()).config;
    CHECK(warned(config, "an anonymous thing section is ignored"));
    CHECK(config.warnings.size() == 1);
    REQUIRE(config.sections.contains("thing"));
    REQUIRE(config.sections["thing"].size() == 1);
    CHECK(config.sections["thing"][0].name == "named");
}

TEST_CASE("the main section never counts as a section of another type", "[config]") {
    const test::TempDir dir;
    dir.write("marmot", "config main\nconfig main 'two'\nconfig module 'm'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.sections.empty());
}

TEST_CASE("a syntax error is an error and the config holds the defaults", "[config]") {
    const test::TempDir dir;
    dir.write("marmot", "config main\n\toption storage '/mnt/x'\n\toption broken 'oops\n");
    const LoadedConfig loaded = loadConfig(dir.path());
    CHECK_FALSE(loaded.error.empty());
    CHECK(loaded.error.find("/mnt/x") == std::string::npos);
    CHECK(loaded.config.storage == Config::kDefaultStorage);
}

TEST_CASE("a damaged marmot keeps the mount points of fstab", "[config]") {
    const test::TempDir dir;
    dir.write("marmot", "config main\n\toption broken 'oops\n");
    dir.write("fstab", "config mount\n\toption target '/mnt/usb'\n");
    const LoadedConfig loaded = loadConfig(dir.path());
    CHECK_FALSE(loaded.error.empty());
    CHECK(loaded.config.fstab_targets == std::vector<std::string>{"/mnt/usb"});
}

TEST_CASE("a damaged fstab is a warning, not an error", "[config]") {
    const test::TempDir dir;
    dir.write("fstab", "config mount\n\toption target 'oops\n");
    const LoadedConfig loaded = loadConfig(dir.path());
    CHECK(loaded.error.empty());
    CHECK(loaded.config.fstab_targets.empty());
    CHECK(warned(loaded.config, "defaults are used"));
}

TEST_CASE("a missing marmot is not an error", "[config]") {
    const test::TempDir dir;
    CHECK(loadConfig(dir.path()).error.empty());
}

TEST_CASE("a file that cannot be examined is an error, not a missing one", "[config]") {
    const test::TempDir dir;
    REQUIRE(symlink("marmot", dir.file("marmot").c_str()) == 0);
    const std::string error = loadConfig(dir.path()).error;
    CHECK(error.find(dir.file("marmot")) != std::string::npos);
}

TEST_CASE("a file that cannot be read is an error", "[config]") {
    if (geteuid() == 0) {
        SKIP("a file cannot be made unreadable for root");
    }
    const test::TempDir dir;
    dir.write("marmot", "config main\n\toption hold_min '5'\n");
    REQUIRE(chmod(dir.file("marmot").c_str(), 0) == 0);
    CHECK_FALSE(loadConfig(dir.path()).error.empty());
}

TEST_CASE("notifier sections give the channels", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config notifier 'alarm'\n\toption type 'discord'\n"
              "\toption url 'https://discord.example/api/webhooks/2/token'\n"
              "\toption min_severity 'warning'\n"
              "config notifier 'chat'\n\toption type 'webhook'\n"
              "\toption url 'http://192.168.1.10:8123/api/webhook/token'\n"
              "\toption enabled '0'\n"
              "config notifier 'team'\n\toption type 'slack'\n"
              "\toption url 'https://hooks.slack.com/services/T/B/x'\n"
              "config notifier 'lan'\n\toption type 'mattermost'\n"
              "\toption url 'http://chat.lan/hooks/x'\n\toption detail_level 'minimal'\n");
    const Config config = loadConfig(dir.path()).config;
    REQUIRE(config.notifiers.size() == 4);
    CHECK(config.notifiers[2].type == "slack");
    CHECK(config.notifiers[3].type == "mattermost");
    CHECK(config.notifiers[3].detail_level == DetailLevel::kMinimal);
    CHECK(config.notifiers[0].detail_level == DetailLevel::kFull);
    CHECK(config.notifiers[0].name == "alarm");
    CHECK(config.notifiers[0].type == "discord");
    CHECK(config.notifiers[0].enabled);
    CHECK(config.notifiers[0].min_severity == Severity::kWarning);
    CHECK(config.notifiers[1].type == "webhook");
    CHECK_FALSE(config.notifiers[1].enabled);
    CHECK(config.notifiers[1].min_severity == Severity::kInfo);
    CHECK(config.notifiers[1].options ==
          ChannelOptions{{"url", {"http://192.168.1.10:8123/api/webhook/token"}}});
    CHECK(config.warnings.empty());
}

TEST_CASE("the other options of a notifier are read as they are, lists too", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config notifier 'mail'\n\toption type 'email'\n\toption server 'smtp.example.com'\n"
              "\toption port 'x'\n\tlist to 'a@example.com'\n\tlist to 'b@example.com'\n");
    const Config config = loadConfig(dir.path()).config;
    REQUIRE(config.notifiers.size() == 1);
    CHECK(config.notifiers[0].type == "email");
    const ChannelOptions expected{{"server", {"smtp.example.com"}},
                                  {"port", {"x"}},
                                  {"to", {"a@example.com", "b@example.com"}}};
    CHECK(config.notifiers[0].options == expected);
    CHECK(config.warnings.empty());
}

TEST_CASE("a syntax error in a notifier does not put the line in a warning", "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config notifier 'chat'\n\toption type 'discord'\n"
              "\toption url 'https://hook.example/secret-token\n");
    const LoadedConfig loaded = loadConfig(dir.path());
    CHECK(loaded.config.notifiers.empty());
    CHECK_FALSE(loaded.error.empty());
    CHECK(loaded.error.find("secret-token") == std::string::npos);
}

TEST_CASE("a notifier without a name or a type is skipped, bad common options are not",
          "[config]") {
    const test::TempDir dir;
    dir.write("marmot",
              "config notifier\n\toption type 'discord'\n"
              "config notifier 'a'\n\toption url 'https://secret-token'\n"
              "config notifier 'b'\n\toption type ''\n"
              "config notifier 'e'\n\toption type 'discord'\n"
              "\toption url 'https://hook.example/token'\n\toption min_severity 'loud'\n"
              "\toption enabled 'maybe'\n\toption detail_level 'some'\n");
    const Config config = loadConfig(dir.path()).config;
    REQUIRE(config.notifiers.size() == 1);
    CHECK(config.notifiers[0].name == "e");
    CHECK(config.notifiers[0].enabled);
    CHECK(config.notifiers[0].min_severity == Severity::kInfo);
    CHECK(config.notifiers[0].detail_level == DetailLevel::kFull);
    CHECK(config.warnings.size() == 6);
    CHECK(warned(config, "option type is required"));
    CHECK_FALSE(warned(config, "secret-token"));
}

TEST_CASE("the mount points come from the fstab package", "[config]") {
    const test::TempDir dir;
    dir.write("fstab",
              "config global\n\toption anon_mount '0'\n"
              "config mount\n\toption target '/mnt/usb'\n\toption uuid 'x'\n"
              "config mount\n\toption target 'relative'\n"
              "config mount\n\toption device '/dev/sda2'\n"
              "config mount\n\toption target '/mnt/off'\n\toption enabled '0'\n"
              "config mount\n\toption target '/mnt/on'\n\toption enabled '1'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK(config.fstab_targets == std::vector<std::string>{"/mnt/usb", "/mnt/on"});
}

TEST_CASE("the device limit follows the memory", "[config]") {
    std::string warning;
    CHECK(deviceLimit(std::nullopt, 128 * kMiB, warning) == 500);
    CHECK(deviceLimit(std::nullopt, 191 * kMiB, warning) == 500);
    CHECK(deviceLimit(std::nullopt, 192 * kMiB, warning) == 1000);
    // What a router with 256 MB of memory reports.
    CHECK(deviceLimit(std::nullopt, 249000ULL * 1024, warning) == 1000);
    // And one with 128 MB.
    CHECK(deviceLimit(std::nullopt, 121000ULL * 1024, warning) == 500);
    CHECK(deviceLimit(std::nullopt, 0, warning) == 500);
    CHECK(warning.empty());
}

TEST_CASE("a requested device limit is honoured up to what the memory holds", "[config]") {
    std::string warning;
    CHECK(deviceLimit(2000, 256 * kMiB, warning) == 2000);
    CHECK(warning.empty());
    // 64 MB / 32 KiB = 2048 devices.
    CHECK(deviceLimit(5000, 64 * kMiB, warning) == 2048);
    CHECK_FALSE(warning.empty());
    CHECK(deviceLimit(5000, 0, warning) == 5000);
    CHECK(warning.empty());
}

TEST_CASE("the device limit is at least 2", "[config]") {
    const test::TempDir dir;
    dir.write("marmot", "config main 'main'\n\toption max_devices '1'\n");
    const Config config = loadConfig(dir.path()).config;
    CHECK_FALSE(config.max_devices.has_value());
    CHECK(warned(config, "max_devices must be a number of at least 2"));
    std::string warning;
    CHECK(deviceLimit(5000, uint64_t{16} * 1024, warning) == 2);
}

TEST_CASE("the annotation limit is half the device limit at most", "[config]") {
    std::string warning;
    CHECK(annotationLimit(std::nullopt, 1000, warning) == 500);
    CHECK(warning.empty());
    CHECK(annotationLimit(std::nullopt, 2, warning) == 1);
    CHECK(annotationLimit(40, 1000, warning) == 40);
    CHECK(warning.empty());
    CHECK(annotationLimit(500, 1000, warning) == 500);
    CHECK(warning.empty());
    CHECK(annotationLimit(501, 1000, warning) == 500);
    CHECK_FALSE(warning.empty());
}

TEST_CASE("the restore limit follows the memory, not the configured limits", "[config]") {
    // 64 MB / 32 KiB = 2048 devices, so half of that.
    CHECK(restoreAnnotationLimit(64 * kMiB, 10) == 1024);
    CHECK(restoreAnnotationLimit(64 * kMiB, 2000) == 1024);
    CHECK(restoreAnnotationLimit(uint64_t{16} * 1024, 2) == 1);
    // Unknown memory: the larger of the default and the device limit.
    CHECK(restoreAnnotationLimit(0, 100) == 500);
    CHECK(restoreAnnotationLimit(0, 5000) == 2500);
}

TEST_CASE("the file budgets are a share of the filesystem with a floor", "[config]") {
    CHECK(inventoryBudgetBytes(std::nullopt, 1000 * kMiB) == 50 * kMiB);
    CHECK(alertsBudgetBytes(std::nullopt, 1000 * kMiB) == 25 * kMiB);
    CHECK(inventoryBudgetBytes(std::nullopt, kMiB) == 64 * 1024);
    CHECK(alertsBudgetBytes(std::nullopt, 0) == 64 * 1024);
}

TEST_CASE("an override replaces the share of the filesystem", "[config]") {
    CHECK(inventoryBudgetBytes(200, 1000 * kMiB) == 200 * 1024);
    CHECK(alertsBudgetBytes(64, 1000 * kMiB) == 64 * 1024);
}

TEST_CASE("memory and resident size are read from the proc files", "[config]") {
    const test::TempDir dir;
    dir.write("meminfo", "MemTotal:       247808 kB\nMemFree:        100000 kB\n");
    dir.write("status", "Name:\tmarmotd\nVmRSS:\t    4096 kB\nThreads:\t1\n");
    CHECK(readMemTotalBytes(dir.file("meminfo")) == 247808ULL * 1024);
    CHECK(readRssBytes(dir.file("status")) == 4096ULL * 1024);
    CHECK_FALSE(readMemTotalBytes(dir.file("status")).has_value());
    CHECK_FALSE(readRssBytes(dir.file("missing")).has_value());
}

TEST_CASE("the real proc files give plausible numbers", "[config]") {
    const auto memory = readMemTotalBytes();
    const auto rss = readRssBytes();
    CHECK((memory.has_value() && *memory > kMiB));
    CHECK((rss.has_value() && *rss > 0));
}

}  // namespace
}  // namespace marmot
