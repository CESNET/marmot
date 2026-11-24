// Runs the real marmotd against a private ubusd and talks to it with the `ubus` command line
// tool, as an operator would. Skipped when there is no ubusd or no ubus tool.

#include <signal.h>  // NOLINT(modernize-deprecated-headers): kill() is not in <csignal>.
#include <spawn.h>
#include <stdio.h>   // NOLINT(modernize-deprecated-headers): popen() is not in <cstdio>.
#include <stdlib.h>  // NOLINT(modernize-deprecated-headers): setenv() is not in <cstdlib>.
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <filesystem>  // NOLINT(build/c++17): copies the plugin.
#include <fstream>
#include <functional>
#include <ios>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/blob.h"
#include "tests/support/blob_path.h"
#include "tests/support/private_ubusd.h"
#include "tests/support/temp_dir.h"

extern char** environ;  // NOLINT(readability-redundant-declaration)

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;
using test::hasAt;
using test::numberAt;
using test::stringAt;

/// Where CMake built marmotd and found the ubus tool (empty if it did not).
constexpr const char* kMarmotd = MARMOTD_PATH;
constexpr const char* kUbusTool = UBUS_TOOL_PATH;
/// The mock of the ubus services and the directory of its example scenarios.
constexpr const char* kMock = MOCK_UBUS_PATH;
constexpr const char* kScenarioDir = MOCK_SCENARIO_DIR;

constexpr const char* kMac = R"({"mac":"02:00:00:00:00:01"})";
constexpr const char* kConfig = "config main 'main'\n\tlist network 'lan'\n";

/// Returns the content of the file at @p path, empty if there is none.
std::string slurp(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

/// What a command printed and how it ended.
struct Output {
    std::string text;  ///< Standard output and error.
    int status = -1;   ///< The exit status.
};

/// Runs @p command in a shell.
Output run(const std::string& command) {
    Output output;
    FILE* pipe = popen((command + " 2>&1").c_str(), "r");
    if (pipe == nullptr) {
        return output;
    }
    std::array<char, 4096> buffer{};
    while (const size_t got = fread(buffer.data(), 1, buffer.size(), pipe)) {
        output.text.append(buffer.data(), got);
    }
    const int code = pclose(pipe);
    output.status = WIFEXITED(code) ? WEXITSTATUS(code) : -1;
    return output;
}

/// Starts the program @p args[0] with the arguments @p args[1..] and returns its process, -1 if it
/// did not start.
pid_t spawn(std::vector<std::string> args) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (std::string& arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);
    pid_t pid = -1;
    return posix_spawn(&pid, args[0].c_str(), nullptr, nullptr, argv.data(), environ) == 0 ? pid
                                                                                           : -1;
}

/// Calls @p done every 50 ms until it returns true or @p timeout has passed.
///
/// It is not test::runUntil, because these tests have no uloop: the programs run in other
/// processes.
bool pollUntil(const std::function<bool()>& done, seconds timeout = seconds{20}) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!done()) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(milliseconds{50});
    }
    return true;
}

/// One marmotd process with the directories it works in, which outlive a restart.
class Marmotd {
  public:
    /// Uses the private ubusd @p ubusd and writes the configuration @p config.
    Marmotd(const test::PrivateUbusd& ubusd, const std::string& config)
        : socket_(ubusd.socketPath()) {
        write("conf/marmot", config);
        mkdir(dir_.file("state").c_str(), 0755);
    }

    Marmotd(const Marmotd&) = delete;
    Marmotd& operator=(const Marmotd&) = delete;
    ~Marmotd() { stop(); }

    /// Writes the file @p name below the work directory, making its directory.
    void write(const std::string& name, const std::string& content) {
        const size_t slash = name.rfind('/');
        if (slash != std::string::npos) {
            mkdir(dir_.file(name.substr(0, slash)).c_str(), 0755);
        }
        dir_.write(name, content);
    }

    /// Starts marmotd and waits until it serves the object.
    bool start() {
        pid_ = spawn({kMarmotd, "--ubus-socket", socket_, "--uci-confdir", dir_.file("conf"),
                      "--state-dir", dir_.file("state"), "--run-dir", dir_.file("run"),
                      "--plugin-dir", dir_.file("plugins")});
        if (pid_ < 0) {
            return false;
        }
        return pollUntil(
            [&] {
                return run(std::string(kUbusTool) + " -s " + socket_ + " list marmot").status == 0;
            },
            seconds{10});
    }

    /// Calls @p method with the JSON @p arguments and returns the reply.
    BlobBuilder call(const std::string& method, const std::string& arguments = "{}") const {
        const std::string command = std::string(kUbusTool) + " -s " + socket_ + " call marmot " +
                                    method + " '" + arguments + "'";
        return BlobBuilder::fromJson(run(command).text).value_or(BlobBuilder());
    }

    /// Sends SIGTERM and returns the exit code, -1 if marmotd did not exit.
    int stop() {
        if (pid_ <= 0) {
            return -1;
        }
        kill(pid_, SIGTERM);
        int status = 0;
        const pid_t done = waitpid(pid_, &status, 0);
        pid_ = -1;
        return done > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }

    /// Returns the path of the file @p name in the state directory.
    std::string state(const std::string& name) const { return dir_.file("state/" + name); }

    /// Returns the path of the file @p name below the work directory.
    std::string file(const std::string& name) const { return dir_.file(name); }

    /// Returns the path of the state directory.
    std::string stateDir() const { return dir_.file("state"); }

    /// Calls @p method and returns everything the ubus tool printed, also for a failed call.
    std::string callRaw(const std::string& method, const std::string& arguments) const {
        return run(std::string(kUbusTool) + " -s " + socket_ + " call marmot " + method + " '" +
                   arguments + "'")
            .text;
    }

    /// Marks the time as synced, like the hotplug script of ntpd.
    void markTimeSynced() { write("run/time-synced", ""); }

  private:
    test::TempDir dir_;   ///< Configuration, state, run and plugin directory.
    std::string socket_;  ///< The private ubusd.
    pid_t pid_ = -1;      ///< The process, -1 when it does not run.
};

/// Returns a private ubusd, and fails the test when it does not start.
std::unique_ptr<test::PrivateUbusd> startBus() {
    auto bus = test::PrivateUbusd::start();
    if (!bus) {
        FAIL(bus.error());
    }
    return std::move(bus).value_or(nullptr);
}

TEST_CASE("marmotd answers status and says what is wrong with the time", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    REQUIRE(daemon.start());
    const BlobBuilder status = daemon.call("status");
    CHECK(stringAt(status.view(), {"storage", "state"}) == "ready");
    CHECK(stringAt(status.view(), {"time", "state"}) == "waiting");
    CHECK(status.toJson().find("time not synced") != std::string::npos);
    CHECK(numberAt(status.view(), {"counters", "device_limit"}) > 0);
    CHECK(hasAt(status.view(), {"api_version"}));
}

TEST_CASE("an annotation survives a reload", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    REQUIRE(daemon.start());
    daemon.call("device_set", R"({"mac":"02:00:00:00:00:01","name":"Laptop"})");
    daemon.write("conf/marmot", std::string(kConfig) + "\toption max_devices '200'\n");
    const BlobBuilder reloaded = daemon.call("reload");
    CHECK(hasAt(reloaded.view(), {"ok"}));
    CHECK(stringAt(daemon.call("device", kMac).view(), {"annotation", "name"}) == "Laptop");
    CHECK(numberAt(daemon.call("status").view(), {"counters", "annotations"}) == 1);
    CHECK(numberAt(daemon.call("status").view(), {"counters", "device_limit"}) == 200);
}

TEST_CASE("a reload applies the annotation limit and keeps the annotations", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    REQUIRE(daemon.start());
    const auto annotations = [&] {
        return numberAt(daemon.call("status").view(), {"counters", "annotations"});
    };
    daemon.call("device_set", R"({"mac":"02:00:00:00:00:01","name":"A"})");
    daemon.call("device_set", R"({"mac":"02:00:00:00:00:02","name":"B"})");
    daemon.write("conf/marmot", std::string(kConfig) + "\toption max_annotations '1'\n");
    CHECK(hasAt(daemon.call("reload").view(), {"ok"}));
    daemon.call("device_set", R"({"mac":"02:00:00:00:00:03","name":"C"})");
    CHECK(annotations() == 2);

    daemon.write("conf/marmot", std::string(kConfig) + "\toption max_annotations '3'\n");
    CHECK(hasAt(daemon.call("reload").view(), {"ok"}));
    daemon.call("device_set", R"({"mac":"02:00:00:00:00:03","name":"C"})");
    CHECK(annotations() == 3);
}

TEST_CASE("a reload applies the ignore rule limit and keeps the rules", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    REQUIRE(daemon.start());
    const auto rules = [&] {
        return numberAt(daemon.call("status").view(), {"counters", "ignore_rules"});
    };
    daemon.call("ignore_add", R"({"alert_type":"scan"})");
    daemon.call("ignore_add", R"({"alert_type":"device_gone"})");
    daemon.write("conf/marmot", std::string(kConfig) + "\toption max_ignore_rules '1'\n");
    CHECK(hasAt(daemon.call("reload").view(), {"ok"}));
    daemon.call("ignore_add", R"({"alert_type":"port_down"})");
    CHECK(rules() == 2);

    daemon.write("conf/marmot", std::string(kConfig) + "\toption max_ignore_rules '3'\n");
    CHECK(hasAt(daemon.call("reload").view(), {"ok"}));
    daemon.call("ignore_add", R"({"alert_type":"port_down"})");
    CHECK(rules() == 3);
}

TEST_CASE("a SIGTERM writes the state and the next start loads it", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    daemon.markTimeSynced();
    REQUIRE(daemon.start());
    daemon.call("device_set", R"({"mac":"02:00:00:00:00:01","name":"Laptop"})");
    CHECK(daemon.stop() == 0);
    CHECK(slurp(daemon.state("user.jsonl")).find("Laptop") != std::string::npos);
    CHECK(slurp(daemon.state("inventory.jsonl")).find("\"saved\"") != std::string::npos);
    CHECK(slurp(daemon.state("alerts.jsonl")).find("\"saved\"") != std::string::npos);

    REQUIRE(daemon.start());
    const BlobBuilder status = daemon.call("status");
    CHECK(stringAt(status.view(), {"persistence", "user", "load"}) == "loaded");
    CHECK(stringAt(daemon.call("device", kMac).view(), {"annotation", "name"}) == "Laptop");
}

TEST_CASE("a reload that disables a module closes its open alerts as untracked", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    daemon.markTimeSynced();
    REQUIRE(daemon.start());
    CHECK(daemon.stop() == 0);
    // An open cpu_high alert of the last run.
    const std::string saved = slurp(daemon.state("alerts.jsonl"));
    daemon.write("state/alerts.jsonl",
                 saved + R"({"type":"alert","id":5,"alert_type":"cpu_high","severity":"warning",)"
                         R"("subject":{"kind":"none"},"key":"","summary":"CPU load is 99 %",)"
                         R"("details":{},"first":1,"last":1,"count":1})"
                         "\n");
    REQUIRE(daemon.start());
    CHECK(numberAt(daemon.call("alerts", R"({"state":"open"})").view(), {"total"}) == 1);

    daemon.write("conf/marmot",
                 std::string(kConfig) + "config module 'resource_rules'\n\toption enabled '0'\n");
    daemon.call("reload");

    const BlobBuilder resolved = daemon.call("alerts", R"({"state":"resolved"})");
    CHECK(numberAt(resolved.view(), {"total"}) == 1);
    const std::string json = resolved.toJson();
    CHECK(json.find(R"("closure":"untracked")") != std::string::npos);
}

/// Returns the line of the saved alert @p id of the type @p type about @p subject, a JSON object
/// without braces around the subject.
std::string savedAlert(int id, const std::string& type, const std::string& subject) {
    return R"({"type":"alert","id":)" + std::to_string(id) + R"(,"alert_type":")" + type +
           R"(","severity":"warning","subject":{)" + subject +
           R"(},"key":"","summary":"x","details":{},"first":1,"last":1,"count":1})" + "\n";
}

TEST_CASE("a start without the source of an input closes the alerts that came from it",
          "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    daemon.markTimeSynced();
    REQUIRE(daemon.start());
    CHECK(daemon.stop() == 0);
    // Open alerts of the last run: a router port, the WAN, a switch port (no plugin provides the
    // switch ports), an address without a lease and a CPU load, whose source `system` is off. The
    // ports and the device are in the inventory, so that only the missing source closes the
    // alerts.
    daemon.write("state/inventory.jsonl",
                 slurp(daemon.state("inventory.jsonl")) +
                     R"({"type":"port","switch":"","port":"lan1","link":[]})"
                     "\n"
                     R"({"type":"port","switch":"sw1","port":"Gi1/0/1","link":[]})"
                     "\n"
                     R"({"type":"device","mac":"02:00:00:00:00:01"})"
                     "\n");
    daemon.write(
        "state/alerts.jsonl",
        slurp(daemon.state("alerts.jsonl")) +
            savedAlert(5, "port_down", R"("kind":"port","switch":"","port":"lan1")") +
            savedAlert(6, "wan_down", R"("kind":"network","network":"wan")") +
            savedAlert(7, "port_down", R"("kind":"port","switch":"sw1","port":"Gi1/0/1")") +
            savedAlert(8, "ip_without_lease", R"("kind":"mac","mac":"02:00:00:00:00:01")") +
            savedAlert(9, "cpu_high", R"("kind":"none")"));
    daemon.write("conf/marmot", std::string(kConfig) +
                                    "config module 'links'\n\toption enabled '0'\n"
                                    "config module 'dhcp'\n\toption enabled '0'\n"
                                    "config module 'system'\n\toption enabled '0'\n");
    REQUIRE(daemon.start());

    const BlobBuilder open = daemon.call("alerts", R"({"state":"open"})");
    CHECK(numberAt(open.view(), {"total"}) == 0);
    const BlobBuilder resolved = daemon.call("alerts", R"({"state":"resolved"})");
    CHECK(numberAt(resolved.view(), {"total"}) == 5);
    const std::string json = resolved.toJson();
    CHECK(json.find(R"("closure":"recovered")") == std::string::npos);
    CHECK(json.find(R"("closure":"untracked")") != std::string::npos);
}

TEST_CASE("a reload reports what it ignored", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    REQUIRE(daemon.start());
    daemon.write("conf/marmot", std::string(kConfig) + "\toption hold_min '0'\n");
    const BlobBuilder reloaded = daemon.call("reload");
    CHECK(reloaded.toJson().find("hold_min") != std::string::npos);
    CHECK(daemon.call("status").toJson().find("hold_min") != std::string::npos);
}

TEST_CASE("a reload warns about an option that needs a restart and rejects a bad one",
          "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    REQUIRE(daemon.start());
    daemon.write("conf/marmot", std::string(kConfig) +
                                    "\toption max_alerts '200'\n"
                                    "\toption offline_after_min '1'\n");
    const std::string reloaded = daemon.call("reload").toJson();
    CHECK(reloaded.find("max_alerts changed, it applies after a restart") != std::string::npos);
    CHECK(reloaded.find("offline_after_min must be a number from 2 to 1440") != std::string::npos);
}

/// Counts the non-overlapping occurrences of @p part in @p text.
size_t countOf(const std::string& text, const std::string& part) {
    size_t count = 0;
    for (size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + 1)) {
        ++count;
    }
    return count;
}

/// A configuration that cannot be loaded.
constexpr const char* kBroken = "config main 'main'\n\toption broken 'oops\n";
constexpr const char* kKept = "the running configuration is kept";

/// Tells whether the module @p name is enabled in the status, false if it is not listed.
bool moduleEnabled(const Marmotd& daemon, const std::string& name) {
    for (const BlobView& item : test::itemsAt(daemon.call("status").view(), {"modules"})) {
        if (stringAt(item, {"name"}) == name) {
            return test::flagAt(item, {"enabled"});
        }
    }
    return false;
}

TEST_CASE("a reload of a damaged file keeps the running configuration", "[marmotd]") {
    const auto bus = startBus();
    const std::string running = std::string(kConfig) +
                                "\toption hold_min '0'\n"
                                "config module 'resource_rules'\n\toption enabled '0'\n"
                                "config notifier 'chat'\n\toption type 'discord'\n"
                                "\toption url 'https://127.0.0.1:1/secret-token'\n";
    Marmotd daemon(*bus, running);
    REQUIRE(daemon.start());
    REQUIRE_FALSE(moduleEnabled(daemon, "resource_rules"));
    REQUIRE(test::itemsAt(daemon.call("status").view(), {"channels"}).size() == 1);

    daemon.write("conf/marmot", kBroken);
    const BlobBuilder reloaded = daemon.call("reload");
    CHECK_FALSE(test::flagAt(reloaded.view(), {"ok"}));
    CHECK(test::itemsAt(reloaded.view(), {"warnings"}).size() == 1);
    CHECK(reloaded.toJson().find(kKept) != std::string::npos);
    const BlobBuilder status = daemon.call("status");
    const auto warnings = test::itemsAt(status.view(), {"warnings"});
    REQUIRE_FALSE(warnings.empty());
    CHECK(stringAt(warnings[0], {}).find(kKept) != std::string::npos);
    CHECK_FALSE(moduleEnabled(daemon, "resource_rules"));
    CHECK(test::itemsAt(status.view(), {"channels"}).size() == 1);

    // Again: the warning does not pile up, and those of the running configuration stay.
    CHECK_FALSE(test::flagAt(daemon.call("reload").view(), {"ok"}));
    const std::string again = daemon.call("status").toJson();
    CHECK(countOf(again, kKept) == 1);
    CHECK(again.find("hold_min") != std::string::npos);

    daemon.write("conf/marmot", std::string(kConfig) + "\toption max_devices '200'\n");
    CHECK(test::flagAt(daemon.call("reload").view(), {"ok"}));
    const BlobBuilder fixed = daemon.call("status");
    CHECK(fixed.toJson().find(kKept) == std::string::npos);
    CHECK(numberAt(fixed.view(), {"counters", "device_limit"}) == 200);
}

TEST_CASE("a deleted configuration gives the defaults on a reload", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, std::string(kConfig) + "\toption max_devices '200'\n");
    REQUIRE(daemon.start());
    REQUIRE(numberAt(daemon.call("status").view(), {"counters", "device_limit"}) == 200);
    REQUIRE(unlink(daemon.file("conf/marmot").c_str()) == 0);
    CHECK(test::flagAt(daemon.call("reload").view(), {"ok"}));
    CHECK(numberAt(daemon.call("status").view(), {"counters", "device_limit"}) != 200);
}

TEST_CASE("a damaged configuration at the start gives the defaults and a warning", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kBroken);
    // The mount points of the fstab are kept, so the daemon still waits for the storage.
    daemon.write("conf/fstab", "config mount\n\toption target '" + daemon.stateDir() + "'\n");
    REQUIRE(daemon.start());
    const BlobBuilder status = daemon.call("status");
    CHECK(stringAt(status.view(), {"storage", "state"}) == "waiting");
    CHECK(status.toJson().find("the defaults are used") != std::string::npos);
    CHECK(daemon.stop() == 0);
}

TEST_CASE("a failed reload during the wait for the storage keeps the accepted configuration",
          "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, std::string(kConfig) +
                             "\toption mount_wait_s '1'\n"
                             "config notifier 'chat'\n\toption type 'discord'\n"
                             "\toption url 'https://127.0.0.1:1/secret-token'\n");
    daemon.write("conf/fstab", "config mount\n\toption target '" + daemon.stateDir() + "'\n");
    REQUIRE(daemon.start());
    REQUIRE(stringAt(daemon.call("status").view(), {"storage", "state"}) == "waiting");
    daemon.write("conf/marmot", kBroken);
    CHECK_FALSE(test::flagAt(daemon.call("reload").view(), {"ok"}));
    // The wait ends and the start configures the channel of the configuration that was running.
    CHECK(pollUntil(
        [&] { return test::itemsAt(daemon.call("status").view(), {"channels"}).size() == 1; }));
    CHECK(daemon.call("status").toJson().find(kKept) != std::string::npos);
    CHECK(daemon.stop() == 0);
}

/// The configuration with a Discord channel whose webhook points at a port where nobody listens,
/// so that its test message fails.
std::string channelConfig() {
    return std::string(kConfig) +
           "config notifier 'chat'\n\toption type 'discord'\n"
           "\toption url 'https://127.0.0.1:1/secret-token'\n";
}

TEST_CASE("test_notification tests a channel and says when there is none", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, channelConfig());
    REQUIRE(daemon.start());
    CHECK(hasAt(daemon.call("test_notification", R"({"channel":"chat"})").view(), {"ok"}));
    const std::string missing = daemon.callRaw("test_notification", R"({"channel":"nobody"})");
    CHECK(missing.find("no such channel") != std::string::npos);
    CHECK(missing.find("secret-token") == std::string::npos);
}

/// Asks for the status until the test message of the channel has failed, or three seconds passed.
BlobBuilder statusAfterTest(Marmotd& daemon) {
    BlobBuilder status = daemon.call("status");
    for (int tries = 0; tries < 60 && status.toJson().find("failed") == std::string::npos;
         ++tries) {
        std::this_thread::sleep_for(milliseconds{50});
        status = daemon.call("status");
    }
    return status;
}

TEST_CASE("the status lists the channels and never their URL", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, channelConfig());
    REQUIRE(daemon.start());
    daemon.call("test_notification", R"({"channel":"chat"})");
    // The failed request is reported on a later turn of the loop.
    const BlobBuilder status = statusAfterTest(daemon);
    const auto channels = test::itemsAt(status.view(), {"channels"});
    REQUIRE(channels.size() == 1);
    CHECK(stringAt(channels[0], {"type"}) == "discord");
    // The test message is no alert: it is not queued, and the error is the one of the test.
    CHECK(numberAt(channels[0], {"queued"}) == 0);
    CHECK(stringAt(channels[0], {"test_state"}) == "failed");
    CHECK_FALSE(stringAt(channels[0], {"test_error"}).empty());
    CHECK(stringAt(channels[0], {"last_error"}).empty());
    CHECK(status.toJson().find("secret-token") == std::string::npos);
}

TEST_CASE("a notifier that the channels refuse is a warning at the start and on a reload",
          "[marmotd]") {
    const auto bus = startBus();
    const std::string pager =
        std::string(kConfig) + "config notifier 'pager'\n\toption type 'pager'\n";
    Marmotd daemon(*bus, pager);
    REQUIRE(daemon.start());
    const std::string expected = "notifier pager: option type must be one of discord";
    CHECK(daemon.call("status").toJson().find(expected) != std::string::npos);
    CHECK(test::itemsAt(daemon.call("status").view(), {"channels"}).empty());

    daemon.write("conf/marmot", std::string(kConfig) +
                                    "config notifier 'chat'\n\toption type 'discord'\n"
                                    "\toption url 'http://secret-token'\n");
    const std::string reloaded = daemon.call("reload").toJson();
    CHECK(reloaded.find("notifier chat: option url must be an https:// address") !=
          std::string::npos);
    CHECK(reloaded.find("secret-token") == std::string::npos);
}

/// The mock of the ubus services, started with a scenario. It is killed with the object.
class MockServices {
  public:
    /// Starts the mock on the private ubusd @p ubusd with the scenario file @p scenario.
    MockServices(const test::PrivateUbusd& ubusd, const std::string& scenario)
        : socket_(ubusd.socketPath()), pid_(spawn({kMock, "--ubus-socket", socket_, scenario})) {}

    MockServices(const MockServices&) = delete;
    MockServices& operator=(const MockServices&) = delete;

    ~MockServices() {
        if (pid_ > 0) {
            kill(pid_, SIGKILL);
            waitpid(pid_, nullptr, 0);
        }
    }

    /// Tells whether the process started.
    bool started() const { return pid_ > 0; }

    /// Waits until the objects @p objects (names separated by spaces) are on the bus.
    bool waitFor(const std::string& objects) const {
        return run(std::string(kUbusTool) + " -s " + socket_ + " -t 10 wait_for " + objects)
                   .status == 0;
    }

  private:
    std::string socket_;  ///< The private ubusd.
    pid_t pid_;           ///< The process, -1 when it did not start.
};

TEST_CASE("the mock serves the example scenario and refuses a bad one", "[marmotd][mock]") {
    const auto bus = startBus();
    const MockServices mock(*bus, std::string(kScenarioDir) + "/home.json");
    REQUIRE(mock.started());
    REQUIRE(mock.waitFor("network.interface dhcp dnsmasq hostapd.phy0-ap0 iwinfo"));
    const std::string ubus = std::string(kUbusTool) + " -s " + bus->socketPath();
    const BlobBuilder status =
        BlobBuilder::fromJson(run(ubus + " call hostapd.phy0-ap0 get_status '{}'").text)
            .value_or(BlobBuilder());
    CHECK(stringAt(status.view(), {"ssid"}) == "marmot-home");

    const test::TempDir dir;
    dir.write("bad.json", R"({"objects":{"x":{"m":5}}})");
    const Output bad = run(std::string(kMock) + " --ubus-socket " + bus->socketPath() + " " +
                           dir.file("bad.json"));
    CHECK(bad.status == 1);
    CHECK(bad.text.find("is not a table") != std::string::npos);
    CHECK(run(std::string(kMock)).status == 2);
}

TEST_CASE("the mock registers an object when its after_ms has passed", "[marmotd][mock]") {
    const auto bus = startBus();
    const test::TempDir dir;
    dir.write("late.json",
              R"({"objects":{"early":{"m":{}},"late":{"after_ms":1000,"m":{"v":1}}}})");
    const auto start = std::chrono::steady_clock::now();
    const MockServices mock(*bus, dir.file("late.json"));
    REQUIRE(mock.started());
    REQUIRE(mock.waitFor("early"));
    REQUIRE(mock.waitFor("late"));
    // Not before its time, whatever the load.
    CHECK(std::chrono::steady_clock::now() - start >= milliseconds{900});
}

/// Returns @p text with every @p from replaced by @p to.
std::string replaceAll(std::string text, const std::string& from, const std::string& to) {
    for (size_t at = text.find(from); at != std::string::npos;
         at = text.find(from, at + to.size())) {
        text.replace(at, from.size(), to);
    }
    return text;
}

/// Returns the item of the array @p array of @p reply whose member "name" is @p name.
std::optional<BlobView> itemNamed(const BlobView& reply, const char* array,
                                  const std::string& name) {
    for (const BlobView& item : test::itemsAt(reply, {array})) {
        if (stringAt(item, {"name"}) == name) {
            return item;
        }
    }
    return std::nullopt;
}

constexpr const char* kLeased = "02:5a:11:22:33:44";
constexpr const char* kStation = "02:5a:11:22:33:55";

/// marmotd with the lease file in its work directory, listening to the mocked services of the
/// scenario home.json, whose network and access point are the loopback device (no root needed).
class Home {
  public:
    /// Starts the mock and marmotd on the private ubusd @p bus, then writes the lease.
    explicit Home(const test::PrivateUbusd& bus) : daemon_(bus, kConfig) {
        daemon_.write("conf/marmot", std::string(kConfig) +
                                         "config module 'dhcp'\n\toption lease_file '" +
                                         daemon_.file("dhcp.leases") + "'\n");
        daemon_.write("dhcp.leases", "");
        // The ack comes 2 s after marmotd subscribed to dnsmasq, when the lease is written long
        // before.
        std::string scenario = slurp(std::string(kScenarioDir) + "/home.json");
        scenario = replaceAll(replaceAll(scenario, "br-lan", "lo"), "phy0-ap0", "lo");
        daemon_.write("scenario.json", scenario);
        mock_ = std::make_unique<MockServices>(bus, daemon_.file("scenario.json"));
        up_ = mock_->started() &&
              mock_->waitFor("network.interface dhcp dnsmasq hostapd.lo iwinfo") &&
              daemon_.start() && pollUntil([&] { return dhcpRead(); });
        // The lease file was read once, so that the lease written now is a new one.
        daemon_.write("dhcp.leases", "4102444800 02:5a:11:22:33:44 192.168.1.200 " +
                                         std::string("marmot-test-client1 *\n"));
    }

    /// Tells whether the mock and marmotd run, and the dhcp module has read the lease file.
    bool up() const { return up_; }

    /// Returns the reply of `device` for @p mac.
    BlobBuilder device(const char* mac) const {
        return daemon_.call("device", std::string(R"({"mac":")") + mac + "\"}");
    }

    /// Calls `metrics` for the module @p module.
    BlobBuilder metrics(const char* module) const {
        return daemon_.call("metrics", std::string(R"({"module":")") + module + "\"}");
    }

    /// Returns the reply of `devices`.
    BlobBuilder devices() const { return daemon_.call("devices"); }

  private:
    /// Tells whether the module dhcp reported that it has data.
    bool dhcpRead() const {
        const BlobBuilder status = daemon_.call("status");
        const auto dhcp = itemNamed(status.view(), "modules", "dhcp");
        return dhcp && hasAt(*dhcp, {"last_data"});
    }

    Marmotd daemon_;                      ///< Works on the bus.
    std::unique_ptr<MockServices> mock_;  ///< The services, stopped before marmotd.
    bool up_ = false;                     ///< Everything started.
};

/// Checks that the device of the lease that dnsmasq acknowledged is listed.
void checkLease(const Home& home) {
    REQUIRE(pollUntil([&] {
        return itemNamed(home.devices().view(), "devices", "marmot-test-client1").has_value();
    }));
    CHECK(stringAt(home.device(kLeased).view(), {"lease", "ip"}) == "192.168.1.200");
}

/// Checks that the station of the access point is attached to it.
void checkStation(const Home& home) {
    REQUIRE(pollUntil([&] { return hasAt(home.device(kStation).view(), {"wifi"}); }));
    const BlobBuilder station = home.device(kStation);
    CHECK(stringAt(station.view(), {"wifi", "ssid"}) == "marmot-home");
    CHECK(stringAt(station.view(), {"wifi", "ap_iface"}) == "lo");
    CHECK(numberAt(station.view(), {"wifi", "signal_dbm"}) == -52);
    CHECK(stringAt(station.view(), {"attached_now", "port"}) == "lo");
}

/// Checks the series of the modules system and wifi.
void checkMetrics(const Home& home) {
    REQUIRE(pollUntil(
        [&] { return test::itemsAt(home.metrics("system").view(), {"series"}).size() >= 3; }));
    // The radio has its series from the second poll of the access points on, about 10 s.
    const auto radio = [&] {
        const BlobBuilder reply = home.metrics("wifi");
        const auto series = test::itemsAt(reply.view(), {"series"});
        return series.size() == 1 && stringAt(series[0], {"id"}) == "phy0/busy";
    };
    CHECK(pollUntil(radio));
}

TEST_CASE("marmotd lists the lease, the stations and the series of mocked services",
          "[marmotd][mock]") {
    const auto bus = startBus();
    const Home home(*bus);
    REQUIRE(home.up());
    checkLease(home);
    checkStation(home);
    checkMetrics(home);
}

TEST_CASE("a reload that switches a source off closes the alerts that came from it", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    daemon.markTimeSynced();
    REQUIRE(daemon.start());
    CHECK(daemon.stop() == 0);
    // An open alert of a router port that the inventory knows.
    daemon.write("state/inventory.jsonl",
                 slurp(daemon.state("inventory.jsonl")) +
                     R"({"type":"port","switch":"","port":"lan1","link":[]})"
                     "\n");
    daemon.write("state/alerts.jsonl",
                 slurp(daemon.state("alerts.jsonl")) +
                     savedAlert(5, "port_down", R"("kind":"port","switch":"","port":"lan1")"));
    REQUIRE(daemon.start());
    // The source links runs, so the alert is kept.
    CHECK(numberAt(daemon.call("alerts", R"({"state":"open"})").view(), {"total"}) == 1);

    daemon.write("conf/marmot",
                 std::string(kConfig) + "config module 'links'\n\toption enabled '0'\n");
    daemon.call("reload");
    CHECK(numberAt(daemon.call("alerts", R"({"state":"open"})").view(), {"total"}) == 0);
    const std::string resolved = daemon.call("alerts", R"({"state":"resolved"})").toJson();
    CHECK(resolved.find(R"("closure":"untracked")") != std::string::npos);
}

TEST_CASE("marmotd exits with an error when there is no ubusd", "[marmotd]") {
    const test::TempDir dir;
    mkdir(dir.file("state").c_str(), 0755);
    const Output output = run(std::string(kMarmotd) + " --ubus-socket " + dir.file("none") +
                              " --state-dir " + dir.file("state") + " --run-dir " +
                              dir.file("run") + " --uci-confdir " + dir.path() + " --log-stderr");
    CHECK(output.status == 1);
    CHECK(output.text.find("cannot connect to ubus") != std::string::npos);
}

TEST_CASE("an ignore rule is kept in the user file", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    REQUIRE(daemon.start());
    CHECK(hasAt(daemon.call("ignore_add", R"({"alert_type":"scan"})").view(), {"id"}));
    CHECK(slurp(daemon.state("user.jsonl")).find("scan") != std::string::npos);
}

TEST_CASE("marmotd serves the object while it waits for the storage", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    // The state directory is a mount point of the fstab that is not mounted.
    daemon.write("conf/fstab", "config mount\n\toption target '" + daemon.stateDir() + "'\n");
    REQUIRE(daemon.start());
    const BlobBuilder status = daemon.call("status");
    CHECK(stringAt(status.view(), {"storage", "state"}) == "waiting");
    CHECK(status.toJson().find("storage unavailable") != std::string::npos);
    const std::string failed =
        daemon.callRaw("device_set", R"({"mac":"02:00:00:00:00:01","name":"x"})");
    CHECK(failed.find("storage unavailable") != std::string::npos);
    CHECK(daemon.stop() == 0);
}

TEST_CASE("a reload during the wait for the storage leaves the channels to the start",
          "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    daemon.write("conf/fstab", "config mount\n\toption target '" + daemon.stateDir() + "'\n");
    REQUIRE(daemon.start());
    daemon.write("conf/marmot",
                 std::string(kConfig) + "config notifier 'pager'\n\toption type 'pager'\n");
    // The plugins are not loaded yet, so the type cannot be judged and nothing is configured.
    CHECK(daemon.call("reload").toJson().find("notifier pager") == std::string::npos);
    CHECK(test::itemsAt(daemon.call("status").view(), {"channels"}).empty());
    CHECK(daemon.stop() == 0);
}

#ifdef MARMOT_FLOWS_SO
/// Sets the environment variable @p name until the end of the scope, and restores it then.
class ScopedEnv {
  public:
    /// Sets @p name to @p value.
    ScopedEnv(const char* name, const std::string& value) : name_(name) {
        const char* old = getenv(name);
        if (old != nullptr) {
            old_ = old;
        }
        setenv(name, value.c_str(), 1);
    }

    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

    /// Restores the variable.
    ~ScopedEnv() {
        if (old_) {
            setenv(name_, old_->c_str(), 1);
        } else {
            unsetenv(name_);
        }
    }

  private:
    const char* name_;                ///< The variable.
    std::optional<std::string> old_;  ///< Its value before, none if it was not set.
};

TEST_CASE("marmotd runs the flows plugin and frees what it allocated at shutdown", "[marmotd]") {
    const auto bus = startBus();
    Marmotd daemon(*bus, kConfig);
    std::filesystem::create_directories(daemon.file("plugins"));
    std::filesystem::copy_file(MARMOT_FLOWS_SO, daemon.file("plugins/flows.so"));
    // libtrap leaks on its own, see plugins/flows/test_lsan.cc, and nothing else is suppressed.
    daemon.write("lsan.supp", "leak:accept_clients_thread\nleak:trap_check_global_vars\n");
    const ScopedEnv suppressions("LSAN_OPTIONS", "suppressions=" + daemon.file("lsan.supp"));
    // The input waits for a producer in a directory of the test.
    const ScopedEnv sockets("TRAP_SOCKET_DIR", daemon.file("run"));
    REQUIRE(daemon.start());
    REQUIRE(pollUntil(
        [&] { return itemNamed(daemon.call("status").view(), "modules", "flows").has_value(); }));
    // The module started, so the table of the check of libunirec was made.
    const BlobBuilder status = daemon.call("status");
    const auto flows = itemNamed(status.view(), "modules", "flows");
    const bool running = flows && stringAt(*flows, {"state"}) == "running";
    CHECK(running);
    // LeakSanitizer makes the exit code non-zero when something leaked.
    CHECK(daemon.stop() == 0);
}
#endif

#ifdef MARMOT_EMAIL_SO
/// Returns whether the status of @p daemon lists the channel type @p name.
bool hasChannelType(Marmotd& daemon, const std::string& name) {
    const BlobBuilder reply = daemon.call("status");
    const auto types = test::itemsAt(reply.view(), {"channel_types"});
    return std::ranges::any_of(types,
                               [&](const BlobView& type) { return stringAt(type, {}) == name; });
}

TEST_CASE("the e-mail plugin adds its channel type, which the configuration then uses",
          "[marmotd]") {
    const auto bus = startBus();
    const std::string config =
        std::string(kConfig) +
        "config notifier 'mail'\n\toption type 'email'\n\toption server 'smtp.example.com'\n"
        "\toption username 'u@example.com'\n\toption password 'pw-secret'\n"
        "\toption from 'u@example.com'\n\tlist to 'a@example.com'\n"
        "config notifier 'bad'\n\toption type 'email'\n\toption server 'smtp.example.com'\n";
    Marmotd daemon(*bus, config);
    std::filesystem::create_directories(daemon.file("plugins"));
    std::filesystem::copy_file(MARMOT_EMAIL_SO, daemon.file("plugins/email.so"));
    REQUIRE(daemon.start());
    REQUIRE(pollUntil([&] { return hasChannelType(daemon, "email"); }));
    const BlobBuilder status = daemon.call("status");
    // The first channel exists, the second one lacks options and is ignored with a warning.
    const auto channels = test::itemsAt(status.view(), {"channels"});
    REQUIRE(channels.size() == 1);
    CHECK(stringAt(channels[0], {"name"}) == "mail");
    CHECK(stringAt(channels[0], {"type"}) == "email");
    const std::string json = status.toJson();
    CHECK(json.find("notifier bad: option username is required, channel ignored") !=
          std::string::npos);
    CHECK(json.find("pw-secret") == std::string::npos);

    // A channel that is switched off stays, with its switch in the status.
    std::string off = config;
    off.insert(off.find("\toption type 'email'"), "\toption enabled '0'\n");
    daemon.write("conf/marmot", off);
    CHECK(daemon.call("reload").toJson().find("notifier mail") == std::string::npos);
    const BlobBuilder after = daemon.call("status");
    const auto reloaded = test::itemsAt(after.view(), {"channels"});
    REQUIRE(reloaded.size() == 1);
    CHECK(stringAt(reloaded[0], {"name"}) == "mail");
    CHECK_FALSE(test::flagAt(reloaded[0], {"enabled"}));
    // LeakSanitizer makes the exit code non-zero when something leaked.
    CHECK(daemon.stop() == 0);
}
#endif

TEST_CASE("a section type that no module reads gives a warning at start and at a reload",
          "[marmotd]") {
    const auto bus = startBus();
    const std::string unread = "section type bogus is not read by any module, ignored";
    Marmotd daemon(*bus, std::string(kConfig) + "config bogus 'x'\n\toption secret 'pw-secret'\n");
    REQUIRE(daemon.start());
    const std::string started = daemon.call("status").toJson();
    CHECK(countOf(started, unread) == 1);
    CHECK(started.find("pw-secret") == std::string::npos);

    daemon.write("conf/marmot", kConfig);
    CHECK(daemon.call("reload").toJson().find("bogus") == std::string::npos);
    CHECK(daemon.call("status").toJson().find("bogus") == std::string::npos);

    daemon.write("conf/marmot", std::string(kConfig) + "config other 'y'\n");
    CHECK(daemon.call("reload").toJson().find("section type other is not read") !=
          std::string::npos);
    CHECK(daemon.stop() == 0);
}

#ifdef MARMOT_SNMP_SO
TEST_CASE("the section type of a module that is switched off is not reported as unread",
          "[marmotd]") {
    const auto bus = startBus();
    const std::string target =
        "config snmp_target 'sw1'\n\toption address '192.0.2.1'\n"
        "\toption community 'public'\n";
    const std::string off = "config module 'snmp'\n\toption enabled '0'\n";
    Marmotd daemon(*bus, std::string(kConfig) + off + target);
    std::filesystem::create_directories(daemon.file("plugins"));
    std::filesystem::copy_file(MARMOT_SNMP_SO, daemon.file("plugins/snmp.so"));
    REQUIRE(daemon.start());
    REQUIRE(pollUntil(
        [&] { return itemNamed(daemon.call("status").view(), "modules", "snmp").has_value(); }));
    CHECK(daemon.call("status").toJson().find("section type snmp_target") == std::string::npos);

    daemon.write("conf/marmot", std::string(kConfig) + target);
    CHECK(daemon.call("reload").toJson().find("section type snmp_target") == std::string::npos);
    CHECK(daemon.stop() == 0);
}
#endif

TEST_CASE("marmotd refuses a bad command line and prints its usage", "[marmotd]") {
    const Output bad = run(std::string(kMarmotd) + " --bogus");
    CHECK(bad.status == 2);
    CHECK(bad.text.find("unknown option --bogus") != std::string::npos);
    CHECK(bad.text.find("Usage:") != std::string::npos);
}

TEST_CASE("marmotd prints its usage for --help and exits normally", "[marmotd]") {
    const Output help = run(std::string(kMarmotd) + " --help");
    CHECK(help.status == 0);
    CHECK(help.text.find("--ubus-socket") != std::string::npos);
}

}  // namespace
}  // namespace marmot
