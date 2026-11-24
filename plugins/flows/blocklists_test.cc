#include "flows/blocklists.h"

#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/alert_type.h"
#include "core/clock.h"
#include "flows/blocklist.h"
#include "flows/blocklist_config.h"
#include "flows/flow_record.h"
#include "flows/test_inventory.h"
#include "openwrt/http_client.h"
#include "tests/support/fake_transport.h"
#include "tests/support/manual_clock.h"
#include "tests/support/temp_dir.h"

namespace marmot::flows {
namespace {

using flows::test::address;
using flows::test::BareInventory;
using flows::test::deviceMac;
using ::marmot::test::FakeTransport;
using ::marmot::test::ManualClock;
using ::marmot::test::TempDir;
using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;

/// The wall time at the start of every test, in seconds since the epoch.
constexpr int64_t kWallStart = 1'800'000'000;

/// The seconds of an hour.
constexpr int64_t kHour = 3600;

/// Three addresses, 30 bytes.
constexpr std::string_view kThree = "192.0.2.1\n192.0.2.2\n192.0.2.3\n";

/// Writes @p content to the file @p path, which the test makes.
void writeFile(const std::string& path, std::string_view content) {
    std::FILE* file = std::fopen(path.c_str(), "wb");
    REQUIRE(file != nullptr);
    REQUIRE(std::fwrite(content.data(), 1, content.size(), file) == content.size());
    std::fclose(file);
}

/// Tells whether the file @p path exists.
bool exists(const std::string& path) { return ::access(path.c_str(), F_OK) == 0; }

/// Sets the modification time of @p path to @p seconds_since_epoch.
void setMtime(const std::string& path, int64_t seconds_since_epoch) {
    const utimbuf times{.actime = static_cast<time_t>(seconds_since_epoch),
                        .modtime = static_cast<time_t>(seconds_since_epoch)};
    REQUIRE(::utime(path.c_str(), &times) == 0);
}

/// Returns a list called @p id with a URL of its own and the interval @p interval.
BlocklistSetting list(const std::string& id, hours interval = hours{24}) {
    return BlocklistSetting{.id = id,
                            .url = "https://lists.example.net/" + id + ".txt",
                            .name = id,
                            .severity = Severity::kCritical,
                            .interval = interval};
}

/// Six addresses, 60 bytes.
constexpr std::string_view kSix =
    "192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n192.0.2.5\n192.0.2.6\n";

/// A 200 whose body was longer than the request allowed.
HttpResult tooLarge() {
    return HttpResponse{.status = 200, .retry_after = "", .body = "", .too_large = true};
}

/// An unexpected result, which is a request that got no answer.
HttpResult noAnswer() { return std::unexpected(std::string("connection failed")); }

/// The lists on a manual clock, a fake transport and a directory of their own.
struct Env {
    Env() : Env(Blocklists::Limits{}) {}

    /// Starts with the limits @p limits.
    explicit Env(const Blocklists::Limits& initial_limits)
        : clock(Clock::MonotonicTime{hours{1000}}, Clock::WallTime{seconds{kWallStart}}),
          files(dir.file("blocklists")),
          limits(initial_limits) {}

    /// Configures the lists with the limits of the test.
    void configure(const std::vector<BlocklistSetting>& settings) {
        lists.configure(settings, limits);
    }

    /// Answers the call @p index with a 200 and the staging file that holds @p body.
    void serve(size_t index, std::string_view body) {
        writeFile(transport.calls[index].path, body);
        transport.respond(index, 200);
    }

    /// Returns the counter @p name, which has to be there.
    uint64_t counter(const std::string& name) const {
        const auto counters = lists.counters();
        const auto found = counters.find("blocklist_" + name);
        REQUIRE(found != counters.end());
        return found->second;
    }

    /// Tells whether the counter @p name is there.
    bool hasCounter(const std::string& name) const {
        return lists.counters().contains("blocklist_" + name);
    }

    ManualClock clock;          ///< The time.
    FakeTransport transport;    ///< Records the downloads.
    TempDir dir;                ///< Holds the directory of the files.
    std::string files;          ///< The directory of the lists, which does not exist at first.
    Blocklists::Limits limits;  ///< The limits that configure() applies.
    Blocklists lists{clock, transport, files};  ///< What is tested.
};

TEST_CASE("the first download goes to a staging file and is kept under the id", "[blocklists]") {
    Env env;
    env.configure({list("a"), list("b")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 1);
    CHECK(env.transport.calls[0].url == "https://lists.example.net/a.txt");
    CHECK(env.transport.calls[0].path == env.files + "/download.1.tmp");
    CHECK(env.transport.calls[0].max_bytes == 2048 * 1024);

    // One download runs at a time.
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);

    env.serve(0, "192.0.2.1\n198.51.100.0/24\n");
    CHECK_FALSE(exists(env.transport.calls[0].path));
    const std::string path = env.lists.lists()[0].path;
    CHECK(path.starts_with(env.files + "/a-"));
    CHECK(path.ends_with(".txt"));
    CHECK(path.size() == env.files.size() + 3 + 16 + 4);
    CHECK(exists(path));
    CHECK(env.counter("a_entries") == 2);
    CHECK(env.counter("a_failed") == 0);
    CHECK(env.lists.message().empty());

    // The end of a download starts the next list, in the order of the sections.
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].url == "https://lists.example.net/b.txt");
    CHECK(env.transport.calls[1].path == env.files + "/download.2.tmp");
}

TEST_CASE("a list is downloaded again after its interval", "[blocklists]") {
    Env env;
    env.configure({list("a", hours{6})});
    env.lists.poll();
    env.serve(0, kThree);
    env.clock.advance(minutes{359});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);
    env.clock.advance(minutes{1});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
    CHECK(env.counter("a_age_min") == 360);
}

TEST_CASE("a failure waits 15 minutes, doubled each time, and a success starts again",
          "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.transport.answer(0, noAnswer());
    CHECK(env.counter("a_failed") == 1);
    CHECK(env.lists.message() == "a: the last download failed (connection failed)");
    env.clock.advance(minutes{14});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);
    env.clock.advance(minutes{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.transport.answer(1, noAnswer());
    env.clock.advance(minutes{29});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
    env.clock.advance(minutes{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);

    env.serve(2, kThree);
    CHECK(env.counter("a_failed") == 0);
    CHECK(env.lists.message().empty());
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 4);
    env.transport.answer(3, noAnswer());
    env.clock.advance(minutes{15});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 5);
}

TEST_CASE("a rate limit waits what the server asks, within 1 to 24 hours", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.transport.respond(0, 429, "7200");
    env.clock.advance(minutes{119});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);
    env.clock.advance(minutes{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);

    // No header, and a short one, wait the minimum.
    env.transport.respond(1, 429);
    env.clock.advance(minutes{59});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
    env.clock.advance(minutes{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    env.transport.respond(2, 429, "5");
    env.clock.advance(hours{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 4);

    // A long one is cut to a day, and the wait after a failure is still the first one.
    env.transport.respond(3, 429, "604800");
    env.clock.advance(hours{23});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 4);
    env.clock.advance(hours{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 5);
    env.transport.answer(4, noAnswer());
    env.clock.advance(minutes{15});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 6);
}

TEST_CASE("other statuses wait for the interval, a server error for the backoff", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.transport.respond(0, 404);
    CHECK(env.lists.message() == "a: the last download failed (HTTP 404)");
    env.clock.advance(hours{23});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);
    env.clock.advance(hours{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);

    // A redirect is named, and its target is not followed or shown.
    env.transport.respond(1, 301);
    CHECK(env.lists.message() ==
          "a: the last download failed (HTTP 301 (a redirect, enter the final URL))");

    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    env.transport.respond(2, 503);
    env.clock.advance(minutes{15});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 4);
}

TEST_CASE("a body that is not a list is refused and the old list stays", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, kThree);
    const std::string path = env.lists.lists()[0].path;
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.serve(1, "<html>\n<body>Forbidden</body>\n</html>\n");
    CHECK(env.counter("a_entries") == 3);
    CHECK(env.counter("a_failed") == 1);
    CHECK(env.lists.message() == "a: the last download failed (not a list)");
    CHECK(exists(path));
    CHECK_FALSE(exists(env.transport.calls[1].path));

    // The interval, not the backoff, is the wait.
    env.clock.advance(hours{23});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
    env.clock.advance(hours{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);

    // A list with comments only is a valid, empty list.
    env.serve(2, "# nothing listed today\n");
    CHECK(env.counter("a_entries") == 0);
    CHECK(env.counter("a_failed") == 0);
}

TEST_CASE("a body of nothing but an unfinished word keeps the old list", "[blocklists]") {
    for (const std::string_view body : {"192.0.2.0/2", "<html>error</html>"}) {
        Env env;
        env.configure({list("a")});
        env.lists.poll();
        env.serve(0, kThree);
        const std::string path = env.lists.lists()[0].path;
        env.clock.advance(hours{24});
        env.lists.poll();
        REQUIRE(env.transport.calls.size() == 2);
        env.serve(1, body);
        CHECK(env.counter("a_entries") == 3);
        CHECK(env.counter("a_failed") == 1);
        CHECK(env.lists.message() == "a: the last download failed (not a list)");
        const auto kept = Blocklist::read(path, 10);
        REQUIRE(kept.has_value());
        CHECK(kept->size() == 3);
    }
}

TEST_CASE("a list without a success for 4 intervals is unloaded", "[blocklists]") {
    Env env;
    env.configure({list("a", hours{1})});
    env.lists.poll();
    env.serve(0, kThree);
    env.clock.advance(hours{4});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.counter("a_entries") == 3);
    CHECK(env.counter("a_age_min") == 240);
    const std::string path = env.lists.lists()[0].path;

    env.clock.advance(minutes{1});
    env.lists.poll();
    CHECK_FALSE(env.hasCounter("a_entries"));
    CHECK_FALSE(exists(path));
    CHECK(env.lists.message() == "a: unloaded, no download for 4 intervals");

    env.serve(1, kThree);
    CHECK(env.counter("a_entries") == 3);
    CHECK(env.lists.message().empty());
}

TEST_CASE("the WAN coming up retries a list that got no answer, not a rate limit", "[blocklists]") {
    Env env;
    env.configure({list("a"), list("b")});
    env.lists.poll();
    env.transport.answer(0, noAnswer());
    REQUIRE(env.transport.calls.size() == 2);
    env.transport.respond(1, 429, "7200");
    env.lists.wanUp();
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    CHECK(env.transport.calls[2].url == "https://lists.example.net/a.txt");

    // The first wait starts again, and an error status keeps its wait.
    env.transport.answer(2, noAnswer());
    env.clock.advance(minutes{15});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 4);
    env.transport.respond(3, 503);
    env.lists.wanUp();
    env.lists.poll();
    CHECK(env.transport.calls.size() == 4);
}

TEST_CASE("a reload with the same URL keeps the entries and the times", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, kThree);
    env.clock.advance(hours{1});

    BlocklistSetting changed = list("a", hours{48});
    changed.name = "Renamed";
    changed.severity = Severity::kInfo;
    env.configure({changed});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);
    CHECK(env.counter("a_entries") == 3);
    CHECK(env.counter("a_age_min") == 60);
    CHECK(env.lists.lists()[0].setting.name == "Renamed");
    CHECK(env.lists.lists()[0].setting.severity == Severity::kInfo);

    // The new interval moves the deadline from the last answer.
    env.clock.advance(hours{46});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);
    env.clock.advance(hours{1});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
}

TEST_CASE("a reload keeps a backoff and a rate limit", "[blocklists]") {
    Env env;
    env.configure({list("a"), list("b")});
    env.lists.poll();
    env.transport.answer(0, noAnswer());
    env.transport.respond(1, 429, "7200");
    env.configure({list("a", hours{2}), list("b", hours{2})});
    env.clock.advance(minutes{14});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
    env.clock.advance(minutes{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    CHECK(env.transport.calls[2].url == "https://lists.example.net/a.txt");
    env.transport.respond(2, 404);
    env.clock.advance(minutes{104});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);
    env.clock.advance(minutes{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 4);
    CHECK(env.transport.calls[3].url == "https://lists.example.net/b.txt");
}

TEST_CASE("a reload with another URL starts the list anew", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, kThree);
    const std::string old_path = env.lists.lists()[0].path;

    BlocklistSetting moved = list("a");
    moved.url = "https://mirror.example.net/a.txt";
    env.configure({moved});
    CHECK_FALSE(env.hasCounter("a_entries"));
    CHECK_FALSE(exists(old_path));
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].url == "https://mirror.example.net/a.txt");
}

TEST_CASE("a running download is kept by a reload and cancelled when its list goes",
          "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    writeFile(env.transport.calls[0].path, "192.0.2.1\n");

    env.configure({list("a", hours{2})});
    CHECK_FALSE(*env.transport.calls[0].cancelled);
    CHECK(exists(env.transport.calls[0].path));

    // The same id with another URL is another list, and its request has a file of its own.
    BlocklistSetting moved = list("a");
    moved.url = "https://mirror.example.net/a.txt";
    env.configure({moved});
    CHECK(*env.transport.calls[0].cancelled);
    CHECK_FALSE(exists(env.transport.calls[0].path));
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].path == env.files + "/download.2.tmp");

    // A list that is removed or disabled is not downloaded any more.
    writeFile(env.transport.calls[1].path, "192.0.2.1\n");
    env.configure({});
    CHECK(*env.transport.calls[1].cancelled);
    CHECK_FALSE(exists(env.transport.calls[1].path));
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
}

TEST_CASE("the entry limit is shared, and a list may get no places", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 3, .max_bytes = 1 << 20});
    env.configure({list("a"), list("b"), list("c")});
    env.lists.poll();
    env.serve(0, "192.0.2.1\n192.0.2.2\n");
    env.serve(1, "198.51.100.1\n198.51.100.2\n");
    env.serve(2, "203.0.113.1\n203.0.113.2\n");
    CHECK(env.counter("a_entries") == 2);
    CHECK(env.counter("a_left_out") == 0);
    CHECK(env.counter("b_entries") == 1);
    CHECK(env.counter("b_left_out") == 1);
    CHECK(env.counter("c_entries") == 0);
    CHECK(env.counter("c_left_out") == 2);
    CHECK(env.lists.message() ==
          "b: 1 entries left out, see blocklist_max_entries. "
          "c: 2 entries left out, see blocklist_max_entries");
}

TEST_CASE("a list that is cut takes the places that another frees at its next refresh",
          "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 3, .max_bytes = 1 << 20});
    env.configure({list("a"), list("b")});
    env.lists.poll();
    env.serve(0, "192.0.2.1\n192.0.2.2\n");
    env.serve(1, kThree);
    CHECK(env.counter("b_entries") == 1);

    env.configure({list("b")});
    CHECK(env.counter("b_entries") == 1);
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    env.serve(2, kThree);
    CHECK(env.counter("b_entries") == 3);
    CHECK(env.counter("b_left_out") == 0);
}

TEST_CASE("a changed limit loads the files again at once and keeps the retry state",
          "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, kThree);
    env.clock.advance(hours{24});
    env.lists.poll();
    env.transport.answer(1, noAnswer());
    env.clock.advance(minutes{10});

    env.limits.max_entries = 1;
    env.configure({list("a")});
    env.lists.poll();
    CHECK(env.counter("a_entries") == 1);
    CHECK(env.counter("a_left_out") == 2);
    CHECK(env.counter("a_failed") == 1);
    CHECK(env.transport.calls.size() == 2);
    env.clock.advance(minutes{4});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);

    env.limits.max_entries = 100;
    env.configure({list("a")});
    CHECK(env.counter("a_entries") == 3);
    CHECK(env.counter("a_left_out") == 0);
    CHECK(env.transport.calls.size() == 2);
    env.clock.advance(minutes{1});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);
}

TEST_CASE("a body over the byte limit keeps the old file and waits for the interval",
          "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a"), list("b")});
    env.lists.poll();
    env.serve(0, kSix);
    const uint64_t a_bytes = env.lists.lists()[0].file_bytes;
    REQUIRE(a_bytes > 0);
    REQUIRE(env.transport.calls.size() == 2);
    // A list may have what the others leave of the limit.
    CHECK(env.transport.calls[1].max_bytes == 100 - a_bytes);

    env.transport.answer(1, tooLarge());
    CHECK_FALSE(env.hasCounter("b_entries"));
    CHECK(env.counter("b_failed") == 1);
    CHECK(env.lists.message() ==
          "b: the last download failed (larger than the rest of blocklist_max_kib)");
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);

    // Another reload is no reason to try again.
    env.configure({list("a"), list("b")});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);

    // A raised limit is.
    env.limits.max_bytes = 200;
    env.configure({list("a"), list("b")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    CHECK(env.transport.calls[2].max_bytes == 200 - a_bytes);
    env.transport.answer(2, tooLarge());
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);

    // And so is a list that goes away and leaves room.
    env.configure({list("b")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 4);
    CHECK(env.transport.calls[3].max_bytes == 200);

    // Without a refusal the interval is the wait.
    env.transport.answer(3, tooLarge());
    env.clock.advance(hours{23});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 4);
    env.clock.advance(hours{1});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 5);
}

TEST_CASE("a lowered byte limit unloads the lists that do not fit, a raised one gets them back",
          "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a"), list("b")});
    env.lists.poll();
    env.serve(0, kThree);
    env.serve(1, kThree);
    REQUIRE(env.transport.calls.size() == 2);
    const std::string path = env.lists.lists()[1].path;
    REQUIRE(exists(path));

    env.limits.max_bytes = 50;
    env.configure({list("a"), list("b")});
    env.lists.poll();
    CHECK(env.counter("a_entries") == 3);
    CHECK_FALSE(env.hasCounter("b_entries"));
    CHECK_FALSE(exists(path));
    CHECK(env.lists.message() ==
          "b: the last download failed (larger than the rest of blocklist_max_kib)");
    CHECK(env.transport.calls.size() == 2);

    env.limits.max_bytes = 100;
    env.configure({list("a"), list("b")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    env.serve(2, kThree);
    CHECK(env.counter("b_entries") == 3);
    CHECK(env.lists.message().empty());
}

TEST_CASE("a list that was unloaded for its size keeps the wait of a rate limit", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, kThree);
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.transport.respond(1, 429, "86400");

    env.limits.max_bytes = 20;
    env.configure({list("a")});
    REQUIRE_FALSE(env.hasCounter("a_entries"));
    env.limits.max_bytes = 100;
    env.configure({list("a")});
    env.clock.advance(hours{23});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
    env.clock.advance(hours{1});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);
}

TEST_CASE("a refused list waits for its interval while another list shrinks", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a", hours{1}), list("b")});
    env.lists.poll();
    env.serve(0, kSix);
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].max_bytes == 40);
    env.transport.answer(1, tooLarge());

    // The refresh of a leaves more room, but only a reload is a reason to try b again.
    env.clock.advance(hours{1});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    CHECK(env.transport.calls[2].url == "https://lists.example.net/a.txt");
    env.serve(2, kThree);
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);
    env.configure({list("a", hours{1}), list("b")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 4);
    CHECK(env.transport.calls[3].url == "https://lists.example.net/b.txt");
}

TEST_CASE("a list that is unloaded as stale leaves its room to the others", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a", hours{1}), list("b")});
    env.lists.poll();
    env.serve(0, kSix);
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].max_bytes == 40);
    env.serve(1, kThree);

    // The refreshes of a get no answer until it is stale, then b has the whole limit.
    env.clock.advance(hours{5});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    env.transport.answer(2, noAnswer());
    CHECK_FALSE(env.hasCounter("a_entries"));
    env.clock.advance(hours{19});
    env.lists.poll();
    env.transport.answer(3, noAnswer());
    REQUIRE(env.transport.calls.size() == 5);
    CHECK(env.transport.calls[4].url == "https://lists.example.net/b.txt");
    CHECK(env.transport.calls[4].max_bytes == 100);
}

TEST_CASE("a refused list that gets no answer waits for the backoff", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a")});
    env.lists.poll();
    env.transport.answer(0, tooLarge());

    env.limits.max_bytes = 200;
    env.configure({list("a")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.transport.answer(1, noAnswer());
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);

    env.clock.advance(minutes{15});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);
}

TEST_CASE("a list that was refused and then loaded is not due on a reload", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a")});
    env.lists.poll();
    env.transport.answer(0, tooLarge());
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.serve(1, kThree);

    env.limits.max_bytes = 200;
    env.configure({list("a")});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
}

TEST_CASE("a limit raised during a download does not hide the refusal", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a")});
    env.lists.poll();
    env.limits.max_bytes = 200;
    env.configure({list("a")});
    REQUIRE(env.transport.calls.size() == 1);
    env.transport.answer(0, tooLarge());

    // The body was cut at 100 bytes, so the raised limit is a reason to try again.
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].max_bytes == 200);
}

TEST_CASE("a limit lowered during a download refuses a body that no longer fits", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a"), list("b")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 1);
    CHECK(env.transport.calls[0].max_bytes == 100);
    env.limits.max_bytes = 40;
    env.configure({list("a"), list("b")});

    // The 60 bytes were allowed at the start. Keeping them would leave no room for the others.
    env.serve(0, kSix);
    CHECK_FALSE(env.lists.lists()[0].loaded.has_value());
    CHECK_FALSE(exists(env.lists.lists()[0].path));
    CHECK(env.lists.message() ==
          "a: the last download failed (larger than the rest of blocklist_max_kib)");
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].max_bytes == 40);
}

TEST_CASE("the old file of a list does not count against its download", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 1000, .max_bytes = 100});
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, kSix);
    const std::string path = env.lists.lists()[0].path;
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].max_bytes == 100);

    // A body that is too large keeps the old list and its file.
    env.transport.answer(1, tooLarge());
    CHECK(env.counter("a_entries") == 6);
    CHECK(exists(path));
}

TEST_CASE("a directory that cannot be made fails the download", "[blocklists]") {
    Env env;
    env.dir.write("plain", "a file");
    Blocklists lists(env.clock, env.transport, env.dir.file("plain/blocklists"));
    lists.configure({list("a")}, env.limits);
    lists.poll();
    CHECK(env.transport.calls.empty());
    CHECK(lists.counters()["blocklist_a_failed"] == 1);
    CHECK(lists.message() ==
          "a: the last download failed (the directory of the files cannot be made)");
    env.clock.advance(minutes{15});
    lists.poll();
    CHECK(env.transport.calls.empty());
}

TEST_CASE("a directory whose parent is missing is made with it", "[blocklists]") {
    Env env;
    const std::string files = env.dir.file("run/blocklists");
    Blocklists lists(env.clock, env.transport, files);
    lists.configure({list("a")}, env.limits);
    lists.poll();
    CHECK(env.transport.calls.size() == 1);
    CHECK(exists(files));
}

TEST_CASE("a download that cannot be kept or left no file is a failure", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    // A directory in the place of the file makes the rename fail.
    REQUIRE(::mkdir(env.lists.lists()[0].path.c_str(), 0700) == 0);
    env.serve(0, kThree);
    CHECK(env.lists.message() == "a: the last download failed (the file cannot be kept)");
    CHECK_FALSE(env.hasCounter("a_entries"));
    CHECK_FALSE(exists(env.transport.calls[0].path));

    env.clock.advance(minutes{15});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.transport.respond(1, 200);
    CHECK(env.lists.message() == "a: the last download failed (the download left no file)");
}

TEST_CASE("the WAN coming up starts a running first download again", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 1);

    // The request may still wait for the lookup of a name that failed without the WAN.
    env.lists.wanUp();
    CHECK(*env.transport.calls[0].cancelled);
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.serve(1, kThree);
    CHECK(env.counter("a_entries") == 3);

    // The refresh of a loaded list goes on, also when another list has no data.
    env.clock.advance(hours{24});
    env.configure({list("a"), list("b")});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    env.lists.wanUp();
    CHECK_FALSE(*env.transport.calls[2].cancelled);
}

TEST_CASE("the WAN coming up during a try starts again with the first wait", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.transport.answer(0, noAnswer());
    env.clock.advance(minutes{15});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.lists.wanUp();
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 3);
    env.transport.answer(2, noAnswer());
    env.clock.advance(minutes{15});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 4);
}

TEST_CASE("a try that the WAN cancels starts again whatever the interval is", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.transport.respond(0, 404);
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.configure({list("a", hours{168})});
    env.lists.wanUp();
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);
}

TEST_CASE("the WAN coming up leaves a loaded list alone", "[blocklists]") {
    Env env;
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, kThree);
    env.clock.advance(hours{24});
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 2);
    env.transport.answer(1, noAnswer());

    env.lists.wanUp();
    env.lists.poll();
    CHECK(env.transport.calls.size() == 2);
    CHECK(env.counter("a_entries") == 3);
    env.clock.advance(minutes{15});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 3);
}

/// A file that an earlier run left for a list.
struct Seed {
    BlocklistSetting setting;  ///< The list it belongs to.
    std::string_view content;  ///< What it holds.
    int64_t age = 0;           ///< Its age in seconds, negative if it is from the future.
};

/// Writes the files of @p seeds into the directory of @p env, as an earlier run would have left
/// them, and returns their paths.
std::vector<std::string> seed(Env& env, const std::vector<Seed>& seeds) {
    std::vector<BlocklistSetting> settings;
    settings.reserve(seeds.size());
    for (const Seed& item : seeds) {
        settings.push_back(item.setting);
    }
    // A throw-away instance, which knows the names of the files.
    Blocklists probe(env.clock, env.transport, env.files);
    probe.configure(settings, env.limits);
    REQUIRE(::mkdir(env.files.c_str(), 0700) == 0);
    std::vector<std::string> paths;
    for (size_t i = 0; i < seeds.size(); ++i) {
        paths.push_back(probe.lists()[i].path);
        writeFile(paths[i], seeds[i].content);
        setMtime(paths[i], kWallStart - seeds[i].age);
    }
    return paths;
}

TEST_CASE("the files are loaded at the start and due from their mtime", "[blocklists]") {
    Env env;
    const auto paths = seed(env, {{list("young"), kThree, kHour},
                                  {list("old"), kThree, 30 * kHour},
                                  {list("stale"), kThree, 120 * kHour},
                                  {list("future"), kThree, -kHour}});

    env.configure({list("young"), list("old"), list("stale"), list("future")});
    CHECK(env.counter("young_entries") == 3);
    CHECK(env.counter("young_age_min") == 60);
    CHECK(env.counter("old_age_min") == 30 * 60);
    CHECK(env.counter("future_age_min") == 0);
    CHECK_FALSE(env.hasCounter("stale_entries"));
    CHECK_FALSE(exists(paths[2]));
    CHECK(env.lists.message() == "stale: unloaded, no download for 4 intervals");

    // A list that is old, stale or from the future is due at once, in the order of the lists.
    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 1);
    CHECK(env.transport.calls[0].url == "https://lists.example.net/old.txt");
    env.transport.answer(0, noAnswer());
    REQUIRE(env.transport.calls.size() == 2);
    CHECK(env.transport.calls[1].url == "https://lists.example.net/stale.txt");
    env.transport.answer(1, noAnswer());
    REQUIRE(env.transport.calls.size() == 3);
    CHECK(env.transport.calls[2].url == "https://lists.example.net/future.txt");
    env.transport.answer(2, noAnswer());
    CHECK(env.transport.calls.size() == 3);
}

TEST_CASE("a young file is due when its interval is over", "[blocklists]") {
    Env env;
    seed(env, {{list("a"), kThree, kHour}});
    env.configure({list("a")});
    env.clock.advance(minutes{1379});
    env.lists.poll();
    CHECK(env.transport.calls.empty());
    env.clock.advance(minutes{1});
    env.lists.poll();
    CHECK(env.transport.calls.size() == 1);
}

TEST_CASE("files that exceed a limit at the start are cut or deleted", "[blocklists]") {
    Env env(Blocklists::Limits{.max_entries = 4, .max_bytes = 70});
    const auto paths = seed(
        env, {{list("a"), kThree, kHour}, {list("b"), kThree, kHour}, {list("c"), kThree, kHour}});

    env.configure({list("a"), list("b"), list("c")});
    // The second list is cut to the places that are left.
    CHECK(env.counter("a_entries") == 3);
    CHECK(env.counter("b_entries") == 1);
    CHECK(env.counter("b_left_out") == 2);
    // The third file does not fit the bytes, so it is deleted and the list is refused for its size.
    CHECK_FALSE(env.hasCounter("c_entries"));
    CHECK_FALSE(exists(paths[2]));
    CHECK(env.counter("c_failed") == 1);
    env.lists.poll();
    CHECK(env.transport.calls.empty());
}

TEST_CASE("a changed URL or a removed list while stopped leaves no file", "[blocklists]") {
    Env env;
    const auto paths = seed(env, {{list("a"), kThree, kHour}, {list("gone"), kThree, kHour}});
    BlocklistSetting moved = list("a");
    moved.url = "https://mirror.example.net/a.txt";

    env.configure({moved});
    CHECK_FALSE(env.hasCounter("a_entries"));
    CHECK_FALSE(exists(paths[0]));
    CHECK_FALSE(exists(paths[1]));
}

TEST_CASE("files that no list expects are deleted, but not the running download", "[blocklists]") {
    Env env;
    const auto paths = seed(env, {{list("a"), kThree, kHour}});
    writeFile(env.files + "/download.7.tmp", "left over");
    writeFile(env.files + "/unknown.txt", "192.0.2.9");

    env.configure({list("a"), list("b")});
    CHECK(exists(paths[0]));
    CHECK_FALSE(exists(env.files + "/download.7.tmp"));
    CHECK_FALSE(exists(env.files + "/unknown.txt"));

    env.lists.poll();
    REQUIRE(env.transport.calls.size() == 1);
    writeFile(env.transport.calls[0].path, "192.0.2.1\n");
    writeFile(env.files + "/download.8.tmp", "left over");
    env.configure({list("a"), list("b")});
    CHECK(exists(env.transport.calls[0].path));
    CHECK_FALSE(exists(env.files + "/download.8.tmp"));
}

/// Loads the list @p id with the entries @p body into @p env.
void loadList(Env& env, const std::string& id, std::string_view body) {
    env.configure({list(id)});
    env.lists.poll();
    env.serve(env.transport.calls.size() - 1, body);
}

/// A record of a TCP connection of the device 192.168.1.<device> to @p peer that starts with the
/// SYN of the client.
FlowRecord outbound(uint8_t device, const std::string& peer) {
    FlowRecord flow;
    flow.src_ip = address("192.168.1." + std::to_string(device));
    flow.dst_ip = address(peer);
    flow.src_mac = deviceMac(device);
    flow.protocol = kTcp;
    flow.src_port = 40000;
    flow.dst_port = 443;
    flow.tcp_syn_size = 60;
    return flow;
}

/// A record of a TCP connection of @p peer to the device 192.168.1.<device> that the device
/// accepted.
FlowRecord inbound(uint8_t device, const std::string& peer) {
    FlowRecord flow;
    flow.src_ip = address(peer);
    flow.dst_ip = address("192.168.1." + std::to_string(device));
    flow.dst_mac = deviceMac(device);
    flow.protocol = kTcp;
    flow.src_port = 50000;
    flow.dst_port = 22;
    flow.tcp_syn_size = 60;
    flow.tcp_flags_rev = kTcpSyn | kTcpAck;
    return flow;
}

TEST_CASE("a TCP connection of a device to a listed address is an outbound hit", "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(12);
    loadList(env, "a", "203.0.113.0/24\n");

    const std::vector<FlowRecord> flows{outbound(12, "203.0.113.5")};
    const std::vector<Blocklists::Hit> hits = env.lists.match(inventory.inventory, flows);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].device == deviceMac(12));
    CHECK(hits[0].list == 0);
    CHECK(hits[0].outbound);
    CHECK(hits[0].peer == address("203.0.113.5"));
    CHECK(hits[0].range.toString() == "203.0.113.0/24");
    CHECK(hits[0].protocol == kTcp);
    CHECK(hits[0].port == 443);
    CHECK(env.counter("a_hits") == 1);
}

TEST_CASE("a TCP connection that a listed address refused is an outbound hit", "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(12);
    loadList(env, "a", "203.0.113.0/24\n");

    // The SYN was answered with RST and ACK, and it was still an attempt.
    FlowRecord refused = outbound(12, "203.0.113.5");
    refused.tcp_flags_rev = 0x14;
    const std::vector<FlowRecord> flows{refused};
    const std::vector<Blocklists::Hit> hits = env.lists.match(inventory.inventory, flows);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].outbound);
}

TEST_CASE("other traffic to a listed address is an outbound hit, answered or not", "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(12);
    loadList(env, "a", "203.0.113.0/24\n");

    FlowRecord udp = outbound(12, "203.0.113.5");
    udp.protocol = kUdp;
    udp.tcp_syn_size = 0;
    FlowRecord answered = udp;
    answered.dst_ip = address("203.0.113.6");
    answered.packets_rev = 3;
    FlowRecord ping = udp;
    ping.dst_ip = address("203.0.113.7");
    ping.protocol = 1;
    const std::vector<FlowRecord> flows{udp, answered, ping};
    // One hit for the device, list and direction, which is the first record, and all are counted.
    const std::vector<Blocklists::Hit> hits = env.lists.match(inventory.inventory, flows);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].protocol == kUdp);
    CHECK(hits[0].peer == address("203.0.113.5"));
    CHECK(env.counter("a_hits") == 3);
}

TEST_CASE("a TCP connection that a device accepted from a listed address is an inbound hit",
          "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(11);
    loadList(env, "a", "203.0.113.0/24\n");

    const std::vector<FlowRecord> flows{inbound(11, "203.0.113.7")};
    const std::vector<Blocklists::Hit> hits = env.lists.match(inventory.inventory, flows);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].device == deviceMac(11));
    CHECK_FALSE(hits[0].outbound);
    CHECK(hits[0].peer == address("203.0.113.7"));
    CHECK(hits[0].protocol == kTcp);
    CHECK(hits[0].port == 22);
}

TEST_CASE("a record that does not prove the direction is no hit", "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(12);
    loadList(env, "a", "203.0.113.0/24\n");

    // TCP that does not start with a SYN, which may be the reply of the device.
    FlowRecord no_syn = outbound(12, "203.0.113.5");
    no_syn.tcp_syn_size = 0;
    // UDP that the device answered, or that began at the peer.
    FlowRecord udp_in = inbound(12, "203.0.113.5");
    udp_in.protocol = kUdp;
    udp_in.packets_rev = 2;
    // A SYN that no SYN and ACK answered.
    FlowRecord unanswered_in = inbound(12, "203.0.113.5");
    unanswered_in.tcp_flags_rev = 0;
    // A SYN that the peer refused with RST and ACK.
    FlowRecord refused_in = inbound(12, "203.0.113.5");
    refused_in.tcp_flags_rev = 0x14;
    // The MAC of the record does not own the address, as for a routed flow.
    FlowRecord not_owner = outbound(12, "203.0.113.5");
    not_owner.src_mac = deviceMac(99);
    FlowRecord not_owner_in = inbound(12, "203.0.113.5");
    not_owner_in.dst_mac = deviceMac(99);
    // A peer that is not listed.
    const FlowRecord other = outbound(12, "198.51.100.5");
    const std::vector<FlowRecord> flows{no_syn,    udp_in,       unanswered_in, refused_in,
                                        not_owner, not_owner_in, other};
    CHECK(env.lists.match(inventory.inventory, flows).empty());
    CHECK(env.counter("a_hits") == 0);
}

TEST_CASE("nothing matches without a loaded list", "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(12);
    const std::vector<FlowRecord> flows{outbound(12, "203.0.113.5")};
    CHECK(env.lists.match(inventory.inventory, flows).empty());

    // A download that is refused loads nothing.
    env.configure({list("a")});
    env.lists.poll();
    env.serve(0, "<html>\n");
    CHECK(env.lists.match(inventory.inventory, flows).empty());
    CHECK(env.counter("a_hits") == 0);
}

TEST_CASE("private and special peers are never looked up, the other ranges are", "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(12);
    loadList(env, "a", "0.0.0.0/0\n::/0\n");

    const auto hit = [&](const std::string& peer) {
        const std::vector<FlowRecord> flows{outbound(12, peer)};
        return !env.lists.match(inventory.inventory, flows).empty();
    };
    for (const std::string peer : {"0.0.0.1",
                                   "10.1.2.3",
                                   "10.255.255.255",
                                   "127.255.255.255",
                                   "169.254.255.255",
                                   "192.168.255.255",
                                   "100.64.0.1",
                                   "100.127.255.255",
                                   "127.0.0.1",
                                   "169.254.1.1",
                                   "172.16.0.1",
                                   "172.31.255.255",
                                   "192.168.1.1",
                                   "224.0.0.1",
                                   "239.1.2.3",
                                   "255.255.255.255",
                                   "::",
                                   "::1",
                                   "fc00::1",
                                   "fdff::1",
                                   "fe80::1",
                                   "febf::1",
                                   "ff02::1"}) {
        INFO(peer);
        CHECK_FALSE(hit(peer));
    }
    for (const std::string peer :
         {"1.0.0.1",     "9.255.255.255",   "11.0.0.0",    "126.255.255.255",
          "128.0.0.0",   "169.253.255.255", "169.255.0.0", "192.167.255.255",
          "192.169.0.0", "198.19.255.255",  "198.20.0.0",  "100.63.255.255",
          "100.128.0.0", "172.15.255.255",  "172.32.0.0",  "192.0.2.1",
          "198.18.0.1",  "198.51.100.1",    "203.0.113.5", "223.255.255.255",
          "::2",         "fb00::1",         "fe00::1",     "fec0::1",
          "2001:db8::1"}) {
        INFO(peer);
        CHECK(hit(peer));
    }
    // The peer of an inbound record is checked too.
    const std::vector<FlowRecord> flows{inbound(12, "10.1.2.3")};
    CHECK(env.lists.match(inventory.inventory, flows).empty());
}

TEST_CASE("each device, list and direction gives one hit of a slice, and every record counts",
          "[blocklists]") {
    Env env;
    BareInventory inventory;
    inventory.addDevice(12);
    inventory.addDevice(13);
    env.configure({list("a"), list("b")});
    env.lists.poll();
    env.serve(0, "203.0.113.0/24\n");
    env.serve(1, "203.0.113.5\n198.51.100.0/24\n");

    const std::vector<FlowRecord> flows{outbound(12, "203.0.113.5"), outbound(12, "203.0.113.6"),
                                        outbound(13, "203.0.113.5"), inbound(12, "203.0.113.5"),
                                        outbound(12, "198.51.100.1")};
    const std::vector<Blocklists::Hit> hits = env.lists.match(inventory.inventory, flows);
    // List a: device 12 out (twice, the first counts), device 13 out and device 12 in. List b:
    // device 12 out (203.0.113.5 and 198.51.100.1), device 13 out and device 12 in.
    REQUIRE(hits.size() == 6);
    CHECK(hits[0].list == 0);
    CHECK(hits[0].peer == address("203.0.113.5"));
    CHECK(env.counter("a_hits") == 4);
    CHECK(env.counter("b_hits") == 4);

    // The counters go on over slices.
    CHECK(env.lists.match(inventory.inventory, flows).size() == 6);
    CHECK(env.counter("a_hits") == 8);
}

}  // namespace
}  // namespace marmot::flows
