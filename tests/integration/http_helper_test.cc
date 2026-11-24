// HelperHttpClient with the real helper, which is marmotd started with --http-request.

#include "openwrt/http_helper.h"

#include <sys/stat.h>
#include <sys/wait.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "openwrt/file.h"
#include "openwrt/helper_process.h"
#include "openwrt/http_client.h"
#include "openwrt/uloop.h"
#include "tests/support/http_test_server.h"
#include "tests/support/run_loop.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;
using test::Framing;
using test::HttpTestServer;
using test::ScriptedReply;

/// A loop, a server that answers from a script and a client that starts marmotd.
struct Env {
    /// Starts everything, or fails the test.
    explicit Env(Duration timeout = seconds{5})
        : loop(Uloop::create().value()),
          server(HttpTestServer::start().value()),
          client(MARMOTD_PATH, timeout) {}

    /// Posts @p body to @p url with @p transport and runs the loop until the request ends.
    static HttpResult post(HttpTransport& transport, const std::string& url,
                           std::string body = "{}") {
        std::optional<HttpResult> result;
        bool done = false;
        const auto request = transport.post(url, {{"Content-Type", "application/json"}},
                                            std::move(body), [&](HttpResult r) {
                                                result = std::move(r);
                                                done = true;
                                            });
        test::runUntil([&] { return done; });
        return result.value_or(std::unexpected("no result"));
    }

    /// Posts with the client of the test.
    HttpResult post(const std::string& url, std::string body = "{}") {
        return post(client, url, std::move(body));
    }

    /// Downloads @p url to the file @p name of the directory and runs the loop until the request
    /// ends.
    HttpResult download(const std::string& url, const std::string& name = "list",
                        uint64_t max_bytes = 100000) {
        std::optional<HttpResult> result;
        bool done = false;
        const auto request = client.download(url, dir.file(name), max_bytes, [&](HttpResult r) {
            result = std::move(r);
            done = true;
        });
        test::runUntil([&] { return done; });
        return result.value_or(std::unexpected("no result"));
    }

    /// Returns the content of the file @p name of the directory, if it exists.
    std::optional<std::string> file(const std::string& name = "list") const {
        return readFile(dir.file(name), 1000000);
    }

    test::TempDir dir;                       ///< Holds the downloads.
    std::unique_ptr<Uloop> loop;             ///< Lives longest.
    std::unique_ptr<HttpTestServer> server;  ///< Answers the requests.
    HelperHttpClient client;                 ///< Under test.
};

/// Tells whether no child process is left, running or not reaped.
bool noChildren() {
    int status = 0;
    // NOLINTNEXTLINE(misc-include-cleaner)
    return waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD;
}

TEST_CASE("a response arrives with the request intact", "[helper]") {
    Env env;
    env.server->script(
        {ScriptedReply{.status = 200, .headers = {}, .body = "hello", .silent = false}});
    const std::string body(20000, 'x');
    const HttpResult result = env.post(env.server->url("/hook?a=1"), body);

    REQUIRE(result.has_value());
    CHECK(result.value_or(HttpResponse{}).status == 200);
    CHECK(result.value_or(HttpResponse{}).body == "hello");
    REQUIRE(env.server->requests().size() == 1);
    const auto& request = env.server->requests()[0];
    CHECK(request.method == "POST");
    CHECK(request.path == "/hook?a=1");
    CHECK(request.header("content-type") == "application/json");
    CHECK(request.body == body);
}

TEST_CASE("a rate limit and a server error are responses", "[helper]") {
    Env env;
    env.server->script({ScriptedReply{.status = 429,
                                      .headers = {{"Retry-After", "3"}},
                                      .body = R"({"retry_after":2.5})",
                                      .silent = false},
                        ScriptedReply{.status = 503, .headers = {}, .body = "", .silent = false}});
    const HttpResult limited = env.post(env.server->url());
    REQUIRE(limited.has_value());
    CHECK(limited.value_or(HttpResponse{}).status == 429);
    CHECK(limited.value_or(HttpResponse{}).retry_after == "3");
    CHECK(limited.value_or(HttpResponse{}).body == R"({"retry_after":2.5})");
    CHECK(env.post(env.server->url()).value_or(HttpResponse{}).status == 503);
}

TEST_CASE("a download writes the body, chunked or not", "[helper]") {
    Env env;
    const std::string body(3000, 'z');
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = body, .silent = false},
                        ScriptedReply{.status = 200,
                                      .headers = {},
                                      .body = body,
                                      .silent = false,
                                      .framing = Framing::kChunked}});
    const HttpResult plain = env.download(env.server->url("/list"), "plain");
    REQUIRE(plain.has_value());
    CHECK(plain.value_or(HttpResponse{}).status == 200);
    CHECK(plain.value_or(HttpResponse{}).body.empty());
    CHECK(env.download(env.server->url("/list"), "chunked").has_value());
    CHECK(env.file("plain") == body);
    CHECK(env.file("chunked") == body);
    CHECK(env.server->requests()[0].method == "GET");
    CHECK(env.server->requests()[0].path == "/list");
}

TEST_CASE("an empty body is a complete download", "[helper]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = "", .silent = false}});
    CHECK(env.download(env.server->url()).has_value());
    CHECK(env.file() == "");
}

TEST_CASE("a download ends at the headers of a status but 200, a 429 included", "[helper]") {
    Env env;
    env.server->script({ScriptedReply{.status = 404, .headers = {}, .body = "x", .silent = false},
                        ScriptedReply{.status = 429,
                                      .headers = {{"Retry-After", "120"}},
                                      .body = "slow down",
                                      .silent = false,
                                      .framing = Framing::kLength,
                                      .missing_bytes = 1000000,
                                      .keep_open = true}});
    const HttpResult missing = env.download(env.server->url());
    REQUIRE(missing.has_value());
    CHECK(missing.value_or(HttpResponse{}).status == 404);
    const HttpResult limited = env.download(env.server->url());
    REQUIRE(limited.has_value());
    CHECK(limited.value_or(HttpResponse{}).status == 429);
    CHECK(limited.value_or(HttpResponse{}).retry_after == "120");
    CHECK_FALSE(env.file().has_value());
}

TEST_CASE("a body over the limit says so, and a body that is not whole is an error", "[helper]") {
    Env env;
    env.server->script(
        {ScriptedReply{
             .status = 200, .headers = {}, .body = std::string(5000, 'a'), .silent = false},
         ScriptedReply{.status = 200,
                       .headers = {},
                       .body = "short",
                       .silent = false,
                       .framing = Framing::kLength,
                       .missing_bytes = 100,
                       .keep_open = false},
         ScriptedReply{.status = 200,
                       .headers = {},
                       .body = "no end",
                       .silent = false,
                       .framing = Framing::kNone}});
    const HttpResult large = env.download(env.server->url(), "large", 1000);
    REQUIRE(large.has_value());
    CHECK(large.value_or(HttpResponse{}).status == 200);
    CHECK(large.value_or(HttpResponse{}).too_large);
    CHECK(env.download(env.server->url(), "cut").error_or("") == "the response is incomplete");
    CHECK(env.download(env.server->url(), "open").error_or("") == "the response is incomplete");
}

TEST_CASE("a download fails where the file cannot be created", "[helper]") {
    Env env;
    env.server->script(
        {ScriptedReply{.status = 200, .headers = {}, .body = "new", .silent = false}});
    env.dir.write("list", "old");
    CHECK(env.download(env.server->url()).error_or("").starts_with("cannot create the file"));
    CHECK(env.file() == "old");
    CHECK_FALSE(env.download(env.server->url(), "missing/list").has_value());
}

TEST_CASE("a download from a server that does not answer fails", "[helper]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = "", .silent = true}});
    HelperHttpClient client(MARMOTD_PATH, milliseconds{100}, milliseconds{100});
    std::optional<HttpResult> result;
    const auto request = client.download(env.server->url(), env.dir.file("list"), 100,
                                         [&](HttpResult r) { result = std::move(r); });
    CHECK(test::runUntil([&] { return result.has_value(); }));
    const bool failed = result && !*result;
    CHECK(failed);
}

TEST_CASE("destroying a download kills its helper and calls nothing", "[helper]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = "", .silent = true}});
    bool called = false;
    auto request = env.client.download(env.server->url(), env.dir.file("list"), 100,
                                       [&](HttpResult) { called = true; });
    test::runFor(milliseconds{300});
    REQUIRE_FALSE(noChildren());
    request.reset();
    test::runFor(milliseconds{300});
    CHECK_FALSE(called);
    CHECK(noChildren());
}

TEST_CASE("the helper reports a refused connection without the URL", "[helper]") {
    Env env;
    const std::string url = env.server->url("/secret-token");
    env.server.reset();
    const HttpResult result = env.post(url);
    REQUIRE_FALSE(result.has_value());
    CHECK_FALSE(result.error().empty());
    CHECK(result.error().find("secret-token") == std::string::npos);
    CHECK(result.error().find("127.0.0.1") == std::string::npos);
}

TEST_CASE("a request that is too large fails without a helper", "[helper]") {
    Env env;
    const HttpResult result =
        env.post(env.server->url(), std::string(HelperProcess::kMaxRequestBytes, 'x'));
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == "the request is too large");
    CHECK(env.server->requests().empty());
}

TEST_CASE("a helper that does not answer in time is killed", "[helper]") {
    const test::TempDir dir;
    const std::string script = dir.file("silent.sh");
    dir.write("silent.sh", "#!/bin/sh\nexec sleep 30\n");
    chmod(script.c_str(), 0755);
    Env env;
    HelperHttpClient client(script, milliseconds{100}, milliseconds{100});
    const HttpResult result = Env::post(client, env.server->url());
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == "the HTTP helper did not answer in time");
    // The kill and the reaping take as long as the machine needs.
    CHECK(test::runUntil(noChildren));
}

TEST_CASE("a helper that fails gives an error", "[helper]") {
    const test::TempDir dir;
    const std::string script = dir.file("broken.sh");
    dir.write("broken.sh", "#!/bin/sh\necho nonsense\n");
    chmod(script.c_str(), 0755);
    Env env;
    HelperHttpClient client(script);
    const HttpResult result = Env::post(client, env.server->url());
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == "the HTTP helper failed");

    HelperHttpClient missing(dir.file("nothing"));
    CHECK_FALSE(Env::post(missing, env.server->url()).has_value());
}

TEST_CASE("the loop runs while a request waits for a silent server", "[helper]") {
    Env env(milliseconds{600});
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = "", .silent = true}});
    UloopTimerFactory timers;
    bool ticked = false;
    const auto timer = timers.create([&] { ticked = true; });
    timer->start(milliseconds{50});

    bool ticked_before_end = false;
    std::optional<HttpResult> result;
    bool done = false;
    const auto request = env.client.post(env.server->url(), {}, "{}", [&](HttpResult r) {
        ticked_before_end = ticked;
        result = std::move(r);
        done = true;
    });
    CHECK(test::runUntil([&] { return done; }));
    CHECK(ticked_before_end);
    const bool failed = result && !*result;
    CHECK(failed);
}

TEST_CASE("destroying a request kills its helper and calls nothing", "[helper]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = "", .silent = true}});
    bool called = false;
    auto request = env.client.post(env.server->url(), {}, "{}", [&](HttpResult) { called = true; });
    // The helper has the request and waits for the server.
    test::runFor(milliseconds{300});
    REQUIRE_FALSE(noChildren());
    request.reset();
    test::runFor(milliseconds{300});
    CHECK_FALSE(called);
    CHECK(noChildren());
}

TEST_CASE("the callback may destroy its request", "[helper]") {
    Env env;
    std::unique_ptr<HttpRequest> request;
    bool done = false;
    request = env.client.post(env.server->url(), {}, "{}", [&](HttpResult) {
        request.reset();
        done = true;
    });
    CHECK(test::runUntil([&] { return done; }));
    CHECK(request == nullptr);
}

}  // namespace
}  // namespace marmot
