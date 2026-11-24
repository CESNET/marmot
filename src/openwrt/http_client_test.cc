#include "openwrt/http_client.h"

#include <sys/stat.h>

#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/file.h"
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

/// A loop, a server that answers from a script and a client with a short timeout.
struct Env {
    /// Starts everything, or fails the test.
    Env()
        : loop(Uloop::create().value()),
          server(HttpTestServer::start().value()),
          client(milliseconds{300}) {}

    /// Posts @p body to @p url and runs the loop until the request ends.
    HttpResult post(const std::string& url, std::string body = "{}") {
        std::optional<HttpResult> result;
        const auto request =
            client.post(url, {{"Content-Type", "application/json"}}, std::move(body),
                        [&](HttpResult r) { result = std::move(r); });
        test::runUntil([&] { return result.has_value(); });
        return result.value_or(std::unexpected("no result"));
    }

    /// Downloads @p url to the file @p name of the directory and runs the loop until the request
    /// ends. The limit is @p max_bytes.
    HttpResult download(const std::string& url, const std::string& name = "list",
                        uint64_t max_bytes = 100000) {
        std::optional<HttpResult> result;
        const auto request = client.download(url, dir.file(name), max_bytes,
                                             [&](HttpResult r) { result = std::move(r); });
        test::runUntil([&] { return result.has_value(); });
        return result.value_or(std::unexpected("no result"));
    }

    /// Returns the content of the file @p name of the directory, if it exists.
    std::optional<std::string> file(const std::string& name = "list") const {
        return readFile(dir.file(name), 1000000);
    }

    test::TempDir dir;                       ///< Holds the downloads.
    std::unique_ptr<Uloop> loop;             ///< Lives longest.
    std::unique_ptr<HttpTestServer> server;  ///< Answers the requests.
    HttpClient client;                       ///< Under test.
};

TEST_CASE("a response with a body arrives with the request intact", "[http]") {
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

TEST_CASE("a 204 has no body", "[http]") {
    Env env;
    const HttpResult result = env.post(env.server->url());
    REQUIRE(result.has_value());
    CHECK(result.value_or(HttpResponse{}).status == 204);
    CHECK(result.value_or(HttpResponse{}).body.empty());
}

TEST_CASE("a 429 gives the retry-after header and the body", "[http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 429,
                                      .headers = {{"Retry-After", "3"}},
                                      .body = R"({"retry_after":2.5})",
                                      .silent = false}});
    const HttpResult result = env.post(env.server->url());
    REQUIRE(result.has_value());
    CHECK(result.value_or(HttpResponse{}).status == 429);
    CHECK(result.value_or(HttpResponse{}).retry_after == "3");
    CHECK(result.value_or(HttpResponse{}).body == R"({"retry_after":2.5})");
}

TEST_CASE("retryAfter reads positive seconds and caps them", "[http]") {
    const auto wait = [](const std::string& header) {
        return retryAfter(HttpResponse{.status = 429, .retry_after = header, .body = ""});
    };
    CHECK(wait("3") == seconds{3});
    CHECK(wait("0.5") == milliseconds{500});
    CHECK(wait("999999999999999999999") == std::chrono::hours{24});
    CHECK_FALSE(wait("").has_value());
    CHECK_FALSE(wait("0").has_value());
    CHECK_FALSE(wait("-4").has_value());
    CHECK_FALSE(wait("Wed, 21 Oct 2026 07:28:00 GMT").has_value());
}

TEST_CASE("error statuses are responses", "[http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 500, .headers = {}, .body = "", .silent = false},
                        ScriptedReply{.status = 404, .headers = {}, .body = "", .silent = false}});
    CHECK(env.post(env.server->url()).value_or(HttpResponse{}).status == 500);
    CHECK(env.post(env.server->url()).value_or(HttpResponse{}).status == 404);
}

TEST_CASE("a long body is cut", "[http]") {
    Env env;
    env.server->script({ScriptedReply{
        .status = 200, .headers = {}, .body = std::string(10000, 'b'), .silent = false}});
    const HttpResult result = env.post(env.server->url());
    REQUIRE(result.has_value());
    CHECK(result.value_or(HttpResponse{}).body.size() == HttpClient::kMaxBodyBytes);
}

/// Returns a reply of @p status with @p body.
ScriptedReply reply(int status, std::string body = "") {
    return ScriptedReply{.status = status, .headers = {}, .body = std::move(body), .silent = false};
}

TEST_CASE("a download writes the body to a new private file", "[http]") {
    Env env;
    env.server->script({reply(200, "198.51.100.0/24\n")});
    const HttpResult result = env.download(env.server->url("/list?a=1"));

    REQUIRE(result.has_value());
    CHECK(result.value_or(HttpResponse{}).status == 200);
    CHECK(result.value_or(HttpResponse{}).body.empty());
    CHECK_FALSE(result.value_or(HttpResponse{}).too_large);
    CHECK(env.file() == "198.51.100.0/24\n");
    REQUIRE(env.server->requests().size() == 1);
    CHECK(env.server->requests()[0].method == "GET");
    CHECK(env.server->requests()[0].path == "/list?a=1");
    struct stat info{};
    REQUIRE(stat(env.dir.file("list").c_str(), &info) == 0);
    CHECK((info.st_mode & 0777) == 0600);
}

TEST_CASE("a download takes a whole chunked body", "[http]") {
    Env env;
    std::string body;
    for (int line = 0; line < 400; ++line) {
        body += "203.0.113." + std::to_string(line % 256) + "\n";
    }
    env.server->script({ScriptedReply{.status = 200,
                                      .headers = {},
                                      .body = body,
                                      .silent = false,
                                      .framing = Framing::kChunked}});
    const HttpResult result = env.download(env.server->url());
    REQUIRE(result.has_value());
    CHECK(env.file() == body);
}

TEST_CASE("an empty body is a complete download", "[http]") {
    Env env;
    env.server->script({reply(200)});
    CHECK(env.download(env.server->url()).has_value());
    CHECK(env.file() == "");

    env.server->script({ScriptedReply{
        .status = 200, .headers = {}, .body = "", .silent = false, .framing = Framing::kChunked}});
    CHECK(env.download(env.server->url(), "chunked").has_value());
    CHECK(env.file("chunked") == "");
}

TEST_CASE("a download ends at the headers of any status but 200", "[http]") {
    Env env;
    env.server->script({reply(404, "not here"), reply(204), reply(206, "part"),
                        ScriptedReply{.status = 301,
                                      .headers = {{"Location", "http://192.0.2.1/"}},
                                      .body = "",
                                      .silent = false}});
    CHECK(env.download(env.server->url()).value_or(HttpResponse{}).status == 404);
    CHECK(env.download(env.server->url()).value_or(HttpResponse{}).status == 204);
    CHECK(env.download(env.server->url()).value_or(HttpResponse{}).status == 206);
    const HttpResult redirect = env.download(env.server->url());
    CHECK(redirect.value_or(HttpResponse{}).status == 301);
    CHECK(redirect.value_or(HttpResponse{}).body.empty());
    CHECK_FALSE(env.file().has_value());
}

TEST_CASE("a download gives the retry-after of a 429 whose body never ends", "[http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 429,
                                      .headers = {{"Retry-After", "120"}},
                                      .body = "slow down",
                                      .silent = false,
                                      .framing = Framing::kLength,
                                      .missing_bytes = 1000000,
                                      .keep_open = true}});
    const HttpResult result = env.download(env.server->url());
    REQUIRE(result.has_value());
    CHECK(result.value_or(HttpResponse{}).status == 429);
    CHECK(result.value_or(HttpResponse{}).retry_after == "120");
    CHECK_FALSE(env.file().has_value());
}

TEST_CASE("a body over the limit is told apart from a failure", "[http]") {
    Env env;
    env.server->script({reply(200, std::string(5000, 'a'))});
    const HttpResult result = env.download(env.server->url(), "list", 1000);
    REQUIRE(result.has_value());
    CHECK(result.value_or(HttpResponse{}).status == 200);
    CHECK(result.value_or(HttpResponse{}).too_large);

    // The limit itself still fits.
    env.server->script({reply(200, std::string(5000, 'b'))});
    const HttpResult exact = env.download(env.server->url(), "exact", 5000);
    REQUIRE(exact.has_value());
    CHECK_FALSE(exact.value_or(HttpResponse{}).too_large);
    CHECK(env.file("exact") == std::string(5000, 'b'));
}

TEST_CASE("a body that is cut short is an error", "[http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200,
                                      .headers = {},
                                      .body = "198.51.100.0/24\n",
                                      .silent = false,
                                      .framing = Framing::kLength,
                                      .missing_bytes = 100,
                                      .keep_open = false}});
    const std::string url = env.server->url("/secret-token");
    const HttpResult result = env.download(url);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == "the response is incomplete");
    CHECK(result.error().find("secret-token") == std::string::npos);
}

TEST_CASE("a body without a length and without chunks is an error", "[http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200,
                                      .headers = {},
                                      .body = "198.51.100.0/24\n",
                                      .silent = false,
                                      .framing = Framing::kNone}});
    const HttpResult result = env.download(env.server->url());
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == "the response is incomplete");
}

TEST_CASE("a download never replaces a file and fails where it cannot write", "[http]") {
    Env env;
    env.server->script({reply(200, "new")});
    env.dir.write("list", "old");
    const HttpResult exists = env.download(env.server->url());
    REQUIRE_FALSE(exists.has_value());
    CHECK(exists.error().starts_with("cannot create the file"));
    CHECK(env.file() == "old");
    CHECK_FALSE(env.download(env.server->url(), "missing/list").has_value());
}

TEST_CASE("a download from a server that does not answer times out", "[http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = "", .silent = true}});
    const HttpResult result = env.download(env.server->url("/secret-token"));
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().find("secret-token") == std::string::npos);
}

TEST_CASE("a destroyed download never calls back, and its callback may destroy it", "[http]") {
    Env env;
    bool called = false;
    auto request = env.client.download(env.server->url(), env.dir.file("a"), 100,
                                       [&](HttpResult) { called = true; });
    request.reset();
    test::runFor(milliseconds{150});
    CHECK_FALSE(called);

    std::unique_ptr<HttpRequest> own;
    own = env.client.download(env.server->url(), env.dir.file("b"), 100, [&](HttpResult) {
        called = true;
        own.reset();
    });
    CHECK(test::runUntil([&] { return called; }));
    CHECK(own == nullptr);
    // The deferred free runs.
    Uloop::runOnce(milliseconds{10});
}

TEST_CASE("a failure at the start of a download is reported on the loop", "[http]") {
    Env env;
    const std::string url = env.server->url();
    env.server.reset();
    bool called = false;
    auto request =
        env.client.download(url, env.dir.file("list"), 100, [&](HttpResult) { called = true; });
    CHECK_FALSE(called);
    Uloop::runOnce(milliseconds{20});
    CHECK(called);
}

TEST_CASE("a refused connection is an error without the URL", "[http]") {
    Env env;
    const std::string url = env.server->url("/secret-token");
    env.server.reset();
    const HttpResult result = env.post(url);
    REQUIRE_FALSE(result.has_value());
    CHECK_FALSE(result.error().empty());
    CHECK(result.error().find("secret-token") == std::string::npos);
    CHECK(result.error().find("127.0.0.1") == std::string::npos);
}

TEST_CASE("an unsupported URL is an error", "[http]") {
    Env env;
    const HttpResult result = env.post("ftp-ish://nowhere/secret-token");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().find("secret-token") == std::string::npos);
}

TEST_CASE("a server that does not answer times out", "[http]") {
    Env env;
    env.server->script({ScriptedReply{.status = 200, .headers = {}, .body = "", .silent = true}});
    const HttpResult result = env.post(env.server->url("/secret-token"));
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().find("secret-token") == std::string::npos);
}

TEST_CASE("https to a server that speaks plain HTTP is an error", "[http]") {
    Env env;
    const std::string url =
        "https://127.0.0.1" + env.server->url().substr(env.server->url().rfind(':'));
    const HttpResult result = env.post(url);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().find("127.0.0.1") == std::string::npos);
}

TEST_CASE("a destroyed request never calls back", "[http]") {
    Env env;
    bool called = false;
    auto request = env.client.post(env.server->url(), {}, "{}", [&](HttpResult) { called = true; });
    request.reset();
    test::runFor(milliseconds{150});
    CHECK_FALSE(called);
}

TEST_CASE("the callback may destroy its own request", "[http]") {
    Env env;
    std::unique_ptr<HttpRequest> request;
    bool called = false;
    request = env.client.post(env.server->url(), {}, "{}", [&](HttpResult) {
        called = true;
        request.reset();
    });
    CHECK(test::runUntil([&] { return called; }));
    CHECK(request == nullptr);
    // The deferred free runs.
    Uloop::runOnce(milliseconds{10});
}

TEST_CASE("a failure at the start is reported on the loop, not from post", "[http]") {
    Env env;
    const std::string url = env.server->url();
    env.server.reset();
    bool called = false;
    auto request = env.client.post(url, {}, "{}", [&](HttpResult) { called = true; });
    CHECK_FALSE(called);
    Uloop::runOnce(milliseconds{20});
    CHECK(called);
}

}  // namespace
}  // namespace marmot
