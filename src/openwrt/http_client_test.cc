#include "openwrt/http_client.h"

#include <chrono>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/uloop.h"
#include "tests/support/http_test_server.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;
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
