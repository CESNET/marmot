#include "openwrt/helper_process.h"

#include <chrono>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/uloop.h"
#include "tests/support/run_loop.h"

namespace marmot {
namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

/// The answer of a helper, or its error.
using Answer = std::expected<std::string, std::string>;

/// Returns what @p answer holds, or an error if the callback did not run.
Answer got(const std::optional<Answer>& answer) {
    return answer.value_or(Answer(std::unexpected("no answer")));
}

/// Starts `sh -c <script>` as the helper and stores its end in @p answer.
std::unique_ptr<HelperProcess> run(const std::string& script, const std::string& request,
                                   std::optional<Answer>& answer,
                                   milliseconds deadline = seconds{5}) {
    return HelperProcess::start("/bin/sh", {"-c", script}, request, deadline, "test helper",
                                [&answer](Answer a) { answer = std::move(a); });
}

TEST_CASE("the helper gets the request and its answer comes back", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const auto helper = run("cat", "hello", answer);
    CHECK_FALSE(answer.has_value());
    REQUIRE(test::runUntil([&] { return answer.has_value(); }));
    CHECK(got(answer).value_or("") == "hello");
}

TEST_CASE("the largest request reaches a helper that starts reading late", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const std::string request(HelperProcess::kMaxRequestBytes, 'x');
    const auto helper = run("sleep 0.3; cat", request, answer);
    REQUIRE(test::runUntil([&] { return answer.has_value(); }));
    CHECK(got(answer).value_or("") == request);
}

TEST_CASE("an empty request ends the input of the helper at once", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const auto helper = run("cat; echo done", "", answer, milliseconds{3000});
    REQUIRE(test::runUntil([&] { return answer.has_value(); }, milliseconds{2000}));
    CHECK(got(answer).value_or("") == "done\n");
}

TEST_CASE("an answer is cut to the limit", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const auto helper = run("head -c 200000 /dev/zero", "", answer);
    REQUIRE(test::runUntil([&] { return answer.has_value(); }));
    const std::string text = got(answer).value_or("");
    CHECK(text.size() >= HelperProcess::kMaxAnswerBytes);
    CHECK(text.size() < HelperProcess::kMaxAnswerBytes + 4096);
}

TEST_CASE("a helper that exits without reading its request ends normally", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const auto helper = run("exit 0", std::string(HelperProcess::kMaxRequestBytes, 'x'), answer);
    REQUIRE(test::runUntil([&] { return answer.has_value(); }));
    CHECK(got(answer).has_value());
}

TEST_CASE("a request that is too large fails on the loop", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const auto helper = run("cat", std::string(HelperProcess::kMaxRequestBytes + 1, 'x'), answer);
    CHECK_FALSE(answer.has_value());
    REQUIRE(test::runUntil([&] { return answer.has_value(); }));
    CHECK(got(answer).error_or("") == "the request is too large");
}

TEST_CASE("a program that does not exist fails on the loop", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const auto helper =
        HelperProcess::start("/nonexistent/helper", {}, "", seconds{5}, "test helper",
                             [&answer](Answer a) { answer = std::move(a); });
    CHECK_FALSE(answer.has_value());
    REQUIRE(test::runUntil([&] { return answer.has_value(); }));
    CHECK(got(answer).error_or("") == "cannot start the test helper");
}

TEST_CASE("a helper that does not end in time is killed", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    const auto helper = run("exec sleep 30", "", answer, milliseconds{100});
    REQUIRE(test::runUntil([&] { return answer.has_value(); }));
    CHECK(got(answer).error_or("") == "the test helper did not answer in time");
}

TEST_CASE("destroying the helper stops the callback", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::optional<Answer> answer;
    auto helper = run("cat", "hello", answer, milliseconds{200});
    helper.reset();
    test::runFor(milliseconds{400});
    CHECK_FALSE(answer.has_value());
}

TEST_CASE("the callback may destroy the helper", "[helper_process]") {
    const auto loop = Uloop::create().value();
    std::unique_ptr<HelperProcess> helper;
    bool called = false;
    helper =
        HelperProcess::start("/bin/sh", {"-c", "cat"}, "x", seconds{5}, "test helper", [&](Answer) {
            called = true;
            helper.reset();
        });
    REQUIRE(test::runUntil([&] { return called; }));
    CHECK(helper == nullptr);
}

}  // namespace
}  // namespace marmot
