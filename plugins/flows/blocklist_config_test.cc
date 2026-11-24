#include "flows/blocklist_config.h"

#include <algorithm>
#include <chrono>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_type.h"
#include "core/module.h"
#include "core/options.h"

namespace marmot::flows {
namespace {

using std::chrono::hours;

/// A URL that no warning may show.
constexpr const char* kUrl = "https://lists.example.net/secret-token/drop.txt";

/// Returns a section called @p name with a valid URL and the @p more options.
ConfigSection valid(const std::string& name, Options more = {}) {
    Options options{{"url", {kUrl}}};
    options.insert(more.begin(), more.end());
    return ConfigSection{.name = name, .options = std::move(options)};
}

/// Tells whether a warning has @p text in it.
bool warned(const BlocklistSettings& settings, const std::string& text) {
    return std::ranges::any_of(settings.warnings, [&](const std::string& warning) {
        return warning.find(text) != std::string::npos;
    });
}

TEST_CASE("a list has the defaults for what is not set", "[blocklist_config]") {
    const BlocklistSettings settings = readBlocklists({valid("drop")});
    CHECK(settings.warnings.empty());
    REQUIRE(settings.lists.size() == 1);
    CHECK(settings.lists[0].id == "drop");
    CHECK(settings.lists[0].url == kUrl);
    CHECK(settings.lists[0].name == "drop");
    CHECK(settings.lists[0].severity == Severity::kCritical);
    CHECK(settings.lists[0].interval == hours{24});
}

TEST_CASE("every option is taken, in the order of the file", "[blocklist_config]") {
    const BlocklistSettings settings = readBlocklists(
        {valid("second", {{"name", {"Second"}}, {"severity", {"info"}}, {"interval_h", {"6"}}}),
         valid("first", {{"enabled", {"1"}}, {"severity", {"warning"}}})});
    CHECK(settings.warnings.empty());
    REQUIRE(settings.lists.size() == 2);
    CHECK(settings.lists[0].id == "second");
    CHECK(settings.lists[0].name == "Second");
    CHECK(settings.lists[0].severity == Severity::kInfo);
    CHECK(settings.lists[0].interval == hours{6});
    CHECK(settings.lists[1].id == "first");
    CHECK(settings.lists[1].severity == Severity::kWarning);
}

TEST_CASE("the URL is required and has a scheme and something after it", "[blocklist_config]") {
    const BlocklistSettings settings = readBlocklists(
        {ConfigSection{.name = "none", .options = {}},
         ConfigSection{.name = "empty", .options = {{"url", {""}}}},
         ConfigSection{.name = "ftp", .options = {{"url", {"ftp://example.net/list"}}}},
         ConfigSection{.name = "bare", .options = {{"url", {"example.net/list"}}}},
         ConfigSection{.name = "emptyhttp", .options = {{"url", {"http://"}}}},
         ConfigSection{.name = "emptyhttps", .options = {{"url", {"https://"}}}},
         ConfigSection{.name = "twice", .options = {{"url", {"http://a.example", "http://b"}}}},
         ConfigSection{.name = "http", .options = {{"url", {"http://a"}}}},
         ConfigSection{.name = "https", .options = {{"url", {"https://a"}}}}});
    REQUIRE(settings.lists.size() == 2);
    CHECK(settings.lists[0].id == "http");
    CHECK(settings.lists[1].id == "https");
    CHECK(settings.warnings.size() == 7);
    CHECK(warned(settings, "blocklist 'none': option url must start with http:// or https://"));
    CHECK(warned(settings, "'twice': option url must be given once, list skipped"));
    CHECK_FALSE(warned(settings, "example"));
}

TEST_CASE("the id is at most 60 bytes", "[blocklist_config]") {
    const std::string longest(60, 'i');
    const std::string too_long(61, 'i');
    const BlocklistSettings settings = readBlocklists({valid(too_long), valid(longest)});
    REQUIRE(settings.lists.size() == 1);
    CHECK(settings.lists[0].id == longest);
    REQUIRE(settings.warnings.size() == 1);
    CHECK(settings.warnings[0] == "a blocklist section with a name of more than 60 bytes (" +
                                      std::string(24, 'i') + "...) is skipped");
}

TEST_CASE("the name is at most 64 bytes", "[blocklist_config]") {
    const std::string longest(64, 'n');
    const std::string too_long(65, 'n');
    const BlocklistSettings settings =
        readBlocklists({valid("long", {{"name", {too_long}}}), valid("ok", {{"name", {longest}}})});
    REQUIRE(settings.lists.size() == 1);
    CHECK(settings.lists[0].name == longest);
    CHECK(warned(settings, "'long': option name must be at most 64 bytes, list skipped"));
}

TEST_CASE("a bad severity, interval or flag skips the list with a warning", "[blocklist_config]") {
    const BlocklistSettings settings = readBlocklists(
        {valid("urgent", {{"severity", {"urgent"}}}), valid("fast", {{"interval_h", {"0"}}}),
         valid("slow", {{"interval_h", {"169"}}}), valid("word", {{"interval_h", {"daily"}}}),
         valid("maybe", {{"enabled", {"maybe"}}}), valid("twice", {{"name", {"a", "b"}}}),
         valid("low", {{"interval_h", {"1"}}}), valid("high", {{"interval_h", {"168"}}})});
    CHECK(settings.warnings.size() == 6);
    CHECK(warned(settings,
                 "'urgent': option severity must be info, warning or critical, list skipped"));
    CHECK(warned(settings, "'fast': option interval_h must be a number from 1 to 168"));
    CHECK(warned(settings, "'slow': option interval_h must be a number from 1 to 168"));
    CHECK(warned(settings, "'maybe': option enabled must be 0 or 1"));
    CHECK(warned(settings, "'twice': option name must be given once"));
    CHECK_FALSE(warned(settings, "secret-token"));
    REQUIRE(settings.lists.size() == 2);
    CHECK(settings.lists[0].interval == hours{1});
    CHECK(settings.lists[1].interval == hours{168});
}

TEST_CASE("a disabled list is left out, and a bad one still warns", "[blocklist_config]") {
    const BlocklistSettings settings =
        readBlocklists({valid("off", {{"enabled", {"0"}}}),
                        valid("badoff", {{"enabled", {"0"}}, {"severity", {"x"}}}),
                        valid("on", {{"enabled", {"yes"}}})});
    REQUIRE(settings.lists.size() == 1);
    CHECK(settings.lists[0].id == "on");
    CHECK(settings.warnings.size() == 1);
}

}  // namespace
}  // namespace marmot::flows
