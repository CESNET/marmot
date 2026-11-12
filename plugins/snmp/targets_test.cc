#include "snmp/targets.h"

#include <algorithm>
#include <chrono>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/module.h"
#include "core/options.h"

namespace marmot::snmp {
namespace {

using std::chrono::seconds;

/// Returns a section called @p name with @p options.
ConfigSection section(const std::string& name, Options options) {
    return ConfigSection{.name = name, .options = std::move(options)};
}

/// Returns a section with a valid address and community and the @p more options.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): a name and an address.
ConfigSection valid(const std::string& name, const std::string& address, Options more = {}) {
    Options options{{"address", {address}}, {"community", {"public"}}};
    options.insert(more.begin(), more.end());
    return section(name, std::move(options));
}

/// Tells whether a warning has @p text in it.
bool warned(const Targets& targets, const std::string& text) {
    return std::ranges::any_of(targets.warnings, [&](const std::string& warning) {
        return warning.find(text) != std::string::npos;
    });
}

TEST_CASE("a target has its address, port, community and interval", "[snmp_targets]") {
    const Targets targets =
        readTargets({valid("sw1", "192.0.2.10", {{"port", {"1161"}}, {"interval_s", {"30"}}}),
                     section("sw2", {{"address", {"2001:db8::2"}}, {"community", {"test"}}})});
    CHECK(targets.warnings.empty());
    REQUIRE(targets.targets.size() == 2);
    CHECK(targets.targets[0].id == "sw1");
    CHECK(targets.targets[0].address == IpAddr::parse("192.0.2.10").value_or(IpAddr{}));
    CHECK(targets.targets[0].port == 1161);
    CHECK(targets.targets[0].community == "public");
    CHECK(targets.targets[0].interval == seconds{30});
    CHECK(targets.targets[1].id == "sw2");
    CHECK(targets.targets[1].address.v6);
    CHECK(targets.targets[1].port == 161);
    CHECK(targets.targets[1].interval == seconds{60});
}

TEST_CASE("no sections give no targets", "[snmp_targets]") {
    const Targets targets = readTargets({});
    CHECK(targets.targets.empty());
    CHECK(targets.warnings.empty());
}

TEST_CASE("a section without a valid address or a community is skipped", "[snmp_targets]") {
    const Targets targets = readTargets(
        {section("nohost", {{"community", {"secret-1"}}}),
         section("byname", {{"address", {"switch.example.net"}}, {"community", {"secret-2"}}}),
         section("prefix", {{"address", {"192.0.2.0/24"}}, {"community", {"secret-3"}}}),
         section("nocommunity", {{"address", {"192.0.2.11"}}}),
         section("emptycommunity", {{"address", {"192.0.2.12"}}, {"community", {""}}}),
         section("twoaddresses",
                 {{"address", {"192.0.2.14", "192.0.2.15"}}, {"community", {"secret-5"}}}),
         section("twocommunities",
                 {{"address", {"192.0.2.16"}}, {"community", {"secret-6", "secret-7"}}}),
         section("good", {{"address", {"192.0.2.13"}}, {"community", {"secret-4"}}})});
    REQUIRE(targets.targets.size() == 1);
    CHECK(targets.targets[0].id == "good");
    CHECK(targets.warnings.size() == 7);
    CHECK(warned(targets, "'nohost'"));
    CHECK(warned(targets, "'byname'"));
    CHECK(warned(targets, "'prefix'"));
    CHECK(warned(targets, "'nocommunity'"));
    CHECK(warned(targets, "'emptycommunity'"));
    CHECK(warned(targets, "'twoaddresses': option address must be given once, skipped"));
    CHECK(warned(targets, "'twocommunities': option community must be given once, skipped"));
    // A warning never shows the community.
    CHECK_FALSE(warned(targets, "secret"));
}

TEST_CASE("a long name is skipped", "[snmp_targets]") {
    const std::string longest(64, 'n');
    const std::string too_long(65, 'n');
    const Targets targets =
        readTargets({valid(too_long, "192.0.2.21"), valid(longest, "192.0.2.22")});
    REQUIRE(targets.targets.size() == 1);
    CHECK(targets.targets[0].id == longest);
    CHECK(targets.warnings.size() == 1);
}

TEST_CASE("a bad port or interval skips the section with a warning", "[snmp_targets]") {
    std::vector<ConfigSection> sections;
    const auto add = [&sections](const std::string& id, Options options) {
        sections.push_back(valid(id, "192.0.2.30", std::move(options)));
    };
    add("zero", {{"port", {"0"}}});
    add("big", {{"port", {"65536"}}});
    add("word", {{"port", {"http"}}});
    add("fast", {{"interval_s", {"9"}}});
    add("slow", {{"interval_s", {"121"}}});
    add("unit", {{"interval_s", {"1m"}}});
    add("twice", {{"port", {"161", "162"}}});
    add("low", {{"port", {"1"}}, {"interval_s", {"120"}}});
    add("high", {{"port", {"65535"}}, {"interval_s", {"10"}}});
    const Targets targets = readTargets(sections);
    CHECK(targets.warnings.size() == 7);
    CHECK(warned(targets, "'zero': option port must be a number from 1 to 65535, switch skipped"));
    CHECK(warned(targets,
                 "'slow': option interval_s must be a number from 10 to 120, switch skipped"));
    CHECK(warned(targets, "'twice': option port must be given once, switch skipped"));
    REQUIRE(targets.targets.size() == 2);
    CHECK(targets.targets[0].id == "low");
    CHECK(targets.targets[0].port == 1);
    CHECK(targets.targets[0].interval == seconds{120});
    CHECK(targets.targets[1].port == 65535);
    CHECK(targets.targets[1].interval == seconds{10});
}

}  // namespace
}  // namespace marmot::snmp
