#include "snmp/targets.h"

#include <algorithm>
#include <chrono>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "tests/support/temp_dir.h"

namespace marmot::snmp {
namespace {

using std::chrono::seconds;

/// Reads the targets of the package @p config.
Targets read(const std::string& config) {
    const test::TempDir dir;
    dir.write("marmot", config);
    auto targets = readTargets(dir.path());
    REQUIRE(targets.has_value());
    return targets.value_or(Targets{});
}

/// Tells whether a warning has @p text in it.
bool warned(const Targets& targets, const std::string& text) {
    return std::ranges::any_of(targets.warnings, [&](const std::string& warning) {
        return warning.find(text) != std::string::npos;
    });
}

TEST_CASE("a target has its address, port, community and interval", "[snmp_targets]") {
    const Targets targets = read(R"(
config module 'snmp'
	option enabled '1'

config snmp_target 'sw1'
	option address '192.0.2.10'
	option community 'public'
	option port '1161'
	option interval_s '30'

config snmp_target 'sw2'
	option address '2001:db8::2'
	option community 'test'
)");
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

TEST_CASE("a package without targets gives none", "[snmp_targets]") {
    const Targets targets = read("config module 'snmp'\n\toption enabled '1'\n");
    CHECK(targets.targets.empty());
    CHECK(targets.warnings.empty());
}

TEST_CASE("a section without a valid address or a community is skipped", "[snmp_targets]") {
    const Targets targets = read(R"(
config snmp_target 'nohost'
	option community 'secret-1'

config snmp_target 'byname'
	option address 'switch.example.net'
	option community 'secret-2'

config snmp_target 'prefix'
	option address '192.0.2.0/24'
	option community 'secret-3'

config snmp_target 'nocommunity'
	option address '192.0.2.11'

config snmp_target 'emptycommunity'
	option address '192.0.2.12'
	option community ''

config snmp_target 'good'
	option address '192.0.2.13'
	option community 'secret-4'
)");
    REQUIRE(targets.targets.size() == 1);
    CHECK(targets.targets[0].id == "good");
    CHECK(targets.warnings.size() == 5);
    CHECK(warned(targets, "'nohost'"));
    CHECK(warned(targets, "'byname'"));
    CHECK(warned(targets, "'prefix'"));
    CHECK(warned(targets, "'nocommunity'"));
    CHECK(warned(targets, "'emptycommunity'"));
    // A warning never shows the community.
    CHECK_FALSE(warned(targets, "secret"));
}

TEST_CASE("an anonymous section and a long name are skipped", "[snmp_targets]") {
    const std::string longest(64, 'n');
    const std::string too_long(65, 'n');
    const Targets targets = read(R"(
config snmp_target
	option address '192.0.2.20'
	option community 'public'

config snmp_target ')" + too_long +
                                 R"('
	option address '192.0.2.21'
	option community 'public'

config snmp_target ')" + longest +
                                 R"('
	option address '192.0.2.22'
	option community 'public'
)");
    REQUIRE(targets.targets.size() == 1);
    CHECK(targets.targets[0].id == longest);
    CHECK(targets.warnings.size() == 2);
}

TEST_CASE("a bad port or interval skips the section with a warning", "[snmp_targets]") {
    std::string config;
    const auto add = [&config](const std::string& id, const std::string& option) {
        config += "config snmp_target '" + id + "'\n\toption address '192.0.2.30'\n" +
                  "\toption community 'public'\n" + option + "\n\n";
    };
    add("zero", "\toption port '0'");
    add("big", "\toption port '65536'");
    add("word", "\toption port 'http'");
    add("fast", "\toption interval_s '9'");
    add("slow", "\toption interval_s '121'");
    add("unit", "\toption interval_s '1m'");
    add("low", "\toption port '1'\n\toption interval_s '120'");
    add("high", "\toption port '65535'\n\toption interval_s '10'");
    const Targets targets = read(config);
    CHECK(targets.warnings.size() == 6);
    CHECK(warned(targets, "'zero': port must be 1 to 65535, switch skipped"));
    CHECK(warned(targets, "'slow': interval_s must be 10 to 120, switch skipped"));
    REQUIRE(targets.targets.size() == 2);
    CHECK(targets.targets[0].id == "low");
    CHECK(targets.targets[0].port == 1);
    CHECK(targets.targets[0].interval == seconds{120});
    CHECK(targets.targets[1].port == 65535);
    CHECK(targets.targets[1].interval == seconds{10});
}

TEST_CASE("a package that cannot be read is an error", "[snmp_targets]") {
    const test::TempDir dir;
    CHECK_FALSE(readTargets(dir.path()).has_value());
    dir.write("marmot", "config snmp_target 'x'\n\toption address 'unterminated\n");
    CHECK_FALSE(readTargets(dir.path()).has_value());
}

}  // namespace
}  // namespace marmot::snmp
