#include "daemon/options.h"

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

/// Parses the arguments written as strings.
std::expected<DaemonOptions, std::string> parse(const std::vector<std::string>& args) {
    return parseOptions(std::vector<std::string_view>(args.begin(), args.end()));
}

TEST_CASE("without arguments the defaults of the router are used", "[options]") {
    const auto options = parse({});
    REQUIRE(options.has_value());
    CHECK(options->ubus_socket.empty());
    CHECK(options->uci_confdir == "/etc/config");
    CHECK_FALSE(options->state_dir.has_value());
    CHECK(options->run_dir == "/var/run/marmot");
    CHECK(options->plugin_dir == "/usr/lib/marmot/modules");
    CHECK_FALSE(options->help);
}

TEST_CASE("every option takes its value", "[options]") {
    const test::TempDir dir;
    const auto options = parse({"--ubus-socket", "/tmp/ubus.sock", "--uci-confdir", dir.path(),
                                "--state-dir", "/tmp/state", "--run-dir", "/tmp/run",
                                "--plugin-dir", "/tmp/plugins", "--log-stderr"});
    REQUIRE(options.has_value());
    CHECK(options->ubus_socket == "/tmp/ubus.sock");
    CHECK(options->uci_confdir == dir.path());
    CHECK(options->state_dir == "/tmp/state");
    CHECK(options->run_dir == "/tmp/run");
    CHECK(options->plugin_dir == "/tmp/plugins");
    CHECK(options->log_stderr);
}

TEST_CASE("the UCI directory is made absolute and has to exist", "[options]") {
    const auto dot = parse({"--uci-confdir", "."});
    REQUIRE(dot.has_value());
    CHECK(dot->uci_confdir.front() == '/');
    CHECK(dot->uci_confdir != ".");

    const auto missing = parse({"--uci-confdir", "/nonexistent/dir"});
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().find("--uci-confdir") != std::string::npos);
}

TEST_CASE("the other directories have to be absolute", "[options]") {
    for (const char* option : {"--state-dir", "--run-dir", "--plugin-dir"}) {
        const auto relative = parse({option, "relative/dir"});
        REQUIRE_FALSE(relative.has_value());
        CHECK(relative.error().find(option) != std::string::npos);
    }
}

TEST_CASE("a missing value and an unknown option are errors", "[options]") {
    const auto no_value = parse({"--state-dir"});
    REQUIRE_FALSE(no_value.has_value());
    CHECK(no_value.error().find("needs a value") != std::string::npos);
    const auto unknown = parse({"--frobnicate"});
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error().find("--frobnicate") != std::string::npos);
}

TEST_CASE("help is recognised and the usage names every option", "[options]") {
    const auto help = parse({"--help"});
    REQUIRE(help.has_value());
    CHECK(help->help);
    const std::string usage = usageText();
    for (const char* option :
         {"--ubus-socket", "--uci-confdir", "--state-dir", "--run-dir", "--plugin-dir", "--help"}) {
        CHECK(usage.find(option) != std::string::npos);
    }
}

}  // namespace
}  // namespace marmot
