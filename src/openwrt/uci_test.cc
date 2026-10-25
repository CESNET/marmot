#include "openwrt/uci.h"

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

constexpr const char* kConfig = R"(
config marmot 'main'
	option storage '/mnt/data/marmot'
	option sensitivity 'high'
	option greeting 'two words'
	list network 'lan'
	list network 'guest'
	option single_network 'lan'
	option max_devices '500'

config module 'flows'
	option enabled '0'

config module
	option enabled '1'
	option max_devices '1000'
)";

/// A directory with the package `marmot` in it.
struct Fixture {
    Fixture() { dir.write("marmot", kConfig); }

    test::TempDir dir;  ///< The confdir.
};

TEST_CASE("UciPackage lists the sections in file order", "[uci]") {
    const Fixture f;
    const auto package = UciPackage::load(f.dir.path(), "marmot");
    REQUIRE(package.has_value());

    const auto all = (*package)->sections();
    REQUIRE(all.size() == 3);
    CHECK(all[0].name() == "main");
    CHECK(all[0].type() == "marmot");
    CHECK_FALSE(all[0].anonymous());
    CHECK(all[1].name() == "flows");
    CHECK(all[2].type() == "module");
    CHECK(all[2].anonymous());

    const auto modules = (*package)->sections("module");
    REQUIRE(modules.size() == 2);
    CHECK(modules[0].name() == "flows");
    CHECK((*package)->sections("nothing").empty());
}

TEST_CASE("UciSection reads options and lists", "[uci]") {
    const Fixture f;
    const auto package = UciPackage::load(f.dir.path(), "marmot");
    REQUIRE(package.has_value());
    const auto sections = (*package)->sections("marmot");
    REQUIRE(sections.size() == 1);
    const UciSection& main = sections[0];

    CHECK(main.option("storage") == "/mnt/data/marmot");
    CHECK(main.option("greeting") == "two words");
    CHECK_FALSE(main.option("missing").has_value());
    // A list is not a string option.
    CHECK_FALSE(main.option("network").has_value());

    CHECK(main.optionNames().size() == 6);
    CHECK(main.optionNames().front() == "storage");
    CHECK(main.list("network") == std::vector<std::string_view>{"lan", "guest"});
    CHECK(main.list("single_network") == std::vector<std::string_view>{"lan"});
    CHECK(main.list("missing").empty());
}

TEST_CASE("UciPackage::load reports a missing package and a syntax error", "[uci]") {
    const Fixture f;
    const auto missing = UciPackage::load(f.dir.path(), "absent");
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().find("absent") != std::string::npos);

    f.dir.write("broken", "config marmot\n\toption 'unterminated\n");
    CHECK_FALSE(UciPackage::load(f.dir.path(), "broken").has_value());

    CHECK_FALSE(UciPackage::load("/nonexistent/dir", "marmot").has_value());
}

TEST_CASE("UciPackage::load takes only a plain name in an absolute directory", "[uci]") {
    const Fixture f;
    CHECK_FALSE(UciPackage::load(f.dir.path(), "../marmot").has_value());
    CHECK_FALSE(UciPackage::load(f.dir.path(), f.dir.path() + "/marmot").has_value());
    CHECK_FALSE(UciPackage::load(f.dir.path(), "").has_value());
    CHECK_FALSE(UciPackage::load("relative/dir", "marmot").has_value());
    CHECK(UciPackage::load(f.dir.path(), "marmot").has_value());
}

TEST_CASE("UciPackage takes a snapshot of the file", "[uci]") {
    const Fixture f;
    const auto package = UciPackage::load(f.dir.path(), "marmot");
    REQUIRE(package.has_value());
    f.dir.write("marmot", "config module 'other'\n");
    CHECK((*package)->sections().size() == 3);
    const auto reloaded = UciPackage::load(f.dir.path(), "marmot");
    REQUIRE(reloaded.has_value());
    CHECK((*reloaded)->sections().size() == 1);
}

}  // namespace
}  // namespace marmot
