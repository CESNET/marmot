#include "openwrt/file.h"

#include <string>

#include <catch2/catch_test_macros.hpp>

#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

TEST_CASE("readFile returns the whole file within the bound", "[file]") {
    const test::TempDir dir;
    const std::string big(100000, 'x');
    dir.write("big", big + "\nend");
    CHECK(readFile(dir.file("big"), kMaxSmallFileBytes) == big + "\nend");
    dir.write("empty", "");
    CHECK(readFile(dir.file("empty"), 10) == "");
}

TEST_CASE("readFile fails on a missing, unreadable or too large file", "[file]") {
    const test::TempDir dir;
    CHECK_FALSE(readFile(dir.file("missing"), 10).has_value());
    CHECK_FALSE(readFile(dir.path(), 10).has_value());
    dir.write("f", std::string(10, 'x'));
    CHECK(readFile(dir.file("f"), 10).has_value());
    CHECK_FALSE(readFile(dir.file("f"), 9).has_value());
    dir.write("g", std::string(10000, 'x'));
    CHECK_FALSE(readFile(dir.file("g"), 5000).has_value());
}

TEST_CASE("statFilesystem reports the size of the filesystem", "[file]") {
    const test::TempDir dir;
    const auto stats = statFilesystem(dir.path());
    REQUIRE(stats.has_value());
    CHECK(stats->total_bytes > 0);
    CHECK(stats->free_bytes <= stats->total_bytes);
    CHECK_FALSE(statFilesystem("/nonexistent/dir").has_value());
}

}  // namespace
}  // namespace marmot
