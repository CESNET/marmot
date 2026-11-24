#include "openwrt/file.h"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <string>
#include <vector>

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

TEST_CASE("writeAll writes the whole text, and fails on a descriptor that cannot write", "[file]") {
    const test::TempDir dir;
    const std::string text(100000, 'y');
    const int fd = open(dir.file("out").c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    REQUIRE(fd >= 0);
    CHECK(writeAll(fd, text));
    CHECK(writeAll(fd, ""));
    close(fd);
    CHECK(readFile(dir.file("out"), text.size() + 1) == text);

    const int reader = open(dir.file("out").c_str(), O_RDONLY | O_CLOEXEC);
    REQUIRE(reader >= 0);
    CHECK_FALSE(writeAll(reader, "x"));
    close(reader);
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

TEST_CASE("listDirectory lists the entries or fails", "[file]") {
    const test::TempDir dir;
    CHECK(listDirectory(dir.path(), 10) == std::vector<std::string>{});
    dir.write("a", "x");
    dir.write("b", "x");
    dir.write("c", "x");
    auto names = listDirectory(dir.path(), 10).value_or(std::vector<std::string>{});
    std::ranges::sort(names);
    CHECK(names == std::vector<std::string>{"a", "b", "c"});
    CHECK(listDirectory(dir.path(), 2).value_or(std::vector<std::string>{}).size() == 2);
    CHECK_FALSE(listDirectory(dir.file("missing"), 10).has_value());
    CHECK_FALSE(listDirectory(dir.file("a"), 10).has_value());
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
