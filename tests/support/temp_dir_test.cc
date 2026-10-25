#include "tests/support/temp_dir.h"

#include <sys/stat.h>

#include <fstream>
#include <iterator>
#include <string>

#include <catch2/catch_test_macros.hpp>

namespace marmot::test {
namespace {

/// Tells whether @p path exists.
bool exists(const std::string& path) {
    struct stat info{};
    return stat(path.c_str(), &info) == 0;
}

TEST_CASE("TempDir exists with the written files until it is destroyed", "[temp_dir]") {
    std::string path;
    {
        const TempDir dir;
        path = dir.path();
        CHECK(exists(path));

        dir.write("a.txt", "first");
        dir.write("a.txt", "second");
        std::ifstream file(dir.file("a.txt"));
        const std::string content{std::istreambuf_iterator<char>(file), {}};
        CHECK(content == "second");
    }
    CHECK_FALSE(exists(path));
}

TEST_CASE("TempDirs do not share a path", "[temp_dir]") {
    const TempDir first;
    const TempDir second;
    CHECK(first.path() != second.path());
}

}  // namespace
}  // namespace marmot::test
