#include <cstddef>
#include <optional>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "flows/blocklist.h"
#include "tests/support/temp_dir.h"

namespace marmot::flows {
namespace {

TEST_CASE("a file is read in chunks and gives the same list as its text", "[blocklist]") {
    // Enough lines that some of them cross the end of a chunk of the reader.
    std::string text = "# header\r\n";
    for (int i = 0; i < 2000; ++i) {
        text += "10." + std::to_string(i / 250) + "." + std::to_string(i % 250) + ".1 ; SBL\r\n";
    }
    text += "192.0.2.0/24\n";
    const test::TempDir dir;
    dir.write("list.txt", text);

    const auto from_file = Blocklist::read(dir.file("list.txt"), 100000);
    const auto from_text = Blocklist::parse(text, 100000);
    REQUIRE(from_file.has_value());
    REQUIRE(from_text.has_value());
    CHECK(from_file->size() == 2001);
    CHECK(from_file->size() == from_text->size());
    CHECK(from_file->find(IpAddr::parse("192.0.2.9").value_or(IpAddr{})).has_value());
}

TEST_CASE("an entry that the end of a file cuts off is not read at any chunk end", "[blocklist]") {
    // The comment moves the unfinished entry over the end of the first chunk of the reader.
    constexpr size_t kChunk = 4096;
    const std::string entry = "203.0.113.0/24\n";
    const std::string cut = "192.0.2.0/2";
    const test::TempDir dir;
    for (size_t before = kChunk - cut.size() - 1; before <= kChunk + 1; ++before) {
        std::string text(before - entry.size() - 1, '#');
        text += "\n";
        text += entry;
        text += cut;
        dir.write("list.txt", text);
        const auto list = Blocklist::read(dir.file("list.txt"), 100);
        REQUIRE(list.has_value());
        CHECK(list->size() == 1);
        CHECK(list->find(IpAddr::parse("192.0.2.1").value_or(IpAddr{})) == std::nullopt);
    }
}

TEST_CASE("a file that is missing or is not a list is refused", "[blocklist]") {
    const test::TempDir dir;
    const auto missing = Blocklist::read(dir.file("absent.txt"), 10);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error() == BlocklistError::kUnreadable);

    dir.write("page.html", "<html>\n</html>\n");
    const auto page = Blocklist::read(dir.file("page.html"), 10);
    REQUIRE_FALSE(page.has_value());
    CHECK(page.error() == BlocklistError::kNotAList);

    // A directory opens, and reading it fails.
    const auto directory = Blocklist::read(dir.path(), 10);
    REQUIRE_FALSE(directory.has_value());
    CHECK(directory.error() == BlocklistError::kUnreadable);
}

}  // namespace
}  // namespace marmot::flows
