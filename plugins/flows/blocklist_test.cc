#include "flows/blocklist.h"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"

namespace marmot::flows {
namespace {

/// A limit that no test text reaches.
constexpr size_t kNoLimit = 100000;

/// Parses an address, which the tests write correctly.
IpAddr ip(std::string_view text) { return IpAddr::parse(text).value_or(IpAddr{}); }

/// Returns the text of the prefix that @p list has for @p address, or "none".
std::string found(const Blocklist& list, std::string_view address) {
    const std::optional<IpPrefix> prefix = list.find(ip(address));
    return prefix ? prefix->toString() : "none";
}

/// Parses @p text and aborts the test if it is not a list.
Blocklist load(std::string_view text, size_t limit = kNoLimit) {
    auto list = Blocklist::parse(text, limit);
    REQUIRE(list.has_value());
    return *list;
}

TEST_CASE("comments, empty lines and the words after the first are skipped", "[blocklist]") {
    const Blocklist list = load(
        "# a comment\n"
        "; another one\n"
        "\n"
        "   \t \n"
        "192.0.2.1 ; SBL1\n"
        "  198.51.100.0/24\t# note\n"
        "203.0.113.5 and more words\n"
        "2001:db8::/32;glued comment\n");
    CHECK(list.size() == 4);
    CHECK(found(list, "192.0.2.1") == "192.0.2.1/32");
    CHECK(found(list, "198.51.100.77") == "198.51.100.0/24");
    CHECK(found(list, "203.0.113.5") == "203.0.113.5/32");
    CHECK(found(list, "2001:db8:1::1") == "2001:db8::/32");
}

TEST_CASE("CRLF ends a line", "[blocklist]") {
    const Blocklist list = load("192.0.2.1\r\n192.0.2.2\r\n\r\n");
    CHECK(list.size() == 2);
    CHECK(found(list, "192.0.2.2") == "192.0.2.2/32");
}

TEST_CASE("an entry that the end of the text cuts off is not read", "[blocklist]") {
    // What is left of 192.0.2.0/24 would list a quarter of the IPv4 addresses.
    const Blocklist list = load("203.0.113.0/24\n192.0.2.0/2");
    CHECK(list.size() == 1);
    CHECK(list.leftOut() == 0);
    CHECK(found(list, "203.0.113.5") == "203.0.113.0/24");
    CHECK(found(list, "192.0.2.1") == "none");
    CHECK(load("203.0.113.0/24\n2001:db8::").size() == 1);

    // Anything that ends the word makes the entry complete, with or without a newline.
    CHECK(load("192.0.2.0/24\n").size() == 1);
    CHECK(load("192.0.2.0/24\r").size() == 1);
    CHECK(load("192.0.2.0/24 ").size() == 1);
    CHECK(load("192.0.2.0/24;SBL").size() == 1);
    CHECK(load("192.0.2.0/24 ; SBL123").size() == 1);
    CHECK(load("192.0.2.0/24 # unfinished comm").size() == 1);
    CHECK(load("192.0.2.0/24\n# unfinished comm").size() == 1);
}

TEST_CASE("a text of nothing but an unfinished word is not a list", "[blocklist]") {
    for (const std::string_view text :
         {"192.0.2.0/2", "203.0.113.5", "# header\n192.0.2.0/2", "<html>error</html>"}) {
        const auto list = Blocklist::parse(text, kNoLimit);
        CHECK(list.error_or(BlocklistError::kUnreadable) == BlocklistError::kNotAList);
    }
}

TEST_CASE("a bare address is a host and the host bits of a prefix are cleared", "[blocklist]") {
    const Blocklist list =
        load("192.0.2.77/24\n2001:db8:0:1:ffff::1/64\n198.51.100.9\n2001:db8::9\n");
    CHECK(found(list, "192.0.2.1") == "192.0.2.0/24");
    CHECK(found(list, "2001:db8:0:1::5") == "2001:db8:0:1::/64");
    CHECK(found(list, "198.51.100.9") == "198.51.100.9/32");
    CHECK(found(list, "198.51.100.10") == "none");
    CHECK(found(list, "2001:db8::9") == "2001:db8::9/128");
    CHECK(found(list, "2001:db8::a") == "none");
}

TEST_CASE("an overlong line keeps its first word and the rest is discarded", "[blocklist]") {
    const std::string text = "192.0.2.1 " + std::string(100000, 'x') + "\n198.51.100.1\n";
    const Blocklist list = load(text);
    CHECK(list.size() == 2);
    CHECK(found(list, "192.0.2.1") == "192.0.2.1/32");

    // A word that long is no address, and it does not disturb the next line.
    const Blocklist after = load(std::string(100000, '1') + "\n198.51.100.1\n");
    CHECK(after.size() == 1);
    CHECK(found(after, "198.51.100.1") == "198.51.100.1/32");
}

TEST_CASE("garbage lines are skipped, and a text of nothing else is not a list", "[blocklist]") {
    const Blocklist list = load("<html>\n192.0.2.1\n300.1.1.1\n10.0.0.0/33\n10.0.0.0/x\n");
    CHECK(list.size() == 1);

    const auto html = Blocklist::parse("<!DOCTYPE html>\n<html>\n", kNoLimit);
    REQUIRE_FALSE(html.has_value());
    CHECK(html.error() == BlocklistError::kNotAList);
}

TEST_CASE("an empty list and one of comments only are valid", "[blocklist]") {
    CHECK(load("").size() == 0);
    CHECK(load("# nothing today\n; at all\n\n").size() == 0);
    CHECK(found(load(""), "192.0.2.1") == "none");
}

TEST_CASE("the limit counts the lines before duplicates, the rest is left out", "[blocklist]") {
    const std::string text = "192.0.2.1\n192.0.2.1\n192.0.2.1\n192.0.2.2\n192.0.2.3\n";
    const Blocklist list = load(text, 3);
    // Three lines are read, two of them the same address, and two lines are left out.
    CHECK(list.size() == 1);
    CHECK(list.leftOut() == 2);
    CHECK(found(list, "192.0.2.2") == "none");

    const Blocklist none = load(text, 0);
    CHECK(none.size() == 0);
    CHECK(none.leftOut() == 5);

    const Blocklist whole = load(text, 5);
    CHECK(whole.size() == 3);
    CHECK(whole.leftOut() == 0);
}

TEST_CASE("the capacity fits the entries after loading", "[blocklist]") {
    std::string text;
    for (int i = 0; i < 1000; ++i) {
        text += "10." + std::to_string(i / 250) + "." + std::to_string(i % 250) + ".1\n";
    }
    const Blocklist list = load(text);
    CHECK(list.size() == 1000);
    CHECK(list.capacity() == list.size());
}

TEST_CASE("a prefix inside another is dropped, in either order", "[blocklist]") {
    const Blocklist list = load("10.1.2.0/24\n10.0.0.0/8\n10.1.0.0/16\n10.0.0.0/8\n10.255.0.1\n");
    CHECK(list.size() == 1);
    CHECK(found(list, "10.1.2.3") == "10.0.0.0/8");
    CHECK(found(list, "10.255.0.1") == "10.0.0.0/8");
}

TEST_CASE("the same start with another length keeps the shorter prefix", "[blocklist]") {
    const Blocklist list = load("192.0.2.0/26\n192.0.2.0/24\n192.0.2.0/25\n");
    CHECK(list.size() == 1);
    CHECK(found(list, "192.0.2.200") == "192.0.2.0/24");
}

TEST_CASE("adjacent prefixes are both kept and found", "[blocklist]") {
    const Blocklist list = load("192.0.2.0/25\n192.0.2.128/25\n198.51.100.0/24\n");
    CHECK(list.size() == 3);
    CHECK(found(list, "192.0.2.127") == "192.0.2.0/25");
    CHECK(found(list, "192.0.2.128") == "192.0.2.128/25");
    CHECK(found(list, "192.0.3.0") == "none");
    CHECK(found(list, "192.0.1.255") == "none");
}

TEST_CASE("find answers at and around the ends of a prefix", "[blocklist]") {
    const Blocklist list = load("192.0.2.64/26\n");
    CHECK(found(list, "192.0.2.63") == "none");
    CHECK(found(list, "192.0.2.64") == "192.0.2.64/26");
    CHECK(found(list, "192.0.2.127") == "192.0.2.64/26");
    CHECK(found(list, "192.0.2.128") == "none");
    CHECK(found(list, "0.0.0.0") == "none");
    CHECK(found(list, "255.255.255.255") == "none");
}

TEST_CASE("explicit /32 and /128 entries are hosts", "[blocklist]") {
    const Blocklist list = load("192.0.2.9/32\n2001:db8::9/128\n192.0.2.9\n");
    CHECK(list.size() == 2);
    CHECK(found(list, "192.0.2.9") == "192.0.2.9/32");
    CHECK(found(list, "192.0.2.10") == "none");
    CHECK(found(list, "2001:db8::9") == "2001:db8::9/128");
    CHECK(found(list, "2001:db8::a") == "none");
}

TEST_CASE("the ends of the address space and /0 are listed", "[blocklist]") {
    const Blocklist edges =
        load("0.0.0.0\n255.255.255.255\n::\nffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n");
    CHECK(edges.size() == 4);
    CHECK(found(edges, "0.0.0.0") == "0.0.0.0/32");
    CHECK(found(edges, "255.255.255.255") == "255.255.255.255/32");
    CHECK(found(edges, "::") == "::/128");
    CHECK(found(edges, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") ==
          "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128");
    CHECK(found(edges, "0.0.0.1") == "none");

    const Blocklist everything = load("0.0.0.0/0\n192.0.2.0/24\n::/0\n");
    CHECK(everything.size() == 2);
    CHECK(found(everything, "255.255.255.255") == "0.0.0.0/0");
    CHECK(found(everything, "2001:db8::1") == "::/0");
}

TEST_CASE("both families in one list are found", "[blocklist]") {
    const Blocklist list = load("150::/16\n1.0.0.0/8\n");
    CHECK(found(list, "1.200.0.1") == "1.0.0.0/8");
    CHECK(found(list, "150:1::1") == "150::/16");
    CHECK(found(list, "2.0.0.1") == "none");
    CHECK(found(list, "151::1") == "none");
    CHECK(found(list, "::1.200.0.1") == "none");
}

}  // namespace
}  // namespace marmot::flows
