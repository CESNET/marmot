#include "email/address.h"

#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace marmot::email {
namespace {

TEST_CASE("a host name is labels of letters, digits and hyphens", "[address]") {
    CHECK(validHostName("router"));
    CHECK(validHostName("smtp.example.com"));
    CHECK(validHostName("a-b.c1"));
    CHECK(validHostName("1.2.3.4"));
    CHECK(validHostName("A"));
    CHECK_FALSE(validHostName(""));
    CHECK_FALSE(validHostName("."));
    CHECK_FALSE(validHostName("a..b"));
    CHECK_FALSE(validHostName(".a"));
    CHECK_FALSE(validHostName("a."));
    CHECK_FALSE(validHostName("-a"));
    CHECK_FALSE(validHostName("a-"));
    CHECK_FALSE(validHostName("a-.b"));
    CHECK_FALSE(validHostName("a_b"));
    CHECK_FALSE(validHostName("a b"));
    CHECK_FALSE(validHostName("h\xc3\xa9"));
    CHECK_FALSE(validHostName("[127.0.0.1]"));
}

TEST_CASE("the limits of a host name are 63 bytes a label and 253 in all", "[address]") {
    CHECK(validHostName(std::string(63, 'a')));
    CHECK_FALSE(validHostName(std::string(64, 'a')));
    const std::string label(63, 'a');
    CHECK(validHostName(label + "." + label + "." + label + "." + std::string(61, 'b')));
    CHECK_FALSE(validHostName(label + "." + label + "." + label + "." + std::string(62, 'b')));
}

TEST_CASE("a server is a host name and not an address", "[address]") {
    CHECK(validServer("smtp.example.com"));
    CHECK(validServer("localhost"));
    CHECK(validServer("mail1"));
    CHECK_FALSE(validServer(""));
    CHECK_FALSE(validServer("192.0.2.1"));
    CHECK_FALSE(validServer("999.1.1.1"));
    CHECK_FALSE(validServer("127.1"));
    CHECK_FALSE(validServer("2130706433"));
    CHECK_FALSE(validServer("a.1"));
    CHECK(validServer("1a"));
    CHECK(validServer("1.example"));
    CHECK_FALSE(validServer("2001:db8::1"));
    CHECK_FALSE(validServer("::1"));
    CHECK_FALSE(validServer("[::1]"));
    CHECK_FALSE(validServer("host:25"));
    CHECK_FALSE(validServer("a b"));
}

TEST_CASE("an address is a dot-atom, an at sign and a host name", "[address]") {
    for (const std::string& address :
         std::vector<std::string>{"a@b.c", "first.last@example.com", "a+tag@example.com",
                                  "a@localhost", "!#$%&'*+/=?^_`{|}~-@x.y", "1@2.3", "A.B@C.D"}) {
        CHECK(validAddress(address));
    }
    for (const std::string& address : std::vector<std::string>{"",
                                                               "a",
                                                               "@b.c",
                                                               "a@",
                                                               "a@@b.c",
                                                               "a@b@c.d",
                                                               "a b@c.d",
                                                               ".a@b.c",
                                                               "a.@b.c",
                                                               "a..b@c.d",
                                                               "a@-b.c",
                                                               "a@b-.c",
                                                               "a@b..c",
                                                               "a@b_c.d",
                                                               "\"q\"@b.c",
                                                               "a@[1.2.3.4]",
                                                               "a(b)@c.d",
                                                               "a,b@c.d",
                                                               "a:b@c.d",
                                                               "a;b@c.d",
                                                               "<a@b.c>",
                                                               "a@b.c ",
                                                               " a@b.c",
                                                               "a\r\n@b.c",
                                                               "a@b.c\r\n",
                                                               "\xc3\xa9@b.c",
                                                               "a@b.\xc3\xa9",
                                                               "a\\b@c.d"}) {
        CHECK_FALSE(validAddress(address));
    }
}

TEST_CASE("an address is at most 254 bytes, 64 of them in the local part", "[address]") {
    CHECK(validAddress(std::string(64, 'a') + "@example.com"));
    CHECK_FALSE(validAddress(std::string(65, 'a') + "@example.com"));
    const std::string label(63, 'd');
    const std::string domain189 = label + "." + label + "." + std::string(61, 'd');
    CHECK(validAddress(std::string(64, 'a') + "@" + domain189));
    CHECK_FALSE(validAddress(std::string(64, 'a') + "@" + domain189 + "d"));
    CHECK_FALSE(
        validAddress("a@" + label + "." + label + "." + label + "." + std::string(62, 'd')));
}

}  // namespace
}  // namespace marmot::email
