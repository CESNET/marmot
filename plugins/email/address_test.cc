#include "email/address.h"

#include <string>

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

}  // namespace
}  // namespace marmot::email
