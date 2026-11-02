#include "snmp/oid.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace marmot::snmp {
namespace {

Oid oid(std::string_view dotted) {
    const auto parsed = Oid::parse(dotted);
    REQUIRE(parsed.has_value());
    return parsed.value_or(Oid{});
}

TEST_CASE("an OID is parsed from dotted text", "[oid]") {
    CHECK(oid("1.3.6.1.2.1.1.5.0").ids == std::vector<uint32_t>{1, 3, 6, 1, 2, 1, 1, 5, 0});
    CHECK(oid("4294967295").ids == std::vector<uint32_t>{4294967295U});
}

TEST_CASE("text that is not an OID is not parsed", "[oid]") {
    CHECK_FALSE(Oid::parse("").has_value());
    CHECK_FALSE(Oid::parse(".").has_value());
    CHECK_FALSE(Oid::parse(".1.3").has_value());
    CHECK_FALSE(Oid::parse("1.3.").has_value());
    CHECK_FALSE(Oid::parse("1..3").has_value());
    CHECK_FALSE(Oid::parse("1.x").has_value());
    CHECK_FALSE(Oid::parse("1.-3").has_value());
    CHECK_FALSE(Oid::parse("1.+3").has_value());
    CHECK_FALSE(Oid::parse("1.3 ").has_value());
    CHECK_FALSE(Oid::parse("1.4294967296").has_value());
}

TEST_CASE("an OID has at most kMaxOidLength sub-identifiers", "[oid]") {
    std::string text = "1";
    for (size_t i = 1; i < kMaxOidLength; ++i) {
        text += ".1";
    }
    CHECK(Oid::parse(text).has_value());
    CHECK_FALSE(Oid::parse(text + ".1").has_value());
}

TEST_CASE("OIDs are ordered like the MIB", "[oid]") {
    const Oid column = oid("1.3.6.1.2.1.2.2.1.2");
    const Oid row = oid("1.3.6.1.2.1.2.2.1.2.10");
    const Oid next = oid("1.3.6.1.2.1.2.2.1.3");
    CHECK(column < row);
    CHECK(row < next);
    CHECK(oid("1.3.6.1.2.1.2.2.1.2.9") < oid("1.3.6.1.2.1.2.2.1.2.10"));
    CHECK(column == oid("1.3.6.1.2.1.2.2.1.2"));
}

TEST_CASE("startsWith tells a row from another column", "[oid]") {
    const Oid column = oid("1.3.6.1.2.1.2.2.1.2");
    CHECK(oid("1.3.6.1.2.1.2.2.1.2.10").startsWith(column));
    CHECK(column.startsWith(column));
    CHECK(column.startsWith(Oid{}));
    CHECK_FALSE(oid("1.3.6.1.2.1.2.2.1.3.10").startsWith(column));
    CHECK_FALSE(oid("1.3.6.1.2.1.2.2.1").startsWith(column));
    CHECK_FALSE(oid("1.3.6.1.2.1.2.2.1.20").startsWith(column));
}

}  // namespace
}  // namespace marmot::snmp
