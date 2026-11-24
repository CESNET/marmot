#include "core/address.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

// The helpers stop the test on a parse error.
MacAddr mac(std::string_view text) {
    const std::optional<MacAddr> parsed = MacAddr::parse(text);
    REQUIRE(parsed.has_value());
    return parsed.value_or(MacAddr{});
}

IpAddr ip(std::string_view text) {
    const std::optional<IpAddr> parsed = IpAddr::parse(text);
    REQUIRE(parsed.has_value());
    return parsed.value_or(IpAddr{});
}

IpPrefix prefix(std::string_view text) {
    const std::optional<IpPrefix> parsed = IpPrefix::parse(text);
    REQUIRE(parsed.has_value());
    return parsed.value_or(IpPrefix{});
}

TEST_CASE("MacAddr parses the colon form in either case", "[address]") {
    const MacAddr parsed = mac("AA:bb:0c:D1:e2:F3");
    CHECK(parsed.bytes == std::array<uint8_t, 6>{0xaa, 0xbb, 0x0c, 0xd1, 0xe2, 0xf3});
    CHECK(parsed.toString() == "aa:bb:0c:d1:e2:f3");
}

TEST_CASE("MacAddr rejects other forms", "[address]") {
    CHECK_FALSE(MacAddr::parse("").has_value());
    CHECK_FALSE(MacAddr::parse("aa:bb:cc:dd:ee").has_value());
    CHECK_FALSE(MacAddr::parse("aa:bb:cc:dd:ee:ff:00").has_value());
    CHECK_FALSE(MacAddr::parse("aa-bb-cc-dd-ee-ff").has_value());
    CHECK_FALSE(MacAddr::parse("aabb.ccdd.eeff").has_value());
    CHECK_FALSE(MacAddr::parse("aa:bb:cc:dd:ee:fg").has_value());
    CHECK_FALSE(MacAddr::parse("a:bb:cc:dd:ee:ff1").has_value());
    CHECK_FALSE(MacAddr::parse(" a:bb:cc:dd:ee:ff").has_value());
}

TEST_CASE("MacAddr detects locally administered addresses", "[address]") {
    CHECK(mac("02:00:00:00:00:01").locallyAdministered());
    CHECK(mac("da:a1:19:00:00:00").locallyAdministered());
    CHECK_FALSE(mac("00:11:22:33:44:55").locallyAdministered());
    // The multicast bit is not the local bit.
    CHECK_FALSE(mac("01:00:5e:00:00:01").locallyAdministered());
}

TEST_CASE("MacAddr is ordered by its bytes", "[address]") {
    CHECK(mac("00:00:00:00:00:01") < mac("00:00:00:00:01:00"));
    CHECK(mac("aa:00:00:00:00:00") == mac("AA:00:00:00:00:00"));
}

TEST_CASE("IpAddr parses and formats both families", "[address]") {
    const IpAddr v4 = ip("192.168.1.10");
    CHECK_FALSE(v4.v6);
    CHECK(v4.bytes[0] == 192);
    CHECK(v4.bytes[4] == 0);
    CHECK(v4.toString() == "192.168.1.10");

    const IpAddr v6 = ip("2001:DB8::1");
    CHECK(v6.v6);
    CHECK(v6.toString() == "2001:db8::1");
}

TEST_CASE("IpAddr keeps a v4-mapped IPv6 address as IPv6", "[address]") {
    const IpAddr mapped = ip("::ffff:192.168.1.10");
    CHECK(mapped.v6);
    CHECK(mapped != ip("192.168.1.10"));
    CHECK(mapped.toString() == "::ffff:192.168.1.10");
}

TEST_CASE("IpAddr rejects malformed text", "[address]") {
    CHECK_FALSE(IpAddr::parse("").has_value());
    CHECK_FALSE(IpAddr::parse("192.168.1").has_value());
    CHECK_FALSE(IpAddr::parse("256.1.1.1").has_value());
    CHECK_FALSE(IpAddr::parse("1.1.1.1 ").has_value());
    CHECK_FALSE(IpAddr::parse("fe80::1%eth0").has_value());
    CHECK_FALSE(IpAddr::parse("host.example").has_value());
    CHECK_FALSE(IpAddr::parse(std::string_view("192.0.2.1\0zz", 12)).has_value());
    CHECK_FALSE(IpAddr::parse(std::string_view("2001:db8::1\0", 12)).has_value());
    CHECK_FALSE(IpPrefix::parse(std::string_view("192.0.2.0\0"
                                                 "4/2",
                                                 13))
                    .has_value());
    CHECK_FALSE(IpAddr::parse(std::string(100, '1')).has_value());
}

TEST_CASE("IpAddr orders addresses of the same family by value", "[address]") {
    CHECK(ip("10.0.0.2") < ip("10.0.0.10"));
    CHECK(ip("10.0.0.1") == ip("10.0.0.1"));
}

TEST_CASE("IpPrefix parses and keeps the host bits", "[address]") {
    const IpPrefix parsed = prefix("192.168.1.1/24");
    CHECK(parsed.addr == ip("192.168.1.1"));
    CHECK(parsed.len == 24);
    CHECK(parsed.toString() == "192.168.1.1/24");
    CHECK(prefix("fd00::1/64").toString() == "fd00::1/64");
}

TEST_CASE("IpPrefix rejects bad lengths", "[address]") {
    CHECK_FALSE(IpPrefix::parse("192.168.1.0").has_value());
    CHECK_FALSE(IpPrefix::parse("192.168.1.0/").has_value());
    CHECK_FALSE(IpPrefix::parse("192.168.1.0/33").has_value());
    CHECK_FALSE(IpPrefix::parse("192.168.1.0/-1").has_value());
    CHECK_FALSE(IpPrefix::parse("192.168.1.0/24x").has_value());
    CHECK_FALSE(IpPrefix::parse("fd00::/129").has_value());
    CHECK_FALSE(IpPrefix::parse("/24").has_value());
    CHECK(IpPrefix::parse("0.0.0.0/0").has_value());
    CHECK(IpPrefix::parse("fd00::/128").has_value());
}

TEST_CASE("IpPrefix::contains compares only the prefix bits", "[address]") {
    const IpPrefix lan = prefix("192.168.1.1/24");
    CHECK(lan.contains(ip("192.168.1.200")));
    CHECK(lan.contains(ip("192.168.1.1")));
    CHECK_FALSE(lan.contains(ip("192.168.2.1")));

    const IpPrefix odd = prefix("10.0.0.0/13");
    CHECK(odd.contains(ip("10.7.255.255")));
    CHECK_FALSE(odd.contains(ip("10.8.0.0")));

    CHECK(prefix("0.0.0.0/0").contains(ip("8.8.8.8")));
    CHECK(prefix("1.2.3.4/32").contains(ip("1.2.3.4")));
    CHECK_FALSE(prefix("1.2.3.4/32").contains(ip("1.2.3.5")));
}

TEST_CASE("IpPrefix::contains treats an oversized length as the maximum", "[address]") {
    // A prefix can be built with any length, so contains() must not read past the address.
    IpPrefix v4 = prefix("1.2.3.4/32");
    v4.len = 255;
    CHECK(v4.contains(ip("1.2.3.4")));
    CHECK_FALSE(v4.contains(ip("1.2.3.5")));
    IpPrefix v6 = prefix("fd00::1/128");
    v6.len = 255;
    CHECK(v6.contains(ip("fd00::1")));
    CHECK_FALSE(v6.contains(ip("fd00::2")));
}

TEST_CASE("IpPrefix::contains is false across families", "[address]") {
    CHECK_FALSE(prefix("0.0.0.0/0").contains(ip("::1")));
    CHECK_FALSE(prefix("::/0").contains(ip("1.2.3.4")));
    CHECK(prefix("fd00:1::/32").contains(ip("fd00:1:2::9")));
    CHECK_FALSE(prefix("fd00:1::/32").contains(ip("fd00:2::9")));
}

TEST_CASE("IpAddr detects IPv6 link-local addresses", "[address]") {
    const auto addr = [](std::string_view text) { return IpAddr::parse(text).value_or(IpAddr{}); };
    CHECK(addr("fe80::1").isLinkLocalV6());
    CHECK(addr("febf::1").isLinkLocalV6());
    CHECK_FALSE(addr("fec0::1").isLinkLocalV6());
    CHECK_FALSE(addr("fd00::1").isLinkLocalV6());
    CHECK_FALSE(addr("254.128.0.1").isLinkLocalV6());
}

}  // namespace
}  // namespace marmot
