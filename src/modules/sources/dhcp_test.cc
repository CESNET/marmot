#include "modules/sources/dhcp.h"

#include <optional>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"

namespace marmot {
namespace {

TEST_CASE("a lease line gives the lease", "[dhcp]") {
    const auto parsed =
        parseLeaseLine("1793000000 02:5a:11:22:33:44 192.168.1.200 marmot-test-client1 01:02:5a");
    REQUIRE(parsed.has_value());
    const LeaseLine lease = parsed.value_or(LeaseLine{});
    CHECK(lease.expiry_epoch == 1793000000);
    CHECK(lease.mac.toString() == "02:5a:11:22:33:44");
    CHECK(lease.ip.toString() == "192.168.1.200");
    CHECK(lease.hostname == "marmot-test-client1");
    CHECK(lease.client_id == "01:02:5a");
}

TEST_CASE("a star stands for no hostname and no client ID", "[dhcp]") {
    const auto parsed = parseLeaseLine("0 02:5a:11:22:33:44 192.168.1.200 * *");
    REQUIRE(parsed.has_value());
    const LeaseLine lease = parsed.value_or(LeaseLine{});
    CHECK(lease.expiry_epoch == 0);
    CHECK(lease.hostname.empty());
    CHECK(lease.client_id.empty());
}

TEST_CASE("a line that is not an IPv4 lease gives nothing", "[dhcp]") {
    CHECK_FALSE(parseLeaseLine("").has_value());
    CHECK_FALSE(parseLeaseLine("duid 00:01:00:01:2a:3b:4c:5d:02:5a:11:22:33:44").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 1234 fd00::5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 02:5a:11:22:33:44 fd00::5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 02:5a:11:22:33:44 192.168.1.5 host").has_value());
    CHECK_FALSE(parseLeaseLine("soon 02:5a:11:22:33:44 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("-5 02:5a:11:22:33:44 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("12x 02:5a:11:22:33:44 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 not-a-mac 192.168.1.5 host *").has_value());
    CHECK_FALSE(parseLeaseLine("1793000000 02:5a:11:22:33:44 300.1.1.1 host *").has_value());
}

}  // namespace
}  // namespace marmot
