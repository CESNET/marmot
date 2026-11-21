#include "flows/stats_reply.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "flows/flow_record.h"
#include "flows/flow_stats.h"
#include "flows/test_inventory.h"
#include "openwrt/blob.h"
#include "tests/support/blob_path.h"
#include "tests/support/manual_clock.h"

namespace marmot::flows {
namespace {

using ::marmot::test::hasAt;
using ::marmot::test::itemsAt;
using ::marmot::test::ManualClock;
using ::marmot::test::numberAt;
using ::marmot::test::stringAt;
using std::chrono::seconds;

TEST_CASE("a summary is serialized with its totals, peers and services", "[stats_reply]") {
    // The wall clock is 1000 seconds ahead of the monotonic one.
    const ManualClock clock(Clock::MonotonicTime{} + seconds{500},
                            Clock::WallTime{} + seconds{1500});
    FlowStats::Summary summary;
    summary.since = TimePoint{} + seconds{100};
    summary.inside = {
        .records = 3, .sent = 30, .received = 300, .packets_sent = 4, .packets_received = 5};
    summary.outside = {.records = 1, .sent = 10, .received = 20};
    summary.peers.push_back({.row = {.error = 5,
                                     .sent = 100,
                                     .received = 200,
                                     .records = 4,
                                     .key = IpAddr::parse("10.0.0.1").value_or(IpAddr{})},
                             .names = {"a.example", "b.example"}});
    summary.services.push_back(
        {.error = 0, .sent = 7, .received = 8, .records = 2, .key = {.protocol = 17, .port = 53}});

    BlobBuilder out;
    addStatsSummary(out, summary, clock);
    const BlobView view = out.view();
    CHECK(numberAt(view, {"stats", "since"}) == 1100);
    CHECK(numberAt(view, {"stats", "inside", "records"}) == 3);
    CHECK(numberAt(view, {"stats", "inside", "received"}) == 300);
    CHECK(numberAt(view, {"stats", "outside", "sent"}) == 10);
    CHECK(numberAt(view, {"stats", "inside", "packets_sent"}) == 4);
    CHECK(numberAt(view, {"stats", "inside", "packets_received"}) == 5);
    CHECK(numberAt(view, {"stats", "outside", "packets_sent"}) == 0);
    const auto peers = itemsAt(view, {"stats", "peers"});
    REQUIRE(peers.size() == 1);
    CHECK(stringAt(peers[0], {"ip"}) == "10.0.0.1");
    CHECK(itemsAt(peers[0], {"names"}).size() == 2);
    CHECK(numberAt(peers[0], {"estimate"}) == 305);
    CHECK(numberAt(peers[0], {"error"}) == 5);
    CHECK(numberAt(peers[0], {"records"}) == 4);
    const auto services = itemsAt(view, {"stats", "services"});
    REQUIRE(services.size() == 1);
    CHECK(stringAt(services[0], {"protocol"}) == "udp");
    CHECK(numberAt(services[0], {"port"}) == 53);
    CHECK(numberAt(services[0], {"estimate"}) == 15);
}

TEST_CASE("the hours are serialized newest first with the bounds of full tables", "[stats_reply]") {
    const ManualClock clock(Clock::MonotonicTime{} + seconds{500},
                            Clock::WallTime{} + seconds{1500});
    std::vector<FlowStats::HourSummary> hours(2);
    hours[0].start = TimePoint{} + seconds{3600};
    hours[0].inside = {
        .records = 2, .sent = 5, .received = 6, .packets_sent = 7, .packets_received = 8};
    hours[0].peers.push_back({.row = {.error = 3,
                                      .sent = 10,
                                      .received = 20,
                                      .records = 1,
                                      .key = IpAddr::parse("192.168.1.5").value_or(IpAddr{})},
                              .inside = true});
    hours[0].services.push_back(
        {.error = 0, .sent = 1, .received = 2, .records = 1, .key = {.protocol = 6, .port = 443}});
    hours[0].open_ports = {22, 8080};
    hours[0].peers_min_estimate = 33;
    hours[1].start = TimePoint{};

    BlobBuilder out;
    addHours(out, hours, TimePoint{} + seconds{7300}, clock);
    const BlobView view = out.view();
    // The current hour is the whole hour of the time, and the newest hour with data may be older.
    CHECK(numberAt(view, {"current"}) == 8200);
    const auto items = itemsAt(view, {"hours"});
    REQUIRE(items.size() == 2);
    CHECK(numberAt(items[0], {"start"}) == 4600);
    CHECK(numberAt(items[0], {"inside", "sent"}) == 5);
    CHECK(numberAt(items[0], {"inside", "packets_sent"}) == 7);
    const auto ports = itemsAt(items[0], {"open_ports"});
    REQUIRE(ports.size() == 2);
    CHECK(numberAt(ports[0], {}) == 22);
    CHECK(numberAt(ports[1], {}) == 8080);
    CHECK(itemsAt(items[1], {"open_ports"}).empty());
    CHECK(hasAt(items[1], {"open_ports"}));
    CHECK(numberAt(items[0], {"inside", "packets_received"}) == 8);
    CHECK(numberAt(items[0], {"outside", "records"}) == 0);
    CHECK(numberAt(items[0], {"peers_min_estimate"}) == 33);
    CHECK_FALSE(hasAt(items[0], {"services_min_estimate"}));
    const auto peers = itemsAt(items[0], {"peers"});
    REQUIRE(peers.size() == 1);
    CHECK(stringAt(peers[0], {"ip"}) == "192.168.1.5");
    CHECK(stringAt(peers[0], {"location"}) == "inside");
    CHECK(numberAt(peers[0], {"estimate"}) == 33);
    CHECK(numberAt(peers[0], {"error"}) == 3);
    CHECK_FALSE(hasAt(peers[0], {"names"}));
    const auto services = itemsAt(items[0], {"services"});
    REQUIRE(services.size() == 1);
    CHECK(stringAt(services[0], {"protocol"}) == "tcp");
    CHECK(numberAt(services[0], {"port"}) == 443);
    CHECK(itemsAt(items[1], {"peers"}).empty());
    CHECK_FALSE(hasAt(items[1], {"peers_min_estimate"}));

    BlobBuilder none;
    addHours(none, {}, TimePoint{} + seconds{100}, clock);
    CHECK(numberAt(none.view(), {"current"}) == 1000);
    CHECK(itemsAt(none.view(), {"hours"}).empty());
    CHECK(hasAt(none.view(), {"hours"}));
}

/// Returns the JSON size of the reply for 24 full hours of one device, with peers whose addresses
/// are @p address_prefix and a number.
size_t fullReplySize(const std::string& address_prefix) {
    test::BareInventory env;
    env.addDevice(12);
    FlowStats stats;
    for (int hour = 0; hour < 24; ++hour) {
        std::vector<FlowRecord> records;
        // 40 peers and 40 services fill both tables of the hour.
        for (int peer = 0; peer < 40; ++peer) {
            FlowRecord record;
            record.src_mac = test::deviceMac(12);
            record.dst_mac = test::deviceMac(1);
            record.src_ip = test::address("192.168.1.12");
            record.dst_ip = test::address(address_prefix + std::to_string(peer + 1));
            record.protocol = kTcp;
            record.tcp_syn_size = 60;
            record.dst_port = static_cast<uint16_t>(10000 + peer);
            record.bytes = 123456789;
            record.bytes_rev = 987654321;
            records.push_back(record);
        }
        stats.add(env.inventory, records, TimePoint(std::chrono::hours(hour)));
    }
    const TimePoint now(std::chrono::hours(23));
    const auto hours = stats.hours(env.inventory, test::deviceMac(12), now);
    REQUIRE(hours.size() == 24);
    REQUIRE(hours[0].peers_min_estimate.has_value());
    BlobBuilder out;
    addHours(out, hours, now, ManualClock());
    return out.toJson().size();
}

TEST_CASE("the reply of 24 full hours has a known size", "[stats_reply]") {
    const size_t ipv4 = fullReplySize("10.0.0.");
    const size_t ipv6 = fullReplySize("2001:db8:1234:5678:9abc:def0:1234:");
    WARN("JSON size of a full reply: " << ipv4 << " bytes with IPv4 peers, " << ipv6
                                       << " bytes with IPv6 peers");
    CHECK(ipv4 > 100000);
    CHECK(ipv6 < 1024 * 1024);
}

}  // namespace
}  // namespace marmot::flows
