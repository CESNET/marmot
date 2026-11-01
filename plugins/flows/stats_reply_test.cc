#include "flows/stats_reply.h"

#include <chrono>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "flows/flow_stats.h"
#include "openwrt/blob.h"
#include "tests/support/blob_path.h"
#include "tests/support/manual_clock.h"

namespace marmot::flows {
namespace {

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
    summary.inside = {.records = 3, .sent = 30, .received = 300};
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

}  // namespace
}  // namespace marmot::flows
