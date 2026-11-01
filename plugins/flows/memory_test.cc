#include <malloc.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "flows/flow_record.h"
#include "flows/flow_stats.h"
#include "tests/scenarios/scenario.h"

namespace marmot::flows {
namespace {

using ::marmot::test::ip;
using ::marmot::test::mac;
using ::marmot::test::Scenario;

/// The most that the full state may take on the heap. It is host only, because mallinfo2() is
/// a feature of glibc, which the routers do not have.
constexpr size_t kBound = size_t{5} * 1024 * 1024;

TEST_CASE("the full state stays under its bound", "[flow_stats]") {
    Scenario scenario;
    constexpr int kDevices = 64;
    for (int i = 0; i < kDevices; ++i) {
        const auto last = static_cast<uint8_t>(100 + i);
        scenario.core->inventory.neighborSeen(mac(last), ip("192.168.1." + std::to_string(last)),
                                              "br-lan");
    }
    const size_t before = mallinfo2().uordblks;
    auto stats = std::make_unique<FlowStats>();
    std::vector<FlowRecord> records;
    // 40 peers and 40 services fill the tables, and every peer gets 3 names of the longest size.
    for (int hour = 0; hour < 24; ++hour) {
        for (int i = 0; i < kDevices; ++i) {
            records.clear();
            for (int peer = 0; peer < 40; ++peer) {
                FlowRecord record;
                record.src_mac = mac(static_cast<uint8_t>(100 + i));
                record.dst_mac = mac(1);
                record.src_ip = ip("192.168.1." + std::to_string(100 + i));
                record.dst_ip = ip("10.0.0." + std::to_string(peer + 1));
                record.protocol = kTcp;
                record.tcp_syn_size = 60;
                record.dst_port = static_cast<uint16_t>(100 + peer);
                record.bytes = 100;
                record.bytes_rev = 100;
                record.tls_sni = std::string(63, static_cast<char>('a' + (hour % 3))) +
                                 std::to_string(peer % 10);
                records.push_back(record);
            }
            stats->add(scenario.core->inventory, records, TimePoint(std::chrono::hours(hour)));
        }
    }
    records.clear();
    const size_t grown = mallinfo2().uordblks - before;
    WARN("heap growth of the full state: " << grown << " bytes");
    CHECK(grown < kBound);
    CHECK(stats->summary(mac(100), TimePoint(std::chrono::hours(23))).has_value());
}

}  // namespace
}  // namespace marmot::flows
