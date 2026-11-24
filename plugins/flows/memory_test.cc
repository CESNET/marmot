#include <malloc.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "flows/blocklist.h"
#include "flows/flow_record.h"
#include "flows/flow_stats.h"
#include "flows/scan_detector.h"
#include "tests/scenarios/scenario.h"

namespace marmot::flows {
namespace {

using ::marmot::test::ip;
using ::marmot::test::mac;
using ::marmot::test::Scenario;

/// The most that the full state may take on the heap. It is host only, because mallinfo2() is
/// a feature of glibc, which the routers do not have.
constexpr size_t kBound = size_t{5} * 1024 * 1024;

/// The most that a full budget of the scan detector may take on the heap, with a good margin on
/// what it took when it was measured, a little over 1 MiB.
constexpr size_t kScanBound = size_t{1536} * 1024;

/// How many devices sweep the network in the test of the scan detector, more than the budget
/// has shares of kMaxEntriesPerSource.
constexpr size_t kSweepers = 8;

/// The most entries that a list may hold, which the longest addresses fill.
constexpr size_t kBlocklistEntries = 131072;

/// The room that the heap needs beyond the entries, for the allocator.
constexpr size_t kBlocklistSlack = size_t{64} * 1024;

/// Returns the bytes that are allocated, with the large blocks that malloc() maps on their own.
size_t allocatedBytes() {
    const struct mallinfo2 info = mallinfo2();
    return info.uordblks + info.hblkhd;
}

/// Returns @p count different IPv6 prefixes, one on each line.
std::string ipv6Lines(size_t count) {
    std::string text;
    for (size_t i = 0; i < count; ++i) {
        text += std::format("2001:db8:{:x}:{:x}::/64\n", i >> 16U, i & 0xFFFFU);
    }
    return text;
}

TEST_CASE("the most entries of IPv6 prefixes stay under their bound, also while replaced",
          "[blocklist]") {
    const std::string text = ipv6Lines(kBlocklistEntries);
    constexpr size_t kEntryBytes = kBlocklistEntries * sizeof(IpPrefix);
    const size_t before = allocatedBytes();
    auto list = Blocklist::parse(text, kBlocklistEntries);
    REQUIRE(list.has_value());
    CHECK(list->size() == kBlocklistEntries);
    const size_t loaded = allocatedBytes() - before;
    WARN("heap growth of the loaded list: " << loaded << " bytes");
    CHECK(loaded < kEntryBytes + kBlocklistSlack);

    // The new list is read while the old one is still there.
    auto replacement = Blocklist::parse(text, kBlocklistEntries);
    REQUIRE(replacement.has_value());
    const size_t replaced = allocatedBytes() - before;
    WARN("heap growth while the list is replaced: " << replaced << " bytes");
    CHECK(replaced < (2 * kEntryBytes) + kBlocklistSlack);
    list = std::move(replacement);
    CHECK(allocatedBytes() - before < kEntryBytes + kBlocklistSlack);
}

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

TEST_CASE("a full budget of the scan detector stays under its bound", "[scan]") {
    Scenario scenario;
    for (size_t i = 0; i < kSweepers; ++i) {
        const auto last = static_cast<uint8_t>(100 + i);
        scenario.core->inventory.neighborSeen(mac(last), ip("192.168.1." + std::to_string(last)),
                                              "br-lan");
    }
    const size_t before = mallinfo2().uordblks;
    auto detector = std::make_unique<ScanDetector>();
    detector->setThresholds(
        ScanThresholds{.ports = 1000, .hosts_inside = 1000, .hosts_outside = 1000});
    // The worst case is a list for each entry: a new host and a new port for every probe, so that
    // a probe makes a vertical and a horizontal list of one entry each. Every device sends three
    // times the budget, so most probes find no room, and they must not make a list or a source.
    for (size_t source = 0; source < kSweepers; ++source) {
        std::vector<FlowRecord> records;
        records.reserve(3 * ScanDetector::kMaxEntries);
        for (size_t i = 0; i < 3 * ScanDetector::kMaxEntries; ++i) {
            FlowRecord record;
            record.src_mac = mac(static_cast<uint8_t>(100 + source));
            record.dst_mac = mac(1);
            record.src_ip = ip("192.168.1." + std::to_string(100 + source));
            record.dst_ip =
                ip("10.0." + std::to_string(i / 100) + "." + std::to_string((i % 100) + 1));
            record.dst_port = static_cast<uint16_t>(i + 1);
            record.protocol = kTcp;
            record.tcp_syn_size = 60;
            records.push_back(record);
        }
        detector->add(scenario.core->inventory, records, TimePoint(std::chrono::hours(1)));
    }
    const size_t grown = mallinfo2().uordblks - before;
    WARN("heap growth of the full scan detector: " << grown << " bytes");
    CHECK(detector->entries() == ScanDetector::kMaxEntries);
    CHECK(detector->untracked() > 0);
    CHECK(grown < kScanBound);
}

}  // namespace
}  // namespace marmot::flows
