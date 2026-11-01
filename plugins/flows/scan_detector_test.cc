#include "flows/scan_detector.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "flows/flow_record.h"
#include "flows/test_inventory.h"

namespace marmot::flows {
namespace {

using std::chrono::minutes;
using std::chrono::seconds;
using test::address;
using test::BareInventory;
using test::deviceMac;

/// The time @p offset after the start of the tests.
TimePoint at(Duration offset) { return TimePoint(std::chrono::hours(1000)) + offset; }

/// Returns a failed attempt to connect from the device 12 to @p host on @p port.
FlowRecord probe(std::string_view host, uint16_t port) {
    FlowRecord flow;
    flow.src_mac = deviceMac(12);
    flow.dst_mac = deviceMac(1);
    flow.src_ip = address("192.168.1.12");
    flow.dst_ip = address(host);
    flow.src_port = 40000;
    flow.dst_port = port;
    flow.protocol = kTcp;
    flow.tcp_syn_size = 60;
    return flow;
}

/// A detector on an Inventory with the device 12, with small thresholds.
struct Env {
    Env() {
        inventory.addDevice(12);
        detector.setThresholds(ScanThresholds{.ports = 5, .hosts_inside = 3, .hosts_outside = 4});
    }

    /// Feeds one flow at @p now and returns the findings.
    std::vector<ScanFinding> add(const FlowRecord& flow, Duration now) {
        return detector.add(inventory.inventory, std::vector<FlowRecord>{flow}, at(now));
    }

    /// Probes the ports from 1 of @p host at @p now, @p count of them, and returns how many
    /// findings came.
    size_t ports(std::string_view host, uint16_t first, uint16_t count, Duration now) {
        size_t findings = 0;
        for (uint16_t port = first; port < first + count; ++port) {
            findings += add(probe(host, port), now).size();
        }
        return findings;
    }

    BareInventory inventory;  ///< The Inventory with the device 12.
    ScanDetector detector;    ///< The detector under test.
};

TEST_CASE("the thresholds have defaults", "[scan]") {
    const ScanThresholds defaults;
    CHECK(defaults.ports == 50);
    CHECK(defaults.hosts_inside == 10);
    CHECK(defaults.hosts_outside == 30);
}

TEST_CASE("many ports of one host are a vertical scan at the threshold", "[scan]") {
    Env env;
    CHECK(env.ports("10.0.0.1", 1, 4, seconds{0}) == 0);
    const auto findings = env.add(probe("10.0.0.1", 5), seconds{1});
    REQUIRE(findings.size() == 1);
    CHECK(findings[0].kind == ScanKind::kVertical);
    CHECK(findings[0].source == deviceMac(12));
    CHECK(findings[0].host == address("10.0.0.1"));
    CHECK(findings[0].count == 5);
}

TEST_CASE("one port below the threshold is no scan", "[scan]") {
    Env env;
    CHECK(env.ports("10.0.0.1", 1, 4, seconds{0}) == 0);
    // The ports of another host do not add up.
    CHECK(env.ports("10.0.0.2", 1, 4, seconds{1}) == 0);
}

TEST_CASE("one port on many hosts is a horizontal scan, inside and outside apart", "[scan]") {
    Env env;
    // Two inside hosts and three outside ones for the same port are below both thresholds.
    size_t early = 0;
    for (const char* host : {"192.168.1.20", "192.168.1.21", "10.0.0.1", "10.0.0.2", "10.0.0.3"}) {
        early += env.add(probe(host, 23), seconds{0}).size();
    }
    CHECK(early == 0);
    // The third inside host reaches the inside threshold, and only that.
    auto findings = env.add(probe("192.168.1.22", 23), seconds{1});
    REQUIRE(findings.size() == 1);
    CHECK(findings[0].kind == ScanKind::kHorizontal);
    CHECK(findings[0].inside);
    CHECK(findings[0].port == 23);
    CHECK(findings[0].count == 3);
    // The fourth outside host reaches the outside threshold.
    findings = env.add(probe("10.0.0.4", 23), seconds{2});
    REQUIRE(findings.size() == 1);
    CHECK(findings[0].inside == false);
    CHECK(findings[0].count == 4);
}

TEST_CASE("another port is another horizontal list", "[scan]") {
    Env env;
    size_t found = 0;
    for (const char* host : {"10.0.0.1", "10.0.0.2", "10.0.0.3"}) {
        found += env.add(probe(host, 23), seconds{0}).size();
        found += env.add(probe(host, 24), seconds{0}).size();
    }
    CHECK(found == 0);
}

TEST_CASE("probes older than the window do not count", "[scan]") {
    Env env;
    CHECK(env.ports("10.0.0.1", 1, 4, seconds{0}) == 0);
    // The first four are 5 minutes old, which is out of the window.
    CHECK(env.add(probe("10.0.0.1", 5), minutes{5}).empty());
    // Four more within the window of the fifth make five.
    CHECK(env.ports("10.0.0.1", 6, 4, minutes{5} + seconds{1}) == 1);
}

TEST_CASE("a scan across what would be a tumbling window boundary is found", "[scan]") {
    Env env;
    // Two ports at 4 minutes and three at 6 minutes, 2 minutes apart, which a window that is
    // reset every 5 minutes would split.
    CHECK(env.ports("10.0.0.1", 1, 2, minutes{4}) == 0);
    CHECK(env.ports("10.0.0.1", 3, 3, minutes{6}) == 1);
}

TEST_CASE("a repeated probe renews its entry and is not counted twice", "[scan]") {
    Env env;
    CHECK(env.add(probe("10.0.0.1", 1), seconds{0}).empty());
    CHECK(env.add(probe("10.0.0.1", 1), seconds{1}).empty());
    CHECK(env.detector.entries() == 2);
    // The renewal keeps the entry in the window, together with its horizontal one.
    CHECK(env.add(probe("10.0.0.1", 1), minutes{4}).empty());
    CHECK(env.ports("10.0.0.1", 2, 3, minutes{6}) == 0);
    CHECK(env.add(probe("10.0.0.1", 5), minutes{6}).size() == 1);
}

TEST_CASE("only an attempt that failed counts", "[scan]") {
    Env env;
    FlowRecord answered = probe("10.0.0.1", 1);
    answered.tcp_flags_rev = kTcpSyn | kTcpAck;
    FlowRecord no_syn = probe("10.0.0.1", 2);
    no_syn.tcp_syn_size = 0;
    FlowRecord udp = probe("10.0.0.1", 3);
    udp.protocol = kUdp;
    FlowRecord refused = probe("10.0.0.1", 4);
    refused.tcp_flags_rev = 0x04;
    size_t found = 0;
    for (const FlowRecord& flow : {answered, no_syn, udp, refused}) {
        found += env.add(flow, seconds{0}).size();
    }
    CHECK(found == 0);
    // Only the refused one is tracked, in the vertical and in the horizontal list.
    CHECK(env.detector.entries() == 2);
}

TEST_CASE("IPv6 targets are probed like IPv4 ones", "[scan]") {
    Env env;
    size_t findings = 0;
    for (uint16_t port = 1; port <= 5; ++port) {
        findings += env.add(probe("2001:db8::1", port), seconds{0}).size();
    }
    CHECK(findings == 1);
    // Link-local hosts are inside.
    for (const char* host : {"fe80::1", "fe80::2", "fe80::3"}) {
        findings += env.add(probe(host, 23), seconds{1}).size();
    }
    CHECK(findings == 2);
}

TEST_CASE("a routed probe is not the probe of the next hop", "[scan]") {
    Env env;
    FlowRecord flow = probe("10.0.0.1", 1);
    flow.src_ip = address("93.184.216.34");
    CHECK(env.add(flow, seconds{0}).empty());
    CHECK(env.detector.entries() == 0);
}

TEST_CASE("a source that the Inventory does not know is ignored", "[scan]") {
    Env env;
    FlowRecord flow = probe("10.0.0.1", 1);
    flow.src_mac = deviceMac(99);
    CHECK(env.add(flow, seconds{0}).empty());
    CHECK(env.detector.entries() == 0);
}

TEST_CASE("a list reports once until it has emptied", "[scan]") {
    Env env;
    CHECK(env.ports("10.0.0.1", 1, 5, seconds{0}) == 1);
    // A sixth port finds the list full, and a repeat of the scan is not reported again.
    CHECK(env.ports("10.0.0.1", 6, 1, seconds{10}) == 0);
    CHECK(env.ports("10.0.0.1", 1, 5, seconds{20}) == 0);
    // The entries were renewed at 20 seconds, so they are still in the window.
    CHECK(env.ports("10.0.0.1", 7, 3, minutes{5} + seconds{15}) == 0);
    // After it emptied, the same scan is a new one.
    CHECK(env.ports("10.0.0.1", 1, 5, minutes{12}) == 1);
}

TEST_CASE("a scan that goes on with new targets stays in its list and reports once", "[scan]") {
    Env env;
    CHECK(env.ports("10.0.0.1", 1, 5, seconds{0}) == 1);
    // A new port every 50 seconds for 20 minutes, which is longer than the entries of the burst
    // live. Each takes the place of the oldest entry, so that the list stays above the threshold
    // while the scan goes on.
    size_t findings = 0;
    for (uint16_t i = 0; i < 24; ++i) {
        findings += env.ports("10.0.0.1", static_cast<uint16_t>(6 + i), 1, seconds{50 * (i + 1)});
    }
    CHECK(findings == 0);
    // The probes stop for longer than the window, then another scan starts.
    CHECK(env.ports("10.0.0.1", 100, 5, minutes{30}) == 1);
}

TEST_CASE("the lists and sources that are empty are dropped when they expire", "[scan]") {
    Env env;
    CHECK(env.ports("10.0.0.1", 1, 3, seconds{0}) == 0);
    CHECK(env.detector.entries() == 6);
    env.detector.prune(at(minutes{4}));
    CHECK(env.detector.entries() == 6);
    env.detector.prune(at(minutes{5}));
    CHECK(env.detector.entries() == 0);
}

TEST_CASE("a change of the thresholds forgets what was tracked", "[scan]") {
    Env env;
    CHECK(env.ports("10.0.0.1", 1, 3, seconds{0}) == 0);
    env.detector.setThresholds(ScanThresholds{.ports = 5, .hosts_inside = 3, .hosts_outside = 4});
    CHECK(env.detector.entries() == 6);
    env.detector.setThresholds(ScanThresholds{.ports = 6, .hosts_inside = 3, .hosts_outside = 4});
    CHECK(env.detector.entries() == 0);
}

TEST_CASE("a source that is forgotten gives its entries back and starts a new scan", "[scan]") {
    Env env;
    env.inventory.addDevice(13);
    // Four of five ports, and entries of another source that stay.
    CHECK(env.ports("10.0.0.1", 1, 4, seconds{0}) == 0);
    FlowRecord other = probe("10.0.0.1", 1);
    other.src_mac = deviceMac(13);
    other.src_ip = address("192.168.1.13");
    CHECK(env.add(other, seconds{0}).empty());
    CHECK(env.detector.entries() == 10);

    env.detector.forget(deviceMac(12));
    CHECK(env.detector.entries() == 2);
    // Forgetting a source that is not tracked does nothing.
    env.detector.forget(deviceMac(12));
    CHECK(env.detector.entries() == 2);

    // One new probe does not complete the old scan, a whole new one does.
    CHECK(env.add(probe("10.0.0.1", 5), seconds{1}).empty());
    CHECK(env.detector.entries() == 4);
    CHECK(env.ports("10.0.0.1", 6, 4, seconds{2}) == 1);
}

/// Returns @p count probes of the device @p source to new hosts and ports, from @p first on.
std::vector<FlowRecord> sweep(uint8_t source, size_t first, size_t count) {
    std::vector<FlowRecord> flows;
    flows.reserve(count);
    for (size_t i = first; i < first + count; ++i) {
        FlowRecord flow =
            probe("10.0." + std::to_string(i / 100) + "." + std::to_string((i % 100) + 1),
                  static_cast<uint16_t>(1 + (i % 100)));
        flow.src_mac = deviceMac(source);
        flow.src_ip = address("192.168.1." + std::to_string(source));
        flows.push_back(flow);
    }
    return flows;
}

TEST_CASE("one source has a quarter of the budget at most", "[scan]") {
    Env env;
    env.inventory.addDevice(13);
    env.detector.setThresholds(
        ScanThresholds{.ports = 1000, .hosts_inside = 1000, .hosts_outside = 1000});
    // Each probe takes an entry in a vertical and one in a horizontal list.
    const auto findings = env.detector.add(env.inventory.inventory,
                                           sweep(12, 0, ScanDetector::kMaxEntries), at(seconds{0}));
    CHECK(findings.empty());
    CHECK(env.detector.entries() == ScanDetector::kMaxEntriesPerSource);
    CHECK(env.detector.untracked() > 0);
    // Another device is still tracked.
    CHECK(env.detector.add(env.inventory.inventory, sweep(13, 0, 1), at(seconds{1})).empty());
    CHECK(env.detector.entries() == ScanDetector::kMaxEntriesPerSource + 2);
}

TEST_CASE("probes that find no room are counted and not tracked", "[scan]") {
    Env env;
    env.detector.setThresholds(
        ScanThresholds{.ports = 1000, .hosts_inside = 1000, .hosts_outside = 1000});
    for (uint8_t source = 13; source < 17; ++source) {
        env.inventory.addDevice(source);
    }
    // Four devices use their shares, which is the whole budget.
    for (uint8_t source = 12; source < 16; ++source) {
        env.detector.add(env.inventory.inventory, sweep(source, 0, ScanDetector::kMaxEntries),
                         at(seconds{0}));
    }
    CHECK(env.detector.entries() == ScanDetector::kMaxEntries);
    // The fifth finds no room, and is counted.
    const uint64_t untracked = env.detector.untracked();
    CHECK(env.detector.add(env.inventory.inventory, sweep(16, 0, 1), at(seconds{1})).empty());
    CHECK(env.detector.entries() == ScanDetector::kMaxEntries);
    CHECK(env.detector.untracked() == untracked + 2);
    // Entries that expire make room again.
    env.detector.prune(at(minutes{6}));
    CHECK(env.detector.entries() == 0);
    CHECK(env.add(probe("10.0.0.1", 1), minutes{6}).empty());
    CHECK(env.detector.untracked() == untracked + 2);
}

}  // namespace
}  // namespace marmot::flows
