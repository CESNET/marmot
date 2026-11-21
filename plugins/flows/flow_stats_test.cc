#include "flows/flow_stats.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/clock.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "flows/flow_record.h"
#include "flows/test_inventory.h"

namespace marmot::flows {
namespace {

using std::chrono::hours;
using test::address;
using test::deviceMac;

/// Returns the time of the start of the hour @p hour, plus @p seconds.
TimePoint at(int64_t hour, int64_t seconds = 0) {
    return TimePoint(hours(hour) + std::chrono::seconds(seconds));
}

/// Returns a TCP flow that starts with a SYN, from the device @p src_last to @p dst_ip, which
/// belongs to the device @p dst_last if that is not 0 and to the router (an unknown MAC) if it is.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): the flow has many numbers.
FlowRecord flow(uint8_t src_last, uint8_t dst_last, std::string_view dst_ip, uint64_t bytes,
                uint64_t bytes_rev) {
    FlowRecord record;
    record.src_ip = address("192.168.1." + std::to_string(src_last));
    record.dst_ip = address(dst_ip);
    record.src_mac = deviceMac(src_last);
    record.dst_mac = deviceMac(dst_last == 0 ? 1 : dst_last);
    record.src_port = 40000;
    record.dst_port = 443;
    record.protocol = kTcp;
    record.tcp_syn_size = 60;
    record.bytes = bytes;
    record.bytes_rev = bytes_rev;
    return record;
}

/// An Inventory with a monitored `lan` that knows the devices 11 and 12, with the statistics
/// under test.
struct Env : test::BareInventory {
    /// Lets the Inventory see the devices on the monitored network.
    Env() {
        addDevice(11);
        addDevice(12);
    }

    /// Counts one record at @p now.
    void add(const FlowRecord& record, TimePoint now) {
        stats.add(inventory, std::vector<FlowRecord>{record}, now);
    }

    /// Returns the summary of the device @p last at @p now, which must exist.
    FlowStats::Summary summary(uint8_t last, TimePoint now) const {
        const auto result = stats.summary(deviceMac(last), now);
        REQUIRE(result.has_value());
        return result.value_or(FlowStats::Summary{});
    }

    FlowStats stats;  ///< The statistics under test.
};

TEST_CASE("a peer that is tracked adds up and a new one replaces the smallest when full",
          "[flow_stats]") {
    Env env;
    // The peers 1 to 32 have the weights 10 to 320, the first one is the smallest.
    for (uint8_t peer = 1; peer <= FlowStats::kTableSize; ++peer) {
        env.add(flow(12, 0, "10.0.0." + std::to_string(peer), static_cast<uint64_t>(peer) * 10, 0),
                at(1));
    }
    env.add(flow(12, 0, "10.0.0.1", 0, 5), at(1));
    env.add(flow(12, 0, "10.0.0.99", 1000, 2), at(1));
    env.add(flow(12, 0, "10.0.0.99", 4, 0), at(1));

    const FlowStats::Summary summary = env.summary(12, at(1));
    // The totals are exact, whatever the table did: 32 records of the peers, one more for the
    // first peer and 2 of the new one.
    CHECK(summary.outside.records == 35);
    CHECK(summary.inside.records == 0);
    CHECK(summary.outside.sent == (10U * (32 * 33 / 2)) + 1004);
    CHECK(summary.outside.received == 7);
    REQUIRE(summary.peers.size() == FlowStats::kTopCount);
    // The first peer had the smallest estimate (15 with the hit), so it was replaced. The new
    // peer starts at that estimate: 15 + 1002, and the second record adds its 4 bytes.
    const FlowStats::PeerRow& top = summary.peers[0].row;
    CHECK(top.key == address("10.0.0.99"));
    CHECK(top.estimate() == 1021);
    CHECK(top.error == 15);
    CHECK(top.sent == 1004);
    CHECK(top.received == 2);
    CHECK(top.records == 2);
    for (const FlowStats::PeerSummary& peer : summary.peers) {
        CHECK(peer.row.key != address("10.0.0.1"));
    }
    // The next ones are the heaviest peers, in order.
    CHECK(summary.peers[1].row.key == address("10.0.0.32"));
    CHECK(summary.peers[1].row.estimate() == 320);
    CHECK(summary.peers[1].row.error == 0);
}

TEST_CASE("hours rotate lazily and old ones leave the summary", "[flow_stats]") {
    Env env;
    env.add(flow(12, 0, "10.0.0.1", 100, 0), at(5, 10));
    env.add(flow(12, 0, "10.0.0.2", 200, 0), at(6, 3599));

    FlowStats::Summary summary = env.summary(12, at(6, 3599));
    CHECK(summary.since == at(5));
    CHECK(summary.outside.records == 2);
    CHECK(summary.peers.size() == 2);

    // 23 hours after the first record the first hour is still in, and 24 hours later it is out.
    CHECK(env.summary(12, at(28)).outside.records == 2);
    summary = env.summary(12, at(29));
    CHECK(summary.since == at(6));
    CHECK(summary.outside.records == 1);
    CHECK(summary.peers.size() == 1);
    CHECK_FALSE(env.stats.summary(deviceMac(12), at(30)).has_value());

    // A record that comes to the slot of an old hour clears it.
    env.add(flow(12, 0, "10.0.0.3", 50, 0), at(29));
    summary = env.summary(12, at(29));
    CHECK(summary.since == at(6));
    CHECK(summary.outside.records == 2);
    env.add(flow(12, 0, "10.0.0.4", 7, 0), at(30));
    summary = env.summary(12, at(30));
    CHECK(summary.since == at(29));
    CHECK(summary.outside.sent == 57);
}

TEST_CASE("the hours of a day are merged and the top is ordered by estimate and then key",
          "[flow_stats]") {
    Env env;
    for (int64_t hour = 0; hour < 24; ++hour) {
        env.add(flow(12, 0, "10.0.0.50", 10, 5), at(hour));
        // Twelve peers of the same weight, which only the order of the keys can tell apart.
        for (uint8_t peer = 20; peer < 32; ++peer) {
            env.add(flow(12, 0, "10.0.0." + std::to_string(peer), 1, 0), at(hour));
        }
    }
    const FlowStats::Summary summary = env.summary(12, at(23));
    CHECK(summary.since == at(0));
    const FlowStats::PeerRow& heavy = summary.peers[0].row;
    CHECK(heavy.key == address("10.0.0.50"));
    CHECK(heavy.estimate() == 24U * 15);
    CHECK(heavy.sent == 240);
    CHECK(heavy.received == 120);
    CHECK(heavy.records == 24);
    REQUIRE(summary.peers.size() == FlowStats::kTopCount);
    for (uint8_t i = 0; i < 9; ++i) {
        CHECK(summary.peers[i + 1].row.key == address("10.0.0." + std::to_string(20 + i)));
        CHECK(summary.peers[i + 1].row.estimate() == 24);
    }
}

TEST_CASE("the totals of an hour and of the summary count the packets of the device",
          "[flow_stats]") {
    Env env;
    FlowRecord first = flow(12, 0, "10.0.0.1", 10, 20);
    first.packets = 3;
    first.packets_rev = 4;
    FlowRecord second = flow(12, 11, "192.168.1.11", 1, 2);
    second.packets = 5;
    second.packets_rev = 6;
    env.add(first, at(10, 5));
    env.add(second, at(11, 5));

    const auto found = env.stats.hours(env.inventory, deviceMac(12), at(11, 60));
    REQUIRE(found.size() == 2);
    CHECK(found[1].outside.packets_sent == 3);
    CHECK(found[1].outside.packets_received == 4);
    CHECK(found[1].inside.packets_sent == 0);
    CHECK(found[0].inside.packets_sent == 5);
    CHECK(found[0].inside.packets_received == 6);
    const FlowStats::Summary summary = env.summary(12, at(11, 60));
    CHECK(summary.outside.packets_sent == 3);
    CHECK(summary.inside.packets_received == 6);
    // The other device of the flow sees it the other way round.
    const FlowStats::Summary other = env.summary(11, at(11, 60));
    CHECK(other.inside.packets_sent == 6);
    CHECK(other.inside.packets_received == 5);
}

TEST_CASE("the open ports of an hour are those where the device was the proven server",
          "[flow_stats]") {
    Env env;
    // The device 12 is the server: the flow of the device 11 starts with a SYN and is answered.
    const auto served = [](uint16_t port) {
        FlowRecord record = flow(11, 12, "192.168.1.12", 1, 1);
        record.dst_port = port;
        record.tcp_flags_rev = kTcpSyn | kTcpAck;
        return record;
    };
    env.add(served(443), at(5));
    env.add(served(22), at(5));
    env.add(served(443), at(5, 30));
    FlowRecord unanswered = served(8080);
    unanswered.tcp_flags_rev = kTcpSyn;
    env.add(unanswered, at(5));
    FlowRecord midway = served(9000);
    midway.tcp_syn_size = 0;
    env.add(midway, at(5));
    FlowRecord udp = served(53);
    udp.protocol = kUdp;
    env.add(udp, at(5));
    env.add(served(80), at(6));

    const auto found = env.stats.hours(env.inventory, deviceMac(12), at(6, 60));
    REQUIRE(found.size() == 2);
    CHECK(found[0].open_ports == std::vector<uint16_t>{80});
    CHECK(found[1].open_ports == std::vector<uint16_t>{22, 443});
    // The client sees no open port, and the ports it uses are services.
    const auto client = env.stats.hours(env.inventory, deviceMac(11), at(6, 60));
    REQUIRE(client.size() == 2);
    CHECK(client[0].open_ports.empty());
    CHECK_FALSE(client[0].services.empty());
}

TEST_CASE("an hour keeps at most 32 open ports and drops the further ones", "[flow_stats]") {
    Env env;
    for (uint16_t port = 1000; port < 1040; ++port) {
        FlowRecord record = flow(11, 12, "192.168.1.12", 1, 1);
        record.dst_port = static_cast<uint16_t>(2000 - (port - 1000));
        record.tcp_flags_rev = kTcpSyn | kTcpAck;
        env.add(record, at(5));
    }
    const auto found = env.stats.hours(env.inventory, deviceMac(12), at(5, 60));
    REQUIRE(found.size() == 1);
    // The first 32 that were seen are kept, sorted.
    REQUIRE(found[0].open_ports.size() == kMaxServices);
    CHECK(found[0].open_ports.front() == 2000 - 31);
    CHECK(found[0].open_ports.back() == 2000);
}

TEST_CASE("a flow between two devices counts for both, seen from each side", "[flow_stats]") {
    Env env;
    FlowRecord record = flow(12, 11, "192.168.1.11", 100, 300);
    record.tls_sni = "example.org";
    env.add(record, at(1));

    const FlowStats::Summary source = env.summary(12, at(1));
    CHECK(source.inside.records == 1);
    CHECK(source.inside.sent == 100);
    CHECK(source.inside.received == 300);
    REQUIRE(source.peers.size() == 1);
    CHECK(source.peers[0].row.key == address("192.168.1.11"));
    CHECK(source.peers[0].names == std::vector<std::string>{"example.org"});
    REQUIRE(source.services.size() == 1);
    CHECK(source.services[0].key.protocol == kTcp);
    CHECK(source.services[0].key.port == 443);

    // The destination sees the opposite bytes, the source as peer, no name and no service.
    const FlowStats::Summary destination = env.summary(11, at(1));
    CHECK(destination.inside.sent == 300);
    CHECK(destination.inside.received == 100);
    REQUIRE(destination.peers.size() == 1);
    CHECK(destination.peers[0].row.key == address("192.168.1.12"));
    CHECK(destination.peers[0].names.empty());
    CHECK(destination.services.empty());

    // A device that the Inventory does not know has nothing.
    CHECK_FALSE(env.stats.summary(deviceMac(13), at(1)).has_value());
}

TEST_CASE("a routed flow gives the next hop no statistics", "[flow_stats]") {
    Env env;
    // The destination MAC is the one of the device 11, but the address is a remote one.
    FlowRecord to_remote = flow(12, 11, "93.184.216.34", 100, 300);
    env.add(to_remote, at(1));
    CHECK(env.summary(12, at(1)).outside.records == 1);
    CHECK_FALSE(env.stats.summary(deviceMac(11), at(1)).has_value());

    // The source MAC is the one of the device 11, as for a remote client behind a port forward.
    FlowRecord from_remote = flow(11, 12, "192.168.1.12", 100, 300);
    from_remote.src_ip = address("93.184.216.34");
    env.add(from_remote, at(1));
    CHECK_FALSE(env.stats.summary(deviceMac(11), at(1)).has_value());
    CHECK(env.summary(12, at(1)).outside.records == 2);
}

TEST_CASE("a flow of a device to itself counts once from each side", "[flow_stats]") {
    Env env;
    // The same MAC on both sides, as a hairpin through the router gives.
    env.add(flow(12, 12, "192.168.1.12", 100, 300), at(1));
    const FlowStats::Summary summary = env.summary(12, at(1));
    CHECK(summary.inside.records == 2);
    CHECK(summary.inside.sent == 400);
    CHECK(summary.inside.received == 400);
}

TEST_CASE("a flow to a group address is skipped", "[flow_stats]") {
    Env env;
    FlowRecord broadcast = flow(12, 0, "192.168.1.255", 100, 0);
    broadcast.dst_mac = MacAddr{.bytes = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};
    FlowRecord multicast = flow(12, 0, "224.0.0.251", 100, 0);
    multicast.dst_mac = MacAddr{.bytes = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}};
    FlowRecord multicast6 = flow(12, 0, "ff02::fb", 100, 0);
    multicast6.dst_mac = MacAddr{.bytes = {0x33, 0x33, 0x00, 0x00, 0x00, 0xfb}};
    env.add(broadcast, at(1));
    env.add(multicast, at(1));
    env.add(multicast6, at(1));
    CHECK_FALSE(env.stats.summary(deviceMac(12), at(1)).has_value());
}

TEST_CASE("a service is shown only by a flow that tells who started it", "[flow_stats]") {
    Env env;
    FlowRecord tcp = flow(12, 0, "10.0.0.1", 1, 0);
    FlowRecord tcp_midway = tcp;
    tcp_midway.tcp_syn_size = 0;
    tcp_midway.dst_port = 8080;
    FlowRecord udp = tcp;
    udp.protocol = kUdp;
    udp.tcp_syn_size = 0;
    udp.src_port = 50000;
    udp.dst_port = 53;
    FlowRecord udp_high = udp;
    udp_high.dst_port = 60000;
    FlowRecord udp_reply = udp;
    udp_reply.src_port = 53;
    udp_reply.dst_port = 50000;
    // A port of exactly 1024 is not a low one, and neither is 1024 as a client port a server.
    FlowRecord udp_edge = udp;
    udp_edge.dst_port = 1024;
    FlowRecord udp_low_client = udp;
    udp_low_client.src_port = 1023;
    FlowRecord icmp = udp;
    icmp.protocol = 1;
    for (const FlowRecord& record :
         {tcp, tcp_midway, udp, udp_high, udp_reply, udp_edge, udp_low_client, icmp}) {
        env.add(record, at(1));
    }

    const FlowStats::Summary summary = env.summary(12, at(1));
    // The bytes of all the records count for the peer and the totals.
    CHECK(summary.outside.records == 8);
    CHECK(summary.peers[0].row.records == 8);
    REQUIRE(summary.services.size() == 2);
    CHECK(summary.services[0].key == ServiceKey{.protocol = kTcp, .port = 443});
    CHECK(summary.services[1].key == ServiceKey{.protocol = kUdp, .port = 53});
}

TEST_CASE("a peer is inside in a monitored prefix or link-local and outside otherwise",
          "[flow_stats]") {
    Env env;
    env.add(flow(12, 0, "192.168.1.200", 1, 0), at(1));
    env.add(flow(12, 0, "169.254.3.4", 1, 0), at(1));
    env.add(flow(12, 0, "fe80::1", 1, 0), at(1));
    env.add(flow(12, 0, "8.8.8.8", 1, 0), at(1));
    env.add(flow(12, 0, "192.168.2.1", 1, 0), at(1));
    env.add(flow(12, 0, "2001:db8::1", 1, 0), at(1));
    const FlowStats::Summary summary = env.summary(12, at(1));
    CHECK(summary.inside.records == 3);
    CHECK(summary.outside.records == 3);
}

TEST_CASE("a peer has its three latest names, a repeat moves up", "[flow_stats]") {
    Env env;
    const auto send = [&](std::string_view sni) {
        FlowRecord record = flow(12, 0, "10.0.0.1", 1, 0);
        record.tls_sni = sni;
        env.add(record, at(1));
    };
    send("a");
    send("b");
    send("c");
    CHECK(env.summary(12, at(1)).peers[0].names == std::vector<std::string>{"c", "b", "a"});
    send("a");
    CHECK(env.summary(12, at(1)).peers[0].names == std::vector<std::string>{"a", "c", "b"});
    send("d");
    CHECK(env.summary(12, at(1)).peers[0].names == std::vector<std::string>{"d", "a", "c"});
    // A record without a name changes nothing.
    env.add(flow(12, 0, "10.0.0.1", 1, 0), at(1));
    CHECK(env.summary(12, at(1)).peers[0].names == std::vector<std::string>{"d", "a", "c"});
}

TEST_CASE("a name is attached only by a flow that starts with a client SYN", "[flow_stats]") {
    Env env;
    // The record starts at the server (no SYN), so its source is no client.
    FlowRecord from_server = flow(12, 0, "10.0.0.1", 1, 0);
    from_server.tcp_syn_size = 0;
    from_server.tls_sni = "wrong.example.org";
    env.add(from_server, at(1));
    // Not TCP.
    FlowRecord udp = flow(12, 0, "10.0.0.1", 1, 0);
    udp.protocol = kUdp;
    udp.tls_sni = "wrong.example.org";
    env.add(udp, at(1));

    const FlowStats::Summary summary = env.summary(12, at(1));
    // The traffic is still counted.
    CHECK(summary.outside.records == 2);
    REQUIRE(summary.peers.size() == 1);
    CHECK(summary.peers[0].names.empty());
}

TEST_CASE("a name leaves the summary 24 hours after it was last observed", "[flow_stats]") {
    Env env;
    const auto send = [&](std::string_view sni, int64_t hour) {
        FlowRecord record = flow(12, 0, "10.0.0.1", 1, 0);
        record.tls_sni = sni;
        env.add(record, at(hour));
    };
    // The name "a" is seen in hour 1 only, and the peer has traffic without a name in hour 20.
    send("a", 1);
    send("", 20);
    CHECK(env.summary(12, at(24)).peers[0].names == std::vector<std::string>{"a"});
    const FlowStats::Summary later = env.summary(12, at(30));
    REQUIRE(later.peers.size() == 1);
    CHECK(later.peers[0].names.empty());

    // Another name for the peer does not prolong the first one.
    send("b", 20);
    CHECK(env.summary(12, at(30)).peers[0].names == std::vector<std::string>{"b"});

    // A name that is observed again is refreshed, and the order is still latest first.
    send("a", 25);
    CHECK(env.summary(12, at(30)).peers[0].names == std::vector<std::string>{"a", "b"});
    CHECK(env.summary(12, at(44)).peers[0].names == std::vector<std::string>{"a"});
    // The last observation is 24 hours old at hour 49, so the names are gone with the traffic.
    CHECK_FALSE(env.stats.summary(deviceMac(12), at(49)).has_value());
}

TEST_CASE("the names of 32 peers are kept and the least recent one is replaced", "[flow_stats]") {
    Env env;
    const auto send = [&](uint8_t peer, uint64_t bytes, TimePoint now) {
        FlowRecord record = flow(12, 0, "10.0.0." + std::to_string(peer), bytes, 0);
        record.tls_sni = "name" + std::to_string(peer);
        env.add(record, now);
    };
    // The first two peers are the heaviest, so that they stay in the summary.
    send(1, 1000, at(1, 1));
    send(2, 900, at(1, 2));
    for (uint8_t peer = 3; peer <= FlowStats::kMaxNamedPeers; ++peer) {
        send(peer, 1, at(1, peer));
    }
    send(33, 1, at(1, 40));

    const FlowStats::Summary summary = env.summary(12, at(1, 40));
    REQUIRE(summary.peers.size() >= 2);
    CHECK(summary.peers[0].row.key == address("10.0.0.1"));
    CHECK(summary.peers[0].names.empty());
    CHECK(summary.peers[1].row.key == address("10.0.0.2"));
    CHECK(summary.peers[1].names == std::vector<std::string>{"name2"});
}

TEST_CASE("the devices that are tracked stay while they are not idle", "[flow_stats]") {
    Env env;
    // The devices 11 and 12 are known already, 63 more fill the places within one hour.
    for (int i = 0; i < 62; ++i) {
        const auto last = static_cast<uint8_t>(100 + i);
        env.addDevice(last);
        env.add(flow(last, 0, "10.0.0.1", 1, 0), at(1, i));
    }
    env.add(flow(11, 0, "10.0.0.1", 1, 0), at(1, 62));
    env.add(flow(12, 0, "10.0.0.1", 1, 0), at(1, 63));
    // The 65th device within the hour is not counted, and nobody is replaced.
    env.addDevice(200);
    env.add(flow(200, 0, "10.0.0.1", 1, 0), at(1, 64));
    CHECK_FALSE(env.stats.summary(deviceMac(200), at(1, 64)).has_value());
    CHECK(env.stats.untracked() == 1);
    CHECK(env.stats.summary(deviceMac(100), at(1, 64)).has_value());

    // After an idle hour the one with the oldest activity gives way.
    env.add(flow(200, 0, "10.0.0.1", 1, 0), at(2, 1));
    CHECK(env.stats.summary(deviceMac(200), at(2, 1)).has_value());
    CHECK_FALSE(env.stats.summary(deviceMac(100), at(2, 1)).has_value());
    CHECK(env.stats.summary(deviceMac(101), at(2, 1)).has_value());
    // The record that found a place is not counted as lost.
    CHECK(env.stats.untracked() == 1);
}

TEST_CASE("the hours of the last 24 come newest first with their exact totals", "[flow_stats]") {
    Env env;
    env.add(flow(12, 0, "10.0.0.1", 10, 20), at(10, 5));
    env.add(flow(12, 0, "10.0.0.1", 1, 2), at(10, 6));
    env.add(flow(12, 0, "10.0.0.2", 100, 200), at(20));
    env.add(flow(12, 11, "192.168.1.11", 7, 8), at(30));

    const auto found = env.stats.hours(env.inventory, deviceMac(12), at(30, 60));
    REQUIRE(found.size() == 3);
    CHECK(found[0].start == at(30));
    CHECK(found[1].start == at(20));
    CHECK(found[2].start == at(10));
    // The totals are split by the location of the peer.
    CHECK(found[0].inside.records == 1);
    CHECK(found[0].inside.sent == 7);
    CHECK(found[0].outside.records == 0);
    CHECK(found[2].outside.records == 2);
    CHECK(found[2].outside.sent == 11);
    CHECK(found[2].outside.received == 22);
    // A table that is not full has no bound.
    CHECK_FALSE(found[2].peers_min_estimate.has_value());
    CHECK_FALSE(found[2].services_min_estimate.has_value());

    // The newest hour with data need not be the current one.
    CHECK(FlowStats::hourStart(at(33, 5)) == at(33));
    const auto later = env.stats.hours(env.inventory, deviceMac(12), at(33, 5));
    REQUIRE(later.size() == 3);
    CHECK(later[0].start == at(30));

    // The window is the last 24 hours, as it is for the summary.
    CHECK(env.stats.hours(env.inventory, deviceMac(12), at(34)).size() == 2);
    CHECK(env.stats.hours(env.inventory, deviceMac(12), at(60)).empty());
    CHECK(env.stats.hours(env.inventory, deviceMac(99), at(30)).empty());
}

TEST_CASE("the peers and services of an hour are sorted and a peer has its location",
          "[flow_stats]") {
    Env env;
    env.add(flow(12, 0, "10.0.0.1", 10, 0), at(1));
    env.add(flow(12, 11, "192.168.1.11", 500, 0), at(1));
    FlowRecord other = flow(12, 0, "10.0.0.1", 1000, 0);
    other.dst_port = 8443;
    env.add(other, at(1));

    const auto found = env.stats.hours(env.inventory, deviceMac(12), at(1));
    REQUIRE(found.size() == 1);
    REQUIRE(found[0].peers.size() == 2);
    CHECK(found[0].peers[0].row.key == address("10.0.0.1"));
    CHECK(found[0].peers[0].row.estimate() == 1010);
    CHECK_FALSE(found[0].peers[0].inside);
    CHECK(found[0].peers[1].row.key == address("192.168.1.11"));
    CHECK(found[0].peers[1].inside);
    REQUIRE(found[0].services.size() == 2);
    CHECK(found[0].services[0].key.port == 8443);
    CHECK(found[0].services[1].key.port == 443);
}

TEST_CASE("the location of a peer follows the networks of now, the totals keep theirs",
          "[flow_stats]") {
    Env env;
    env.add(flow(12, 0, "10.0.0.1", 10, 0), at(1));
    REQUIRE(env.stats.hours(env.inventory, deviceMac(12), at(1))[0].peers.size() == 1);
    CHECK_FALSE(env.stats.hours(env.inventory, deviceMac(12), at(1))[0].peers[0].inside);

    // The monitored network grows to take the peer in.
    env.inventory.interfaceState(
        InterfaceState{.network = "lan",
                       .device = "br-lan",
                       .up = true,
                       .prefixes = {IpPrefix::parse("192.168.1.1/24").value_or(IpPrefix{}),
                                    IpPrefix::parse("10.0.0.254/8").value_or(IpPrefix{})},
                       .members = {}});
    const auto found = env.stats.hours(env.inventory, deviceMac(12), at(1));
    REQUIRE(found.size() == 1);
    CHECK(found[0].peers[0].inside);
    CHECK(found[0].inside.records == 0);
    CHECK(found[0].outside.records == 1);
}

TEST_CASE("a full table of an hour gives the smallest estimate as its bound", "[flow_stats]") {
    Env env;
    const auto send = [&](size_t index) {
        FlowRecord record = flow(
            12, 0, "10.0." + std::to_string(index / 200) + "." + std::to_string((index % 200) + 1),
            (index + 1) * 10, 0);
        record.dst_port = static_cast<uint16_t>(1000 + index);
        env.add(record, at(1));
    };
    for (size_t index = 0; index + 1 < FlowStats::kTableSize; ++index) {
        send(index);
    }
    auto found = env.stats.hours(env.inventory, deviceMac(12), at(1));
    REQUIRE(found.size() == 1);
    CHECK_FALSE(found[0].peers_min_estimate.has_value());
    CHECK_FALSE(found[0].services_min_estimate.has_value());

    send(FlowStats::kTableSize - 1);
    found = env.stats.hours(env.inventory, deviceMac(12), at(1));
    REQUIRE(found[0].peers.size() == FlowStats::kTableSize);
    // The lightest peer is the first one, with 10 bytes.
    CHECK(found[0].peers_min_estimate == 10);
    CHECK(found[0].services_min_estimate == 10);

    // A new peer replaces the lightest and starts above its estimate, so the bound rises.
    send(FlowStats::kTableSize);
    found = env.stats.hours(env.inventory, deviceMac(12), at(1));
    CHECK(found[0].peers.size() == FlowStats::kTableSize);
    CHECK(found[0].peers_min_estimate == 20);
}

TEST_CASE("a device that is forgotten starts empty when it is seen again", "[flow_stats]") {
    Env env;
    FlowRecord record = flow(12, 0, "10.0.0.1", 100, 200);
    record.tls_sni = "example.org";
    env.add(record, at(1));
    env.add(flow(11, 0, "10.0.0.1", 1, 1), at(1));

    env.stats.forget(deviceMac(12));
    CHECK_FALSE(env.stats.summary(deviceMac(12), at(1)).has_value());
    // Another device keeps its statistics, and forgetting an unknown one does nothing.
    env.stats.forget(deviceMac(99));
    CHECK(env.summary(11, at(1)).outside.records == 1);

    // The same MAC address counts from zero, with no name of the old peer.
    env.add(flow(12, 0, "10.0.0.1", 1, 0), at(1));
    const FlowStats::Summary summary = env.summary(12, at(1));
    CHECK(summary.outside.records == 1);
    CHECK(summary.outside.sent == 1);
    REQUIRE(summary.peers.size() == 1);
    CHECK(summary.peers[0].names.empty());
}

}  // namespace
}  // namespace marmot::flows
