// Replays the PCAP files of pcap/ through the ipfixprobe of the host and checks what the module
// learns from the flows. It is built only if the host has ipfixprobe, see CMakeLists.txt.

#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>  // NOLINT(modernize-deprecated-headers): popen is not in <cstdio>.
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/inventory_types.h"
#include "flows/blocklist_config.h"
#include "flows/blocklists.h"
#include "flows/enrichment.h"
#include "flows/flow_capture.h"
#include "flows/flow_record.h"
#include "flows/flow_stats.h"
#include "flows/scan_detector.h"
#include "flows/test_producer.h"
#include "tests/scenarios/scenario.h"
#include "tests/support/fake_transport.h"

namespace marmot::flows {
namespace {

using ::marmot::test::ip;
using ::marmot::test::Scenario;
using test::ScopedDir;

/// Returns the MAC address of the device of the captures that ends in @p last.
MacAddr deviceMac(uint8_t last) { return MacAddr{.bytes = {0x02, 0, 0, 0, 0, last}}; }

/// Runs ipfixprobe on the PCAP file @p pcap with the plugins of the profile and writes the flows
/// to the libtrap file @p out. Returns whether it exited with zero.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
bool runIpfixprobe(const std::string& pcap, const std::string& out) {
    std::vector<std::string> arguments = {
        MARMOT_IPFIXPROBE,
        "-i",
        "pcap;file=" + pcap,
        "-p",
        "basicplus",
        "-p",
        std::string("dnssd;txt=") + MARMOT_DNSSD_TXT,
        "-p",
        "http",
        "-p",
        "idpcontent",
        "-p",
        "tls",
        "-o",
        "unirec;i=f:" + out + ":w:buffer=off:timeout=WAIT;p=(basicplus,dnssd,http,idpcontent,tls)",
        "-s",
        "cache"};
    std::vector<char*> argv(arguments.size() + 1, nullptr);
    for (size_t i = 0; i < arguments.size(); ++i) {
        argv[i] = arguments[i].data();
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    pid_t pid = -1;
    const int started = posix_spawn(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    if (started != 0) {
        return false;
    }
    int status = 0;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/// Replays the file @p name of pcap/ and returns the flows that ipfixprobe exported, in order.
std::vector<FlowRecord> replay(const std::string& name) {
    const ScopedDir dir;
    const std::string out = dir.file("flows.trap");
    REQUIRE(runIpfixprobe(std::string(MARMOT_PCAP_DIR) + "/" + name, out));
    auto flows = readFlows("f:" + out, std::chrono::milliseconds{200});
    REQUIRE(flows.has_value());
    return std::move(*flows);
}

/// A scenario whose Inventory knows the devices of the captures.
struct Devices {
    /// Lets the Inventory see the devices on the monitored network.
    Devices() {
        for (const auto& [last, address] :
             std::vector<std::pair<uint8_t, std::string>>{{0x10, "192.168.1.10"},
                                                          {0x11, "192.168.1.11"},
                                                          {0x12, "192.168.1.12"},
                                                          {0x20, "192.168.1.20"},
                                                          {0x21, "192.168.1.21"},
                                                          {0x22, "192.168.1.22"},
                                                          {0x30, "192.168.1.30"},
                                                          {0x40, "192.168.1.40"},
                                                          {0x41, "192.168.1.41"},
                                                          {0x50, "192.168.1.50"},
                                                          {0x51, "192.168.1.51"},
                                                          {0x52, "192.168.1.52"},
                                                          {0x60, "192.168.1.60"},
                                                          {0x70, "192.168.1.70"}}) {
            scenario.core->inventory.neighborSeen(deviceMac(last), ip(address), "br-lan");
        }
    }

    /// Returns the device with the last byte @p last of its MAC address.
    const Device& device(uint8_t last) const {
        const Device* found = scenario.core->inventory.device(deviceMac(last));
        REQUIRE(found != nullptr);
        return *found;
    }

    /// Tells the Inventory about @p flows.
    void enrich(const std::vector<FlowRecord>& flows) const {
        enrichInventory(scenario.core->inventory, flows);
    }

    Scenario scenario;  ///< The Core under test.
};

TEST_CASE("an SSH connection gives the server an open port with the banner", "[replay]") {
    const auto flows = replay("ssh.pcap");
    REQUIRE(flows.size() == 1);
    // The SYN came first, so the client is the source.
    CHECK(flows[0].src_mac == deviceMac(0x10));
    CHECK(flows[0].dst_port == 22);
    // The client is a Linux one: its SYN has 60 bytes and the TTL is 64.
    CHECK(flows[0].tcp_syn_size == 60);
    CHECK(flows[0].ip_ttl == 64);

    Devices env;
    env.enrich(flows);
    const auto& slot = env.device(0x10).os[static_cast<size_t>(OsSource::kTcp)];
    const OsFindings* tcp = slot ? &*slot : nullptr;
    REQUIRE(tcp != nullptr);
    CHECK(tcp->labels.find("linux_android_like") != nullptr);
    const auto* service = env.device(0x20).services.find(22);
    REQUIRE(service != nullptr);
    CHECK(service->banner == "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3");
    CHECK(env.device(0x20).services.size() == 1);
    CHECK(env.device(0x10).services.size() == 0);
    // The banner is the one of a Debian package, and is about the server.
    const auto& ssh = env.device(0x20).os[static_cast<size_t>(OsSource::kSsh)];
    const OsFindings* server = ssh ? &*ssh : nullptr;
    REQUIRE(server != nullptr);
    CHECK(server->labels.find("debian") != nullptr);
}

TEST_CASE("a connection that is seen from the answer on gives no service", "[replay]") {
    const auto flows = replay("ssh-server-first.pcap");
    REQUIRE(flows.size() == 1);
    CHECK(flows[0].src_mac == deviceMac(0x21));
    CHECK(flows[0].src_port == 22);
    // Without the SYN the server is not certain, so there is no banner and no service.
    CHECK(flows[0].server_banner.empty());

    Devices env;
    env.enrich(flows);
    CHECK(env.device(0x21).services.size() == 0);
    CHECK(env.device(0x11).services.size() == 0);
}

TEST_CASE("a retransmitted SYN of the client does not turn its port into a service", "[replay]") {
    const auto flows = replay("ssh-syn-retransmitted.pcap");
    REQUIRE(flows.size() == 1);
    // The flow starts with the SYN+ACK of the server, so the server is the source.
    CHECK(flows[0].src_mac == deviceMac(0x22));
    CHECK(flows[0].src_port == 22);
    CHECK(flows[0].dst_port == 51000);
    CHECK(flows[0].tcp_syn_size == 0);
    // Both sides show SYN and ACK, the client sent a banner, but no service is learned.
    CHECK(flows[0].server_banner.empty());

    Devices env;
    env.enrich(flows);
    CHECK(env.device(0x12).services.size() == 0);
    CHECK(env.device(0x22).services.size() == 0);
}

TEST_CASE("an open web port is a service and a refused port is not", "[replay]") {
    const auto flows = replay("http.pcap");
    CHECK(flows.size() == 2);
    for (const FlowRecord& flow : flows) {
        if (flow.dst_port == 80) {
            CHECK(flow.http_agent == "marmot-test/1.0");
            CHECK(flow.ip_ttl == 64);
            CHECK(flow.bytes > 0);
            CHECK(flow.bytes_rev > 0);
        }
    }

    Devices env;
    env.enrich(flows);
    const auto* service = env.device(0x40).services.find(80);
    REQUIRE(service != nullptr);
    CHECK(service->banner.empty());
    CHECK(env.device(0x40).services.size() == 1);
    CHECK(env.device(0x41).services.size() == 0);
    CHECK(env.device(0x10).services.size() == 0);
    // The agent of the client matches no rule.
    const auto& slot = env.device(0x10).os[static_cast<size_t>(OsSource::kHttp)];
    const OsFindings* http = slot ? &*slot : nullptr;
    REQUIRE(http != nullptr);
    CHECK(http->unmatched == 1);
}

TEST_CASE("an mDNS announcement to the group names the device that sent it", "[replay]") {
    const auto flows = replay("mdns.pcap");
    // The announcement over IPv4 and over IPv6, and the unicast exchange.
    REQUIRE(flows.size() == 3);

    Devices env;
    env.enrich(flows);
    const Device& printer = env.device(0x30);
    CHECK(printer.names.size() == 1);
    CHECK(printer.names.find(Name{.source = NameSource::kMdns, .text = "office-printer"}) !=
          nullptr);
    CHECK(env.device(0x50).names.empty());
    // The model of the printer comes with the service that announced it.
    CHECK(printer.models.size() == 1);
    CHECK(printer.models.find(DeviceModel{
              .service = "_ipp._tcp.local", .key = "ty", .text = "Office Printer"}) != nullptr);
}

TEST_CASE("an mDNS announcement gives the model text of the wanted keys only", "[replay]") {
    const std::vector<MdnsText> expected = {
        {.service = "_ipp._tcp.local", .key = "ty", .value = "Office Printer"}};
    size_t announcements = 0;
    for (const FlowRecord& flow : replay("mdns.pcap")) {
        // The announcements go to the group, the unicast exchange is not read. ipfixprobe adds
        // the rp item too, as it does not filter, and may add empty items.
        if (flow.src_port == 5353 && flow.dst_port == 5353) {
            CHECK(flow.mdns_texts == expected);
            ++announcements;
        } else {
            CHECK(flow.mdns_texts.empty());
        }
    }
    CHECK(announcements == 2);
}

TEST_CASE("a TLS client hello gives the server name", "[replay]") {
    const auto flows = replay("tls.pcap");
    REQUIRE(flows.size() == 1);
    CHECK(flows[0].tls_sni == "tls.example.org");
}

TEST_CASE("a user agent of a connection seen from the answer on is no observation", "[replay]") {
    const auto flows = replay("http-server-first.pcap");
    REQUIRE(flows.size() == 1);
    // The server is the source, and the agent of the client may still be in the record.
    CHECK(flows[0].src_mac == deviceMac(0x40));
    CHECK(flows[0].tcp_syn_size == 0);

    Devices env;
    env.enrich(flows);
    CHECK_FALSE(env.device(0x40).os[static_cast<size_t>(OsSource::kHttp)].has_value());
    CHECK_FALSE(env.device(0x11).os[static_cast<size_t>(OsSource::kHttp)].has_value());
}

TEST_CASE("a server name of a connection seen from the answer on names no peer", "[replay]") {
    const auto flows = replay("tls-server-first.pcap");
    REQUIRE(flows.size() == 1);
    CHECK(flows[0].src_mac == deviceMac(0x60));
    CHECK(flows[0].tcp_syn_size == 0);

    Devices env;
    FlowStats stats;
    const TimePoint now = env.scenario.clock.monotonicNow();
    stats.add(env.scenario.core->inventory, flows, now);
    // The traffic is counted for both devices, and neither has a name for its peer.
    for (const uint8_t last : std::array<uint8_t, 2>{0x11, 0x60}) {
        const auto found = stats.summary(deviceMac(last), now);
        REQUIRE(found.has_value());
        const FlowStats::Summary summary = found.value_or(FlowStats::Summary{});
        REQUIRE(summary.peers.size() == 1);
        CHECK(summary.peers[0].names.empty());
    }
}

TEST_CASE("a client SYN with the ECN flags still gives the server its service", "[replay]") {
    const auto flows = replay("ecn.pcap");
    REQUIRE(flows.size() == 1);
    // The exporter of the feed sets the size of the SYN for the ECN flags too.
    CHECK(flows[0].src_mac == deviceMac(0x51));
    CHECK(flows[0].tcp_syn_size > 0);

    Devices env;
    env.enrich(flows);
    const auto* service = env.device(0x52).services.find(22);
    REQUIRE(service != nullptr);
    CHECK(service->banner == "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3");
}

TEST_CASE("ports that a host refuses are a vertical scan", "[replay][scan]") {
    const auto flows = replay("scan-vertical.pcap");
    CHECK(flows.size() == 60);

    Devices env;
    ScanDetector detector;
    const auto findings =
        detector.add(env.scenario.core->inventory, flows, env.scenario.clock.monotonicNow());
    REQUIRE(findings.size() == 1);
    CHECK(findings[0].kind == ScanKind::kVertical);
    CHECK(findings[0].source == deviceMac(0x70));
    CHECK(findings[0].host == ip("192.168.1.41"));
    CHECK(findings[0].count == 50);
}

TEST_CASE("a port that many outside hosts do not answer is a horizontal scan", "[replay][scan]") {
    const auto flows = replay("scan-horizontal.pcap");
    CHECK(flows.size() == 35);

    Devices env;
    ScanDetector detector;
    const auto findings =
        detector.add(env.scenario.core->inventory, flows, env.scenario.clock.monotonicNow());
    REQUIRE(findings.size() == 1);
    CHECK(findings[0].kind == ScanKind::kHorizontal);
    CHECK(findings[0].source == deviceMac(0x70));
    CHECK(findings[0].port == 23);
    CHECK(findings[0].inside == false);
    CHECK(findings[0].count == 30);
}

TEST_CASE("only the listed hosts of a capture are blocklist hits", "[replay][blocklists]") {
    const auto flows = replay("scan-horizontal.pcap");
    REQUIRE(flows.size() == 35);

    // The device tries one host after the other, 198.51.100.1 to .35, and .1 to .15 are listed.
    Devices env;
    const ScopedDir dir;
    ::marmot::test::FakeTransport transport;
    Blocklists lists(env.scenario.clock, transport, dir.file("blocklists"));
    lists.configure({BlocklistSetting{.id = "drop",
                                      .url = "https://lists.example.net/drop.txt",
                                      .name = "Drop",
                                      .severity = Severity::kCritical,
                                      .interval = std::chrono::hours{24}}},
                    Blocklists::Limits{});
    lists.poll();
    REQUIRE(transport.calls.size() == 1);
    std::ofstream(transport.calls[0].path) << "198.51.100.0/28\n";
    transport.respond(0, 200);

    const auto hits = lists.match(env.scenario.core->inventory, flows);
    REQUIRE(hits.size() == 1);
    CHECK(hits[0].device == deviceMac(0x70));
    CHECK(hits[0].outbound);
    CHECK(hits[0].range.toString() == "198.51.100.0/28");
    CHECK(hits[0].range.contains(hits[0].peer));
    CHECK(hits[0].port == 23);
    CHECK(lists.counters()["blocklist_drop_hits"] == 15);
}

TEST_CASE("the observe tool prints the observations of a capture", "[replay]") {
    const ScopedDir dir;
    const std::string out = dir.file("flows.trap");
    REQUIRE(runIpfixprobe(std::string(MARMOT_PCAP_DIR) + "/ssh.pcap", out));

    FILE* pipe = popen((std::string(MARMOT_FLOWS_OBSERVE) + " f:" + out).c_str(), "r");
    REQUIRE(pipe != nullptr);
    std::string text;
    std::array<char, 256> buffer{};
    while (fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) {
        text += buffer.data();
    }
    CHECK(pclose(pipe) == 0);

    // The client of the capture sent a SYN of a Linux, the server a Debian banner.
    CHECK(text.find("{\"mac\": \"02:00:00:00:00:10\", \"source\": \"tcp\", \"labels\": "
                    "{\"linux_android_like\": 1}, \"unmatched\": 0}") != std::string::npos);
    CHECK(text.find("{\"mac\": \"02:00:00:00:00:20\", \"source\": \"ssh\", \"labels\": "
                    "{\"debian\": 1}, \"unmatched\": 0}") != std::string::npos);
}

TEST_CASE("a unicast mDNS exchange names nobody", "[replay]") {
    std::vector<FlowRecord> unicast;
    for (const FlowRecord& flow : replay("mdns.pcap")) {
        if (flow.src_port == 40000 || flow.dst_port == 40000) {
            unicast.push_back(flow);
        }
    }
    REQUIRE(unicast.size() == 1);

    Devices env;
    env.enrich(unicast);
    CHECK(env.device(0x30).names.empty());
    CHECK(env.device(0x50).names.empty());
}

}  // namespace
}  // namespace marmot::flows
