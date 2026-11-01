#include "flows/enrichment.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/inventory_types.h"
#include "flows/flow_record.h"
#include "tests/scenarios/scenario.h"

namespace marmot::flows {
namespace {

using ::marmot::test::ip;
using ::marmot::test::mac;
using ::marmot::test::Scenario;

/// A scenario whose Inventory knows two devices, 192.168.1.11 (mac 11) and 192.168.1.12 (mac 12).
struct TwoDevices {
    /// Lets the Inventory see both devices on the monitored network.
    TwoDevices() {
        scenario.core->inventory.neighborSeen(mac(11), ip("192.168.1.11"), "br-lan");
        scenario.core->inventory.neighborSeen(mac(12), ip("192.168.1.12"), "br-lan");
    }

    /// Returns the device with the last byte @p last of its MAC address.
    const Device& device(uint8_t last) const {
        const Device* found = scenario.core->inventory.device(mac(last));
        REQUIRE(found != nullptr);
        return *found;
    }

    Scenario scenario;  ///< The Core under test.
};

/// Returns a TCP flow from mac 12 (port 40000) to mac 11 (port 22), with the given TCP_SYN_SIZE
/// and flags of the reverse direction.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): the two fields of a flow.
FlowRecord tcpFlow(uint16_t syn_size, uint8_t flags_rev) {
    FlowRecord flow;
    flow.src_ip = ip("192.168.1.12");
    flow.dst_ip = ip("192.168.1.11");
    flow.src_mac = mac(12);
    flow.dst_mac = mac(11);
    flow.src_port = 40000;
    flow.dst_port = 22;
    flow.protocol = kTcp;
    flow.tcp_syn_size = syn_size;
    flow.tcp_flags_rev = flags_rev;
    return flow;
}

constexpr uint8_t kSynAck = kTcpSyn | kTcpAck;
constexpr uint16_t kSynSize = 60;  ///< TCP_SYN_SIZE of a flow that starts with a SYN.

TEST_CASE("the server of a handshake seen from the start has the port open with its banner",
          "[enrichment]") {
    TwoDevices env;
    // The destination answered, as in a flow that starts with the SYN of the client.
    FlowRecord flow = tcpFlow(kSynSize, kSynAck);
    flow.server_banner = "SSH-2.0-OpenSSH_9.6";
    enrichInventory(env.scenario.core->inventory, std::vector{flow});

    const auto* service = env.device(11).services.find(22);
    REQUIRE(service != nullptr);
    CHECK(service->banner == "SSH-2.0-OpenSSH_9.6");
    CHECK(env.device(12).services.size() == 0);
}

TEST_CASE("a flow that starts with the answer opens no port", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow = tcpFlow(0, kSynAck);
    // The source is the server now, but the missing SYN could be a missed answer too.
    flow.src_ip = ip("192.168.1.11");
    flow.dst_ip = ip("192.168.1.12");
    flow.src_mac = mac(11);
    flow.dst_mac = mac(12);
    flow.src_port = 22;
    flow.dst_port = 40000;
    enrichInventory(env.scenario.core->inventory, std::vector{flow});

    CHECK(env.device(11).services.size() == 0);
    CHECK(env.device(12).services.size() == 0);
}

TEST_CASE("a flow without SYN and ACK, or not TCP, opens no port", "[enrichment]") {
    TwoDevices env;
    FlowRecord udp = tcpFlow(kSynSize, kSynAck);
    udp.protocol = kUdp;
    enrichInventory(env.scenario.core->inventory,
                    std::vector{tcpFlow(kSynSize, kTcpAck), tcpFlow(0, 0), udp});
    CHECK(env.device(11).services.size() == 0);
    CHECK(env.device(12).services.size() == 0);
}

TEST_CASE("a server that is not in the Inventory is ignored", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow = tcpFlow(kSynSize, kSynAck);
    flow.dst_mac = mac(99);
    enrichInventory(env.scenario.core->inventory, std::vector{flow});
    CHECK(env.scenario.core->inventory.device(mac(99)) == nullptr);
    CHECK(env.device(11).services.size() == 0);
    CHECK(env.device(12).services.size() == 0);
}

TEST_CASE("a routed connection gives no service to the next hop", "[enrichment]") {
    TwoDevices env;
    // The destination MAC is the router (mac 11), the destination address a remote server.
    FlowRecord flow = tcpFlow(kSynSize, kSynAck);
    flow.dst_ip = ip("93.184.216.34");
    enrichInventory(env.scenario.core->inventory, std::vector{flow});
    CHECK(env.device(11).services.size() == 0);

    // The address belongs to another device than the MAC.
    flow.dst_ip = ip("192.168.1.12");
    enrichInventory(env.scenario.core->inventory, std::vector{flow});
    CHECK(env.device(11).services.size() == 0);
    CHECK(env.device(12).services.size() == 0);
}

/// Returns the findings of @p source of the device @p last, or nullptr.
const OsFindings* osOf(const TwoDevices& env, uint8_t last, OsSource source) {
    const auto& slot = env.device(last).os[static_cast<size_t>(source)];
    return slot ? &*slot : nullptr;
}

TEST_CASE("the SYN of a client is an observation of the source", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow = tcpFlow(60, kSynAck);
    flow.ip_ttl = 64;
    enrichInventory(env.scenario.core->inventory, std::vector{flow});

    const OsFindings* source = osOf(env, 12, OsSource::kTcp);
    REQUIRE(source != nullptr);
    CHECK(source->labels.size() == 1);
    CHECK(source->labels.find("linux_android_like") != nullptr);
    CHECK(osOf(env, 11, OsSource::kTcp) == nullptr);
}

TEST_CASE("a routed SYN gives no observation to the next hop", "[enrichment]") {
    TwoDevices env;
    // The source MAC is the one of the next hop, the address is a remote client behind a port
    // forward.
    FlowRecord flow = tcpFlow(60, kSynAck);
    flow.ip_ttl = 64;
    flow.src_ip = ip("93.184.216.34");
    enrichInventory(env.scenario.core->inventory, std::vector{flow});
    CHECK(osOf(env, 12, OsSource::kTcp) == nullptr);
}

TEST_CASE("a SYN that matches no rule counts as unmatched", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow = tcpFlow(77, kSynAck);
    flow.ip_ttl = 64;
    enrichInventory(env.scenario.core->inventory, std::vector{flow});
    const OsFindings* source = osOf(env, 12, OsSource::kTcp);
    REQUIRE(source != nullptr);
    CHECK(source->unmatched == 1);
    CHECK(source->labels.size() == 0);
}

TEST_CASE("a flow is no SYN observation without the SYN, the TTL or TCP", "[enrichment]") {
    TwoDevices env;
    FlowRecord no_syn = tcpFlow(0, kSynAck);
    no_syn.ip_ttl = 64;
    FlowRecord no_ttl = tcpFlow(60, kSynAck);
    FlowRecord udp = tcpFlow(60, kSynAck);
    udp.ip_ttl = 64;
    udp.protocol = kUdp;
    FlowRecord unknown = tcpFlow(60, kSynAck);
    unknown.ip_ttl = 64;
    unknown.src_mac = mac(99);
    enrichInventory(env.scenario.core->inventory, std::vector{no_syn, no_ttl, udp, unknown});
    CHECK(osOf(env, 12, OsSource::kTcp) == nullptr);
    CHECK(env.scenario.core->inventory.device(mac(99)) == nullptr);
}

TEST_CASE("a routed request gives no observation to the next hop", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow = tcpFlow(0, 0);
    flow.http_agent = "Microsoft NCSI";
    flow.src_ip = ip("93.184.216.34");
    enrichInventory(env.scenario.core->inventory, std::vector{flow});
    CHECK(osOf(env, 12, OsSource::kHttp) == nullptr);
}

TEST_CASE("a user agent is an observation of the client that sent it", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow = tcpFlow(kSynSize, 0);
    flow.http_agent = "Microsoft NCSI";
    FlowRecord other = flow;
    other.http_agent = "curl/8.5.0";
    FlowRecord none = flow;
    none.http_agent = "";
    FlowRecord unknown = flow;
    unknown.src_mac = mac(99);
    enrichInventory(env.scenario.core->inventory, std::vector{flow, other, none, unknown});

    const OsFindings* client = osOf(env, 12, OsSource::kHttp);
    REQUIRE(client != nullptr);
    CHECK(client->labels.find("windows") != nullptr);
    CHECK(client->unmatched == 1);
    CHECK(osOf(env, 11, OsSource::kHttp) == nullptr);
    CHECK(env.scenario.core->inventory.device(mac(99)) == nullptr);
}

TEST_CASE("a user agent of a record that does not start with the client SYN is no observation",
          "[enrichment]") {
    TwoDevices env;
    // The record starts at the server, so its source is not the client that sent the agent.
    FlowRecord flow = tcpFlow(0, kSynAck);
    flow.http_agent = "Microsoft NCSI";
    FlowRecord udp = tcpFlow(kSynSize, 0);
    udp.protocol = kUdp;
    udp.http_agent = "Microsoft NCSI";
    enrichInventory(env.scenario.core->inventory, std::vector{flow, udp});
    CHECK(osOf(env, 12, OsSource::kHttp) == nullptr);
    CHECK(osOf(env, 11, OsSource::kHttp) == nullptr);
}

TEST_CASE("a routed connection gives no banner observation to the next hop", "[enrichment]") {
    TwoDevices env;
    // The destination MAC is the one of the device 11, the address is a remote server.
    FlowRecord flow = tcpFlow(kSynSize, kSynAck);
    flow.server_banner = "SSH-2.0-OpenSSH_10.0p2 Debian-7";
    flow.dst_ip = ip("93.184.216.34");
    enrichInventory(env.scenario.core->inventory, std::vector{flow});
    CHECK(osOf(env, 11, OsSource::kSsh) == nullptr);
}

TEST_CASE("an SSH banner is an observation of the server", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow = tcpFlow(kSynSize, kSynAck);
    flow.server_banner = "SSH-2.0-OpenSSH_10.0p2 Debian-7";
    FlowRecord plain = flow;
    plain.server_banner = "SSH-2.0-OpenSSH_9.6";
    FlowRecord none = flow;
    none.server_banner = "";
    FlowRecord unknown = flow;
    unknown.dst_mac = mac(99);
    enrichInventory(env.scenario.core->inventory, std::vector{flow, plain, none, unknown});

    const OsFindings* server = osOf(env, 11, OsSource::kSsh);
    REQUIRE(server != nullptr);
    CHECK(server->labels.find("debian") != nullptr);
    CHECK(server->unmatched == 1);
    CHECK(osOf(env, 12, OsSource::kSsh) == nullptr);
    CHECK(env.scenario.core->inventory.device(mac(99)) == nullptr);
}

TEST_CASE("the models of an mDNS announcement belong to its source", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow;
    flow.src_mac = mac(12);
    flow.dst_mac = mac(1);
    flow.protocol = kUdp;
    flow.mdns_texts = {{.service = "_ipp._tcp.local", .key = "ty", .value = "HL-L2350DW"},
                       {.service = "_airplay._tcp.local", .key = "model", .value = "AppleTV6,2"}};
    FlowRecord unknown = flow;
    unknown.src_mac = mac(99);
    enrichInventory(env.scenario.core->inventory, std::vector{flow, unknown});

    const Device& device = env.device(12);
    CHECK(device.models.size() == 2);
    CHECK(device.models.find(DeviceModel{
              .service = "_ipp._tcp.local", .key = "ty", .text = "HL-L2350DW"}) != nullptr);
    CHECK(env.device(11).models.empty());
    CHECK(env.scenario.core->inventory.device(mac(99)) == nullptr);
}

TEST_CASE("the names of an mDNS announcement belong to its source", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow;
    flow.src_mac = mac(12);
    flow.dst_mac = mac(1);
    flow.protocol = kUdp;
    flow.mdns_names = {"martins-iphone", "other"};
    FlowRecord unknown = flow;
    unknown.src_mac = mac(99);
    enrichInventory(env.scenario.core->inventory, std::vector{flow, unknown});

    const Device& device = env.device(12);
    CHECK(device.names.size() == 2);
    CHECK(device.names.find(Name{.source = NameSource::kMdns, .text = "martins-iphone"}) !=
          nullptr);
    CHECK(device.names.find(Name{.source = NameSource::kMdns, .text = "other"}) != nullptr);
    CHECK(env.device(11).names.empty());
    CHECK(env.scenario.core->inventory.device(mac(99)) == nullptr);
}

TEST_CASE("flows do not make a device present", "[enrichment]") {
    TwoDevices env;
    const auto before = env.device(12).last_seen;
    env.scenario.advance(std::chrono::minutes{10});
    enrichInventory(env.scenario.core->inventory, std::vector{tcpFlow(kSynSize, kSynAck)});
    CHECK(env.device(12).last_seen == before);
}

}  // namespace
}  // namespace marmot::flows
