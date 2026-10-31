#include "flows/enrichment.h"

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
    flow.protocol = 6;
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
    udp.protocol = 17;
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

TEST_CASE("the names of an mDNS announcement belong to its source", "[enrichment]") {
    TwoDevices env;
    FlowRecord flow;
    flow.src_mac = mac(12);
    flow.dst_mac = mac(1);
    flow.protocol = 17;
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
