#include "flows/enrichment.h"

#include <cstdint>
#include <span>
#include <string>

#include "core/inventory.h"
#include "core/inventory_types.h"
#include "flows/flow_record.h"

namespace marmot::flows {

namespace {

constexpr uint8_t kTcp = 6;  ///< The IP protocol number of TCP.

}  // namespace

void enrichInventory(Inventory& inventory, std::span<const FlowRecord> flows) {
    for (const FlowRecord& flow : flows) {
        if (flow.protocol == kTcp && serverIsDestination(flow.tcp_syn_size, flow.tcp_flags_rev)) {
            inventory.serviceSeen(flow.dst_mac, flow.dst_ip, flow.dst_port, flow.server_banner);
        }
        for (const std::string& name : flow.mdns_names) {
            inventory.nameSeen(flow.src_mac, Name{.source = NameSource::kMdns, .text = name});
        }
    }
}

}  // namespace marmot::flows
