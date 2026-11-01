#include "flows/enrichment.h"

#include <span>
#include <string>

#include "core/inventory.h"
#include "core/inventory_types.h"
#include "flows/flow_record.h"
#include "flows/os_observers.h"
#include "flows/ownership.h"

namespace marmot::flows {

void enrichInventory(Inventory& inventory, std::span<const FlowRecord> flows) {
    for (const FlowRecord& flow : flows) {
        if (flow.protocol == kTcp && serverIsDestination(flow.tcp_syn_size, flow.tcp_flags_rev)) {
            inventory.serviceSeen(flow.dst_mac, flow.dst_ip, flow.dst_port, flow.server_banner);
        }
        // The EXPERIMENTAL observations of the operating system. A routed flow has the MAC of the
        // next hop, so the device has to own its address, as it has to for a service.
        for (const FlowObservation& observation : observationsOf(flow)) {
            if (owns(inventory, observation.mac, observation.address)) {
                inventory.osObserved(observation.mac, observation.source, observation.label);
            }
        }
        for (const std::string& name : flow.mdns_names) {
            inventory.nameSeen(flow.src_mac, Name{.source = NameSource::kMdns, .text = name});
        }
        for (const MdnsText& text : flow.mdns_texts) {
            inventory.modelSeen(
                flow.src_mac,
                DeviceModel{.service = text.service, .key = text.key, .text = text.value});
        }
    }
}

}  // namespace marmot::flows
