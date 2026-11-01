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
        // EXPERIMENTAL: the SYN of the client tells a little about its operating system. A routed
        // flow has the MAC of the next hop, so the source has to own its address.
        if (isTcpSynObservation(flow) && owns(inventory, flow.src_mac, flow.src_ip)) {
            inventory.osObserved(flow.src_mac, OsSource::kTcp, tcpSynLabel(flow));
        }
        // EXPERIMENTAL as well: the user agent of the client, with the same check.
        if (!flow.http_agent.empty() && owns(inventory, flow.src_mac, flow.src_ip)) {
            inventory.osObserved(flow.src_mac, OsSource::kHttp, httpAgentLabel(flow.http_agent));
        }
        // And the banner of a server, which belongs to the destination like the service, with the
        // check that the service has.
        if (!flow.server_banner.empty() && owns(inventory, flow.dst_mac, flow.dst_ip)) {
            inventory.osObserved(flow.dst_mac, OsSource::kSsh, sshBannerLabel(flow.server_banner));
        }
        for (const std::string& name : flow.mdns_names) {
            inventory.nameSeen(flow.src_mac, Name{.source = NameSource::kMdns, .text = name});
        }
    }
}

}  // namespace marmot::flows
