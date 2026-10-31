#pragma once

#include <span>

#include "core/inventory.h"
#include "flows/flow_record.h"

namespace marmot::flows {

/// Tells @p inventory what @p flows show about its devices.
///
/// The server of a TCP connection whose handshake was seen from the start (SYN on both sides,
/// ACK from the destination) has an open port, with the banner that it sent. The source of an mDNS
/// announcement has the host names in it. Flows are no proof of presence, so nothing else is
/// reported. The Inventory ignores unknown devices and cuts the texts to its limits. A port counts
/// only when the destination MAC owns the destination address, so a routed connection, which
/// carries the MAC of the next hop, gives the router no service.
void enrichInventory(Inventory& inventory, std::span<const FlowRecord> flows);

}  // namespace marmot::flows
