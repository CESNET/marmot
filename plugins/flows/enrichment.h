#pragma once

#include <span>

#include "core/inventory.h"
#include "flows/flow_record.h"

namespace marmot::flows {

/// Tells @p inventory what @p flows show about its devices.
///
/// The server of a TCP connection that the capture saw from the SYN of the client on (see
/// serverIsDestination()) has an open port, with the banner that it sent. The source of an mDNS
/// announcement has the host names in it. The SYN of a TCP client is an EXPERIMENTAL observation
/// of the operating system of the source (see tcpSynLabel()), and each such flow is one
/// observation. Flows are no proof of presence, so nothing else is reported. The Inventory
/// ignores unknown devices and cuts the texts to its limits.
///
/// A routed flow carries the MAC of the next hop with the address of a remote host. So a MAC
/// counts for a side of a flow only when it owns the address of that side (see owns()): the
/// destination for a service, the source for the SYN. A routed connection gives the router no
/// service and no observation.
void enrichInventory(Inventory& inventory, std::span<const FlowRecord> flows);

}  // namespace marmot::flows
