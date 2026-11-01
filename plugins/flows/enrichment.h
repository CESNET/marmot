#pragma once

#include <span>

#include "core/inventory.h"
#include "flows/flow_record.h"

namespace marmot::flows {

/// Tells @p inventory what @p flows show about its devices.
///
/// The server of a TCP connection that the capture saw from the SYN of the client on (see
/// serverIsDestination()) has an open port, with the banner that it sent. The source of an mDNS
/// announcement has the host names in it, and the models in its TXT records (see MdnsText).
/// Flows are no proof of presence, so nothing else is reported besides the EXPERIMENTAL
/// observations of the operating system: the SYN of a TCP client (see tcpSynLabel()) and the user
/// agent of an HTTP client (see httpAgentLabel()), both for the source, and the banner of an SSH
/// server (see sshBannerLabel()), for the destination. Each flow record is one observation. An HTTP
/// connection gives one, from its first request, because ipfixprobe reinserts the record for each
/// further request without the SYN. An SSH server gives one for each connection. The Inventory
/// ignores unknown devices and cuts the texts to its limits.
///
/// A routed flow carries the MAC of the next hop with the address of a remote host. So a MAC
/// counts for a side of a flow only when it owns the address of that side (see owns()): the
/// destination for a service and the banner, the source for the SYN and the user agent. A routed
/// connection gives the router no service and no observation.
void enrichInventory(Inventory& inventory, std::span<const FlowRecord> flows);

}  // namespace marmot::flows
