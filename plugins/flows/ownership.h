#pragma once

#include "core/address.h"
#include "core/inventory.h"

namespace marmot::flows {

/// Tells whether the device @p mac owns the address @p ip, according to @p inventory.
///
/// A routed flow carries the MAC of the next hop with the address of a remote host, and a port
/// forward or an access point makes the gateway the next hop of remote clients and servers. So a
/// MAC speaks for the address of its side of a flow only when it owns that address, as
/// Inventory::serviceSeen() requires for a service. A flow that comes before the Inventory knows
/// the owner of the address does not count. It does not check that the address is in a monitored
/// prefix, as serviceSeen() does, because the Inventory learns an owner only from the neighbors
/// of the monitored netdevs and from leases, never for a remote host, and a link-local address is
/// a good owner for these flows.
inline bool owns(const Inventory& inventory, const MacAddr& mac, const IpAddr& ip) {
    return inventory.owner(ip) == mac;
}

}  // namespace marmot::flows
