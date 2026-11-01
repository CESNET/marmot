#include "flows/locality.h"

#include <algorithm>

#include "core/address.h"
#include "core/inventory.h"
#include "core/inventory_types.h"
#include "core/subject.h"

namespace marmot::flows {

namespace {

/// Tells whether @p ip is link-local, 169.254.0.0/16 or fe80::/10.
bool linkLocal(const IpAddr& ip) {
    return ip.isLinkLocalV6() || (!ip.v6 && ip.bytes[0] == 169 && ip.bytes[1] == 254);
}

}  // namespace

Locality::Locality(const Inventory& inventory) {
    for (const NetworkName& network : inventory.monitoredNetworks()) {
        if (const Interface* interface = inventory.interfaces().find(network.name)) {
            prefixes_.insert(prefixes_.end(), interface->prefixes.begin(),
                             interface->prefixes.end());
        }
    }
}

bool Locality::inside(const IpAddr& ip) const {
    return linkLocal(ip) || std::ranges::any_of(prefixes_, [&](const IpPrefix& prefix) {
               return prefix.contains(ip);
           });
}

}  // namespace marmot::flows
