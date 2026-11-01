#pragma once

#include <vector>

#include "core/address.h"
#include "core/inventory.h"

namespace marmot::flows {

/// Tells whether addresses are inside the monitored networks.
///
/// An address is inside when it is in a current prefix of a monitored network or is link-local
/// (169.254.0.0/16 and fe80::/10), and outside otherwise. An outside address may be a local
/// network that is not monitored, so it is no proof of the internet.
///
/// The prefixes are read when the object is made, so it is made once for a slice of records.
class Locality {
  public:
    /// Reads the current prefixes of the monitored networks of @p inventory.
    explicit Locality(const Inventory& inventory);

    /// Tells whether @p ip is inside.
    bool inside(const IpAddr& ip) const;

  private:
    std::vector<IpPrefix> prefixes_;  ///< The current prefixes of the monitored networks.
};

}  // namespace marmot::flows
