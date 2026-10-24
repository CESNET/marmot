#pragma once

#include <string>
#include <variant>

#include "core/address.h"

namespace marmot {

/// A switch port or router network device.
struct PortRef {
    std::string switch_id;  ///< Empty for a network device of the router itself.
    std::string name;       ///< Port or device name, such as `lan1` or `Gi1/0/3`.

    /// Orders by switch, then name.
    auto operator<=>(const PortRef&) const = default;
};

/// A managed switch.
struct SwitchId {
    std::string id;  ///< Identifier from the configuration.

    /// Orders by id.
    auto operator<=>(const SwitchId&) const = default;
};

/// A logical network interface of the router, such as `lan` or `wan`.
struct NetworkName {
    std::string name;  ///< Interface name from the router configuration.

    /// Orders by name.
    auto operator<=>(const NetworkName&) const = default;
};

/// What an alert or an ignore rule is about.
///
/// The alternatives are distinct structs, so the variant tells them apart. A subject may name
/// something the Inventory no longer knows. `std::monostate` means no subject.
using Subject = std::variant<std::monostate, MacAddr, IpAddr, PortRef, SwitchId, NetworkName>;

}  // namespace marmot
