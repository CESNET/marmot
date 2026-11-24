#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "core/subject.h"

namespace marmot {

/// A kind of data that a source module provides and that rules decide on.
///
/// While the source of an input does not run, the Inventory holds the last state of it (the
/// samples have none) and nothing updates that. So a rule does not decide on it, see
/// Core::setInputAvailable().
enum class Input : uint8_t {
    kRouterLinks,     ///< The router ports, the interfaces and the WAN rate.
    kSwitchLinks,     ///< The switch ports and the attachments of the devices to them.
    kLeases,          ///< The current DHCPv4 lease of the devices.
    kSystemSamples,   ///< The SystemSample of the router resources.
    kTrafficSamples,  ///< The TrafficSample of the devices.
    kRadioSamples,    ///< The RadioSample of the Wi-Fi radios.
};

/// The number of inputs.
inline constexpr size_t kInputCount = 6;

/// All inputs.
inline constexpr std::array<Input, kInputCount> kAllInputs = {
    Input::kRouterLinks,   Input::kSwitchLinks,    Input::kLeases,
    Input::kSystemSamples, Input::kTrafficSamples, Input::kRadioSamples};

/// Returns the input that the state of @p port comes from: the switch links for a switch port,
/// the router links for a port of the router.
inline Input inputOf(const PortRef& port) {
    return port.switch_id.empty() ? Input::kRouterLinks : Input::kSwitchLinks;
}

}  // namespace marmot
