#pragma once

#include <cstdint>

namespace marmot {

/// The duplex mode of a link.
enum class Duplex : uint8_t {
    kUnknown,  ///< The driver does not report it, or there is no link.
    kHalf,     ///< Collisions are possible, usually a sign of a bad negotiation.
    kFull,     ///< The normal mode.
};

/// The physical state of a port or network device.
struct LinkState {
    bool carrier = false;              ///< Whether a cable is connected and the link is up.
    uint32_t speed_mbps = 0;           ///< Negotiated speed in Mbit/s, 0 if unknown.
    Duplex duplex = Duplex::kUnknown;  ///< Negotiated duplex mode.

    /// Compares all fields.
    bool operator==(const LinkState&) const = default;
};

}  // namespace marmot
