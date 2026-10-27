#pragma once

#include <cstdint>
#include <optional>

#include "core/address.h"
#include "core/link_state.h"
#include "core/subject.h"

namespace marmot {

// Domain events are raised when the Inventory observes a change. A `before` of nullopt means
// the previous state is unknown, as for the first report after a start.

/// A MAC address was observed for the first time. The first observation is already recorded,
/// so a subscriber reading the Inventory sees the address, the name or the attachment.
struct DeviceAdded {
    MacAddr mac;  ///< The new device.
};

/// A device went online or offline.
struct PresenceChanged {
    MacAddr mac;                 ///< The device.
    std::optional<bool> before;  ///< Previous presence.
    bool online = false;         ///< Current presence.
};

/// An IP address got a new owner.
struct AddressAssigned {
    MacAddr mac;  ///< The new owner.
    IpAddr ip;    ///< The address.
};

/// The port a device is attached to changed.
struct AttachmentChanged {
    MacAddr mac;                    ///< The device.
    std::optional<PortRef> before;  ///< Previous port.
    PortRef after;                  ///< Current port.
};

/// The link state of a port changed.
struct LinkChanged {
    PortRef port;                     ///< The port.
    std::optional<LinkState> before;  ///< Previous state.
    LinkState after;                  ///< Current state.
};

/// A logical interface went up or down.
struct InterfaceChanged {
    NetworkName network;         ///< The interface.
    std::optional<bool> before;  ///< Previous state.
    bool up = false;             ///< Current state.
};

/// A TCP port that was not open before was seen on a device.
struct ServiceOpened {
    MacAddr mac;            ///< The device.
    uint16_t tcp_port = 0;  ///< The port number.
};

}  // namespace marmot
