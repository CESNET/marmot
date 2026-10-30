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

/// The free space of a filesystem.
struct StorageSample {
    uint64_t total_bytes = 0;  ///< Size.
    uint64_t free_bytes = 0;   ///< Free space.
};

/// What the source `system` read in one poll. A value that could not be read is empty.
///
/// Unlike the domain events, a sample is a reading of the router and not a change.
struct SystemSample {
    /// Share of the time busy since the last poll.
    std::optional<double> cpu_percent = std::nullopt;
    /// Share of the memory in use.
    std::optional<double> mem_percent = std::nullopt;
    /// Highest temperature, empty without sensors.
    std::optional<double> temperature_c = std::nullopt;
    /// The flash, only on the polls that read it.
    std::optional<StorageSample> flash = std::nullopt;
};

}  // namespace marmot
