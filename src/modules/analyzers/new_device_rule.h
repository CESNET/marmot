#pragma once

#include <deque>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"

namespace marmot {

/// The rule `new_device` of `inventory_rules`: a device was seen for the first time.
///
/// The alert comes after about a minute, when the DHCP lease has brought the name and the client
/// ID. A device with a randomized MAC address that has the DHCP client ID or hostname of another
/// device is the same device that changed its address, so it raises no alert (counted as
/// `suppressed`). A new device that still waits when the rule stops (a restart or a reload that
/// disables the module) is decided then, with the name and address it has by then. Its alert is
/// saved and logged, but the external channels may not deliver it, because the process exits. The
/// rule has the enable flag `new_device_enabled` (default 1), and when disabled the devices that
/// wait are dropped.
///
/// On a network without DHCP every device alerts, so the rule is meant to be disabled there.
class NewDeviceRule final {
  public:
    static constexpr AlertType kType = AlertType::kNewDevice;  ///< The type the rule raises.

    /// Subscribes to the events of the rule. @p context and @p status must outlive the rule,
    /// which counts in @p status.
    NewDeviceRule(Context& context, ModuleStatus& status);

    // The subscription captures the address.
    NewDeviceRule(const NewDeviceRule&) = delete;
    NewDeviceRule& operator=(const NewDeviceRule&) = delete;
    NewDeviceRule(NewDeviceRule&&) = delete;
    NewDeviceRule& operator=(NewDeviceRule&&) = delete;
    ~NewDeviceRule() = default;

    /// Reads the option of the rule from @p options, and drops the devices that wait if it is
    /// disabled. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config);

    /// Decides the devices that waited for their lease for long enough.
    void tick();

    /// Decides the devices that still wait, and forgets them. It is the only place where the rule
    /// decides outside the tick, and the destructor decides nothing.
    void stop();

  private:
    /// A new device that waits for its lease.
    struct PendingDevice {
        MacAddr mac;      ///< The device.
        TimePoint added;  ///< When it appeared.
    };

    /// Queues the new device @p mac, or raises its alert at once if too many wait.
    void onDeviceAdded(const MacAddr& mac);
    /// Raises the alert for the new device @p mac unless it is suppressed or gone.
    void decideNewDevice(const MacAddr& mac);
    /// Raises the alert for the new device @p mac.
    void raiseNewDevice(const MacAddr& mac);
    /// Tells whether an older device has the DHCP client ID or a DHCP hostname of @p device.
    bool knownByDhcp(const Device& device) const;

    Context& context_;      ///< Where the rule reads and reports.
    ModuleStatus& status_;  ///< The status of the module, where the rule counts.
    bool enabled_ = true;   ///< Option `new_device_enabled`.
    /// The new devices in order of arrival, at most kMaxPending.
    std::deque<PendingDevice> pending_;
    Subscription device_added_;  ///< The subscription to DeviceAdded.
};

}  // namespace marmot
