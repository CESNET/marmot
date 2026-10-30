#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/timer.h"

namespace marmot {

/// The analyzer `inventory_rules`: alerts about what the Inventory learns.
///
/// The conditions (`device_gone`, `ip_without_lease`) are reported on every tick while they hold.
///
/// A device that is seen for the first time raises a `new_device` alert after about a minute,
/// when its DHCP lease has brought the name and the client ID. A device with a randomized MAC
/// address that has the DHCP client ID or hostname of another device is the same device that
/// changed its address, so it raises no alert (counted as `suppressed`). A new device that still
/// waits when the analyzer stops (a restart or a reload that disables it) is decided then, with
/// the name and address it has by then. Its alert is saved and logged, but the external channels
/// may not deliver it, because the process exits. An important device that is offline keeps a
/// `device_gone` condition, and an address that its device uses without a DHCP lease keeps an
/// `ip_without_lease` condition, and a TCP port that opens on a device that is not new raises a
/// `new_open_port` alert. Each rule has an enable flag in the module options
/// (`new_device_enabled`, `device_gone_enabled`, `ip_without_lease_enabled`,
/// `new_open_port_enabled`, default 1). A disabled rule resolves what it reported.
/// `lease_grace_min` (default 30, from 1 to 1440) is how long an address is used without a lease
/// before it alerts. `service_learning_h` (default 24, from 1 to 720) is how long after the first
/// service of a device the services that open are learned without an alert.
///
/// On a network without DHCP every device alerts, so the rule is meant to be disabled there.
class InventoryRules final : public Module {
  public:
    std::string_view name() const override { return "inventory_rules"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override {
        return {AlertType::kNewDevice, AlertType::kDeviceGone, AlertType::kIpWithoutLease,
                AlertType::kNewOpenPort};
    }

  private:
    /// A new device that waits for its lease.
    struct PendingDevice {
        MacAddr mac;      ///< The device.
        TimePoint added;  ///< When it appeared.
    };

    /// An address that is used without a lease.
    struct Unleased {
        TimePoint since;  ///< When the tick first found it.
        bool active;      ///< Whether `ip_without_lease` was reported for it.
    };

    /// Reads the options and resolves what the disabled rules reported.
    void applyConfig(const ModuleConfig& config);
    /// Raises the alert for the TCP port @p port that opened on the device @p mac, unless the
    /// device is still learning its services.
    void onServiceOpened(const MacAddr& mac, uint16_t port);
    /// Queues the new device @p mac, or raises its alert at once if too many wait.
    void onDeviceAdded(const MacAddr& mac);
    /// Raises the alert for the new device @p mac unless it is suppressed or gone.
    void decideNewDevice(const MacAddr& mac);
    /// Raises the alert for the new device @p mac.
    void raiseNewDevice(const MacAddr& mac);
    /// Tells whether an older device has the DHCP client ID or a DHCP hostname of @p device.
    bool knownByDhcp(const Device& device) const;
    /// Runs the rules that look at the state once a minute, and arms the timer again.
    void tick();
    /// Keeps `device_gone` for the important devices that are offline, reporting them on every
    /// tick.
    void checkDevicesGone();
    /// Keeps `ip_without_lease` for the addresses that are used without a lease for the grace
    /// time, reporting them on every tick. Does nothing until the wall time is usable, because the
    /// expiry of a lease is a wall time.
    void checkLeases();
    /// Tells whether the online device @p device uses the address @p ip, which it owns and has
    /// seen recently, without a current lease at @p now.
    bool unleased(const Device& device, const IpAddr& ip, TimePoint now) const;

    bool new_device_enabled_ = true;                   ///< Option `new_device_enabled`.
    bool device_gone_enabled_ = true;                  ///< Option `device_gone_enabled`.
    bool lease_enabled_ = true;                        ///< Option `ip_without_lease_enabled`.
    Duration lease_grace_ = std::chrono::minutes{30};  ///< Option `lease_grace_min`.
    bool open_port_enabled_ = true;                    ///< Option `new_open_port_enabled`.
    Duration learning_ = std::chrono::hours{24};       ///< Option `service_learning_h`.

    Context* context_ = nullptr;    ///< Set while running.
    Subscription service_opened_;   ///< The subscription to ServiceOpened, empty while stopped.
    Subscription device_added_;     ///< The subscription to DeviceAdded, empty while stopped.
    std::unique_ptr<Timer> timer_;  ///< The tick, empty while stopped.
    /// The new devices in order of arrival, at most kMaxPending.
    std::deque<PendingDevice> pending_;
    /// The devices that `device_gone` is reported for, from the open alerts at the start, so that
    /// the ones that went online or left are resolved.
    std::set<MacAddr> gone_;
    /// The unleased addresses by device and address, from the open alerts at the start. Every tick
    /// drops the ones that no longer hold, so it is bounded by the addresses of the Inventory.
    std::map<std::pair<MacAddr, IpAddr>, Unleased> unleased_;
    ModuleStatus status_;  ///< What status() returns, with the counter alerts.
};

}  // namespace marmot
