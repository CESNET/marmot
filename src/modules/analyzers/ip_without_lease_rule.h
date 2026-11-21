#pragma once

#include <chrono>
#include <map>
#include <utility>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/event_bus.h"
#include "core/events.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/option_reader.h"
#include "modules/analyzers/rule.h"

namespace marmot {

/// The rule `ip_without_lease` of `inventory_rules`: a device uses an address without a DHCP
/// lease.
///
/// An address that its device uses without a lease keeps the condition, which is reported on
/// every tick while it holds. The tick does nothing until the wall time is usable, because the
/// expiry of a lease is a wall time, and while no source provides the leases (Input::kLeases),
/// because without it every address would be unleased. The rule has the enable flag
/// `ip_without_lease_enabled` (default 1), and when disabled it resolves what it reported.
/// `lease_grace_min` (default 30, from 1 to 1440) is how long an address is used without a lease
/// before it alerts.
class IpWithoutLeaseRule final : public Rule {
  public:
    static constexpr AlertType kType = AlertType::kIpWithoutLease;  ///< The type the rule raises.

    /// Takes the addresses with an open alert from the alerts. @p context and @p status must
    /// outlive the rule, which counts in @p status.
    IpWithoutLeaseRule(Context& context, ModuleStatus& status);

    /// Reads the options of the rule from @p options, and resolves what the rule reported if it
    /// is disabled. @p config is not used.
    void configure(OptionReader& options, const ModuleConfig& config) override;

    /// Keeps `ip_without_lease` for the addresses that are used without a lease for the grace
    /// time, reporting them again. Does nothing while the rule is disabled.
    void tick() override;

  private:
    /// An address that is used without a lease.
    struct Unleased {
        TimePoint since;  ///< When the tick first found it.
        bool active;      ///< Whether `ip_without_lease` was reported for it.
    };

    /// Forgets the unleased addresses if the leases were released.
    void onInputReleased(const InputReleased& released);

    /// Tells whether the online device @p device uses the address @p ip, which it owns and has
    /// seen recently, without a current lease at @p now.
    bool unleased(const Device& device, const IpAddr& ip, TimePoint now) const;

    bool enabled_ = true;                        ///< Option `ip_without_lease_enabled`.
    Duration grace_ = std::chrono::minutes{30};  ///< Option `lease_grace_min`.
    /// The unleased addresses by device and address, from the open alerts at the start. Every tick
    /// drops the ones that no longer hold, so it is bounded by the addresses of the Inventory.
    std::map<std::pair<MacAddr, IpAddr>, Unleased> unleased_;
    Subscription input_released_;  ///< The subscription to InputReleased.
};

}  // namespace marmot
