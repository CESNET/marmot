#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/module.h"
#include "core/timer.h"
#include "openwrt/ubus.h"

namespace marmot {

/// One IPv4 lease of the lease file of dnsmasq.
struct LeaseLine {
    MacAddr mac;               ///< Hardware address of the client.
    IpAddr ip;                 ///< Leased IPv4 address.
    std::string hostname;      ///< Name the client sent, empty if none.
    std::string client_id;     ///< DHCP client ID, empty if none.
    int64_t expiry_epoch = 0;  ///< When the lease runs out in seconds since the epoch, 0 for never.
};

/// Reads a line of the lease file of dnsmasq: `<expiry> <mac> <ip> <hostname> <client id>`.
///
/// A hostname or client ID of `*` is empty. Returns nullopt for anything else that is not an IPv4
/// lease, such as the lines of DHCPv6 leases (which a build with DHCPv6 adds to the file) or a
/// damaged line.
std::optional<LeaseLine> parseLeaseLine(std::string_view line);

/// Where the source `dhcp` reads from. The default is the real system, tests point it at a file
/// of their own.
struct DhcpPaths {
    std::string leases = "/tmp/dhcp.leases";  ///< The lease file of dnsmasq.
};

/// The source `dhcp`: the leases of the DHCP servers.
///
/// A lease is not a presence observation by itself, because the lease file keeps the leases of
/// devices that left hours ago. Only a lease that is new or renewed is, because a DHCP exchange
/// just happened.
///
/// It reads the lease file of dnsmasq at the start, every minute and a second after a `dhcp.ack`
/// notification of the object `dnsmasq` (a burst of them gives one read). It remembers the expiry
/// of every lease as the file has it, at most kMaxLeases. A line that is new or whose expiry
/// changed since the read before is reported as observed. The first read after the start reports
/// every line as not observed, which only updates the leases, names and client IDs of the devices
/// that are already known. A lease that vanishes from the file is remembered until its expiry has
/// passed, because dnsmasq rewrites the file in place and a read can see it empty or cut, and the
/// lease of its device runs out by its expiry. A lease without an end (expiry 0) is reported as
/// one that ends in 10 years, so is one that ends later than that. A file that cannot be read is
/// counted as `read_failures` and shown as the message until it can be read again.
class DhcpSource final : public Module {
  public:
    /// How often the lease file is read.
    static constexpr Duration kPollInterval = std::chrono::seconds{60};
    /// How long after a `dhcp.ack` the lease file is read, so that dnsmasq has written it.
    static constexpr Duration kAckDelay = std::chrono::seconds{1};
    /// The most leases that are read and remembered, far above what a router serves.
    static constexpr size_t kMaxLeases = 1024;
    /// How far ahead a lease without an end is taken to end.
    static constexpr Duration kInfiniteLease = std::chrono::hours{24 * 365 * 10};

    /// Creates the source, which listens on @p connection and reads from @p paths.
    /// @param connection Where dnsmasq notifies, it must outlive the source.
    /// @param paths Where the lease file is.
    explicit DhcpSource(UbusConnection& connection, DhcpPaths paths = DhcpPaths{})
        : connection_(connection), paths_(std::move(paths)) {}

    std::string_view name() const override { return "dhcp"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }

  private:
    /// A lease by client and address.
    using LeaseKey = std::pair<MacAddr, IpAddr>;

    /// Reads the lease file now, and arms the timer for the next read.
    void poll();
    /// Reads the lease file and reports what is new or renewed.
    void readLeases();
    /// Handles a notification of dnsmasq.
    void onNotify(std::string_view type);

    UbusConnection& connection_;                  ///< Where dnsmasq notifies.
    DhcpPaths paths_;                             ///< Where the lease file is.
    Context* context_ = nullptr;                  ///< Set while running.
    std::unique_ptr<Timer> timer_;                ///< Runs poll() every kPollInterval.
    std::unique_ptr<Timer> ack_timer_;            ///< Reads the file after a dhcp.ack.
    bool ack_pending_ = false;                    ///< ack_timer_ is armed.
    std::unique_ptr<UbusSubscriber> subscriber_;  ///< Receives the notifications of dnsmasq.
    bool first_read_ = true;                      ///< No read succeeded since the start.
    std::map<LeaseKey, int64_t> expiries_;        ///< The expiry of each lease, as in the file.
    std::string file_message_;                    ///< What is wrong with the file, if anything.
    ModuleStatus status_;  ///< What status() returns, with the counters leases (the ones that are
                           ///< remembered), observed, notifications and read_failures.
};

}  // namespace marmot
