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
#include "core/input.h"
#include "core/module.h"
#include "core/timer.h"
#include "openwrt/blob.h"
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

/// One IPv6 address that odhcpd leased.
struct Dhcpv6Lease {
    std::optional<MacAddr> mac;  ///< The client, if its DUID holds a hardware address.
    IpAddr ip;                   ///< Leased IPv6 address.
    std::string hostname;        ///< Name the client sent, empty if none.
    int64_t valid_seconds = 0;   ///< Seconds from now, as for kInfiniteLease if for ever.
};

/// Reads the hardware address from a DUID of the lease reply of odhcpd, as hexadecimal text.
///
/// Only a DUID-LLT (type 1) or a DUID-LL (type 3) of hardware type 1 (Ethernet) has one.
std::optional<MacAddr> macFromDuid(std::string_view duid);

/// Reads the leases of the reply of `dhcp ipv6leases`: one for every address of every lease.
///
/// A lease without an address (a delegated prefix) or without a valid DUID is skipped, so is an
/// address that does not parse. The list stops at @p max_leases entries.
std::vector<Dhcpv6Lease> parseIpv6Leases(const BlobView& reply, size_t max_leases);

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
///
/// The module option `lease_file` is the path of the lease file (`leasefile` of dnsmasq in UCI),
/// /tmp/dhcp.leases by default, used as given. A value that is given several times is ignored.
/// A reload with another path starts reading again as after the start, so the leases of the new
/// file are not presence.
///
/// Every minute it also asks odhcpd (`dhcp ipv6leases`) for the DHCPv6 leases. They are never
/// presence, because the neighbour table gives that, they only add the lease history and the name
/// of a known device. The device is the current owner of the address, because the hardware address
/// in the DUID of the client is often stale or cloned, and that one only if the address has no
/// owner. A lease whose device is unknown is skipped, and so is a delegated prefix. A router
/// without odhcpd gets neither a message nor a failure, the counter v6_leases says 0.
class DhcpSource final : public Module {
  public:
    /// How often the lease file is read.
    static constexpr Duration kPollInterval = std::chrono::seconds{60};
    /// How long after a `dhcp.ack` the lease file is read, so that dnsmasq has written it.
    static constexpr Duration kAckDelay = std::chrono::seconds{1};
    /// The most leases that are read and remembered, far above what a router serves.
    static constexpr size_t kMaxLeases = 1024;
    /// How long odhcpd has to answer, shorter than the poll interval.
    static constexpr Duration kCallTimeout = std::chrono::seconds{10};
    /// How far ahead a lease without an end is taken to end.
    static constexpr Duration kInfiniteLease = std::chrono::hours{24 * 365 * 10};

    /// The lease file when the option `lease_file` does not say otherwise.
    static constexpr std::string_view kDefaultLeaseFile = "/tmp/dhcp.leases";

    /// Creates the source, which listens on @p connection.
    /// @param connection Where dnsmasq notifies, it must outlive the source.
    explicit DhcpSource(UbusConnection& connection) : connection_(connection) {}

    std::string_view name() const override { return "dhcp"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }
    std::vector<Input> inputs() const override { return {Input::kLeases}; }

  private:
    /// Takes the lease file from the option `lease_file` of @p config.
    void applyConfig(const ModuleConfig& config);

    /// A lease by client and address.
    using LeaseKey = std::pair<MacAddr, IpAddr>;

    /// Reads the lease file now, and arms the timer for the next read.
    void poll();
    /// Reads the lease file and reports what is new or renewed.
    void readLeases();
    /// Asks odhcpd for the DHCPv6 leases, unless the last question is still open.
    void askOdhcpd();
    /// Handles the end of the question to odhcpd.
    void onLeases(UbusStatus status, const BlobView& reply);
    /// Handles a notification of dnsmasq.
    void onNotify(std::string_view type);

    UbusConnection& connection_;                  ///< Where dnsmasq notifies.
    std::string lease_file_{kDefaultLeaseFile};   ///< Where the lease file is.
    Context* context_ = nullptr;                  ///< Set while running.
    std::unique_ptr<Timer> timer_;                ///< Runs poll() every kPollInterval.
    std::unique_ptr<Timer> ack_timer_;            ///< Reads the file after a dhcp.ack.
    bool ack_pending_ = false;                    ///< ack_timer_ is armed.
    std::unique_ptr<UbusSubscriber> subscriber_;  ///< Receives the notifications of dnsmasq.
    std::unique_ptr<UbusCall> call_;              ///< The open question to odhcpd, if any.
    std::string option_message_;                  ///< Which options are ignored, if any.
    std::string odhcpd_message_;                  ///< What is wrong with odhcpd, if anything.
    bool first_read_ = true;  ///< No read succeeded since the start or the file changed.
    std::map<LeaseKey, int64_t> expiries_;  ///< The expiry of each lease, as in the file.
    std::string file_message_;              ///< What is wrong with the file, if anything.
    ModuleStatus status_;  ///< What status() returns, with the counters leases (the ones that are
                           ///< remembered), observed, notifications, read_failures, v6_leases (of
                           ///< the last reply) and call_failures.
};

}  // namespace marmot
