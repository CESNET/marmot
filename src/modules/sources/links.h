#pragma once

#include <chrono>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "core/alert_type.h"
#include "core/inventory.h"
#include "core/module.h"
#include "core/timer.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

/// Reads the logical networks from the reply of `network.interface dump`.
///
/// An interface without a name or without a device is skipped, so is any member of another type
/// than expected. The prefixes are the IPv4 and IPv6 addresses and the assigned IPv6 prefixes.
std::vector<InterfaceState> parseInterfaceDump(const BlobView& reply);

/// The source `links`: tells the Inventory which logical networks exist, and their state.
///
/// Asks netifd at the start and every minute. The Inventory keeps the observations of a network
/// only when it knows its device, so the source of the neighbours depends on this one.
class LinksSource final : public Module {
  public:
    /// How often netifd is asked.
    static constexpr Duration kPollInterval = std::chrono::seconds{60};
    /// How long netifd has to answer, shorter than the poll interval.
    static constexpr Duration kCallTimeout = std::chrono::seconds{10};

    /// Creates the source, which asks @p connection.
    /// @param connection Where netifd is asked, it must outlive the source.
    /// @param call_timeout How long netifd has to answer, a parameter for the tests.
    explicit LinksSource(UbusConnection& connection, Duration call_timeout = kCallTimeout)
        : connection_(connection), call_timeout_(call_timeout) {}

    std::string_view name() const override { return "links"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }

  private:
    /// Asks netifd, unless the last question is still open.
    void poll();
    /// Handles the end of the question.
    void onReply(UbusStatus status, const BlobView& reply);

    UbusConnection& connection_;      ///< Where netifd is asked.
    Duration call_timeout_;           ///< How long netifd has to answer.
    Context* context_ = nullptr;      ///< Set while running.
    std::unique_ptr<Timer> timer_;    ///< Runs poll() every kPollInterval.
    std::unique_ptr<UbusCall> call_;  ///< The open question, if any.
    ModuleStatus status_;             ///< What status() returns, with the counters polls,
                           ///< failures, interfaces and rejected (the last two of the last dump).
};

}  // namespace marmot
