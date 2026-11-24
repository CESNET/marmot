#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/alert_type.h"
#include "core/clock.h"
#include "core/input.h"
#include "core/module.h"
#include "core/series.h"
#include "core/timer.h"
#include "openwrt/blob.h"
#include "openwrt/ubus.h"

namespace marmot {

/// One authorized station of the reply of `get_clients` of a hostapd object.
struct WifiClient {
    MacAddr mac;             ///< Hardware address of the station.
    int32_t signal_dbm = 0;  ///< Signal strength, 0 if hostapd did not report it.
    uint32_t rate_kbps = 0;  ///< Rate of the AP towards the station, 0 if not reported.
};

/// Reads the authorized stations of the reply of `get_clients`.
///
/// A station that is not authorized (still in the handshake) or whose key is no hardware address
/// is skipped. The list stops at @p max_clients entries.
///
/// hostapd reports the transmit rate as kbit/s times 100 (it scales the value of the driver twice),
/// so 300 Mbit/s reads 30000000. The rate here is the kbit/s.
std::vector<WifiClient> parseClients(const BlobView& reply, size_t max_clients);

/// What the reply of `get_status` of a hostapd object says about the BSS.
struct WifiApStatus {
    std::string ssid;       ///< Network name, empty if missing.
    std::string phy;        ///< The radio the BSS runs on, empty if missing.
    uint32_t freq_mhz = 0;  ///< Current channel frequency, 0 if missing.
};

/// Reads the reply of `get_status`. A missing member stays empty or 0.
WifiApStatus parseApStatus(const BlobView& reply);

/// How long a radio listened to a channel and how long it found it busy, both counters in ms.
struct WifiChannelTime {
    uint64_t active_ms = 0;  ///< Time the radio spent on the channel.
    uint64_t busy_ms = 0;    ///< Time the channel was busy, from any transmitter.
};

/// Reads the counters of the channel @p freq_mhz from the reply of `iwinfo survey`.
///
/// Returns nullopt if the reply has no entry for that channel, which is the case for an empty one.
std::optional<WifiChannelTime> parseSurvey(const BlobView& reply, uint32_t freq_mhz);

/// Returns how busy the channel was between two readings, in percent from 0 to 100.
///
/// Returns nullopt if a counter went back (the radio was reset) or the radio did not listen in
/// between.
std::optional<double> busyPercent(const WifiChannelTime& before, const WifiChannelTime& after);

/// The source `wifi`: the stations that are associated with the access points of hostapd.
///
/// It follows every ubus object `hostapd.<netdev>`, one for every BSS, and the netdev is the
/// attachment port of its stations. Every 10 seconds it asks each object for its status (the name
/// of the network) and its clients. An authorized client is reported to the Inventory with its
/// signal and rate, the clients that the last poll of the same object reported and this one does
/// not are gone. An object that disappears (hostapd restarts, the radio is removed) takes its
/// stations with it, and the object is found again by the next poll. A station that roamed to
/// another access point is not touched by the one it left.
///
/// The notifications `disassoc`, `deauth`, `local-deauth` and `inactive-deauth` make the station
/// gone at once, `sta-authorized` makes a poll follow a second later (a burst gives one poll).
/// Other notifications are ignored, and none is answered.
///
/// With every regular poll it also asks `iwinfo survey` of rpcd, once for every radio (several BSS
/// on one radio are one, found by the `phy` of their status), for how busy the channel is that the
/// status named. The share of the time that it was busy between two polls is the series
/// `<phy>/busy` in percent, for an hour at 10 s and for a day at 5 min. A channel change or a
/// counter that went back starts it again. Each share is also published as a RadioSample. A radio
/// has its series from its first survey on, and loses it when its last access point goes. A router
/// without rpcd iwinfo has no such series and says so in the message.
class WifiSource final : public Module {
  public:
    /// How often the access points are polled.
    static constexpr Duration kPollInterval = std::chrono::seconds{10};
    /// How long hostapd has to answer a call, shorter than the poll interval.
    static constexpr Duration kCallTimeout = std::chrono::seconds{5};
    /// How long after a `sta-authorized` the access points are polled.
    static constexpr Duration kAuthorizedDelay = std::chrono::seconds{1};
    /// The most stations that are read and remembered per access point.
    static constexpr size_t kMaxStations = 256;
    /// The prefix of the names of the ubus objects of hostapd.
    static constexpr std::string_view kObjectPrefix = "hostapd.";

    /// Creates the source, which asks @p connection.
    /// @param connection Where hostapd is, it must outlive the source.
    /// @param call_timeout How long hostapd has to answer, a parameter for the tests.
    explicit WifiSource(UbusConnection& connection, Duration call_timeout = kCallTimeout)
        : connection_(connection), call_timeout_(call_timeout) {}

    std::string_view name() const override { return "wifi"; }
    std::expected<void, std::string> start(Context& context) override;
    void reload(const ModuleConfig& config) override;
    void stop() override;
    ModuleStatus status() const override;
    std::vector<AlertType> alertTypes() const override { return {}; }
    std::vector<Input> inputs() const override { return {Input::kRadioSamples}; }
    std::vector<std::string> seriesIds() const override;
    const Series* series(std::string_view id) const override;

  private:
    /// What is remembered of one hostapd object.
    struct AccessPoint {
        std::unique_ptr<UbusCall> call;  ///< The open call, if any. A poll is one call at a time.
        WifiApStatus status;             ///< The last reply of get_status.
        std::set<MacAddr> stations;      ///< The stations that the last poll reported.
    };

    /// What is remembered of a radio.
    struct Radio {
        std::unique_ptr<UbusCall> call;       ///< The open survey, if any.
        uint32_t freq_mhz = 0;                ///< The channel that `last` was read on.
        std::optional<WifiChannelTime> last;  ///< The last reading, none before the first.
        std::optional<Series> busy;           ///< The busy share, none before the first survey.
    };

    /// Arms the timer for the next poll, asks the objects and the radios.
    void poll();
    /// Drops the objects that are gone and asks each one that is not asked already.
    void askAll();
    /// Asks the object @p object for its status.
    void askStatus(const std::string& object);
    /// Handles the reply to get_status of @p object, and asks for its clients.
    void onStatus(const std::string& object, UbusStatus status, const BlobView& reply);
    /// Handles the reply to get_clients of @p object.
    void onClients(const std::string& object, UbusStatus status, const BlobView& reply);
    /// Asks `iwinfo survey` for each radio that is not asked already.
    void askSurveys();
    /// Handles the reply to the survey of the radio @p phy at the channel @p freq_mhz.
    void onSurvey(const std::string& phy, uint32_t freq_mhz, UbusStatus status,
                  const BlobView& reply);
    /// Handles a notification of the object @p object.
    void onNotify(const std::string& object, std::string_view type, const BlobView& data);
    /// Forgets the Wi-Fi association of @p mac on the object @p object, unless it roamed.
    void forget(const std::string& object, const MacAddr& mac);
    /// Returns the netdev of the object @p object.
    static std::string netdevOf(const std::string& object);

    UbusConnection& connection_;                  ///< Where hostapd is.
    Duration call_timeout_;                       ///< How long hostapd has to answer.
    Context* context_ = nullptr;                  ///< Set while running.
    std::unique_ptr<Timer> timer_;                ///< Runs poll() every kPollInterval.
    std::unique_ptr<Timer> authorized_timer_;     ///< Runs askAll() after a sta-authorized.
    bool authorized_pending_ = false;             ///< authorized_timer_ is armed.
    std::unique_ptr<UbusSubscriber> subscriber_;  ///< Receives the notifications of hostapd.
    std::map<std::string, AccessPoint> aps_;      ///< The objects that are followed, by name.
    std::map<std::string, Radio> radios_;         ///< The radios of the access points, by phy.
    std::string iwinfo_message_;                  ///< What is wrong with the survey, if anything.
    ModuleStatus status_;  ///< What status() returns, with the counters objects, stations,
                           ///< notifications and call_failures.
};

}  // namespace marmot
