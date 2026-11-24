#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include "core/clock.h"
#include "core/input.h"

namespace marmot {

/// How serious an alert is.
enum class Severity : uint8_t { kInfo, kWarning, kCritical };

/// The alert types. Conditions open and close, one-off alerts record an event.
enum class AlertType : uint8_t {
    kNewDevice,              ///< One-off: a device was seen for the first time.
    kDeviceGone,             ///< Condition: a watched device is offline.
    kIpWithoutLease,         ///< Condition: an address is in use without a DHCP lease.
    kNewOpenPort,            ///< One-off: a device opened a TCP port.
    kPortDown,               ///< Condition: a switch or router port has no carrier.
    kSpeedChanged,           ///< Condition: a link runs at another speed than its baseline.
    kErrorRate,              ///< Condition: a port counts errors at a high rate.
    kWanDown,                ///< Condition: the WAN interface is down.
    kDeviceMoved,            ///< One-off: a device appeared on another port.
    kCpuHigh,                ///< Condition: sustained high CPU load.
    kRamHigh,                ///< Condition: little free memory.
    kTemperatureHigh,        ///< Condition: a sensor reports a high temperature.
    kStorageLow,             ///< Condition: little free storage.
    kWanSaturated,           ///< Condition: WAN traffic is close to the link speed.
    kDeviceTraffic,          ///< Condition: a device sends or receives at a high rate.
    kWifiChannelOverloaded,  ///< Condition: a Wi-Fi channel is busy.
    kScan,                   ///< One-off: a device scans the network.
    kSwitchUnreachable,      ///< Condition: a managed switch does not answer.
    kIocHit,                 ///< One-off: a device contacted an address on a blocklist.
    kCount,                  ///< The number of types, not a type.
};

/// Whether an alert type is a state that can end or an event.
enum class AlertKind : uint8_t {
    kCondition,  ///< Opens when the state starts and resolves when it ends.
    kOneOff,     ///< Records an event. Repeats inside a time window are folded into one alert.
};

/// The fixed properties of an alert type.
struct AlertTypeInfo {
    AlertType type;          ///< The type these properties belong to.
    std::string_view name;   ///< Stable snake_case identifier for the API and files.
    std::string_view title;  ///< Short name for people, the title of a notification.
    AlertKind kind;          ///< Condition or one-off.
    Severity severity;       ///< Default severity of new alerts of this type.
    Duration window;         ///< De-duplication window of a one-off type, zero for conditions.
    /// Tells whether the analyzer settles the condition with its hold, so that it resolves
    /// without the flap window.
    bool sustained;
    /// Tells whether the user can disregard an open alert of the type (AlertManager::disregard()).
    bool disregardable;
    /// The input that an alert of the type is reported from, none if it is reported from no
    /// input. Not used if @ref input_of_port is set.
    std::optional<Input> input = std::nullopt;
    /// Tells whether the input of an alert is the one of the port that is its subject, see
    /// inputOf().
    bool input_of_port = false;
};

/// Returns the name of @p severity: `info`, `warning` or `critical`.
std::string_view severityName(Severity severity);

/// Returns the severity named @p name, or std::nullopt if there is none.
std::optional<Severity> severityFromName(std::string_view name);

/// Returns the properties of @p type.
const AlertTypeInfo& alertTypeInfo(AlertType type);

/// Returns the type whose AlertTypeInfo::name is @p name, or std::nullopt if there is none.
std::optional<AlertType> alertTypeFromName(std::string_view name);

}  // namespace marmot
