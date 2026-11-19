#include "core/alert_type.h"

#include <chrono>
#include <optional>
#include <string_view>
#include <utility>

#include "core/clock.h"

namespace marmot {
namespace {

constexpr Duration kOneOffWindow = std::chrono::hours{1};

constexpr AlertTypeInfo condition(std::string_view name, std::string_view title, Severity severity,
                                  bool sustained = false, bool disregardable = false) {
    return {.name = name,
            .title = title,
            .kind = AlertKind::kCondition,
            .severity = severity,
            .window = Duration::zero(),
            .sustained = sustained,
            .disregardable = disregardable};
}

constexpr AlertTypeInfo oneOff(std::string_view name, std::string_view title, Severity severity) {
    return {.name = name,
            .title = title,
            .kind = AlertKind::kOneOff,
            .severity = severity,
            .window = kOneOffWindow,
            .sustained = false,
            .disregardable = false};
}

constexpr AlertTypeInfo kNewDevice = oneOff("new_device", "New device", Severity::kInfo);
constexpr AlertTypeInfo kDeviceGone = condition("device_gone", "Device gone", Severity::kWarning);
constexpr AlertTypeInfo kIpWithoutLease =
    condition("ip_without_lease", "IP without lease", Severity::kWarning);
constexpr AlertTypeInfo kNewOpenPort = oneOff("new_open_port", "New open port", Severity::kWarning);
constexpr AlertTypeInfo kPortDown =
    condition("port_down", "Port down", Severity::kWarning, false, true);
constexpr AlertTypeInfo kSpeedChanged =
    condition("speed_changed", "Speed changed", Severity::kWarning, false, true);
constexpr AlertTypeInfo kErrorRate =
    condition("error_rate", "Error rate", Severity::kWarning, true);
constexpr AlertTypeInfo kWanDown = condition("wan_down", "WAN down", Severity::kCritical);
constexpr AlertTypeInfo kDeviceMoved = oneOff("device_moved", "Device moved", Severity::kInfo);
constexpr AlertTypeInfo kCpuHigh = condition("cpu_high", "CPU high", Severity::kWarning, true);
constexpr AlertTypeInfo kRamHigh = condition("ram_high", "RAM high", Severity::kWarning, true);
constexpr AlertTypeInfo kTemperatureHigh =
    condition("temperature_high", "Temperature high", Severity::kWarning, true);
constexpr AlertTypeInfo kStorageLow =
    condition("storage_low", "Storage low", Severity::kWarning, true);
constexpr AlertTypeInfo kWanSaturated =
    condition("wan_saturated", "WAN saturated", Severity::kWarning, true);
constexpr AlertTypeInfo kDeviceTraffic =
    condition("device_traffic", "Device traffic", Severity::kWarning, true);
constexpr AlertTypeInfo kWifiChannelOverloaded =
    condition("wifi_channel_overloaded", "Wi-Fi channel overloaded", Severity::kWarning, true);
constexpr AlertTypeInfo kScan = oneOff("scan", "Scan", Severity::kWarning);
constexpr AlertTypeInfo kIocHit = oneOff("ioc_hit", "IoC hit", Severity::kCritical);
constexpr AlertTypeInfo kSwitchUnreachable =
    condition("switch_unreachable", "Switch unreachable", Severity::kWarning);

}  // namespace

// A switch without a default: -Wswitch reports a type that has no entry.
const AlertTypeInfo& alertTypeInfo(AlertType type) {
    switch (type) {
        case AlertType::kNewDevice:
            return kNewDevice;
        case AlertType::kDeviceGone:
            return kDeviceGone;
        case AlertType::kIpWithoutLease:
            return kIpWithoutLease;
        case AlertType::kNewOpenPort:
            return kNewOpenPort;
        case AlertType::kPortDown:
            return kPortDown;
        case AlertType::kSpeedChanged:
            return kSpeedChanged;
        case AlertType::kErrorRate:
            return kErrorRate;
        case AlertType::kWanDown:
            return kWanDown;
        case AlertType::kDeviceMoved:
            return kDeviceMoved;
        case AlertType::kCpuHigh:
            return kCpuHigh;
        case AlertType::kRamHigh:
            return kRamHigh;
        case AlertType::kTemperatureHigh:
            return kTemperatureHigh;
        case AlertType::kStorageLow:
            return kStorageLow;
        case AlertType::kWanSaturated:
            return kWanSaturated;
        case AlertType::kDeviceTraffic:
            return kDeviceTraffic;
        case AlertType::kWifiChannelOverloaded:
            return kWifiChannelOverloaded;
        case AlertType::kScan:
            return kScan;
        case AlertType::kIocHit:
            return kIocHit;
        case AlertType::kSwitchUnreachable:
            return kSwitchUnreachable;
    }
    std::unreachable();
}

std::string_view severityName(Severity severity) {
    switch (severity) {
        case Severity::kInfo:
            return "info";
        case Severity::kWarning:
            return "warning";
        case Severity::kCritical:
            return "critical";
    }
    std::unreachable();
}

std::optional<Severity> severityFromName(std::string_view name) {
    for (const Severity severity : {Severity::kInfo, Severity::kWarning, Severity::kCritical}) {
        if (severityName(severity) == name) {
            return severity;
        }
    }
    return std::nullopt;
}

std::optional<AlertType> alertTypeFromName(std::string_view name) {
    // kSwitchUnreachable is the last enumerator.
    for (int i = 0; i <= static_cast<int>(AlertType::kSwitchUnreachable); ++i) {
        const auto type = static_cast<AlertType>(i);
        if (alertTypeInfo(type).name == name) {
            return type;
        }
    }
    return std::nullopt;
}

}  // namespace marmot
