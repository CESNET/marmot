#include "core/alert_type.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <optional>
#include <ranges>
#include <string_view>
#include <utility>

#include "core/clock.h"
#include "core/input.h"

namespace marmot {
namespace {

constexpr Duration kOneOffWindow = std::chrono::hours{1};

constexpr AlertTypeInfo condition(AlertType type, std::string_view name, std::string_view title,
                                  Severity severity, bool sustained = false,
                                  bool disregardable = false) {
    return {.type = type,
            .name = name,
            .title = title,
            .kind = AlertKind::kCondition,
            .severity = severity,
            .window = Duration::zero(),
            .sustained = sustained,
            .disregardable = disregardable};
}

constexpr AlertTypeInfo oneOff(AlertType type, std::string_view name, std::string_view title,
                               Severity severity) {
    return {.type = type,
            .name = name,
            .title = title,
            .kind = AlertKind::kOneOff,
            .severity = severity,
            .window = kOneOffWindow,
            .sustained = false,
            .disregardable = false};
}

/// Returns @p info with the input that its alerts are reported from.
constexpr AlertTypeInfo fromInput(AlertTypeInfo info, Input input) {
    info.input = input;
    return info;
}

/// Returns @p info with the input of the port of its alerts as their input.
constexpr AlertTypeInfo fromPort(AlertTypeInfo info) {
    info.input_of_port = true;
    return info;
}

// LuCI repeats the titles in typeLabel() of marmot/alerts.js.
constexpr std::array kTypes{
    oneOff(AlertType::kNewDevice, "new_device", "New device", Severity::kInfo),
    condition(AlertType::kDeviceGone, "device_gone", "Device gone", Severity::kWarning),
    fromInput(condition(AlertType::kIpWithoutLease, "ip_without_lease", "IP address without lease",
                        Severity::kWarning),
              Input::kLeases),
    oneOff(AlertType::kNewOpenPort, "new_open_port", "New open port", Severity::kWarning),
    fromPort(
        condition(AlertType::kPortDown, "port_down", "Port down", Severity::kWarning, false, true)),
    fromPort(condition(AlertType::kSpeedChanged, "speed_changed", "Speed changed",
                       Severity::kWarning, false, true)),
    fromPort(condition(AlertType::kErrorRate, "error_rate", "High error rate", Severity::kWarning,
                       true)),
    fromInput(condition(AlertType::kWanDown, "wan_down", "WAN down", Severity::kCritical),
              Input::kRouterLinks),
    oneOff(AlertType::kDeviceMoved, "device_moved", "Device moved", Severity::kInfo),
    fromInput(condition(AlertType::kCpuHigh, "cpu_high", "High CPU load", Severity::kWarning, true),
              Input::kSystemSamples),
    fromInput(
        condition(AlertType::kRamHigh, "ram_high", "High memory use", Severity::kWarning, true),
        Input::kSystemSamples),
    fromInput(condition(AlertType::kTemperatureHigh, "temperature_high", "High temperature",
                        Severity::kWarning, true),
              Input::kSystemSamples),
    fromInput(
        condition(AlertType::kStorageLow, "storage_low", "Low storage", Severity::kWarning, true),
        Input::kSystemSamples),
    fromInput(condition(AlertType::kWanSaturated, "wan_saturated", "WAN saturated",
                        Severity::kWarning, true),
              Input::kRouterLinks),
    fromInput(condition(AlertType::kDeviceTraffic, "device_traffic", "Device traffic",
                        Severity::kWarning, true),
              Input::kTrafficSamples),
    fromInput(condition(AlertType::kWifiChannelOverloaded, "wifi_channel_overloaded",
                        "Wi-Fi channel overloaded", Severity::kWarning, true),
              Input::kRadioSamples),
    oneOff(AlertType::kScan, "scan", "Scan", Severity::kWarning),
    condition(AlertType::kSwitchUnreachable, "switch_unreachable", "Switch unreachable",
              Severity::kWarning),
    oneOff(AlertType::kIocHit, "ioc_hit", "Contact with a listed address", Severity::kCritical),
};

// Guards that every type has a row.
static_assert(kTypes.size() == std::to_underlying(AlertType::kCount));

// Guards that the rows are in the order of the enum, as alertTypeInfo() indexes by it.
static_assert(std::ranges::all_of(std::views::iota(0UZ, kTypes.size()), [](std::size_t i) {
    return kTypes[i].type == static_cast<AlertType>(i);
}));

}  // namespace

const AlertTypeInfo& alertTypeInfo(AlertType type) { return kTypes[std::to_underlying(type)]; }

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
    const auto* const it = std::ranges::find(kTypes, name, &AlertTypeInfo::name);
    if (it == kTypes.end()) {
        return std::nullopt;
    }
    return it->type;
}

}  // namespace marmot
