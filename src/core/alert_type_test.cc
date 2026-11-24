#include "core/alert_type.h"

#include <map>
#include <optional>
#include <set>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"
#include "core/input.h"

namespace marmot {
namespace {

// Calls @p check for every alert type.
template <typename Fn>
void forEachType(Fn check) {
    for (int i = 0; i < static_cast<int>(AlertType::kCount); ++i) {
        check(static_cast<AlertType>(i));
    }
}

TEST_CASE("every alert type has a unique non-empty name", "[alert_type]") {
    std::set<std::string_view> names;
    forEachType([&](AlertType type) {
        const std::string_view name = alertTypeInfo(type).name;
        CHECK(!name.empty());
        CHECK(names.insert(name).second);
    });
}

TEST_CASE("every alert type has a unique title for people", "[alert_type]") {
    std::set<std::string_view> titles;
    forEachType([&](AlertType type) {
        const std::string_view title = alertTypeInfo(type).title;
        CHECK(!title.empty());
        CHECK(titles.insert(title).second);
    });
    CHECK(alertTypeInfo(AlertType::kNewDevice).title == std::string_view{"New device"});
    CHECK(alertTypeInfo(AlertType::kRamHigh).title == std::string_view{"High memory use"});
    CHECK(alertTypeInfo(AlertType::kIpWithoutLease).title ==
          std::string_view{"IP address without lease"});
    CHECK(alertTypeInfo(AlertType::kWifiChannelOverloaded).title ==
          std::string_view{"Wi-Fi channel overloaded"});
}

TEST_CASE("every alert type has the properties of its own row", "[alert_type]") {
    forEachType([](AlertType type) { CHECK(alertTypeInfo(type).type == type); });
}

TEST_CASE("every alert type is found by its name", "[alert_type]") {
    forEachType([](AlertType type) { CHECK(alertTypeFromName(alertTypeInfo(type).name) == type); });
    CHECK_FALSE(alertTypeFromName("").has_value());
    CHECK_FALSE(alertTypeFromName("no_such_type").has_value());
}

TEST_CASE("one-off types have a window and conditions have none", "[alert_type]") {
    forEachType([](AlertType type) {
        const AlertTypeInfo& info = alertTypeInfo(type);
        if (info.kind == AlertKind::kOneOff) {
            CHECK(info.window > Duration::zero());
        } else {
            CHECK(info.window == Duration::zero());
        }
    });
}

TEST_CASE("the conditions that an analyzer settles with its hold are sustained", "[alert_type]") {
    const std::set<AlertType> sustained = {AlertType::kCpuHigh,
                                           AlertType::kRamHigh,
                                           AlertType::kTemperatureHigh,
                                           AlertType::kStorageLow,
                                           AlertType::kWanSaturated,
                                           AlertType::kDeviceTraffic,
                                           AlertType::kWifiChannelOverloaded,
                                           AlertType::kErrorRate};
    forEachType(
        [&](AlertType type) { CHECK(alertTypeInfo(type).sustained == sustained.contains(type)); });
}

TEST_CASE("only port_down and speed_changed can be disregarded", "[alert_type]") {
    forEachType([](AlertType type) {
        CHECK(alertTypeInfo(type).disregardable ==
              (type == AlertType::kPortDown || type == AlertType::kSpeedChanged));
    });
}

TEST_CASE("alert type properties follow the catalogue", "[alert_type]") {
    CHECK(alertTypeInfo(AlertType::kNewDevice).kind == AlertKind::kOneOff);
    CHECK(alertTypeInfo(AlertType::kNewDevice).severity == Severity::kInfo);
    CHECK(alertTypeInfo(AlertType::kDeviceGone).kind == AlertKind::kCondition);
    CHECK(alertTypeInfo(AlertType::kWanDown).severity == Severity::kCritical);
    CHECK(alertTypeInfo(AlertType::kSwitchUnreachable).name ==
          std::string_view{"switch_unreachable"});
    CHECK(alertTypeInfo(AlertType::kIocHit).kind == AlertKind::kOneOff);
    CHECK(alertTypeInfo(AlertType::kIocHit).severity == Severity::kCritical);
    CHECK(alertTypeInfo(AlertType::kIocHit).name == std::string_view{"ioc_hit"});
}

TEST_CASE("every alert type is reported from the input of the catalogue", "[alert_type]") {
    const std::map<AlertType, Input> fixed = {
        {AlertType::kWanDown, Input::kRouterLinks},
        {AlertType::kWanSaturated, Input::kRouterLinks},
        {AlertType::kIpWithoutLease, Input::kLeases},
        {AlertType::kCpuHigh, Input::kSystemSamples},
        {AlertType::kRamHigh, Input::kSystemSamples},
        {AlertType::kTemperatureHigh, Input::kSystemSamples},
        {AlertType::kStorageLow, Input::kSystemSamples},
        {AlertType::kDeviceTraffic, Input::kTrafficSamples},
        {AlertType::kWifiChannelOverloaded, Input::kRadioSamples}};
    const std::set<AlertType> by_port = {AlertType::kPortDown, AlertType::kSpeedChanged,
                                         AlertType::kErrorRate};
    forEachType([&](AlertType type) {
        const AlertTypeInfo& info = alertTypeInfo(type);
        CHECK(info.input_of_port == by_port.contains(type));
        const auto expected = fixed.find(type);
        CHECK(info.input ==
              (expected == fixed.end() ? std::nullopt : std::optional{expected->second}));
    });
}

TEST_CASE("severities have names that read back", "[alert_type]") {
    for (const Severity severity : {Severity::kInfo, Severity::kWarning, Severity::kCritical}) {
        CHECK(severityFromName(severityName(severity)) == severity);
    }
    CHECK(severityName(Severity::kWarning) == "warning");
    CHECK_FALSE(severityFromName("Warning").has_value());
    CHECK_FALSE(severityFromName("").has_value());
}

}  // namespace
}  // namespace marmot
