#include "core/alert_type.h"

#include <set>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

#include "core/clock.h"

namespace marmot {
namespace {

// Calls @p check for every alert type (kSwitchUnreachable is the last enumerator).
template <typename Fn>
void forEachType(Fn check) {
    for (int i = 0; i <= static_cast<int>(AlertType::kSwitchUnreachable); ++i) {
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

TEST_CASE("alert type properties follow the catalogue", "[alert_type]") {
    CHECK(alertTypeInfo(AlertType::kNewDevice).kind == AlertKind::kOneOff);
    CHECK(alertTypeInfo(AlertType::kNewDevice).severity == Severity::kInfo);
    CHECK(alertTypeInfo(AlertType::kDeviceGone).kind == AlertKind::kCondition);
    CHECK(alertTypeInfo(AlertType::kWanDown).severity == Severity::kCritical);
    CHECK(alertTypeInfo(AlertType::kIocHit).severity == Severity::kCritical);
    CHECK(alertTypeInfo(AlertType::kSwitchUnreachable).name ==
          std::string_view{"switch_unreachable"});
}

}  // namespace
}  // namespace marmot
