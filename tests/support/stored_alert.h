#pragma once

#include <cstdint>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_manager.h"

namespace marmot::test {

/// Returns the alert @p id of @p manager, and fails the test when there is none.
///
/// The reference is valid until the AlertManager erases the alert or is destroyed.
inline const Alert& storedAlert(const AlertManager& manager, uint64_t id) {
    const Alert* alert = manager.find(id);
    REQUIRE(alert != nullptr);
    return *alert;
}

}  // namespace marmot::test
