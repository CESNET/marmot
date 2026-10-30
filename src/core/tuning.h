#pragma once

#include <chrono>

#include "core/clock.h"

namespace marmot {

/// Timing constants of the core that the configuration may change.
///
/// The defaults are the values that marmotd uses when nothing is configured.
struct Tuning {
    /// How long a device may stay unseen before it is reported offline.
    Duration offline_after = std::chrono::minutes{10};
    /// How long a device, port or interface may stay unseen before it is forgotten.
    Duration forget_after = std::chrono::hours{24 * 30};
    /// How long a resolution is held back, a flap inside it sends no message. Zero resolves at
    /// once. Sustained types do not wait (AlertTypeInfo::sustained).
    Duration flap_window = std::chrono::minutes{5};
};

}  // namespace marmot
