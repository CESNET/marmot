#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

#include "core/alert_type.h"
#include "core/module.h"

namespace marmot::flows {

/// The longest id of a list. The key of an alert is the id and `:out`, which has to fit
/// kMaxKeyBytes.
inline constexpr size_t kMaxBlocklistIdBytes = 60;

/// The default and the limits of the hours between two downloads of a list.
inline constexpr int kDefaultIntervalHours = 24;
inline constexpr int kMinIntervalHours = 1;    ///< The shortest time between two downloads.
inline constexpr int kMaxIntervalHours = 168;  ///< The longest time between two downloads.

/// The default and the limits of the entries of all lists together, an option of the module.
inline constexpr size_t kDefaultMaxEntries = 16384;
inline constexpr size_t kMinMaxEntries = 1024;    ///< The lowest value of `blocklist_max_entries`.
inline constexpr size_t kMaxMaxEntries = 131072;  ///< The highest value of `blocklist_max_entries`.

/// The default and the lowest size of the kept files of all lists together, in KiB, an option of
/// the module. There is no upper limit.
inline constexpr size_t kDefaultMaxKiB = 2048;
inline constexpr size_t kMinMaxKiB = 64;  ///< The lowest value of `blocklist_max_kib`.

/// An enabled list from the configuration, the section `blocklist`.
struct BlocklistSetting {
    std::string id;    ///< The name of the section, at most kMaxBlocklistIdBytes.
    std::string url;   ///< `http://` or `https://`, which no message may show.
    std::string name;  ///< The name in the alerts, at most kMaxTextBytes. The id by default.
    Severity severity = Severity::kCritical;  ///< The severity of its alerts.
    /// The time from the last answer to the next download.
    std::chrono::hours interval{kDefaultIntervalHours};

    /// Compares all members.
    bool operator==(const BlocklistSetting&) const = default;
};

/// The lists of the configuration and what was wrong with it.
struct BlocklistSettings {
    std::vector<BlocklistSetting> lists;  ///< The valid enabled sections in file order.
    std::vector<std::string> warnings;    ///< One line for each section that was refused.
};

/// Reads the sections `blocklist` of the configuration, @p sections in file order.
///
/// A section needs a name of at most kMaxBlocklistIdBytes and a `url` that starts with `http://`
/// or `https://` and goes on. The options `enabled` (default on), `name` (at most kMaxTextBytes),
/// `severity` (default critical) and `interval_h` (kMinIntervalHours to kMaxIntervalHours, default
/// kDefaultIntervalHours) are optional. A section that lacks the URL or has an option that is
/// there and not valid is skipped with a warning, because the list would not behave as meant. A
/// disabled list is checked and then left out. The warnings name the section and the option and
/// never hold the URL.
BlocklistSettings readBlocklists(const std::vector<ConfigSection>& sections);

}  // namespace marmot::flows
