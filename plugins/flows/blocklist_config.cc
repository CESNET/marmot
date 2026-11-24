#include "flows/blocklist_config.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/alert_type.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/options.h"
#include "core/utf8.h"

namespace marmot::flows {
namespace {

/// Tells whether @p url starts with a scheme and has something after it.
bool isHttpUrl(std::string_view url) {
    constexpr std::string_view kHttp = "http://";
    constexpr std::string_view kHttps = "https://";
    return (url.starts_with(kHttp) && url.size() > kHttp.size()) ||
           (url.starts_with(kHttps) && url.size() > kHttps.size());
}

/// How much of a section name that is too long the warning shows.
constexpr size_t kWarningNameBytes = 24;

/// Reads one section. Returns the list, nothing if the section is disabled, or why the section
/// is not valid. The message never shows the URL.
std::expected<std::optional<BlocklistSetting>, std::string> readBlocklist(
    const ConfigSection& section) {
    BlocklistSetting list{.id = section.name, .url = "", .name = section.name};
    const auto url = textOption(section.options, "url");
    if (!url) {
        return std::unexpected(url.error());
    }
    if (!*url || !isHttpUrl(**url)) {
        return std::unexpected("option url must start with http:// or https://");
    }
    list.url = **url;
    const auto flag = flagOption(section.options, "enabled");
    if (!flag) {
        return std::unexpected(flag.error());
    }
    const bool enabled = flag->value_or(true);
    const auto name = textOption(section.options, "name");
    if (!name) {
        return std::unexpected(name.error());
    }
    if (*name && !(*name)->empty()) {
        if ((*name)->size() > kMaxTextBytes) {
            return std::unexpected("option name must be at most " + std::to_string(kMaxTextBytes) +
                                   " bytes");
        }
        list.name = **name;
    }
    const auto severity = severityOption(section.options, "severity");
    if (!severity) {
        return std::unexpected(severity.error());
    }
    list.severity = severity->value_or(Severity::kCritical);
    const auto interval =
        numberOption(section.options, "interval_h", kMinIntervalHours, kMaxIntervalHours);
    if (!interval) {
        return std::unexpected(interval.error());
    }
    list.interval =
        std::chrono::hours{static_cast<int64_t>(interval->value_or(kDefaultIntervalHours))};
    if (!enabled) {
        return std::nullopt;
    }
    return list;
}

}  // namespace

BlocklistSettings readBlocklists(const std::vector<ConfigSection>& sections) {
    BlocklistSettings out;
    for (const ConfigSection& section : sections) {
        if (section.name.size() > kMaxBlocklistIdBytes) {
            out.warnings.push_back("a blocklist section with a name of more than " +
                                   std::to_string(kMaxBlocklistIdBytes) + " bytes (" +
                                   cutUtf8(section.name, kWarningNameBytes) + "...) is skipped");
            continue;
        }
        auto list = readBlocklist(section);
        if (!list) {
            out.warnings.push_back("blocklist '" + section.name + "': " + list.error() +
                                   ", list skipped");
        } else if (*list) {
            out.lists.push_back(std::move(**list));
        }
    }
    return out;
}

}  // namespace marmot::flows
