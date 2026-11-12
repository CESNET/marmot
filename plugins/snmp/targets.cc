#include "snmp/targets.h"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "core/address.h"
#include "core/inventory_types.h"
#include "core/module.h"

namespace marmot::snmp {
namespace {

/// Returns the only value of the option @p name, or nullptr if it is missing or has several.
const std::string* valueOf(const Options& options, const std::string& name) {
    const auto found = options.find(name);
    return found == options.end() || found->second.size() != 1 ? nullptr : &found->second.front();
}

/// Parses the whole of @p text as a number in [@p low, @p high].
std::optional<int> parseRange(std::string_view text, int low, int high) {
    int value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc() || end != text.data() + text.size() || value < low || value > high) {
        return std::nullopt;
    }
    return value;
}

/// Reads an option that has a default. It is std::nullopt, with a warning, if it is there and not
/// valid, because a switch with a setting that was meant to be something else is not polled.
std::optional<int> numberOption(const ConfigSection& section, const std::string& name, int low,
                                int high,  // NOLINT(bugprone-easily-swappable-parameters)
                                int fallback, std::vector<std::string>& warnings) {
    const auto found = section.options.find(name);
    if (found == section.options.end()) {
        return fallback;
    }
    const std::string* text = valueOf(section.options, name);
    if (text != nullptr) {
        if (const auto value = parseRange(*text, low, high)) {
            return value;
        }
    }
    warnings.push_back("snmp_target '" + section.name + "': " + name + " must be " +
                       std::to_string(low) + " to " + std::to_string(high) + ", switch skipped");
    return std::nullopt;
}

}  // namespace

Targets readTargets(const std::vector<ConfigSection>& sections) {
    Targets out;
    for (const ConfigSection& section : sections) {
        const std::string& id = section.name;
        if (id.size() > kMaxTextBytes) {
            out.warnings.push_back("an snmp_target section with a name of more than " +
                                   std::to_string(kMaxTextBytes) + " bytes is skipped");
            continue;
        }
        const std::string prefix = "snmp_target '" + id + "': ";
        const std::string* address = valueOf(section.options, "address");
        const auto parsed = address != nullptr ? IpAddr::parse(*address) : std::nullopt;
        if (!parsed) {
            out.warnings.push_back(prefix + "address must be an IPv4 or IPv6 address, skipped");
            continue;
        }
        const std::string* community = valueOf(section.options, "community");
        if (community == nullptr || community->empty()) {
            out.warnings.push_back(prefix + "community is missing, skipped");
            continue;
        }
        const auto port = numberOption(section, "port", 1, 65535, kDefaultPort, out.warnings);
        const auto interval =
            numberOption(section, "interval_s", kMinIntervalSeconds, kMaxIntervalSeconds,
                         kDefaultIntervalSeconds, out.warnings);
        if (!port || !interval) {
            continue;
        }
        out.targets.push_back(Target{.id = id,
                                     .address = *parsed,
                                     .port = static_cast<uint16_t>(*port),
                                     .community = *community,
                                     .interval = std::chrono::seconds{*interval}});
    }
    return out;
}

}  // namespace marmot::snmp
