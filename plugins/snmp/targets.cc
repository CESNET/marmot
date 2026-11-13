#include "snmp/targets.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"
#include "core/inventory_types.h"
#include "core/module.h"
#include "core/options.h"

namespace marmot::snmp {
namespace {

/// Reads an option that has a default. It is std::nullopt, with a warning, if it is there and not
/// valid, because a switch with a setting that was meant to be something else is not polled.
std::optional<uint64_t> targetNumber(const ConfigSection& section, std::string_view name,
                                     uint64_t low,
                                     uint64_t high,  // NOLINT(bugprone-easily-swappable-parameters)
                                     uint64_t fallback, std::vector<std::string>& warnings) {
    const auto value = numberOption(section.options, name, low, high);
    if (!value) {
        warnings.push_back("snmp_target '" + section.name + "': " + value.error() +
                           ", switch skipped");
        return std::nullopt;
    }
    return value->value_or(fallback);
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
        const auto address = textOption(section.options, "address");
        if (!address) {
            out.warnings.push_back(prefix + address.error() + ", skipped");
            continue;
        }
        const auto parsed = *address ? IpAddr::parse(**address) : std::nullopt;
        if (!parsed) {
            out.warnings.push_back(prefix + "address must be an IPv4 or IPv6 address, skipped");
            continue;
        }
        const auto community = textOption(section.options, "community");
        if (!community) {
            out.warnings.push_back(prefix + community.error() + ", skipped");
            continue;
        }
        if (!*community || (*community)->empty()) {
            out.warnings.push_back(prefix + "community is missing, skipped");
            continue;
        }
        const auto port = targetNumber(section, "port", 1, 65535, kDefaultPort, out.warnings);
        const auto interval =
            targetNumber(section, "interval_s", kMinIntervalSeconds, kMaxIntervalSeconds,
                         kDefaultIntervalSeconds, out.warnings);
        if (!port || !interval) {
            continue;
        }
        out.targets.push_back(
            Target{.id = id,
                   .address = *parsed,
                   .port = static_cast<uint16_t>(*port),
                   .community = **community,
                   .interval = std::chrono::seconds{static_cast<int64_t>(*interval)}});
    }
    return out;
}

}  // namespace marmot::snmp
