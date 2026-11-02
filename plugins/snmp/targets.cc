#include "snmp/targets.h"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "core/address.h"
#include "core/inventory_types.h"
#include "openwrt/uci.h"

namespace marmot::snmp {
namespace {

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
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): the bounds and the default.
std::optional<int> numberOption(const UciSection& section, std::string_view name, int low, int high,
                                int fallback, std::vector<std::string>& warnings) {
    const auto text = section.option(name);
    if (!text) {
        return fallback;
    }
    if (const auto value = parseRange(*text, low, high)) {
        return value;
    }
    warnings.push_back("snmp_target '" + std::string(section.name()) + "': " + std::string(name) +
                       " must be " + std::to_string(low) + " to " + std::to_string(high) +
                       ", switch skipped");
    return std::nullopt;
}

}  // namespace

std::expected<Targets, std::string> readTargets(const std::string& confdir) {
    const auto package = UciPackage::load(confdir, "marmot");
    if (!package) {
        return std::unexpected(package.error());
    }
    Targets out;
    for (const UciSection& section : (*package)->sections("snmp_target")) {
        const std::string id(section.name());
        if (section.anonymous()) {
            out.warnings.emplace_back("an snmp_target section without a name is skipped");
            continue;
        }
        if (id.size() > kMaxTextBytes) {
            out.warnings.push_back("an snmp_target section with a name of more than " +
                                   std::to_string(kMaxTextBytes) + " bytes is skipped");
            continue;
        }
        const std::string prefix = "snmp_target '" + id + "': ";
        const auto address = section.option("address");
        const auto parsed = address ? IpAddr::parse(*address) : std::nullopt;
        if (!parsed) {
            out.warnings.push_back(prefix + "address must be an IPv4 or IPv6 address, skipped");
            continue;
        }
        const auto community = section.option("community");
        if (!community || community->empty()) {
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
                                     .community = std::string(*community),
                                     .interval = std::chrono::seconds{*interval}});
    }
    return out;
}

}  // namespace marmot::snmp
