#include "core/options.h"

#include <charconv>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#include "core/alert_type.h"

namespace marmot {

OptionResult<std::string> textOption(const Options& options, std::string_view name) {
    const auto found = options.find(std::string(name));
    if (found == options.end()) {
        return std::nullopt;
    }
    if (found->second.size() != 1) {
        return std::unexpected("option " + std::string(name) + " must be given once");
    }
    return found->second.front();
}

OptionResult<uint64_t> numberOption(const Options& options, std::string_view name, uint64_t minimum,
                                    uint64_t maximum) {
    const auto given = textOption(options, name);
    if (!given) {
        return std::unexpected(given.error());
    }
    if (!*given) {
        return std::nullopt;
    }
    const std::string& value = **given;
    uint64_t result = 0;
    const char* end = value.data() + value.size();
    const auto [stop, error] = std::from_chars(value.data(), end, result);
    if (error == std::errc() && stop == end && result >= minimum && result <= maximum) {
        return result;
    }
    const std::string range = maximum == UINT64_MAX ? "of at least " + std::to_string(minimum)
                                                    : "from " + std::to_string(minimum) + " to " +
                                                          std::to_string(maximum);
    return std::unexpected("option " + std::string(name) + " must be a number " + range);
}

OptionResult<bool> flagOption(const Options& options, std::string_view name) {
    const auto given = textOption(options, name);
    if (!given) {
        return std::unexpected(given.error());
    }
    if (!*given) {
        return std::nullopt;
    }
    const std::string& value = **given;
    if (value == "1" || value == "true" || value == "yes" || value == "on" || value == "enabled") {
        return true;
    }
    if (value == "0" || value == "false" || value == "no" || value == "off" ||
        value == "disabled") {
        return false;
    }
    return std::unexpected("option " + std::string(name) + " must be 0 or 1");
}

OptionResult<Severity> severityOption(const Options& options, std::string_view name) {
    const auto given = textOption(options, name);
    if (!given) {
        return std::unexpected(given.error());
    }
    if (!*given) {
        return std::nullopt;
    }
    const std::optional<Severity> severity = severityFromName(**given);
    if (!severity) {
        return std::unexpected("option " + std::string(name) +
                               " must be info, warning or critical");
    }
    return severity;
}

}  // namespace marmot
