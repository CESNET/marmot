#include "core/option_reader.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "core/alert_type.h"
#include "core/clock.h"
#include "core/options.h"

namespace marmot {

template <typename T>
std::optional<T> OptionReader::value(const OptionResult<T>& result, std::string_view name) {
    if (!result) {
        ignore(name);
        return std::nullopt;
    }
    return *result;
}

void OptionReader::ignore(std::string_view name) {
    if (!ignored_.empty()) {
        ignored_ += ", ";
    }
    ignored_ += name;
}

std::optional<uint64_t> OptionReader::parse(std::string_view name, uint64_t minimum,
                                            uint64_t maximum) {
    return value(marmot::numberOption(config_.options, name, minimum, maximum), name);
}

bool OptionReader::flag(std::string_view name, bool fallback) {
    return value(marmot::flagOption(config_.options, name), name).value_or(fallback);
}

std::string OptionReader::text(std::string_view name, std::string fallback) {
    return value(marmot::textOption(config_.options, name), name).value_or(std::move(fallback));
}

Severity OptionReader::severity(std::string_view name, Severity fallback) {
    const std::optional<std::string> given = value(marmot::textOption(config_.options, name), name);
    if (!given) {
        return fallback;
    }
    const std::optional<Severity> parsed = severityFromName(*given);
    if (!parsed) {
        ignore(name);
    }
    return parsed.value_or(fallback);
}

uint64_t OptionReader::number(std::string_view name, uint64_t minimum, uint64_t maximum,
                              uint64_t fallback) {
    return parse(name, minimum, maximum).value_or(fallback);
}

Duration OptionReader::minutes(std::string_view name, uint64_t minimum, uint64_t maximum,
                               Duration fallback) {
    const std::optional<uint64_t> count = parse(name, minimum, maximum);
    return count ? std::chrono::minutes{static_cast<int64_t>(*count)} : fallback;
}

Duration OptionReader::hours(std::string_view name, uint64_t minimum, uint64_t maximum,
                             Duration fallback) {
    const std::optional<uint64_t> count = parse(name, minimum, maximum);
    return count ? std::chrono::hours{static_cast<int64_t>(*count)} : fallback;
}

std::string OptionReader::message() const {
    return ignored_.empty() ? "" : "ignored options: " + ignored_;
}

}  // namespace marmot
