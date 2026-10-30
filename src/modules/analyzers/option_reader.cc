#include "modules/analyzers/option_reader.h"

#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

#include "core/clock.h"

namespace marmot {

const std::string* OptionReader::single(std::string_view name) {
    const auto found = config_.options.find(std::string(name));
    if (found == config_.options.end()) {
        return nullptr;
    }
    if (found->second.size() != 1) {
        ignore(name);
        return nullptr;
    }
    return &found->second.front();
}

void OptionReader::ignore(std::string_view name) {
    if (!ignored_.empty()) {
        ignored_ += ", ";
    }
    ignored_ += name;
}

std::optional<uint64_t> OptionReader::parse(std::string_view name, uint64_t minimum,
                                            uint64_t maximum) {
    const std::string* text = single(name);
    if (text == nullptr) {
        return std::nullopt;
    }
    uint64_t result = 0;
    const char* end = text->data() + text->size();
    const auto [stop, error] = std::from_chars(text->data(), end, result);
    if (error == std::errc() && stop == end && result >= minimum && result <= maximum) {
        return result;
    }
    ignore(name);
    return std::nullopt;
}

bool OptionReader::flag(std::string_view name, bool fallback) {
    const std::string* text = single(name);
    if (text == nullptr) {
        return fallback;
    }
    // The spellings of the flags of the main configuration.
    if (*text == "1" || *text == "true" || *text == "yes" || *text == "on" || *text == "enabled") {
        return true;
    }
    if (*text == "0" || *text == "false" || *text == "no" || *text == "off" ||
        *text == "disabled") {
        return false;
    }
    ignore(name);
    return fallback;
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
