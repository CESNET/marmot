#include "email/base64.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace marmot::email {

namespace {

/// The characters of the alphabet, by value.
constexpr std::string_view kAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

}  // namespace

std::string base64Encode(std::string_view data) {
    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);
    for (size_t i = 0; i < data.size(); i += 3) {
        const size_t left = data.size() - i;
        const uint32_t b0 = static_cast<uint8_t>(data[i]);
        const uint32_t b1 = left > 1 ? static_cast<uint8_t>(data[i + 1]) : 0U;
        const uint32_t b2 = left > 2 ? static_cast<uint8_t>(data[i + 2]) : 0U;
        const uint32_t group = (b0 << 16) | (b1 << 8) | b2;
        out += kAlphabet[(group >> 18) & 63U];
        out += kAlphabet[(group >> 12) & 63U];
        out += left > 1 ? kAlphabet[(group >> 6) & 63U] : '=';
        out += left > 2 ? kAlphabet[group & 63U] : '=';
    }
    return out;
}

}  // namespace marmot::email
