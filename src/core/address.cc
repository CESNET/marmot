#include "core/address.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace marmot {
namespace {

constexpr size_t kMacTextLen = 17;
constexpr size_t kIpv4Bytes = 4;
constexpr size_t kIpv6Bytes = 16;
constexpr unsigned kBitsPerByte = 8;
constexpr unsigned kHexBase = 16;
constexpr int kHexLetterOffset = 10;

std::optional<uint8_t> hexDigit(char c) {
    if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(c - 'a' + kHexLetterOffset);
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<uint8_t>(c - 'A' + kHexLetterOffset);
    }
    return std::nullopt;
}

unsigned maxPrefixLen(bool v6) {
    return static_cast<unsigned>(v6 ? kIpv6Bytes : kIpv4Bytes) * kBitsPerByte;
}

}  // namespace

std::optional<MacAddr> MacAddr::parse(std::string_view text) {
    if (text.size() != kMacTextLen) {
        return std::nullopt;
    }
    MacAddr mac;
    for (size_t i = 0; i < mac.bytes.size(); ++i) {
        const size_t pos = i * 3;
        if (i > 0 && text[pos - 1] != ':') {
            return std::nullopt;
        }
        const std::optional<uint8_t> high = hexDigit(text[pos]);
        const std::optional<uint8_t> low = hexDigit(text[pos + 1]);
        if (!high || !low) {
            return std::nullopt;
        }
        mac.bytes[i] = static_cast<uint8_t>((*high * kHexBase) + *low);
    }
    return mac;
}

std::string MacAddr::toString() const {
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string text;
    text.reserve(kMacTextLen);
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i > 0) {
            text.push_back(':');
        }
        text.push_back(kDigits[bytes[i] / kHexBase]);
        text.push_back(kDigits[bytes[i] % kHexBase]);
    }
    return text;
}

std::optional<IpAddr> IpAddr::parse(std::string_view text) {
    // inet_pton() needs a terminated string, and would ignore what follows a NUL in the text.
    std::array<char, INET6_ADDRSTRLEN> terminated{};
    if (text.empty() || text.size() >= terminated.size() || text.contains('\0')) {
        return std::nullopt;
    }
    std::ranges::copy(text, terminated.begin());
    IpAddr ip;
    if (inet_pton(AF_INET, terminated.data(), ip.bytes.data()) == 1) {
        return ip;
    }
    if (inet_pton(AF_INET6, terminated.data(), ip.bytes.data()) == 1) {
        ip.v6 = true;
        return ip;
    }
    return std::nullopt;
}

std::string IpAddr::toString() const {
    std::array<char, INET6_ADDRSTRLEN> buffer{};
    const int family = v6 ? AF_INET6 : AF_INET;
    if (inet_ntop(family, bytes.data(), buffer.data(), buffer.size()) == nullptr) {
        return {};
    }
    return buffer.data();
}

std::optional<IpPrefix> IpPrefix::parse(std::string_view text) {
    const size_t slash = text.find('/');
    if (slash == std::string_view::npos) {
        return std::nullopt;
    }
    const std::optional<IpAddr> addr = IpAddr::parse(text.substr(0, slash));
    if (!addr) {
        return std::nullopt;
    }
    const std::string_view len_text = text.substr(slash + 1);
    unsigned len = 0;
    const auto [end, ec] = std::from_chars(len_text.data(), len_text.data() + len_text.size(), len);
    if (ec != std::errc() || end != len_text.data() + len_text.size() ||
        len > maxPrefixLen(addr->v6)) {
        return std::nullopt;
    }
    return IpPrefix{.addr = *addr, .len = static_cast<uint8_t>(len)};
}

std::string IpPrefix::toString() const { return addr.toString() + "/" + std::to_string(len); }

bool IpPrefix::contains(const IpAddr& ip) const {
    if (ip.v6 != addr.v6) {
        return false;
    }
    const unsigned bits = std::min<unsigned>(len, maxPrefixLen(addr.v6));
    const size_t whole = bits / kBitsPerByte;
    const unsigned rest = bits % kBitsPerByte;
    if (!std::equal(addr.bytes.begin(), addr.bytes.begin() + static_cast<std::ptrdiff_t>(whole),
                    ip.bytes.begin())) {
        return false;
    }
    if (rest == 0) {
        return true;
    }
    const auto mask = static_cast<uint8_t>(0xFFU << (kBitsPerByte - rest));
    return ((addr.bytes[whole] ^ ip.bytes[whole]) & mask) == 0;
}

}  // namespace marmot
