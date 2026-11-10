#include "email/address.h"

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace marmot::email {

namespace {

/// The longest host name in bytes.
constexpr size_t kMaxHostName = 253;
/// The longest label of a host name in bytes.
constexpr size_t kMaxLabel = 63;
/// The longest e-mail address in bytes.
constexpr size_t kMaxAddress = 254;
/// The longest local part of an e-mail address in bytes.
constexpr size_t kMaxLocalPart = 64;

/// Returns whether @p c is a letter or a digit of ASCII.
bool alphanumeric(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

/// Returns whether @p c may be in a word of the local part of an address (RFC 5322 atext).
bool atext(char c) {
    return alphanumeric(c) ||
           std::string_view("!#$%&'*+/=?^_`{|}~-").find(c) != std::string_view::npos;
}

/// Returns whether @p label is one label of a host name.
bool validLabel(std::string_view label) {
    if (label.empty() || label.size() > kMaxLabel || label.front() == '-' || label.back() == '-') {
        return false;
    }
    return std::ranges::all_of(label, [](char c) { return alphanumeric(c) || c == '-'; });
}

}  // namespace

bool validHostName(std::string_view name) {
    if (name.empty() || name.size() > kMaxHostName) {
        return false;
    }
    while (true) {
        const size_t dot = name.find('.');
        if (!validLabel(name.substr(0, dot))) {
            return false;
        }
        if (dot == std::string_view::npos) {
            return true;
        }
        name.remove_prefix(dot + 1);
    }
}

bool validServer(std::string_view name) {
    // A name that ends in a number is an address for the resolver (127.1, 2130706433).
    const std::string_view last = name.substr(name.rfind('.') + 1);
    return validHostName(name) &&
           !std::ranges::all_of(last, [](char c) { return c >= '0' && c <= '9'; });
}

bool validAddress(std::string_view address) {
    const size_t at = address.find('@');
    if (at == std::string_view::npos || address.size() > kMaxAddress || at > kMaxLocalPart) {
        return false;
    }
    const std::string_view local = address.substr(0, at);
    const bool atoms = !local.empty() && local.front() != '.' && local.back() != '.' &&
                       local.find("..") == std::string_view::npos &&
                       std::ranges::all_of(local, [](char c) { return atext(c) || c == '.'; });
    return atoms && validHostName(address.substr(at + 1));
}

}  // namespace marmot::email
