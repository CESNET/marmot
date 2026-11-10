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

/// Returns whether @p c is a letter or a digit of ASCII.
bool alphanumeric(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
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

}  // namespace marmot::email
