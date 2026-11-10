#pragma once

#include <string_view>

namespace marmot::email {

/// Returns whether @p name is a host name: labels of letters, digits and hyphens separated by
/// dots, each of 1 to 63 bytes and with no hyphen at either end, at most 253 bytes in all.
bool validHostName(std::string_view name);

}  // namespace marmot::email
