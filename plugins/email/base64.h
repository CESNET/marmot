#pragma once

#include <string>
#include <string_view>

namespace marmot::email {

/// Returns @p data as Base64 with padding and no line breaks, as RFC 4648 writes it.
std::string base64Encode(std::string_view data);

}  // namespace marmot::email
