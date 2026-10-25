#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace marmot {

/// Cuts @p text to at most @p max_bytes bytes without splitting a UTF-8 character.
///
/// For strings that come from the network. The input is not validated: a malformed sequence is
/// kept or dropped as bytes, but a well-formed character is never cut in the middle.
std::string cutUtf8(std::string_view text, size_t max_bytes);

/// Tells whether @p text is well-formed UTF-8: no stray or missing continuation bytes, no
/// overlong forms, no surrogates and nothing above U+10FFFF.
///
/// For text that a user sends, which is checked before it is stored.
bool isValidUtf8(std::string_view text);

}  // namespace marmot
