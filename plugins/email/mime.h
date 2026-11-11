#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace marmot::email {

/// Returns @p text as quoted-printable (RFC 2045) with CRLF line ends, ready for the body.
///
/// A line feed in @p text ends a line, and every line of the result ends with CRLF, also the
/// last. A byte outside of the printable ASCII, an equals sign, and a space or a tab at the end of
/// a line are written as `=XX`, and a line is at most 76 characters long, which a soft line break
/// (an equals sign at the end) makes possible. An `=XX` is never split. The bytes are not looked
/// at as characters, so text that is not UTF-8 stays what it is.
std::string quotedPrintable(std::string_view text);

/// Returns the header `Subject` for @p text, with its CRLF. An empty text gives an empty header.
///
/// The text must be one line of valid UTF-8 of a length that the caller chose, with no control
/// character, because it is not cleaned here. It is written as encoded words of RFC 2047 in UTF-8
/// and Base64 (`=?UTF-8?B?...?=`), each at most 75 characters long and holding whole UTF-8
/// characters, one for each line, folded with CRLF and a space. No line is longer than 76
/// characters (RFC 2047), and the longest are 73, because the Base64 text goes by four.
std::string subjectHeader(std::string_view text);

}  // namespace marmot::email
