#include "email/mime.h"

#include <algorithm>
#include <cstddef>
#include <format>
#include <string>
#include <string_view>
#include <vector>

#include "email/base64.h"

namespace marmot::email {

namespace {

/// The longest line of the body in characters, with the equals sign of a soft line break.
constexpr size_t kMaxLine = 76;
/// The longest line of a header that has encoded words (RFC 2047), with the name of the header.
constexpr size_t kMaxSubjectLine = 76;
/// The longest encoded word in characters, with its delimiters.
constexpr size_t kMaxWord = 75;
/// The characters of an encoded word besides the Base64 text: `=?UTF-8?B?` and `?=`.
constexpr size_t kWordFrame = 12;
/// The characters before the first encoded word: `Subject: `.
constexpr size_t kHeaderName = 9;

/// Returns the pieces of the line @p line as they are written: a byte of printable ASCII as
/// itself, any other as `=XX`. A space or a tab at the end of the line is written as `=XX` too.
std::vector<std::string> tokensOf(std::string_view line) {
    std::vector<std::string> tokens;
    tokens.reserve(line.size());
    for (size_t i = 0; i < line.size(); ++i) {
        const auto byte = static_cast<unsigned char>(line[i]);
        const bool last = i + 1 == line.size();
        const bool plain =
            (byte >= 33 && byte <= 126 && byte != '=') || ((byte == ' ' || byte == '\t') && !last);
        tokens.push_back(plain ? std::string(1, static_cast<char>(byte))
                               : std::format("={:02X}", byte));
    }
    return tokens;
}

/// Returns whether @p byte continues a UTF-8 character.
bool continuation(char byte) { return (static_cast<unsigned char>(byte) & 0xC0U) == 0x80U; }

}  // namespace

std::string quotedPrintable(std::string_view text) {
    std::string out;
    while (!text.empty()) {
        const size_t end = text.find('\n');
        const std::vector<std::string> tokens = tokensOf(text.substr(0, end));
        size_t column = 0;
        for (size_t i = 0; i < tokens.size(); ++i) {
            // The equals sign of a soft line break needs a place, unless this ends the line.
            const size_t limit = i + 1 == tokens.size() ? kMaxLine : kMaxLine - 1;
            if (column + tokens[i].size() > limit) {
                out += "=\r\n";
                column = 0;
            }
            out += tokens[i];
            column += tokens[i].size();
        }
        out += "\r\n";
        text.remove_prefix(end == std::string_view::npos ? text.size() : end + 1);
    }
    return out;
}

std::string subjectHeader(std::string_view text) {
    if (text.empty()) {
        return "Subject:\r\n";
    }
    std::string out = "Subject:";
    std::string_view rest = text;
    bool first = true;
    do {
        // The first word shares the line with the name of the header, a later one has a space.
        const size_t used = first ? kHeaderName : 1;
        const size_t room = (std::min(kMaxWord, kMaxSubjectLine - used) - kWordFrame) / 4 * 3;
        size_t length = std::min(room, rest.size());
        while (length > 0 && length < rest.size() && continuation(rest[length])) {
            --length;
        }
        if (length == 0) {
            // Nothing but continuation bytes, which is no text, so the cut is anywhere.
            length = std::min(room, rest.size());
        }
        out += first ? " " : "\r\n ";
        out += "=?UTF-8?B?" + base64Encode(rest.substr(0, length)) + "?=";
        rest.remove_prefix(length);
        first = false;
    } while (!rest.empty());
    return out + "\r\n";
}

}  // namespace marmot::email
