#include "email/mime.h"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "core/utf8.h"

namespace marmot::email {
namespace {

/// Decodes Base64 text, which the tests wrote with padding.
std::string base64Decode(std::string_view text) {
    constexpr std::string_view kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    uint32_t group = 0;
    int bits = 0;
    for (const char c : text) {
        const size_t value = kAlphabet.find(c);
        if (value == std::string_view::npos) {
            continue;
        }
        group = (group << 6) | static_cast<uint32_t>(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += static_cast<char>((group >> bits) & 0xFFU);
        }
    }
    return out;
}

/// Decodes quoted-printable text, the way a mail client does.
std::string qpDecode(std::string_view text) {
    std::string out;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '=' && text.substr(i + 1, 2) == "\r\n") {
            i += 2;
        } else if (text[i] == '=') {
            int value = 0;
            const std::string_view digits = text.substr(i + 1, 2);
            std::from_chars(digits.data(), digits.data() + digits.size(), value, 16);
            out += static_cast<char>(value);
            i += 2;
        } else {
            out += text[i];
        }
    }
    return out;
}

/// Splits @p text at CRLF, without the line ends.
std::vector<std::string> linesOf(const std::string& text) {
    std::vector<std::string> lines;
    size_t start = 0;
    for (size_t end = text.find("\r\n"); end != std::string::npos; end = text.find("\r\n", start)) {
        lines.push_back(text.substr(start, end - start));
        start = end + 2;
    }
    return lines;
}

/// Decodes the encoded words of the header @p header, which has none but the encoded ones, and
/// checks the lengths on the way.
std::string decodedSubject(const std::string& header) {
    std::string decoded;
    bool first = true;
    for (const std::string& line : linesOf(header)) {
        CHECK(line.size() <= 76);
        const std::string word = line.substr(first ? 9 : 1);
        CHECK((first ? line.starts_with("Subject: =?") : line.starts_with(" =?")));
        CHECK(word.size() <= 75);
        CHECK(word.starts_with("=?UTF-8?B?"));
        CHECK(word.ends_with("?="));
        const std::string bytes = base64Decode(word.substr(10, word.size() - 12));
        // Each word holds whole characters.
        CHECK(isValidUtf8(bytes));
        decoded += bytes;
        first = false;
    }
    return decoded;
}

TEST_CASE("quoted-printable keeps printable text and ends each line with CRLF", "[mime]") {
    CHECK(quotedPrintable("") == "");
    CHECK(quotedPrintable("hello") == "hello\r\n");
    CHECK(quotedPrintable("hello\nworld\n") == "hello\r\nworld\r\n");
    CHECK(quotedPrintable("a\n\nb") == "a\r\n\r\nb\r\n");
    CHECK(quotedPrintable("\n") == "\r\n");
    CHECK(quotedPrintable(".dot\n..two") == ".dot\r\n..two\r\n");
    CHECK(quotedPrintable("a b\tc") == "a b\tc\r\n");
}

TEST_CASE("quoted-printable writes =XX for what it must", "[mime]") {
    CHECK(quotedPrintable("a=b") == "a=3Db\r\n");
    CHECK(quotedPrintable("caf\xc3\xa9") == "caf=C3=A9\r\n");
    CHECK(quotedPrintable("x \ny\t\nz  ") == "x=20\r\ny=09\r\nz =20\r\n");
    CHECK(quotedPrintable("a\rb") == "a=0Db\r\n");
    CHECK(quotedPrintable(std::string("a\0b", 3)) == "a=00b\r\n");
}

TEST_CASE("a line is at most 76 characters, and an =XX is not split", "[mime]") {
    CHECK(quotedPrintable(std::string(76, 'a')) == std::string(76, 'a') + "\r\n");
    CHECK(quotedPrintable(std::string(77, 'a')) == std::string(75, 'a') + "=\r\naa\r\n");
    CHECK(quotedPrintable(std::string(100, 'a')) ==
          std::string(75, 'a') + "=\r\n" + std::string(25, 'a') + "\r\n");
    // The three characters of an escape do not fit after 74 characters, so they start a line.
    CHECK(quotedPrintable(std::string(74, 'a') + "\xc3\xa9") ==
          std::string(74, 'a') + "=\r\n=C3=A9\r\n");
    // After 72 the first one fits, and the next one does not.
    CHECK(quotedPrintable(std::string(72, 'a') + "\xc3\xa9") ==
          std::string(72, 'a') + "=C3=\r\n=A9\r\n");
}

TEST_CASE("quoted-printable decodes to the text for any bytes", "[mime]") {
    std::string text;
    uint32_t state = 12345;
    for (int i = 0; i < 4000; ++i) {
        state = (state * 1103515245U) + 12345U;
        const char c = static_cast<char>(state >> 16);
        text += c == '\n' && i % 7 != 0 ? 'x' : c;
    }
    const std::string encoded = quotedPrintable(text);
    for (const std::string& line : linesOf(encoded)) {
        CHECK(line.size() <= 76);
    }
    // A line feed of the text is a CRLF now, and the text ends with a line end.
    std::string expected;
    for (const char c : text) {
        expected += c == '\n' ? std::string("\r\n") : std::string(1, c);
    }
    if (!expected.ends_with("\r\n")) {
        expected += "\r\n";
    }
    CHECK(qpDecode(encoded) == expected);
}

TEST_CASE("a short subject is one encoded word, an empty one is an empty header", "[mime]") {
    CHECK(subjectHeader("Hi") == "Subject: =?UTF-8?B?SGk=?=\r\n");
    CHECK(subjectHeader("") == "Subject:\r\n");
}

TEST_CASE("a long subject is folded between encoded words of at most 75 characters", "[mime]") {
    const std::string text(150, 'a');
    const std::string header = subjectHeader(text);
    CHECK(linesOf(header).size() == 4);
    CHECK(decodedSubject(header) == text);
    // The first line has the name of the header, so it holds fewer bytes (39 of them).
    CHECK(base64Decode(linesOf(header)[0].substr(19)).size() == 39);
    // Base64 goes by four characters, so 73 is the longest that a line gets, and no more than 76.
    size_t longest = 0;
    for (const std::string& line : linesOf(header)) {
        longest = std::max(longest, line.size());
    }
    CHECK(longest == 73);
}

TEST_CASE("an encoded word never splits a character", "[mime]") {
    for (const std::string& unit :
         std::vector<std::string>{"\xc3\xa9", "\xe2\x82\xac", "\xf0\x9f\x98\x80"}) {
        for (size_t prefix = 36; prefix < 50; ++prefix) {
            std::string text(prefix, 'a');
            text.append(unit).append(unit).append(unit).append("z");
            CHECK(decodedSubject(subjectHeader(text)) == text);
        }
    }
    std::string many;
    for (int i = 0; i < 60; ++i) {
        many += "\xe2\x82\xac";
    }
    // 180 bytes are all kept, and no word holds a part of the character.
    CHECK(decodedSubject(subjectHeader(many)) == many);
}

TEST_CASE("bytes that are no character still end and keep every line short", "[mime]") {
    const std::string stray = subjectHeader(std::string(100, '\x80'));
    for (const std::string& line : linesOf(stray)) {
        CHECK(line.size() <= 76);
    }
}

}  // namespace
}  // namespace marmot::email
