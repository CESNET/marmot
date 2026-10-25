#include "core/utf8.h"

#include <string>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

TEST_CASE("cutUtf8 keeps a short string", "[utf8]") {
    CHECK(cutUtf8("abc", 3) == "abc");
    CHECK(cutUtf8("abc", 10) == "abc");
    CHECK(cutUtf8("", 4).empty());
}

TEST_CASE("cutUtf8 cuts ASCII at the limit", "[utf8]") {
    CHECK(cutUtf8("abcdef", 4) == "abcd");
    CHECK(cutUtf8("abcdef", 0).empty());
}

TEST_CASE("cutUtf8 never splits a multi-byte character", "[utf8]") {
    // "é" is 2 bytes, "€" is 3, the emoji is 4.
    const std::string text = "a\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80";
    CHECK(cutUtf8(text, 1) == "a");
    CHECK(cutUtf8(text, 2) == "a");
    CHECK(cutUtf8(text, 3) == "a\xC3\xA9");
    CHECK(cutUtf8(text, 4) == "a\xC3\xA9");
    CHECK(cutUtf8(text, 5) == "a\xC3\xA9");
    CHECK(cutUtf8(text, 6) == "a\xC3\xA9\xE2\x82\xAC");
    CHECK(cutUtf8(text, 9) == "a\xC3\xA9\xE2\x82\xAC");
    CHECK(cutUtf8(text, 10) == text);
}

TEST_CASE("cutUtf8 of only continuation bytes stops at zero", "[utf8]") {
    CHECK(cutUtf8("\x80\x80\x80\x80", 2).empty());
}

TEST_CASE("isValidUtf8 accepts well-formed text", "[utf8]") {
    CHECK(isValidUtf8(""));
    CHECK(isValidUtf8("plain ASCII"));
    CHECK(isValidUtf8("a\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80"));
    CHECK(isValidUtf8("\xF4\x8F\xBF\xBF"));
}

TEST_CASE("isValidUtf8 rejects malformed text", "[utf8]") {
    CHECK_FALSE(isValidUtf8("\x80"));
    CHECK_FALSE(isValidUtf8("a\xC3"));
    CHECK_FALSE(isValidUtf8("\xC3\x28"));
    CHECK_FALSE(isValidUtf8("\xE2\x82"));
    CHECK_FALSE(isValidUtf8("\xFF"));
}

TEST_CASE("isValidUtf8 rejects overlong forms, surrogates and too large values", "[utf8]") {
    CHECK_FALSE(isValidUtf8("\xC0\x80"));
    CHECK_FALSE(isValidUtf8("\xC1\xBF"));
    CHECK_FALSE(isValidUtf8("\xE0\x80\x80"));
    CHECK_FALSE(isValidUtf8("\xED\xA0\x80"));
    CHECK_FALSE(isValidUtf8("\xF0\x80\x80\x80"));
    CHECK_FALSE(isValidUtf8("\xF4\x90\x80\x80"));
}

}  // namespace
}  // namespace marmot
