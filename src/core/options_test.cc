#include "core/options.h"

#include <cstdint>
#include <string>
#include <string_view>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

/// A value that a message must never show.
constexpr std::string_view kSecret = "s3cret";

TEST_CASE("an option that is not set is absent", "[options]") {
    const Options options;
    CHECK_FALSE(text(options, "a").value().has_value());
    CHECK_FALSE(number(options, "a", 1, 9).value().has_value());
    CHECK_FALSE(flag(options, "a").value().has_value());
}

TEST_CASE("a text has exactly one value, which may be empty", "[options]") {
    const Options options{{"one", {"abc"}}, {"empty", {""}}, {"two", {"a", "b"}}, {"none", {}}};
    CHECK(text(options, "one").value() == "abc");
    CHECK(text(options, "empty").value() == "");
    CHECK(text(options, "two").error() == "option two must be given once");
    CHECK(text(options, "none").error() == "option none must be given once");
}

TEST_CASE("a number is read within its bounds", "[options]") {
    const Options options{
        {"min", {"5"}}, {"max", {"10"}}, {"below", {"4"}}, {"above", {"11"}}, {"zero", {"0"}}};
    CHECK(number(options, "min", 5, 10).value() == 5);
    CHECK(number(options, "max", 5, 10).value() == 10);
    CHECK(number(options, "zero", 0, 10).value() == 0);
    CHECK(number(options, "below", 5, 10).error() == "option below must be a number from 5 to 10");
    CHECK(number(options, "above", 5, 10).error() == "option above must be a number from 5 to 10");
}

TEST_CASE("a number without an upper bound says so", "[options]") {
    const Options options{{"low", {"1"}}, {"huge", {"18446744073709551615"}}};
    CHECK(number(options, "huge", 2, UINT64_MAX).value() == UINT64_MAX);
    CHECK(number(options, "low", 2, UINT64_MAX).error() ==
          "option low must be a number of at least 2");
}

TEST_CASE("what is not a plain number is refused", "[options]") {
    const Options options{{"word", {"x"}},
                          {"unit", {"5m"}},
                          {"minus", {"-5"}},
                          {"plus", {"+5"}},
                          {"space", {"5 "}},
                          {"empty", {""}},
                          {"big", {"18446744073709551616"}}};
    for (const char* name : {"word", "unit", "minus", "plus", "space", "empty", "big"}) {
        CAPTURE(name);
        CHECK(number(options, name, 0, UINT64_MAX).error() ==
              std::string("option ") + name + " must be a number of at least 0");
    }
}

TEST_CASE("a number with several values is refused", "[options]") {
    const Options options{{"two", {"7", "8"}}};
    CHECK(number(options, "two", 1, 9).error() == "option two must be given once");
}

TEST_CASE("a flag knows the spellings of UCI", "[options]") {
    for (const char* yes : {"1", "true", "yes", "on", "enabled"}) {
        CAPTURE(yes);
        CHECK(flag({{"f", {yes}}}, "f").value() == true);
    }
    for (const char* no : {"0", "false", "no", "off", "disabled"}) {
        CAPTURE(no);
        CHECK(flag({{"f", {no}}}, "f").value() == false);
    }
    CHECK(flag({{"f", {"maybe"}}}, "f").error() == "option f must be 0 or 1");
    CHECK(flag({{"f", {""}}}, "f").error() == "option f must be 0 or 1");
    CHECK(flag({{"f", {"1", "0"}}}, "f").error() == "option f must be given once");
}

TEST_CASE("a message never holds the value", "[options]") {
    const std::string secret(kSecret);
    const Options options{{"n", {secret}}, {"f", {secret}}, {"t", {secret, secret}}};
    CHECK(number(options, "n", 1, 9).error().find(kSecret) == std::string::npos);
    CHECK(number(options, "n", 1, UINT64_MAX).error().find(kSecret) == std::string::npos);
    CHECK(flag(options, "f").error().find(kSecret) == std::string::npos);
    CHECK(text(options, "t").error().find(kSecret) == std::string::npos);
}

}  // namespace
}  // namespace marmot
