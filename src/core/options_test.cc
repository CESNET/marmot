#include "core/options.h"

#include <cstdint>
#include <string>
#include <string_view>

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>

#include "core/alert_type.h"

namespace marmot {
namespace {

/// A value that a message must never show.
constexpr std::string_view kSecret = "s3cret";

TEST_CASE("an option that is not set is absent", "[options]") {
    const Options options;
    CHECK_FALSE(textOption(options, "a").value().has_value());
    CHECK_FALSE(numberOption(options, "a", 1, 9).value().has_value());
    CHECK_FALSE(flagOption(options, "a").value().has_value());
}

TEST_CASE("a text has exactly one value, which may be empty", "[options]") {
    const Options options{{"one", {"abc"}}, {"empty", {""}}, {"two", {"a", "b"}}, {"none", {}}};
    CHECK(textOption(options, "one").value() == "abc");
    CHECK(textOption(options, "empty").value() == "");
    CHECK(textOption(options, "two").error() == "option two must be given once");
    CHECK(textOption(options, "none").error() == "option none must be given once");
}

TEST_CASE("a number is read within its bounds", "[options]") {
    const Options options{
        {"min", {"5"}}, {"max", {"10"}}, {"below", {"4"}}, {"above", {"11"}}, {"zero", {"0"}}};
    CHECK(numberOption(options, "min", 5, 10).value() == 5);
    CHECK(numberOption(options, "max", 5, 10).value() == 10);
    CHECK(numberOption(options, "zero", 0, 10).value() == 0);
    CHECK(numberOption(options, "below", 5, 10).error() ==
          "option below must be a number from 5 to 10");
    CHECK(numberOption(options, "above", 5, 10).error() ==
          "option above must be a number from 5 to 10");
}

TEST_CASE("a number without an upper bound says so", "[options]") {
    const Options options{{"low", {"1"}}, {"huge", {"18446744073709551615"}}};
    CHECK(numberOption(options, "huge", 2, UINT64_MAX).value() == UINT64_MAX);
    CHECK(numberOption(options, "low", 2, UINT64_MAX).error() ==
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
        CHECK(numberOption(options, name, 0, UINT64_MAX).error() ==
              std::string("option ") + name + " must be a number of at least 0");
    }
}

TEST_CASE("a number with several values is refused", "[options]") {
    const Options options{{"two", {"7", "8"}}};
    CHECK(numberOption(options, "two", 1, 9).error() == "option two must be given once");
}

TEST_CASE("a flag knows the spellings of UCI", "[options]") {
    for (const char* yes : {"1", "true", "yes", "on", "enabled"}) {
        CAPTURE(yes);
        CHECK(flagOption({{"f", {yes}}}, "f").value() == true);
    }
    for (const char* no : {"0", "false", "no", "off", "disabled"}) {
        CAPTURE(no);
        CHECK(flagOption({{"f", {no}}}, "f").value() == false);
    }
    CHECK(flagOption({{"f", {"maybe"}}}, "f").error() == "option f must be 0 or 1");
    CHECK(flagOption({{"f", {""}}}, "f").error() == "option f must be 0 or 1");
    CHECK(flagOption({{"f", {"1", "0"}}}, "f").error() == "option f must be given once");
}

TEST_CASE("a severity is read by its name", "[options]") {
    CHECK(severityOption({{"s", {"info"}}}, "s").value() == Severity::kInfo);
    CHECK(severityOption({{"s", {"warning"}}}, "s").value() == Severity::kWarning);
    CHECK(severityOption({{"s", {"critical"}}}, "s").value() == Severity::kCritical);
    CHECK_FALSE(severityOption({}, "s").value().has_value());
    CHECK(severityOption({{"s", {"urgent"}}}, "s").error() ==
          "option s must be info, warning or critical");
    CHECK(severityOption({{"s", {""}}}, "s").error() ==
          "option s must be info, warning or critical");
    CHECK(severityOption({{"s", {"info", "warning"}}}, "s").error() ==
          "option s must be given once");
}

TEST_CASE("a message never holds the value", "[options]") {
    const std::string secret(kSecret);
    const Options options{{"n", {secret}}, {"f", {secret}}, {"t", {secret, secret}}};
    CHECK(numberOption(options, "n", 1, 9).error().find(kSecret) == std::string::npos);
    CHECK(numberOption(options, "n", 1, UINT64_MAX).error().find(kSecret) == std::string::npos);
    CHECK(flagOption(options, "f").error().find(kSecret) == std::string::npos);
    CHECK(severityOption(options, "n").error().find(kSecret) == std::string::npos);
    CHECK(textOption(options, "t").error().find(kSecret) == std::string::npos);
}

}  // namespace
}  // namespace marmot
