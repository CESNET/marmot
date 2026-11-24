#include "core/option_reader.h"

#include <chrono>

#include <catch2/catch_test_macros.hpp>

#include "core/alert_type.h"
#include "core/module.h"

namespace marmot {
namespace {

using std::chrono::minutes;

TEST_CASE("unset options give the defaults without a message", "[options]") {
    const ModuleConfig config;
    OptionReader reader(config);
    CHECK(reader.flag("on", true));
    CHECK_FALSE(reader.flag("off", false));
    CHECK(reader.number("n", 1, 100, 95) == 95);
    CHECK(reader.minutes("m", 1, 60, minutes{7}) == minutes{7});
    CHECK(reader.hold("h") == config.default_hold);
    CHECK(reader.message().empty());
}

TEST_CASE("set options are read", "[options]") {
    const ModuleConfig config{
        .options = {{"on", {"0"}}, {"n", {"50"}}, {"m", {"3"}}, {"h", {"20"}}},
        .default_hold = minutes{15}};
    OptionReader reader(config);
    CHECK_FALSE(reader.flag("on", true));
    CHECK(reader.number("n", 1, 100, 95) == 50);
    CHECK(reader.minutes("m", 1, 60, minutes{7}) == minutes{3});
    CHECK(reader.hold("h") == minutes{20});
    CHECK(reader.message().empty());
}

TEST_CASE("a flag accepts the spellings of the main configuration", "[options]") {
    const ModuleConfig config{.options = {{"a", {"true"}}, {"b", {"off"}}, {"c", {"enabled"}}}};
    OptionReader reader(config);
    CHECK(reader.flag("a", false));
    CHECK_FALSE(reader.flag("b", true));
    CHECK(reader.flag("c", false));
    CHECK(reader.message().empty());
}

TEST_CASE("a text option is read, and ignored when it is given several times", "[options]") {
    const ModuleConfig config{.options = {{"one", {"a"}}, {"empty", {""}}, {"two", {"a", "b"}}}};
    OptionReader reader(config);
    CHECK(reader.text("one", "x") == "a");
    CHECK(reader.text("empty", "x").empty());
    CHECK(reader.text("absent", "x") == "x");
    CHECK(reader.message().empty());
    CHECK(reader.text("two", "x") == "x");
    CHECK(reader.message() == "ignored options: two");
}

TEST_CASE("bad options give the default and are named", "[options]") {
    const ModuleConfig config{.options = {{"flag", {"maybe"}},
                                          {"low", {"0"}},
                                          {"high", {"101"}},
                                          {"text", {"5x"}},
                                          {"list", {"1", "2"}},
                                          {"hold", {"1441"}}},
                              .default_hold = minutes{15}};
    OptionReader reader(config);
    CHECK(reader.flag("flag", true));
    CHECK(reader.number("low", 1, 100, 95) == 95);
    CHECK(reader.number("high", 1, 100, 95) == 95);
    CHECK(reader.number("text", 1, 100, 95) == 95);
    CHECK(reader.number("list", 1, 100, 95) == 95);
    CHECK(reader.hold("hold") == minutes{15});
    CHECK(reader.message() == "ignored options: flag, low, high, text, list, hold");
}

TEST_CASE("a severity is read, and a bad one gives the default and is named", "[options]") {
    const ModuleConfig config{
        .options = {{"good", {"critical"}}, {"bad", {"urgent"}}, {"two", {"info", "warning"}}}};
    OptionReader reader(config);
    CHECK(reader.severity("good", Severity::kWarning) == Severity::kCritical);
    CHECK(reader.severity("absent", Severity::kInfo) == Severity::kInfo);
    CHECK(reader.message().empty());
    CHECK(reader.severity("bad", Severity::kWarning) == Severity::kWarning);
    CHECK(reader.severity("two", Severity::kWarning) == Severity::kWarning);
    CHECK(reader.message() == "ignored options: bad, two");
}

}  // namespace
}  // namespace marmot
