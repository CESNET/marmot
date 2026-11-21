#include "flows/unirec.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

#include "flows/test_record.h"

namespace marmot::flows {
namespace {

using test::TestRecord;

constexpr std::string_view kFormat = "uint32 A,uint16 B,uint8 C,string S,bytes T";

/// Returns a field of the layout of kFormat, which must exist.
Field fieldOf(const UnirecLayout& layout, std::string_view name, UrType type) {
    const auto field = layout.require(name, type);
    REQUIRE(field.has_value());
    return *field;
}

TEST_CASE("the layout places static fields by size and variable ones behind them", "[unirec]") {
    const auto layout = UnirecLayout::create(kFormat);
    REQUIRE(layout.has_value());
    CHECK(layout->staticSize() == 4 + 2 + 1 + 4 + 4);
    const Field a = fieldOf(*layout, "A", UrType::kUint32);
    CHECK(a.offset == 0);
    CHECK(a.size == 4);
    CHECK_FALSE(a.variable);
    CHECK(fieldOf(*layout, "B", UrType::kUint16).offset == 4);
    CHECK(fieldOf(*layout, "C", UrType::kUint8).offset == 6);
    const Field s = fieldOf(*layout, "S", UrType::kString);
    CHECK(s.variable);
    CHECK(s.size == 0);
    CHECK(s.offset == 7);
    CHECK(fieldOf(*layout, "T", UrType::kBytes).offset == 11);
}

TEST_CASE("a format that libunirec rejects is an error", "[unirec]") {
    CHECK_FALSE(UnirecLayout::create("nonsense").has_value());
    CHECK_FALSE(UnirecLayout::create("uint9 X").has_value());
}

TEST_CASE("a missing or mistyped field is told apart", "[unirec]") {
    const auto layout = UnirecLayout::create(kFormat);
    REQUIRE(layout.has_value());
    const auto missing = layout->require("NOPE", UrType::kUint8);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().find("NOPE is missing") != std::string::npos);
    const auto wrong = layout->require("B", UrType::kUint8);
    REQUIRE_FALSE(wrong.has_value());
    CHECK(wrong.error().find("B has an unexpected type") != std::string::npos);

    const auto absent = layout->find("NOPE", UrType::kUint8);
    REQUIRE(absent.has_value());
    CHECK_FALSE(absent->has_value());
    const auto bad = layout->find("S", UrType::kBytes);
    CHECK_FALSE(bad.has_value());
    const auto good = layout->find("S", UrType::kString);
    REQUIRE(good.has_value());
    CHECK(good->has_value());
}

TEST_CASE("a field that another format defined is absent from this one", "[unirec]") {
    REQUIRE(UnirecLayout::create("uint8 ONLY_IN_THE_FIRST").has_value());
    const auto layout = UnirecLayout::create("uint8 OTHER");
    REQUIRE(layout.has_value());
    const auto field = layout->find("ONLY_IN_THE_FIRST", UrType::kUint8);
    REQUIRE(field.has_value());
    CHECK_FALSE(field->has_value());
}

TEST_CASE("values are read from a record at an odd address", "[unirec]") {
    const auto layout = UnirecLayout::create(kFormat);
    REQUIRE(layout.has_value());
    const Field a = fieldOf(*layout, "A", UrType::kUint32);
    const Field b = fieldOf(*layout, "B", UrType::kUint16);
    const Field c = fieldOf(*layout, "C", UrType::kUint8);
    const Field s = fieldOf(*layout, "S", UrType::kString);
    const Field t = fieldOf(*layout, "T", UrType::kBytes);
    TestRecord record(*layout);
    record.setNumber<uint32_t>(a, 0x01020304U);
    record.setNumber<uint16_t>(b, 0xbeef);
    record.setNumber<uint8_t>(c, 7);
    record.setVariable(s, "odd");
    record.setVariable(t, "xyzzy");
    const auto bytes = record.bytes();
    CHECK(reinterpret_cast<uintptr_t>(bytes.data()) % 2 == 1);

    const RecordView view = layout->view(bytes);
    CHECK(view.number<uint32_t>(a) == 0x01020304U);
    CHECK(view.number<uint16_t>(b) == 0xbeef);
    CHECK(view.number<uint8_t>(c) == 7);
    CHECK(view.text(s) == "odd");
    const auto raw = view.variable(t);
    REQUIRE(raw.has_value());
    CHECK(raw.value_or(std::span<const std::byte>()).size() == 5);
    CHECK(view.text(t) == "xyzzy");
}

TEST_CASE("an empty variable length field reads as empty", "[unirec]") {
    const auto layout = UnirecLayout::create(kFormat);
    REQUIRE(layout.has_value());
    const Field s = fieldOf(*layout, "S", UrType::kString);
    TestRecord record(*layout);
    record.setVariable(s, "");
    CHECK(layout->view(record.bytes()).text(s) == "");
}

TEST_CASE("reads outside the record fail", "[unirec]") {
    const auto layout = UnirecLayout::create(kFormat);
    REQUIRE(layout.has_value());
    const Field a = fieldOf(*layout, "A", UrType::kUint32);
    const Field s = fieldOf(*layout, "S", UrType::kString);
    TestRecord record(*layout);
    record.setVariable(s, "text");

    // Shorter than the static part: nothing is read.
    TestRecord cut = record;
    cut.truncate(layout->staticSize() - 1);
    const RecordView short_view = layout->view(cut.bytes());
    CHECK_FALSE(short_view.complete());
    CHECK_FALSE(short_view.number<uint32_t>(a).has_value());
    CHECK_FALSE(short_view.text(s).has_value());

    // The data is cut off.
    TestRecord data_cut = record;
    data_cut.truncate(layout->staticSize() + 2);
    CHECK_FALSE(layout->view(data_cut.bytes()).text(s).has_value());

    // The header points behind the record, or the length overflows the offset.
    TestRecord far = record;
    far.setHeader(s, 100, 1);
    CHECK_FALSE(layout->view(far.bytes()).text(s).has_value());
    TestRecord overflow = record;
    overflow.setHeader(s, 0xffff, 0xffff);
    CHECK_FALSE(layout->view(overflow.bytes()).text(s).has_value());
}

TEST_CASE("a field of the wrong kind or size is not read", "[unirec]") {
    const auto layout = UnirecLayout::create(kFormat);
    REQUIRE(layout.has_value());
    const Field b = fieldOf(*layout, "B", UrType::kUint16);
    const Field s = fieldOf(*layout, "S", UrType::kString);
    TestRecord record(*layout);
    record.setVariable(s, "x");
    const RecordView view = layout->view(record.bytes());
    CHECK_FALSE(view.number<uint32_t>(b).has_value());
    CHECK_FALSE(view.fixed(s).has_value());
    CHECK_FALSE(view.variable(b).has_value());
}

TEST_CASE("the field table of libunirec passes the check", "[unirec]") {
    CHECK(checkUnirecTable().has_value());
}

}  // namespace
}  // namespace marmot::flows
