#include "openwrt/blob.h"

extern "C" {
#include <libubox/blob.h>
#include <libubox/blobmsg.h>
}

#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

using Path = std::initializer_list<std::string_view>;

/// Follows the member names of @p path from @p view, std::nullopt if one is missing.
std::optional<BlobView> at(const BlobView& view, Path path) {
    BlobView current = view;
    for (const std::string_view name : path) {
        const auto next = current.find(name);
        if (!next) {
            return std::nullopt;
        }
        current = *next;
    }
    return current;
}

/// Reads the string at @p path, std::nullopt if it is missing or not a string.
std::optional<std::string_view> str(const BlobView& view, Path path) {
    const auto found = at(view, path);
    return found ? found->asString() : std::nullopt;
}

/// Reads the integer at @p path, std::nullopt if it is missing or not an integer.
std::optional<int64_t> num(const BlobView& view, Path path) {
    const auto found = at(view, path);
    return found ? found->asInt64() : std::nullopt;
}

/// Reads the floating point number at @p path, std::nullopt if it is missing or not one.
std::optional<double> real(const BlobView& view, Path path) {
    const auto found = at(view, path);
    return found ? found->asDouble() : std::nullopt;
}

/// Reads the boolean at @p path, std::nullopt if it is missing or not a boolean.
std::optional<bool> flag(const BlobView& view, Path path) {
    const auto found = at(view, path);
    return found ? found->asBool() : std::nullopt;
}

/// Returns the children of the value at @p path, none if it is missing.
std::vector<std::pair<std::string_view, BlobView>> kids(const BlobView& view, Path path) {
    const auto found = at(view, path);
    return found ? found->children() : std::vector<std::pair<std::string_view, BlobView>>{};
}

TEST_CASE("BlobBuilder builds members that BlobView reads back", "[blob]") {
    BlobBuilder builder;
    builder.addString("name", "marmot");
    builder.addBool("on", true);
    builder.addInt64("big", std::numeric_limits<int64_t>::max());
    builder.addInt64("small", -5);

    const BlobView view = builder.view();
    CHECK(view.isTable());
    CHECK(str(view, {"name"}) == "marmot");
    CHECK(flag(view, {"on"}) == true);
    CHECK(num(view, {"big"}) == std::numeric_limits<int64_t>::max());
    CHECK(num(view, {"small"}) == -5);
    CHECK_FALSE(at(view, {"missing"}).has_value());
}

TEST_CASE("BlobBuilder adds a floating point number", "[blob]") {
    BlobBuilder builder;
    builder.addDouble("x", 12.5);
    builder.addInt64("i", 3);
    const BlobView view = builder.view();
    CHECK(real(view, {"x"}) == 12.5);
    CHECK_FALSE(num(view, {"x"}).has_value());
    CHECK_FALSE(real(view, {"i"}).has_value());
    CHECK(builder.toJson() == R"({"x":12.5,"i":3})");
}

TEST_CASE("BlobView getters return nullopt for another type", "[blob]") {
    BlobBuilder builder;
    builder.addString("s", "x");
    builder.addBool("b", false);
    builder.addInt64("i", 1);
    const BlobView view = builder.view();

    CHECK_FALSE(flag(view, {"s"}).has_value());
    CHECK_FALSE(num(view, {"s"}).has_value());
    CHECK_FALSE(num(view, {"b"}).has_value());
    CHECK_FALSE(str(view, {"b"}).has_value());
    CHECK_FALSE(str(view, {"i"}).has_value());
    CHECK_FALSE(flag(view, {"i"}).has_value());
    CHECK(kids(view, {"i"}).empty());
    CHECK_FALSE(view.isArray());
}

TEST_CASE("BlobBuilder nests tables and arrays", "[blob]") {
    BlobBuilder builder;
    {
        const auto table = builder.openTable("outer");
        builder.addString("inner", "v");
    }
    {
        const auto array = builder.openArray("list");
        builder.addInt64("", 1);
        builder.addString("", "two");
        const auto item = builder.openTable("");
        builder.addBool("k", true);
    }
    builder.addString("after", "a");

    const BlobView view = builder.view();
    CHECK(str(view, {"outer", "inner"}) == "v");
    CHECK(str(view, {"after"}) == "a");

    const auto list = at(view, {"list"});
    CHECK((list.has_value() && list->isArray()));
    const auto items = kids(view, {"list"});
    REQUIRE(items.size() == 3);
    CHECK(items[0].second.asInt64() == 1);
    CHECK(items[1].second.asString() == "two");
    CHECK(flag(items[2].second, {"k"}) == true);
    CHECK(items[0].first.empty());
    // An array has no named members.
    CHECK_FALSE(at(view, {"list", ""}).has_value());
}

TEST_CASE("BlobView of null is an empty table", "[blob]") {
    const auto view = BlobView::parse(nullptr);
    CHECK((view.has_value() && view->isTable()));
    CHECK((view.has_value() && view->children().empty()));
    CHECK((view.has_value() && !view->find("a").has_value()));
}

TEST_CASE("BlobView::parse ignores the id of a message head and rejects broken members", "[blob]") {
    // The id of the head is that of the data attribute in a ubus message.
    constexpr int kForeignId = 10;
    blob_buf buf{};
    REQUIRE(blob_buf_init(&buf, kForeignId) == 0);
    blobmsg_add_string(&buf, "a", "x");
    const auto good = BlobView::parse(buf.head);
    CHECK((good.has_value() && str(*good, {"a"}) == "x"));

    // A string without its terminator would run past the end when read.
    blobmsg_add_field(&buf, BLOBMSG_TYPE_STRING, "bad", "abc", 3);
    CHECK_FALSE(BlobView::parse(buf.head).has_value());
    blob_buf_free(&buf);
}

TEST_CASE("BlobView::parse rejects a plain attribute as an array item", "[blob]") {
    // libubox accepts it, but it has no name header, so reading its name would run past it.
    blob_buf buf{};
    REQUIRE(blob_buf_init(&buf, BLOBMSG_TYPE_TABLE) == 0);
    void* array = blobmsg_open_array(&buf, "list");
    blob_put_string(&buf, BLOBMSG_TYPE_STRING, "plain");
    blobmsg_close_array(&buf, array);
    CHECK_FALSE(BlobView::parse(buf.head).has_value());
    blob_buf_free(&buf);
}

TEST_CASE("BlobBuilder writes one line of JSON", "[blob]") {
    BlobBuilder builder;
    builder.addString("a", "x\"y\n");
    builder.addInt64("n", 7);
    builder.addBool("t", true);
    {
        const auto array = builder.openArray("l");
        builder.addInt64("", 1);
    }
    {
        const auto table = builder.openTable("o");
    }
    const std::string json = builder.toJson();
    CHECK(json == R"({"a":"x\"y\n","n":7,"t":true,"l":[1],"o":{}})");
    CHECK(BlobBuilder().toJson() == "{}");
}

TEST_CASE("BlobBuilder::fromJson reads a line back", "[blob]") {
    auto parsed = BlobBuilder::fromJson(
        R"({"s":"é","n":-3,"big":9007199254740993,"b":false,"nul":null,"l":[1,"a"],"o":{"k":1}})");
    REQUIRE(parsed.has_value());
    const BlobView view = parsed->view();
    CHECK(str(view, {"s"}) == "é");
    CHECK(num(view, {"n"}) == -3);
    CHECK(num(view, {"big"}) == 9007199254740993);
    CHECK(flag(view, {"b"}) == false);
    CHECK(at(view, {"nul"}).has_value());
    CHECK_FALSE(str(view, {"nul"}).has_value());
    CHECK(kids(view, {"l"}).size() == 2);
    CHECK(num(view, {"o", "k"}) == 1);
    CHECK_FALSE(at(view, {"unknown"}).has_value());

    // Moving keeps the content and the round trip is stable.
    BlobBuilder moved = std::move(*parsed);
    const std::string line = moved.toJson();
    auto again = BlobBuilder::fromJson(line);
    REQUIRE(again.has_value());
    CHECK(again->toJson() == line);
}

TEST_CASE("BlobBuilder::fromJson rejects what is not an object", "[blob]") {
    CHECK_FALSE(BlobBuilder::fromJson("").has_value());
    CHECK_FALSE(BlobBuilder::fromJson("[1,2]").has_value());
    CHECK_FALSE(BlobBuilder::fromJson("42").has_value());
    CHECK_FALSE(BlobBuilder::fromJson(R"({"a":1)").has_value());
    // A damaged line must not pass for a shorter valid one.
    CHECK_FALSE(BlobBuilder::fromJson(R"({"a":1}garbage)").has_value());
    CHECK_FALSE(BlobBuilder::fromJson(R"({"a":1}{"b":2})").has_value());
    CHECK(BlobBuilder::fromJson("{\"a\":1} \n").has_value());
    CHECK_FALSE(BlobBuilder::fromJson("not json").has_value());
    // A table member cannot have an empty name in blobmsg.
    CHECK_FALSE(BlobBuilder::fromJson(R"({"":1})").has_value());
    CHECK(BlobBuilder::fromJson("{}").has_value());
}

}  // namespace
}  // namespace marmot
