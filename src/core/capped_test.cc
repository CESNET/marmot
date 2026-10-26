#include "core/capped.h"

#include <optional>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

std::vector<int> contents(const CappedVector<int>& vec) { return {vec.begin(), vec.end()}; }

using StringMap = CappedMap<std::string, int>;

std::vector<std::string> keys(const StringMap& map) {
    std::vector<std::string> result;
    map.forEach([&](const std::string& key, const int&) { result.push_back(key); });
    return result;
}

TEST_CASE("CappedVector appends until full, then drops the oldest", "[capped]") {
    CappedVector<int> vec(3);
    CHECK(vec.empty());
    CHECK_FALSE(vec.push(1).has_value());
    vec.push(2);
    vec.push(3);
    CHECK(contents(vec) == std::vector<int>{1, 2, 3});

    CHECK(vec.push(4) == 1);
    CHECK(contents(vec) == std::vector<int>{2, 3, 4});
    CHECK(vec.size() == 3);
    CHECK(vec.back() == 4);
}

TEST_CASE("CappedVector of capacity one keeps the last element", "[capped]") {
    CappedVector<int> vec(1);
    vec.push(1);
    CHECK(vec.push(2) == 1);
    CHECK(contents(vec) == std::vector<int>{2});
}

TEST_CASE("CappedVector elements can be changed and erased", "[capped]") {
    CappedVector<int> vec(4);
    vec.push(1);
    vec.push(2);
    vec.push(3);
    for (int& value : vec) {
        value *= 10;
    }
    vec.erase(vec.begin() + 1);
    CHECK(contents(vec) == std::vector<int>{10, 30});
    vec.push(40);
    vec.push(50);
    vec.push(60);
    CHECK(contents(vec) == std::vector<int>{30, 40, 50, 60});
}

TEST_CASE("CappedMap finds, erases and counts entries", "[capped]") {
    StringMap map(3);
    REQUIRE(map.insert("a", 1) != nullptr);
    REQUIRE(map.insert("b", 2) != nullptr);
    CHECK(map.size() == 2);
    CHECK_FALSE(map.full());

    REQUIRE(map.find("b") != nullptr);
    CHECK(*map.find("b") == 2);
    CHECK(map.find("x") == nullptr);

    REQUIRE(map.find("a") != nullptr);
    *map.find("a") = 10;
    const StringMap& const_map = map;
    REQUIRE(const_map.find("a") != nullptr);
    CHECK(*const_map.find("a") == 10);

    CHECK(map.erase("a"));
    CHECK_FALSE(map.erase("a"));
    CHECK(map.size() == 1);
}

TEST_CASE("CappedMap::insert refuses a new key when full", "[capped]") {
    StringMap map(2);
    map.insert("a", 1);
    map.insert("b", 2);
    CHECK(map.full());

    CHECK(map.insert("c", 3) == nullptr);
    CHECK(keys(map) == std::vector<std::string>{"a", "b"});

    map.erase("a");
    CHECK(map.insert("c", 3) != nullptr);
    CHECK(keys(map) == std::vector<std::string>{"b", "c"});
}

TEST_CASE("CappedMap::victim picks the lowest rank and skips entries without one", "[capped]") {
    StringMap map(4);
    map.insert("a", 30);
    map.insert("b", 10);
    map.insert("c", 20);
    map.insert("d", 5);
    const auto by_value = [](const std::string&, const int& value) -> std::optional<int> {
        return value;
    };
    CHECK(map.victim(by_value) == "d");

    const auto even_only = [](const std::string&, const int& value) -> std::optional<int> {
        return value % 2 == 0 ? std::optional<int>(value) : std::nullopt;
    };
    CHECK(map.victim(even_only) == "b");
    const auto never = [](const std::string&, const int&) -> std::optional<int> {
        return std::nullopt;
    };
    CHECK_FALSE(map.victim(never).has_value());

    // The caller cleans up, erases the victim and inserts.
    const std::optional<std::string> victim = map.victim(by_value);
    map.erase(victim.value_or(""));
    CHECK(map.insert("e", 1) != nullptr);
    CHECK(map.size() == 4);
}

TEST_CASE("CappedMap::victim breaks ties by key and finds nothing in an empty map", "[capped]") {
    StringMap map(3);
    const auto constant = [](const std::string&, const int&) -> std::optional<int> { return 1; };
    CHECK_FALSE(map.victim(constant).has_value());
    map.insert("b", 1);
    map.insert("a", 1);
    CHECK(map.victim(constant) == "a");
}

TEST_CASE("CappedMap::setCapacity changes what fits and removes nothing", "[capped]") {
    StringMap map(2);
    map.insert("a", 1);
    map.insert("b", 2);
    CHECK(map.full());
    map.setCapacity(3);
    CHECK_FALSE(map.full());
    CHECK(map.insert("c", 3) != nullptr);
    map.setCapacity(1);
    CHECK(map.size() == 3);
    CHECK(map.full());
    CHECK(map.overfull());
    CHECK(map.find("c") != nullptr);
    map.erase("c");
    map.erase("b");
    CHECK_FALSE(map.overfull());
}

TEST_CASE("CappedMap::forEach visits entries in key order and can change values", "[capped]") {
    StringMap map(5);
    map.insert("b", 2);
    map.insert("a", 1);
    map.forEach([](const std::string&, int& value) { value += 10; });

    std::vector<int> values;
    const StringMap& const_map = map;
    const_map.forEach([&](const std::string&, const int& value) { values.push_back(value); });
    CHECK(values == std::vector<int>{11, 12});
}

}  // namespace
}  // namespace marmot
