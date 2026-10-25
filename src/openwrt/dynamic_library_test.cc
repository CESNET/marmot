#include "openwrt/dynamic_library.h"

#include <memory>
#include <string>

#include <catch2/catch_test_macros.hpp>

namespace marmot {
namespace {

// The math library is a small library that every test host has.
constexpr const char* kLibrary = "libm.so.6";

TEST_CASE("DynamicLibrary finds a function and it can be called", "[dynamic_library]") {
    const auto library = DynamicLibrary::open(kLibrary);
    REQUIRE(library.has_value());
    const auto cosine = (*library)->function<double(double)>("cos");
    REQUIRE(cosine.has_value());
    CHECK((*cosine)(0.0) == 1.0);
}

TEST_CASE("DynamicLibrary reports a missing library and a missing function", "[dynamic_library]") {
    const auto missing = DynamicLibrary::open("/nonexistent/libnothing.so");
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().find("libnothing.so") != std::string::npos);

    const auto library = DynamicLibrary::open(kLibrary);
    REQUIRE(library.has_value());
    const auto function = (*library)->function<void()>("marmot_no_such_function");
    REQUIRE_FALSE(function.has_value());
    CHECK(function.error().find("marmot_no_such_function") != std::string::npos);
}

}  // namespace
}  // namespace marmot
