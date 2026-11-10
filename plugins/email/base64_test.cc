#include "email/base64.h"

#include <string>

#include <catch2/catch_test_macros.hpp>

namespace marmot::email {
namespace {

TEST_CASE("Base64 follows RFC 4648", "[base64]") {
    CHECK(base64Encode("") == "");
    CHECK(base64Encode("f") == "Zg==");
    CHECK(base64Encode("fo") == "Zm8=");
    CHECK(base64Encode("foo") == "Zm9v");
    CHECK(base64Encode("foob") == "Zm9vYg==");
    CHECK(base64Encode("fooba") == "Zm9vYmE=");
    CHECK(base64Encode("foobar") == "Zm9vYmFy");
    CHECK(base64Encode(std::string("\0\xff\xfe", 3)) == "AP/+");
}

}  // namespace
}  // namespace marmot::email
