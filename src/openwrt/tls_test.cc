#include "openwrt/tls.h"

#include <string>

#include <catch2/catch_test_macros.hpp>

#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

/// A self-signed CA certificate that is valid for a hundred years.
constexpr const char* kCertificate = R"(-----BEGIN CERTIFICATE-----
MIIBijCCAS+gAwIBAgIUDkpl6loQssMbYYN8jGGLUySMWOgwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOTWFybW90IHRlc3QgQ0EwIBcNMjYxMTEwMjAxNzAwWhgPMjEy
NjEwMTcyMDE3MDBaMBkxFzAVBgNVBAMMDk1hcm1vdCB0ZXN0IENBMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAE1g1Ob0veAspyxuXjGm2VL/6SXn5SzNP3pvtYsupS
O52fquhJrBSf1DLYtCk9vgInwR59pxoOzgVbjH8EZWbMnaNTMFEwHQYDVR0OBBYE
FLxK4ByxvTKiDXcL6scv862VtEmTMB8GA1UdIwQYMBaAFLxK4ByxvTKiDXcL6scv
862VtEmTMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAONm2RKS
PwDVXFqt7pVDrSci9g9owvbDHwld8EcBObK+AiEAlLd3Q0J3a7wi/c7C5qv1XXK4
kTr9jHpmqPXrhC98/8s=
-----END CERTIFICATE-----
)";

TEST_CASE("the certificates that match the pattern are loaded", "[tls]") {
    const test::TempDir dir;
    dir.write("ca.crt", kCertificate);
    dir.write("other.crt", kCertificate);
    dir.write("ignored.pem", kCertificate);
    const Tls tls(dir.path() + "/*.crt");
    REQUIRE(tls.context() != nullptr);
    CHECK(tls.error().empty());
    CHECK(tls.ops() != nullptr);
    CHECK(tls.context() != nullptr);
}

TEST_CASE("a file that is not a certificate is not counted", "[tls]") {
    const test::TempDir dir;
    dir.write("good.crt", kCertificate);
    dir.write("bad.crt", "not a certificate\n");
    const Tls tls(dir.path() + "/*.crt");
    REQUIRE(tls.context() != nullptr);
    CHECK(tls.error().empty());
}

TEST_CASE("a pattern that matches only files that are not certificates gives an error", "[tls]") {
    const test::TempDir dir;
    dir.write("bad.crt", "not a certificate\n");
    const Tls tls(dir.path() + "/*.crt");
    REQUIRE(tls.context() != nullptr);
    CHECK(tls.error() == "TLS is not available, there are no trusted CA certificates");
}

TEST_CASE("a pattern without a certificate gives an error", "[tls]") {
    const test::TempDir dir;
    const Tls tls(dir.path() + "/*.crt");
    REQUIRE(tls.context() != nullptr);
    CHECK(tls.error() == "TLS is not available, there are no trusted CA certificates");
}

}  // namespace
}  // namespace marmot
