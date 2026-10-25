#include "tests/support/private_ubusd.h"

#include <sys/stat.h>

#include <string>

#include <catch2/catch_test_macros.hpp>

namespace marmot::test {
namespace {

/// Tells whether @p path exists.
bool exists(const std::string& path) {
    struct stat info{};
    return stat(path.c_str(), &info) == 0;
}

TEST_CASE("PrivateUbusd listens on its socket until it is destroyed", "[ubusd]") {
    auto ubusd = PrivateUbusd::start();
    if (!ubusd) {
        SKIP(ubusd.error());
    }
    const std::string path = (*ubusd)->socketPath();
    CHECK(exists(path));
    ubusd->reset();
    CHECK(!exists(path));
}

}  // namespace
}  // namespace marmot::test
