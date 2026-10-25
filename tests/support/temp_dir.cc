#include "tests/support/temp_dir.h"

#include <ftw.h>
#include <stdlib.h>  // NOLINT(modernize-deprecated-headers): mkdtemp is not in <cstdlib>.
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <ios>
#include <string>
#include <string_view>

#include "core/contract.h"

namespace marmot::test {

namespace {

/// Removes one entry for nftw(), children come before their directory.
int removeEntry(const char* path, const struct stat* /*info*/, int type, struct FTW* /*position*/) {
    return type == FTW_DP ? rmdir(path) : unlink(path);
}

}  // namespace

TempDir::TempDir() : path_("/tmp/marmot-test-XXXXXX") {
    if (mkdtemp(path_.data()) == nullptr) {
        contractViolation("cannot create a temporary directory");
    }
}

TempDir::~TempDir() {
    // Best effort, a leftover directory in /tmp does not fail a test.
    nftw(path_.c_str(), removeEntry, 16, FTW_DEPTH | FTW_PHYS);
}

std::string TempDir::file(std::string_view name) const { return path_ + "/" + std::string(name); }

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void TempDir::write(std::string_view name, std::string_view content) const {
    std::ofstream out(file(name), std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) {
        contractViolation("cannot write a test file");
    }
}

}  // namespace marmot::test
