#include "daemon/jsonl.h"

#include <signal.h>  // NOLINT(modernize-deprecated-headers): SIGXFSZ is not in <csignal>.
#include <sys/resource.h>
#include <sys/stat.h>

#include <cstdint>
#include <expected>
#include <fstream>
#include <ios>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "openwrt/blob.h"
#include "tests/support/temp_dir.h"

namespace marmot {
namespace {

constexpr const char* kHeader = R"({"type":"header","version":1})";

/// The file name that the tests use.
constexpr const char* kName = "state.jsonl";

/// A temporary directory with helpers for the file under test.
struct Fixture {
    /// Returns the path of the file under test.
    std::string path() const { return dir.file(kName); }

    /// Returns the content of the file @p name, empty if there is none.
    std::string read(const std::string& name) const {
        std::ifstream file(dir.file(name), std::ios::binary);
        return {std::istreambuf_iterator<char>(file), {}};
    }

    /// Returns whether the file @p name exists.
    bool exists(const std::string& name) const { return std::ifstream(dir.file(name)).good(); }

    /// Reads the file and returns how it went, collecting the records as JSON lines.
    JsonlResult readAll(std::vector<std::string>& records) const {
        return readJsonl(path(), [&](const BlobView& record) {
            BlobBuilder copy;
            for (const auto& [name, value] : record.children()) {
                if (const auto text = value.asString()) {
                    copy.addString(name, *text);
                } else if (const auto number = value.asInt64()) {
                    copy.addInt64(name, *number);
                }
            }
            records.push_back(copy.toJson());
            return true;
        });
    }

    /// Writes @p content as the file under test and reads it.
    JsonlResult readContent(const std::string& content) const {
        dir.write(kName, content);
        std::vector<std::string> records;
        return readAll(records);
    }

    test::TempDir dir;  ///< Holds the files.
};

/// A record `{"type":"item","n":n}`.
BlobBuilder item(int n) {
    BlobBuilder record;
    record.addString("type", "item");
    record.addInt64("n", n);
    return record;
}

/// Writes the file under test with the header and one item.
void writeItemFile(const Fixture& f, int n) {
    auto writer = JsonlWriter::create(f.path());
    REQUIRE(writer.has_value());
    REQUIRE((*writer)->append(newJsonlHeader()).has_value());
    REQUIRE((*writer)->append(item(n)).has_value());
    REQUIRE((*writer)->commit().has_value());
}

TEST_CASE("readJsonl hands over the header and the records in order", "[jsonl]") {
    const Fixture f;
    f.dir.write(kName, std::string(kHeader) + "\n{\"type\":\"item\",\"n\":1}\n{\"type\":\"x\"}\n");
    std::vector<std::string> records;
    const JsonlResult result = f.readAll(records);
    CHECK(result.status == JsonlStatus::kOk);
    CHECK(records == std::vector<std::string>{R"({"type":"header","version":1})",
                                              R"({"type":"item","n":1})", R"({"type":"x"})"});
}

TEST_CASE("readJsonl reports a missing file", "[jsonl]") {
    const Fixture f;
    std::vector<std::string> records;
    CHECK(f.readAll(records).status == JsonlStatus::kMissing);
    CHECK(records.empty());
}

TEST_CASE("readJsonl finds a path that cannot be read corrupt, not missing", "[jsonl]") {
    const Fixture f;
    // A directory opens but cannot be read.
    const JsonlResult result = readJsonl(f.dir.path(), [](const BlobView&) { return true; });
    CHECK(result.status == JsonlStatus::kCorrupt);
    CHECK_FALSE(result.detail.empty());
}

TEST_CASE("readJsonl stops when the handler says so", "[jsonl]") {
    const Fixture f;
    f.dir.write(kName, std::string(kHeader) + "\n{\"a\":1}\n{\"a\":2}\n");
    int seen = 0;
    const JsonlResult result = readJsonl(f.path(), [&](const BlobView&) { return ++seen < 2; });
    CHECK(result.status == JsonlStatus::kOk);
    CHECK(seen == 2);
}

TEST_CASE("readJsonl accepts a file that holds only a header", "[jsonl]") {
    const Fixture f;
    CHECK(f.readContent(std::string(kHeader) + "\n").status == JsonlStatus::kOk);
}

TEST_CASE("readJsonl skips a damaged line, counts it and names the first", "[jsonl]") {
    const Fixture f;
    f.dir.write(kName,
                std::string(kHeader) + "\n{\"n\":1}\n{\"n\":\n{\"n\":3}\ngibberish\n{\"n\":5}\n");
    std::vector<std::string> records;
    const JsonlResult result = f.readAll(records);
    CHECK(result.status == JsonlStatus::kCorrupt);
    CHECK(result.detail.find("line 3") != std::string::npos);
    CHECK(result.lines_skipped == 2);
    CHECK(records.size() == 4);
}

TEST_CASE("readJsonl skips lines that are not objects or have trailing text", "[jsonl]") {
    const Fixture f;
    const std::string head = std::string(kHeader) + "\n";
    for (const char* line : {"[1]\n", "{\"a\":1}garbage\n", "\n"}) {
        const JsonlResult result = f.readContent(head + line + "{\"a\":2}\n");
        CHECK(result.status == JsonlStatus::kCorrupt);
        CHECK(result.lines_skipped == 1);
    }
}

TEST_CASE("readJsonl drops a line over the limit and goes on", "[jsonl]") {
    const Fixture f;
    const std::string filler(kMaxJsonlLineBytes, 'x');
    const std::string line = R"({"a":")" + filler + "\"}\n";
    std::vector<std::string> records;
    f.dir.write(kName, std::string(kHeader) + "\n" + line + "{\"a\":2}\n");
    const JsonlResult result = f.readAll(records);
    CHECK(result.status == JsonlStatus::kCorrupt);
    CHECK(result.detail.find("line 2") != std::string::npos);
    CHECK(result.lines_skipped == 1);
    CHECK(records.size() == 2);
    // A line just under the limit is fine.
    const std::string shorter(kMaxJsonlLineBytes - 100, 'x');
    CHECK(f.readContent(std::string(kHeader) + "\n{\"a\":\"" + shorter + "\"}\n").status ==
          JsonlStatus::kOk);
    // A last line over the limit has no newline to wait for.
    CHECK(f.readContent(std::string(kHeader) + "\n" + line.substr(0, line.size() - 1))
              .lines_skipped == 1);
}

TEST_CASE("readJsonl keeps a last line without a newline if it parses", "[jsonl]") {
    const Fixture f;
    std::vector<std::string> records;
    f.dir.write(kName, std::string(kHeader) + "\n{\"a\":1}");
    CHECK(f.readAll(records).status == JsonlStatus::kOk);
    CHECK(records.size() == 2);

    const JsonlResult cut = f.readContent(std::string(kHeader) + "\n{\"a\":1}\n{\"a\":");
    CHECK(cut.status == JsonlStatus::kCorrupt);
    CHECK(cut.detail.find("line 3") != std::string::npos);
    CHECK(cut.lines_skipped == 1);
}

TEST_CASE("readJsonl stops at an empty file or a bad header", "[jsonl]") {
    const Fixture f;
    CHECK(f.readContent("").status == JsonlStatus::kCorrupt);
    for (const char* content :
         {"{\"a\":1}\n", "{\"type\":\"header\"}\n", "{\"type\":\"header\",\"version\":0}\n",
          "garbage\n", "{\"type\":\"header\",\"version\":2}\n"}) {
        std::vector<std::string> records;
        f.dir.write(kName, std::string(content) + "{\"a\":2}\n");
        const JsonlResult result = f.readAll(records);
        CHECK(result.status == JsonlStatus::kCorrupt);
        CHECK(result.detail.find("line 1") != std::string::npos);
        CHECK(records.empty());
    }
    const JsonlResult newer = f.readContent("{\"type\":\"header\",\"version\":2}\n");
    CHECK(newer.detail.find("newer") != std::string::npos);
}

TEST_CASE("JsonlWriter writes a file that readJsonl reads", "[jsonl]") {
    const Fixture f;
    auto writer = JsonlWriter::create(f.path());
    REQUIRE(writer.has_value());
    REQUIRE((*writer)->append(newJsonlHeader()).has_value());
    REQUIRE((*writer)->append(item(1)).has_value());
    REQUIRE((*writer)->append(item(2)).has_value());
    CHECK_FALSE(f.exists(kName));
    REQUIRE((*writer)->commit().has_value());

    std::vector<std::string> records;
    CHECK(f.readAll(records).status == JsonlStatus::kOk);
    CHECK(records.size() == 3);
    CHECK(records[0] == kHeader);
    CHECK_FALSE(f.exists("state.jsonl.tmp"));
}

TEST_CASE("JsonlWriter replaces the previous file and leaves no backup", "[jsonl]") {
    const Fixture f;
    writeItemFile(f, 1);
    writeItemFile(f, 2);
    CHECK(f.read(kName).find("\"n\":2") != std::string::npos);
    CHECK_FALSE(f.exists("state.jsonl.bak"));
    CHECK_FALSE(f.exists("state.jsonl.tmp"));
}

TEST_CASE("a writer that is dropped without commit changes nothing", "[jsonl]") {
    const Fixture f;
    f.dir.write(kName, "old\n");
    {
        auto writer = JsonlWriter::create(f.path());
        REQUIRE(writer.has_value());
        REQUIRE((*writer)->append(item(1)).has_value());
        CHECK(f.exists("state.jsonl.tmp"));
    }
    CHECK_FALSE(f.exists("state.jsonl.tmp"));
    CHECK(f.read(kName) == "old\n");
    CHECK_FALSE(f.exists("state.jsonl.bak"));
}

TEST_CASE("appendWithin keeps the file inside the budget", "[jsonl]") {
    const Fixture f;
    auto writer = JsonlWriter::create(f.path());
    REQUIRE(writer.has_value());
    REQUIRE((*writer)->append(newJsonlHeader()).has_value());
    const uint64_t header_bytes = (*writer)->bytes();
    const uint64_t line_bytes = item(1).toJson().size() + 1;
    const uint64_t budget = header_bytes + (2 * line_bytes);

    using Result = std::expected<AppendResult, std::string>;
    CHECK((*writer)->appendWithin(item(1), budget) == Result(AppendResult::kWritten));
    CHECK((*writer)->appendWithin(item(2), budget) == Result(AppendResult::kWritten));
    CHECK((*writer)->appendWithin(item(3), budget) == Result(AppendResult::kOverBudget));
    CHECK((*writer)->bytes() == budget);
    REQUIRE((*writer)->commit().has_value());
    CHECK(f.read(kName).size() == budget);
}

TEST_CASE("appendWithin keeps a budget above 4 GiB as it is", "[jsonl]") {
    const Fixture f;
    auto writer = JsonlWriter::create(f.path());
    REQUIRE(writer.has_value());
    const uint64_t budget = (uint64_t{1} << 32) + 1;
    CHECK((*writer)->appendWithin(item(1), budget) ==
          std::expected<AppendResult, std::string>(AppendResult::kWritten));
}

TEST_CASE("a record over the line limit is refused", "[jsonl]") {
    const Fixture f;
    auto writer = JsonlWriter::create(f.path());
    REQUIRE(writer.has_value());
    BlobBuilder big;
    big.addString("data", std::string(kMaxJsonlLineBytes, 'x'));
    using Result = std::expected<AppendResult, std::string>;
    CHECK_FALSE((*writer)->append(big).has_value());
    CHECK((*writer)->appendWithin(big, kMaxJsonlLineBytes * 4) == Result(AppendResult::kTooLong));
    CHECK((*writer)->bytes() == 0);
    // It does not end the file: a shorter record after it is written.
    CHECK((*writer)->appendWithin(item(1), kMaxJsonlLineBytes) == Result(AppendResult::kWritten));
}

/// Limits the size of the files that this process writes, and ignores the signal that the
/// kernel sends for it, so that a write fails with an error instead.
class FileSizeLimit {
  public:
    /// Sets the limit to @p bytes.
    explicit FileSizeLimit(rlim_t bytes) {
        getrlimit(RLIMIT_FSIZE, &saved_);
        previous_ = signal(SIGXFSZ, SIG_IGN);
        const rlimit limit{.rlim_cur = bytes, .rlim_max = saved_.rlim_max};
        setrlimit(RLIMIT_FSIZE, &limit);
    }
    FileSizeLimit(const FileSizeLimit&) = delete;
    FileSizeLimit& operator=(const FileSizeLimit&) = delete;
    ~FileSizeLimit() {
        setrlimit(RLIMIT_FSIZE, &saved_);
        signal(SIGXFSZ, previous_);
    }

  private:
    rlimit saved_{};                   ///< The limit before.
    void (*previous_)(int) = SIG_DFL;  ///< The handler of the signal before.
};

TEST_CASE("a failed write removes the temporary file and keeps the old one", "[jsonl]") {
    const Fixture f;
    f.dir.write(kName, "old\n");
    std::expected<void, std::string> result;
    {
        const FileSizeLimit limit(2048);
        auto writer = JsonlWriter::create(f.path());
        REQUIRE(writer.has_value());
        BlobBuilder big;
        big.addString("data", std::string(10000, 'x'));
        result = (*writer)->append(big);
        if (result.has_value()) {
            result = (*writer)->commit();
        }
    }
    CHECK_FALSE(result.has_value());
    CHECK_FALSE(f.exists("state.jsonl.tmp"));
    CHECK(f.read(kName) == "old\n");
}

TEST_CASE("a commit that cannot replace the file fails and leaves no temporary file", "[jsonl]") {
    const Fixture f;
    // A directory is in the way.
    REQUIRE(mkdir(f.path().c_str(), 0755) == 0);
    {
        auto writer = JsonlWriter::create(f.path());
        REQUIRE(writer.has_value());
        REQUIRE((*writer)->append(item(1)).has_value());
        CHECK_FALSE((*writer)->commit().has_value());
    }
    CHECK_FALSE(f.exists("state.jsonl.tmp"));
}

TEST_CASE("a writer cannot be created in a directory that does not exist", "[jsonl]") {
    CHECK_FALSE(JsonlWriter::create("/nonexistent/dir/state.jsonl").has_value());
}

TEST_CASE("readFile returns the whole file or nothing", "[jsonl]") {
    const Fixture f;
    const std::string big(100000, 'x');
    f.dir.write("big", big + "\nend");
    CHECK(readFile(f.dir.file("big")) == big + "\nend");
    f.dir.write("empty", "");
    CHECK(readFile(f.dir.file("empty")) == "");
    CHECK_FALSE(readFile(f.dir.file("missing")).has_value());
}

}  // namespace
}  // namespace marmot
