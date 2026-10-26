#include "daemon/jsonl.h"

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "openwrt/blob.h"

namespace marmot {

namespace {

/// How many bytes are collected before a write.
constexpr size_t kBufferBytes = size_t{16} * 1024;

/// Returns "<what>: <strerror(errno)>".
std::string errnoText(std::string_view what) {
    return std::string(what) + ": " + std::strerror(errno);
}

/// Returns the part of @p path before the last slash, "." if there is none.
std::string directoryOf(const std::string& path) {
    const size_t slash = path.rfind('/');
    if (slash == std::string::npos) {
        return ".";
    }
    return slash == 0 ? "/" : path.substr(0, slash);
}

/// Closes a file descriptor when it goes out of scope.
class Fd {
  public:
    /// Takes over @p fd, which may be negative.
    explicit Fd(int fd) : fd_(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() {
        if (fd_ >= 0) {
            close(fd_);
        }
    }

    /// Returns the descriptor.
    int get() const { return fd_; }

  private:
    int fd_;  ///< Closed by the destructor if it is not negative.
};

/// Checks the first line and returns why it is not a header of a version that can be read.
std::string headerProblem(const BlobView& record) {
    const auto type = record.find("type");
    if (!type || type->asString() != "header") {
        return "the first line is not a header";
    }
    const auto version = record.find("version");
    const int64_t number = version ? version->asInt64().value_or(0) : 0;
    if (number < 1) {
        return "the header has no version";
    }
    if (number > kJsonlVersion) {
        return "the file is from a newer version (" + std::to_string(number) + ")";
    }
    return "";
}

/// Records the first problem of a read, and keeps it if there already is one.
void fail(JsonlResult& result, const std::string& detail) {
    if (result.status == JsonlStatus::kOk) {
        result.status = JsonlStatus::kCorrupt;
        result.detail = detail;
    }
}

/// Records a bad line @p number, which is left out.
void skipLine(JsonlResult& result, size_t number, const std::string& why) {
    ++result.lines_skipped;
    fail(result, "line " + std::to_string(number) + ": " + why);
}

/// Where reading a file stands between two chunks.
struct ReadState {
    std::string line;         ///< The start of a line whose end is not read yet.
    size_t number = 0;        ///< How many lines are complete.
    bool discarding = false;  ///< Set while the rest of a line over the limit is dropped.
    JsonlResult result;       ///< The outcome so far.
};

/// Handles one complete line, whose number is state.number. Returns whether the reading ends.
bool handleLine(const std::string& line, ReadState& state, const JsonlHandler& handler) {
    const size_t number = state.number;
    const bool header = number == 1;
    const auto record = BlobBuilder::fromJson(line);
    if (!record) {
        if (header) {
            fail(state.result, "line 1: " + record.error());
            return true;
        }
        skipLine(state.result, number, record.error());
        return false;
    }
    const BlobView view = record->view();
    if (header) {
        const std::string problem = headerProblem(view);
        if (!problem.empty()) {
            fail(state.result, "line 1: " + problem);
            return true;
        }
    }
    // A handler that says stop has all that it wants, which is not a failure.
    return !handler(view);
}

/// Handles the lines in @p rest, which is the next part of the file. Returns whether the reading
/// ends, else the next chunk follows.
bool feed(std::string_view rest, ReadState& state, const JsonlHandler& handler) {
    while (!rest.empty()) {
        const void* newline = memchr(rest.data(), '\n', rest.size());
        const size_t length =
            newline == nullptr
                ? rest.size()
                : static_cast<size_t>(static_cast<const char*>(newline) - rest.data());
        if (state.discarding) {
            if (newline == nullptr) {
                break;
            }
            rest.remove_prefix(length + 1);
            ++state.number;
            state.discarding = false;
            continue;
        }
        if (state.line.size() + length >= kMaxJsonlLineBytes) {
            if (state.number == 0) {
                fail(state.result, "line 1: line longer than the limit");
                return true;
            }
            skipLine(state.result, state.number + 1, "line longer than the limit");
            state.line.clear();
            state.discarding = true;
            continue;
        }
        state.line.append(rest.substr(0, length));
        if (newline == nullptr) {
            break;
        }
        rest.remove_prefix(length + 1);
        ++state.number;
        const bool done = handleLine(state.line, state, handler);
        state.line.clear();
        if (done) {
            return true;
        }
    }
    return false;
}

}  // namespace

BlobBuilder newJsonlHeader() {
    BlobBuilder header;
    header.addString("type", "header");
    header.addInt64("version", kJsonlVersion);
    return header;
}

JsonlResult readJsonl(const std::string& path, const JsonlHandler& handler) {
    const Fd file(open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (file.get() < 0) {
        if (errno == ENOENT) {
            return {.status = JsonlStatus::kMissing, .detail = ""};
        }
        return {.status = JsonlStatus::kCorrupt, .detail = errnoText("cannot open " + path)};
    }
    ReadState state;
    std::array<char, kBufferBytes> chunk{};
    while (true) {
        const ssize_t got = read(file.get(), chunk.data(), chunk.size());
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            fail(state.result, errnoText("cannot read " + path));
            return state.result;
        }
        if (got == 0) {
            break;
        }
        if (feed({chunk.data(), static_cast<size_t>(got)}, state, handler)) {
            return state.result;
        }
    }
    if (!state.line.empty()) {
        // The last line has no newline, which is no reason to drop it.
        ++state.number;
        if (handleLine(state.line, state, handler)) {
            return state.result;
        }
    }
    if (state.number == 0) {
        fail(state.result, "line 1: the file is empty");
    }
    return state.result;
}

std::expected<std::unique_ptr<JsonlWriter>, std::string> JsonlWriter::create(std::string path) {
    const std::string temporary = path + ".tmp";
    const int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return std::unexpected(errnoText("cannot create " + temporary));
    }
    return std::unique_ptr<JsonlWriter>(new JsonlWriter(std::move(path), fd));
}

JsonlWriter::~JsonlWriter() {
    closeFile();
    if (!committed_) {
        unlink((path_ + ".tmp").c_str());
    }
}

void JsonlWriter::closeFile() {
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
}

std::expected<void, std::string> JsonlWriter::flush() {
    size_t done = 0;
    while (done < buffer_.size()) {
        const ssize_t written = write(fd_, buffer_.data() + done, buffer_.size() - done);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written < 0) {
            return std::unexpected(errnoText("cannot write " + path_ + ".tmp"));
        }
        done += static_cast<size_t>(written);
    }
    buffer_.clear();
    return {};
}

std::expected<void, std::string> JsonlWriter::append(const BlobBuilder& record) {
    std::string line = record.toJson();
    line.push_back('\n');
    if (line.size() >= kMaxJsonlLineBytes) {
        return std::unexpected("record longer than the line limit");
    }
    bytes_ += line.size();
    buffer_ += line;
    if (buffer_.size() >= kBufferBytes) {
        return flush();
    }
    return {};
}

std::expected<AppendResult, std::string> JsonlWriter::appendWithin(const BlobBuilder& record,
                                                                   uint64_t budget) {
    std::string line = record.toJson();
    line.push_back('\n');
    if (line.size() >= kMaxJsonlLineBytes) {
        return AppendResult::kTooLong;
    }
    if (bytes_ + line.size() > budget) {
        return AppendResult::kOverBudget;
    }
    bytes_ += line.size();
    buffer_ += line;
    if (buffer_.size() >= kBufferBytes) {
        if (auto flushed = flush(); !flushed) {
            return std::unexpected(std::move(flushed.error()));
        }
    }
    return AppendResult::kWritten;
}

std::expected<void, std::string> JsonlWriter::commit() {
    if (auto flushed = flush(); !flushed) {
        return flushed;
    }
    if (fsync(fd_) != 0) {
        return std::unexpected(errnoText("cannot sync " + path_ + ".tmp"));
    }
    closeFile();
    if (rename((path_ + ".tmp").c_str(), path_.c_str()) != 0) {
        return std::unexpected(errnoText("cannot replace " + path_));
    }
    committed_ = true;
    const Fd directory(open(directoryOf(path_).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.get() < 0 || fsync(directory.get()) != 0) {
        return std::unexpected(errnoText("cannot sync the directory of " + path_));
    }
    return {};
}

std::optional<std::string> readFile(const std::string& path) {
    const Fd file(open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (file.get() < 0) {
        return std::nullopt;
    }
    std::string content;
    std::array<char, kBufferBytes> chunk{};
    while (true) {
        const ssize_t got = read(file.get(), chunk.data(), chunk.size());
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            return std::nullopt;
        }
        if (got == 0) {
            return content;
        }
        content.append(chunk.data(), static_cast<size_t>(got));
    }
}

}  // namespace marmot
