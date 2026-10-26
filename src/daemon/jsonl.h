#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "openwrt/blob.h"

namespace marmot {

/// The longest line of a state file in bytes, newline included. A longer one is corruption.
inline constexpr size_t kMaxJsonlLineBytes = size_t{64} * 1024;

/// The version of the file format that this build writes and the newest one that it reads.
inline constexpr int kJsonlVersion = 1;

/// Returns a record `{"type":"header","version":N}` for the caller to add its members to.
BlobBuilder newJsonlHeader();

/// How reading a file ended.
enum class JsonlStatus : uint8_t {
    kOk,       ///< Every line read was good (or the handler stopped early).
    kMissing,  ///< There is no such file.
    kCorrupt,  ///< The file is unreadable, damaged or from a newer version.
};

/// The outcome of readJsonl().
struct JsonlResult {
    JsonlStatus status = JsonlStatus::kOk;  ///< How it ended.
    std::string detail;                     ///< The first problem, with its line number.
    uint64_t lines_skipped = 0;             ///< Lines that were left out as bad.
};

/// Receives each record in file order, the header first. Returns false to stop reading, which
/// is not a failure.
using JsonlHandler = std::function<bool(const BlobView& record)>;

/// Reads the JSON Lines file at @p path, one record at a time.
///
/// The first line must be a header with a version that is not newer than kJsonlVersion. A
/// missing or bad header, an empty file or a failure to read ends the reading. Any other bad
/// line is left out and counted, and the reading goes on: a line that is not a JSON object, a
/// line longer than kMaxJsonlLineBytes (which is dropped up to its newline) and a last line
/// without a newline that does not parse.
///
/// The status is kOk only if every line was read and good. Otherwise it is kCorrupt, with the
/// detail of the first problem. The handler sees the good records up to the end of the reading,
/// so a caller that must not use a damaged file reads it apart first.
JsonlResult readJsonl(const std::string& path, const JsonlHandler& handler);

/// What appendWithin() did with a record.
enum class AppendResult : uint8_t {
    kWritten,     ///< The record is in the file.
    kOverBudget,  ///< The budget has no room for it, a shorter record might still fit.
    kTooLong,     ///< The record is longer than a line may be, it can never be written.
};

/// Writes a JSON Lines file so that readers never see a half-written one.
///
/// The records go to `<path>.tmp`. commit() syncs it, renames it over the current file, which
/// replaces that atomically, and syncs the directory. Dropping a writer that did not commit
/// removes the temporary file, so a failure leaves the old file as it was.
class JsonlWriter {
  public:
    /// Opens `<path>.tmp` for writing, or returns why it failed.
    static std::expected<std::unique_ptr<JsonlWriter>, std::string> create(std::string path);

    JsonlWriter(const JsonlWriter&) = delete;
    JsonlWriter& operator=(const JsonlWriter&) = delete;
    ~JsonlWriter();

    /// Appends the header and other records that count for nothing against a budget.
    ///
    /// Returns why it failed, for example because the disk is full.
    std::expected<void, std::string> append(const BlobBuilder& record);

    /// Appends @p record unless the file would then be longer than @p budget bytes or the
    /// record is longer than kMaxJsonlLineBytes. Nothing is written in those two cases, and
    /// the result tells which one it was, so that the caller can skip a record that is too long
    /// and go on with the next, while a full budget ends the file.
    ///
    /// An error is a failed write.
    std::expected<AppendResult, std::string> appendWithin(const BlobBuilder& record,
                                                          uint64_t budget);

    /// Returns the bytes appended so far, including what is still buffered.
    uint64_t bytes() const { return bytes_; }

    /// Makes the new file the current one, replacing the previous one.
    std::expected<void, std::string> commit();

  private:
    /// Takes over the open file descriptor @p fd of the temporary file.
    JsonlWriter(std::string path, int fd) : path_(std::move(path)), fd_(fd) {}

    /// Writes the buffer to the file.
    std::expected<void, std::string> flush();

    /// Closes the descriptor if it is open.
    void closeFile();

    std::string path_;        ///< The final path, the temporary one adds `.tmp`.
    int fd_;                  ///< The temporary file, -1 once closed.
    std::string buffer_;      ///< Lines that are not written yet.
    uint64_t bytes_ = 0;      ///< Bytes appended, written or not.
    bool committed_ = false;  ///< Set when commit() renamed the file.
};

/// Reads the whole file at @p path, for the small files of /proc, or returns std::nullopt if it
/// cannot be read.
std::optional<std::string> readFile(const std::string& path);

}  // namespace marmot
