#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// A thin, exception-free wrapper over libtrap and libunirec. The C headers stay in unirec.cc.
//
// The plugin defines UniRec fields only at run time. It links no generated field table, so that
// the order in which plugins are loaded does not matter. Every read from a record is a memcpy
// after a bounds check, because records sit at any address.

namespace marmot::flows {

/// The UniRec types that the plugin reads. Anything else is kOther.
enum class UrType : uint8_t {
    kString,  ///< Variable length text.
    kBytes,   ///< Variable length bytes.
    kUint8,   ///< Unsigned 8 bits.
    kUint16,  ///< Unsigned 16 bits.
    kUint32,  ///< Unsigned 32 bits.
    kUint64,  ///< Unsigned 64 bits.
    kIp,      ///< 16 bytes, an IPv4 address is mapped as in libunirec.
    kMac,     ///< 6 bytes.
    kOther,   ///< Any other type.
};

/// Where a field sits in a record.
struct Field {
    uint16_t offset = 0;    ///< From the start of the record to the value or to the 4 byte header.
    uint16_t size = 0;      ///< The size of a static value, zero for a variable length field.
    bool variable = false;  ///< Whether the value follows the static part, behind a header.
};

/// A record from libtrap, which the accessors read.
class RecordView {
  public:
    /// Views @p data, a record whose static part is @p static_size bytes.
    RecordView(std::span<const std::byte> data, uint16_t static_size)
        : data_(data), static_size_(static_size) {}

    /// Returns whether the record holds at least the static part.
    bool complete() const { return data_.size() >= static_size_; }

    /// Returns the bytes of the static field @p field, or std::nullopt if they are not inside the
    /// record or the field is variable.
    std::optional<std::span<const std::byte>> fixed(const Field& field) const;

    /// Returns the bytes of the variable length field @p field, or std::nullopt if its header or
    /// its data are not inside the record or the field is static.
    std::optional<std::span<const std::byte>> variable(const Field& field) const;

    /// Returns the variable length field @p field as text, or std::nullopt as variable() does.
    std::optional<std::string_view> text(const Field& field) const;

    /// Returns the static field @p field as an integer of the size of @p T, or std::nullopt if
    /// it is not inside the record or has another size.
    template <typename T>
    std::optional<T> number(const Field& field) const {
        const auto bytes = fixed(field);
        if (!bytes || bytes->size() != sizeof(T)) {
            return std::nullopt;
        }
        T value;
        std::memcpy(&value, bytes->data(), sizeof(T));
        return value;
    }

  private:
    std::span<const std::byte> data_;  ///< The record.
    uint16_t static_size_;             ///< The size of its static part.
};

/// The fields of one UniRec format, resolved once.
///
/// The fields are defined in libunirec at run time, the template is only read for the offsets
/// and freed.
class UnirecLayout {
  public:
    /// Builds the layout of @p format, a spec such as `ipaddr SRC_IP,uint16 SRC_PORT`.
    static std::expected<UnirecLayout, std::string> create(std::string_view format);

    /// Looks up the field @p name, which must have the type @p type, or returns the error if it
    /// is missing or has another type.
    std::expected<Field, std::string> require(std::string_view name, UrType type) const;

    /// Looks up the field @p name, or returns std::nullopt if the format has no such field, or
    /// the error if it has another type than @p type.
    std::expected<std::optional<Field>, std::string> find(std::string_view name, UrType type) const;

    /// Returns the size of the static part of every record.
    uint16_t staticSize() const { return static_size_; }

    /// Views @p record in this layout.
    RecordView view(std::span<const std::byte> record) const { return {record, static_size_}; }

  private:
    /// Creates the layout from the offsets that libunirec computed.
    UnirecLayout(std::vector<uint16_t> offsets, uint16_t static_size)
        : offsets_(std::move(offsets)), static_size_(static_size) {}

    std::vector<uint16_t> offsets_;  ///< By field id, the offset or 0xffff if absent.
    uint16_t static_size_;           ///< The size of the static part.
};

/// What TrapReader::recv() got.
struct Received {
    /// The outcome.
    enum class Status : uint8_t {
        kRecord,      ///< A record, in @c record.
        kTimeout,     ///< Nothing arrived in time.
        kEnd,         ///< The sender ended the stream, another one may follow.
        kTerminated,  ///< libtrap was terminated, nothing more comes.
        kError,       ///< A failure, described by @c error.
    };
    Status status = Status::kTimeout;   ///< The outcome.
    std::span<const std::byte> record;  ///< Valid until the next recv().
    std::optional<std::string> format;  ///< The new format, with the first record of it.
    std::string error;                  ///< What failed.
};

/// An input interface of libtrap that receives UniRec records.
class TrapReader {
  public:
    /// Opens the interface @p ifc_spec, such as `u:marmot-flows`, and makes recv() wait at most
    /// @p timeout.
    static std::expected<std::unique_ptr<TrapReader>, std::string> create(
        std::string_view ifc_spec, std::chrono::microseconds timeout);

    TrapReader(const TrapReader&) = delete;
    TrapReader& operator=(const TrapReader&) = delete;

    /// Finalizes the libtrap context.
    ~TrapReader();

    /// Receives the next record.
    Received recv();

  private:
    /// Owns @p ctx.
    explicit TrapReader(void* ctx) : ctx_(ctx) {}

    void* ctx_;  ///< The libtrap context (trap_ctx_t is void), released by the destructor.
};

/// Checks that the UniRec field table that this code reads is the one that libunirec writes.
///
/// A generated table linked into another plugin, such as one of ipfixprobe, may be the one that
/// this code reads, while libunirec fills its own. The check defines a field and looks it up.
std::expected<void, std::string> checkUnirecTable();

/// Frees the field table that checkUnirecTable() and UnirecLayout::create() make libunirec build.
///
/// It calls ur_finalize(), which frees the names, sizes and types of the fields and goes back to
/// the static table. Defining fields again rebuilds it. The caller makes sure that no thread uses
/// libunirec, and that no template built before is used after.
void releaseUnirecTable();

}  // namespace marmot::flows
