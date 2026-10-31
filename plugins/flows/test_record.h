#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

#include "flows/unirec.h"

namespace marmot::flows::test {

/// A UniRec record that a test writes by hand, so that the layout is not trusted to read it back.
///
/// The bytes are kept at an odd address, as records from libtrap may be, which makes a read
/// through a typed pointer fail under the sanitizer and on MIPS.
class TestRecord {
  public:
    /// Creates a record with the zeroed static part of @p layout.
    explicit TestRecord(const UnirecLayout& layout) : static_size_(layout.staticSize()) {
        bytes_.resize(static_size_);
    }

    /// Writes @p size bytes at @p value into the static field @p field.
    void setBytes(const Field& field, const void* value, size_t size) {
        std::memcpy(bytes_.data() + field.offset, value, size);
    }

    /// Writes the integer @p value into the static field @p field.
    template <typename T>
    void setNumber(const Field& field, T value) {
        setBytes(field, &value, sizeof value);
    }

    /// Appends @p data as the value of the variable length field @p field, and writes its header.
    void setVariable(const Field& field, std::string_view data) {
        const auto offset = static_cast<uint16_t>(bytes_.size() - static_size_);
        setHeader(field, offset, static_cast<uint16_t>(data.size()));
        const auto* begin = reinterpret_cast<const std::byte*>(data.data());
        bytes_.insert(bytes_.end(), begin, begin + data.size());
    }

    /// Writes the header of the variable length field @p field as it is, without any data.
    void setHeader(const Field& field, uint16_t offset, uint16_t length) {
        std::memcpy(bytes_.data() + field.offset, &offset, sizeof offset);
        std::memcpy(bytes_.data() + field.offset + sizeof offset, &length, sizeof length);
    }

    /// Cuts the record to @p size bytes.
    void truncate(size_t size) { bytes_.resize(size); }

    /// Returns a copy of the record that starts at an odd address, valid until the next call.
    std::span<const std::byte> bytes() {
        odd_.assign(bytes_.size() + 1, std::byte{0});
        std::memcpy(odd_.data() + 1, bytes_.data(), bytes_.size());
        // The vector from the allocator is aligned, so the start plus one is odd.
        return std::span<const std::byte>(odd_).subspan(1);
    }

  private:
    uint16_t static_size_;          ///< The size of the static part.
    std::vector<std::byte> bytes_;  ///< The record.
    std::vector<std::byte> odd_;    ///< The copy that bytes() hands out.
};

}  // namespace marmot::flows::test
