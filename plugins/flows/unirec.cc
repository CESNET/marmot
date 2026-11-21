#include "flows/unirec.h"

extern "C" {
#include <libtrap/trap.h>
#include <unirec/unirec.h>
}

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

namespace marmot::flows {

namespace {

/// The offset that libunirec puts in a template for a field that the template does not hold.
constexpr uint16_t kAbsent = 0xffff;

/// The length of the header of a variable length field: a 16 bit offset and a 16 bit length.
constexpr size_t kVarHeaderBytes = 4;

/// Returns the type of the libunirec type @p type.
UrType typeOf(ur_field_type_t type) {
    switch (type) {
        case UR_TYPE_STRING:
            return UrType::kString;
        case UR_TYPE_BYTES:
            return UrType::kBytes;
        case UR_TYPE_UINT8:
            return UrType::kUint8;
        case UR_TYPE_UINT16:
            return UrType::kUint16;
        case UR_TYPE_UINT32:
            return UrType::kUint32;
        case UR_TYPE_UINT64:
            return UrType::kUint64;
        case UR_TYPE_IP:
            return UrType::kIp;
        case UR_TYPE_MAC:
            return UrType::kMac;
        default:
            return UrType::kOther;
    }
}

/// Returns the message about a field of another type than required.
std::string wrongType(std::string_view name) {
    std::string text = "field ";
    text += name;
    text += " has an unexpected type";
    return text;
}

/// Returns the text of the last error of the libtrap context @p ctx.
std::string trapError(trap_ctx_t* ctx) {
    const char* message = ctx != nullptr ? trap_ctx_get_last_error_msg(ctx) : nullptr;
    return message != nullptr ? message : "libtrap failed";
}

}  // namespace

std::optional<std::span<const std::byte>> RecordView::fixed(const Field& field) const {
    if (field.variable || !complete() || size_t{field.offset} + field.size > static_size_) {
        return std::nullopt;
    }
    return data_.subspan(field.offset, field.size);
}

std::optional<std::span<const std::byte>> RecordView::variable(const Field& field) const {
    if (!field.variable || !complete() || size_t{field.offset} + kVarHeaderBytes > static_size_) {
        return std::nullopt;
    }
    // The header holds the offset from the end of the static part, then the length.
    uint16_t offset = 0;
    uint16_t length = 0;
    std::memcpy(&offset, data_.data() + field.offset, sizeof offset);
    std::memcpy(&length, data_.data() + field.offset + sizeof offset, sizeof length);
    const size_t begin = size_t{static_size_} + offset;
    if (begin + length > data_.size()) {
        return std::nullopt;
    }
    return data_.subspan(begin, length);
}

std::optional<std::string_view> RecordView::text(const Field& field) const {
    const auto bytes = variable(field);
    if (!bytes) {
        return std::nullopt;
    }
    return std::string_view(reinterpret_cast<const char*>(bytes->data()), bytes->size());
}

std::expected<UnirecLayout, std::string> UnirecLayout::create(std::string_view format) {
    const std::string spec(format);
    ur_template_t* tmplt = ur_define_fields_and_update_template(spec.c_str(), nullptr);
    if (tmplt == nullptr) {
        return std::unexpected("the UniRec format is not valid: " + spec);
    }
    std::vector<uint16_t> offsets(tmplt->offset, tmplt->offset + tmplt->offset_size);
    const uint16_t static_size = tmplt->static_size;
    ur_free_template(tmplt);
    return UnirecLayout(std::move(offsets), static_size);
}

std::expected<std::optional<Field>, std::string> UnirecLayout::find(std::string_view name,
                                                                    UrType type) const {
    const int id = ur_get_id_by_name(std::string(name).c_str());
    if (id < 0 || static_cast<size_t>(id) >= offsets_.size() ||
        offsets_[static_cast<size_t>(id)] == kAbsent) {
        return std::optional<Field>();
    }
    if (typeOf(ur_get_type(id)) != type) {
        return std::unexpected(wrongType(name));
    }
    const int size = ur_get_size(id);
    return Field{.offset = offsets_[static_cast<size_t>(id)],
                 .size = size < 0 ? uint16_t{0} : static_cast<uint16_t>(size),
                 .variable = size < 0};
}

std::expected<Field, std::string> UnirecLayout::require(std::string_view name, UrType type) const {
    const auto found = find(name, type);
    if (!found) {
        return std::unexpected(found.error());
    }
    if (!found->has_value()) {
        return std::unexpected("field " + std::string(name) + " is missing");
    }
    return **found;
}

std::expected<std::unique_ptr<TrapReader>, std::string> TrapReader::create(
    std::string_view ifc_spec, std::chrono::microseconds timeout) {
    const std::string spec(ifc_spec);
    trap_ctx_t* ctx =
        trap_ctx_init3("marmot-flows", "Marmot flows reader", 1, 0, spec.c_str(), nullptr);
    if (ctx == nullptr || trap_ctx_get_last_error(ctx) != TRAP_E_OK) {
        std::string error = "cannot open " + spec + ": " + trapError(ctx);
        trap_ctx_finalize(&ctx);
        return std::unexpected(std::move(error));
    }
    // Any UniRec format is accepted, the layout checks the fields.
    const auto timeout_us = static_cast<int32_t>(timeout.count());
    if (trap_ctx_set_required_fmt(ctx, 0, TRAP_FMT_UNIREC, "") != TRAP_E_OK ||
        trap_ctx_ifcctl(ctx, TRAPIFC_INPUT, 0, TRAPCTL_SETTIMEOUT, timeout_us) != TRAP_E_OK) {
        std::string error = "cannot set up " + spec + ": " + trapError(ctx);
        trap_ctx_finalize(&ctx);
        return std::unexpected(std::move(error));
    }
    return std::unique_ptr<TrapReader>(new TrapReader(ctx));
}

TrapReader::~TrapReader() { trap_ctx_finalize(&ctx_); }

Received TrapReader::recv() {
    const void* data = nullptr;
    uint16_t size = 0;
    const int code = trap_ctx_recv(ctx_, 0, &data, &size);
    Received result;
    if (code == TRAP_E_TIMEOUT) {
        return result;
    }
    if (code == TRAP_E_TERMINATED) {
        result.status = Received::Status::kTerminated;
        return result;
    }
    if (code != TRAP_E_OK && code != TRAP_E_FORMAT_CHANGED) {
        result.status = Received::Status::kError;
        result.error = trapError(ctx_);
        return result;
    }
    if (code == TRAP_E_FORMAT_CHANGED) {
        uint8_t type = 0;
        const char* spec = nullptr;
        if (trap_ctx_get_data_fmt(ctx_, TRAPIFC_INPUT, 0, &type, &spec) != TRAP_E_OK ||
            type != TRAP_FMT_UNIREC || spec == nullptr) {
            result.status = Received::Status::kError;
            result.error = "the input has no UniRec format";
            return result;
        }
        result.format = spec;
    }
    // The end of the stream is a record of at most one byte.
    if (size <= 1 || data == nullptr) {
        result.status = Received::Status::kEnd;
        return result;
    }
    result.status = Received::Status::kRecord;
    result.record = std::span<const std::byte>(static_cast<const std::byte*>(data), size);
    return result;
}

std::expected<void, std::string> checkUnirecTable() {
    // A plugin loaded before this one may have a table of its own, which libunirec then fills
    // while this code sees another one. A field that libunirec defines must show up here.
    constexpr const char* kProbe = "MARMOT_TABLE_PROBE";
    ur_template_t* tmplt =
        ur_define_fields_and_update_template("uint8 MARMOT_TABLE_PROBE", nullptr);
    if (tmplt == nullptr) {
        return std::unexpected("libunirec cannot define fields");
    }
    ur_free_template(tmplt);
    const int id = ur_get_id_by_name(kProbe);
    const bool seen =
        id >= 0 && id < ur_field_specs.ur_last_id && ur_field_specs.ur_field_names != nullptr &&
        ur_field_specs.ur_field_names[id] != nullptr && std::strcmp(ur_get_name(id), kProbe) == 0;
    if (!seen) {
        return std::unexpected("libunirec fills a UniRec field table that is not the one in use");
    }
    return {};
}

void releaseUnirecTable() { ur_finalize(); }

}  // namespace marmot::flows
