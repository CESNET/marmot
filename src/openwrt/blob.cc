#include "openwrt/blob.h"

extern "C" {
#include <json-c/json_object.h>
#include <json-c/json_tokener.h>
#include <json-c/json_types.h>
#include <libubox/blob.h>
#include <libubox/blobmsg.h>
#include <libubox/blobmsg_json.h>
}

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/contract.h"

namespace marmot {

namespace {

/// The deepest nesting that a view accepts, far above what JSON parsing allows.
constexpr int kMaxDepth = 64;

/// Checks @p attr and its children, within @p len bytes.
///
/// @p named tells whether @p attr is a member of a table, which needs a name.
bool isWellFormed(const blob_attr* attr, bool named, size_t len, int depth) {
    // The check of libubox accepts a plain attribute as a member of an array, but reading its
    // name would then run past the attribute. Every member is extended, an array item too.
    if (depth > kMaxDepth || !blob_is_extended(attr) || !blobmsg_check_attr_len(attr, named, len)) {
        return false;
    }
    const int type = blobmsg_type(attr);
    if (type != BLOBMSG_TYPE_TABLE && type != BLOBMSG_TYPE_ARRAY) {
        return true;
    }
    const blob_attr* child = nullptr;
    size_t rem = 0;
    blobmsg_for_each_attr(child, attr, rem) {
        if (!isWellFormed(child, type == BLOBMSG_TYPE_TABLE, rem, depth + 1)) {
            return false;
        }
    }
    return true;
}

/// Aborts when a blob function reported out-of-memory.
void checkMemory(bool ok) {
    if (!ok) {
        contractViolation("blob buffer full or out of memory");
    }
}

}  // namespace

std::optional<BlobView> BlobView::parse(const blob_attr* attr) {
    if (attr != nullptr) {
        const blob_attr* child = nullptr;
        size_t rem = 0;
        blobmsg_for_each_attr(child, attr, rem) {
            if (!isWellFormed(child, true, rem, 1)) {
                return std::nullopt;
            }
        }
    }
    return BlobView(attr, true);
}

int BlobView::type() const { return root_ ? BLOBMSG_TYPE_TABLE : blobmsg_type(attr_); }

bool BlobView::isTable() const { return type() == BLOBMSG_TYPE_TABLE; }

bool BlobView::isArray() const { return type() == BLOBMSG_TYPE_ARRAY; }

std::optional<std::string_view> BlobView::asString() const {
    if (type() != BLOBMSG_TYPE_STRING) {
        return std::nullopt;
    }
    return std::string_view(static_cast<const char*>(blobmsg_data(attr_)));
}

std::optional<bool> BlobView::asBool() const {
    if (type() != BLOBMSG_TYPE_BOOL) {
        return std::nullopt;
    }
    return blobmsg_get_bool(const_cast<blob_attr*>(attr_));
}

std::optional<int64_t> BlobView::asInt64() const {
    switch (type()) {
        case BLOBMSG_TYPE_INT16:
        case BLOBMSG_TYPE_INT32:
        case BLOBMSG_TYPE_INT64:
            return blobmsg_cast_s64(const_cast<blob_attr*>(attr_));
        default:
            return std::nullopt;
    }
}

std::optional<double> BlobView::asDouble() const {
    if (type() != BLOBMSG_TYPE_DOUBLE) {
        return std::nullopt;
    }
    return blobmsg_get_double(const_cast<blob_attr*>(attr_));
}

std::optional<BlobView> BlobView::find(std::string_view name) const {
    if (!isTable()) {
        return std::nullopt;
    }
    const blob_attr* child = nullptr;
    size_t rem = 0;
    blobmsg_for_each_attr(child, attr_, rem) {
        if (name == blobmsg_name(child)) {
            return BlobView(child, false);
        }
    }
    return std::nullopt;
}

std::vector<std::pair<std::string_view, BlobView>> BlobView::children() const {
    std::vector<std::pair<std::string_view, BlobView>> result;
    const int kind = type();
    if (attr_ == nullptr || (kind != BLOBMSG_TYPE_TABLE && kind != BLOBMSG_TYPE_ARRAY)) {
        return result;
    }
    const blob_attr* child = nullptr;
    size_t rem = 0;
    blobmsg_for_each_attr(child, attr_, rem) {
        // Items of an array are stored with an empty name too.
        result.emplace_back(blobmsg_name(child), BlobView(child, false));
    }
    return result;
}

void BlobBuilder::Deleter::operator()(blob_buf* buf) const {
    blob_buf_free(buf);
    delete buf;
}

BlobBuilder::Nested::~Nested() {
    // Tables and arrays are closed the same way.
    blobmsg_close_table(builder_.buf_.get(), cookie_);
}

BlobBuilder::BlobBuilder() : buf_(new blob_buf{}) {
    checkMemory(blobmsg_buf_init(buf_.get()) == 0);
}

std::expected<BlobBuilder, std::string> BlobBuilder::fromJson(std::string_view json) {
    // json_tokener_parse() ignores what follows the first value, which would hide a damaged
    // line, so the tokener is driven by hand and has to consume everything.
    if (json.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected("JSON text too long");
    }
    const std::unique_ptr<json_tokener, decltype(&json_tokener_free)> tokener(json_tokener_new(),
                                                                              &json_tokener_free);
    json_object* root =
        json_tokener_parse_ex(tokener.get(), json.data(), static_cast<int>(json.size()));
    const std::unique_ptr<json_object, decltype(&json_object_put)> owner(root, &json_object_put);
    if (root == nullptr || json_tokener_get_error(tokener.get()) != json_tokener_success) {
        return std::unexpected("not valid JSON");
    }
    const std::string_view rest = json.substr(static_cast<size_t>(tokener->char_offset));
    if (rest.find_first_not_of(" \t\r\n") != std::string_view::npos) {
        return std::unexpected("text after the JSON value");
    }
    BlobBuilder builder;
    if (json_object_get_type(root) != json_type_object ||
        !blobmsg_add_object(builder.buf_.get(), root)) {
        return std::unexpected("not a JSON object");
    }
    if (!BlobView::parse(builder.head())) {
        return std::unexpected("not a valid blobmsg (empty member name?)");
    }
    return builder;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void BlobBuilder::addString(std::string_view name, std::string_view value) {
    const std::string name_text(name);
    const std::string value_text(value);
    checkMemory(blobmsg_add_string(buf_.get(), name_text.c_str(), value_text.c_str()) == 0);
}

void BlobBuilder::addBool(std::string_view name, bool value) {
    const std::string name_text(name);
    checkMemory(blobmsg_add_u8(buf_.get(), name_text.c_str(), value ? 1 : 0) == 0);
}

void BlobBuilder::addInt64(std::string_view name, int64_t value) {
    const std::string name_text(name);
    checkMemory(blobmsg_add_u64(buf_.get(), name_text.c_str(), static_cast<uint64_t>(value)) == 0);
}

void BlobBuilder::addDouble(std::string_view name, double value) {
    const std::string name_text(name);
    checkMemory(blobmsg_add_double(buf_.get(), name_text.c_str(), value) == 0);
}

BlobBuilder::Nested BlobBuilder::openTable(std::string_view name) {
    const std::string name_text(name);
    void* cookie = blobmsg_open_table(buf_.get(), name_text.c_str());
    checkMemory(cookie != nullptr);
    return {*this, cookie};
}

BlobBuilder::Nested BlobBuilder::openArray(std::string_view name) {
    const std::string name_text(name);
    void* cookie = blobmsg_open_array(buf_.get(), name_text.c_str());
    checkMemory(cookie != nullptr);
    return {*this, cookie};
}

BlobView BlobBuilder::view() const { return {head(), true}; }

const blob_attr* BlobBuilder::head() const { return buf_->head; }

std::string BlobBuilder::toJson() const {
    const std::unique_ptr<char, decltype(&free)> json(blobmsg_format_json(buf_->head, false),
                                                      &free);
    checkMemory(json != nullptr);
    return json.get();
}

}  // namespace marmot
