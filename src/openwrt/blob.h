#pragma once

#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "openwrt/c_types.h"

namespace marmot {

/// A read-only view of a blobmsg value that was checked to be well formed.
///
/// Does not own the data, so the buffer behind it (a ubus request, a BlobBuilder) must outlive
/// the view and every string_view or child view taken from it. The getters return
/// std::nullopt when the value has another type, so a reader never has to trust the sender.
class BlobView {
  public:
    /// Checks the whole tree below the root @p attr and returns a view of the root table.
    ///
    /// The root is the head of a message, whose own id is ignored (in a ubus message it is the
    /// id of the data attribute). Returns std::nullopt when the tree is malformed (bad lengths,
    /// unterminated strings, missing names, nesting deeper than 64). A null @p attr is an empty
    /// table. @p attr must point to a blob that is as long as its header says.
    static std::optional<BlobView> parse(const blob_attr* attr);

    /// Tells whether the value is a table (an object).
    bool isTable() const;

    /// Tells whether the value is an array.
    bool isArray() const;

    /// Returns the string, or std::nullopt if the value is not a string.
    std::optional<std::string_view> asString() const;

    /// Returns the boolean, or std::nullopt if the value is not a boolean.
    std::optional<bool> asBool() const;

    /// Returns an integer of width 16, 32 or 64 bits, or std::nullopt if it is not one.
    ///
    /// A boolean is not an integer.
    std::optional<int64_t> asInt64() const;

    /// Returns the floating point number, or std::nullopt if the value is not one.
    ///
    /// An integer is not a floating point number.
    std::optional<double> asDouble() const;

    /// Returns the member @p name of a table, or std::nullopt if there is none.
    ///
    /// For a duplicate name the first one wins. A value that is not a table has no members.
    std::optional<BlobView> find(std::string_view name) const;

    /// Returns the members of a table or the items of an array in order.
    ///
    /// Items of an array have an empty name. A value that is neither has no children.
    std::vector<std::pair<std::string_view, BlobView>> children() const;

  private:
    friend class BlobBuilder;

    /// Wraps @p attr, which is null (an empty table) or already checked.
    ///
    /// @p root is set for the head of a message, which counts as a table.
    BlobView(const blob_attr* attr, bool root) : attr_(attr), root_(root) {}

    /// Returns the blobmsg type of the value.
    int type() const;

    const blob_attr* attr_;  ///< Not owned, null for an empty table.
    bool root_;              ///< Tells whether attr_ is the head of a message.
};

/// Builds a blobmsg table, which is also the message of a ubus call and its reply.
///
/// A builder must not be moved while a Nested of it is open.
///
/// The adders abort on out-of-memory, like the rest of the program. In an array, items are
/// added with an empty name. In a table, names must not be empty.
class BlobBuilder {
  public:
    /// Closes a table or array when it goes out of scope.
    class Nested {
      public:
        Nested(const Nested&) = delete;
        Nested& operator=(const Nested&) = delete;
        ~Nested();

      private:
        friend class BlobBuilder;

        /// Remembers the @p cookie of the opened container of @p builder.
        Nested(BlobBuilder& builder, void* cookie) : builder_(builder), cookie_(cookie) {}

        BlobBuilder& builder_;  ///< Gets the members and the closing.
        void* cookie_;          ///< Handed out by blobmsg when the container was opened.
    };

    /// Starts an empty table.
    BlobBuilder();

    /// Parses one JSON object, or returns why it is not valid.
    ///
    /// Text after the object (other than white space) makes it invalid.
    ///
    /// The result passes BlobView::parse() and can be read back through view().
    static std::expected<BlobBuilder, std::string> fromJson(std::string_view json);

    /// Takes over the buffer. A moved-from builder may only be assigned to or destroyed.
    BlobBuilder(BlobBuilder&&) noexcept = default;

    /// Takes over the buffer, see the move constructor.
    BlobBuilder& operator=(BlobBuilder&&) noexcept = default;

    BlobBuilder(const BlobBuilder&) = delete;
    BlobBuilder& operator=(const BlobBuilder&) = delete;
    ~BlobBuilder() = default;

    /// Adds a string member.
    void addString(std::string_view name, std::string_view value);

    /// Adds a boolean member.
    void addBool(std::string_view name, bool value);

    /// Adds an integer member. It reads back as an int64 through BlobView::asInt64().
    void addInt64(std::string_view name, int64_t value);

    /// Adds a floating point member. It reads back through BlobView::asDouble().
    void addDouble(std::string_view name, double value);

    /// Opens a table member that gets the following adds until the result is destroyed.
    [[nodiscard]] Nested openTable(std::string_view name);

    /// Opens an array member that gets the following adds until the result is destroyed.
    [[nodiscard]] Nested openArray(std::string_view name);

    /// Returns a view of what was built so far, valid until the next add.
    BlobView view() const;

    /// Returns the root attribute, for the ubus reply.
    const blob_attr* head() const;

    /// Returns the table as one line of JSON without a trailing newline.
    ///
    /// The line may be longer than the cap that the persistence puts on a record.
    std::string toJson() const;

  private:
    /// Frees the buffer.
    struct Deleter {
        /// Calls blob_buf_free() and deletes @p buf.
        void operator()(blob_buf* buf) const;
    };

    /// The buffer lives on the heap, so that this header needs no C headers.
    std::unique_ptr<blob_buf, Deleter> buf_;
};

}  // namespace marmot
