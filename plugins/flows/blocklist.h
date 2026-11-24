#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/address.h"

namespace marmot::flows {

/// Why a text or a file is not taken as a list.
enum class BlocklistError : uint8_t {
    kUnreadable,  ///< The file cannot be opened or read.
    /// No entry, and a line that is neither empty nor a comment, such as HTML or an unfinished
    /// word.
    kNotAList,
};

/// The addresses and prefixes of one IP blocklist, sorted for a lookup.
///
/// The text is plain: the first word of a line is an IPv4 or IPv6 address or prefix, a bare
/// address counts as /32 or /128, and `#` and `;` start a comment. A line that is not valid is
/// skipped. The host bits of a prefix are cleared. Only the first word of a line is ever kept, so
/// a file of any size is read with a small buffer.
///
/// An entry counts only if its first word has ended, with a newline, whitespace or the start of a
/// comment. A word that the end of the text cuts off may be only a part of an entry, and a part
/// can be valid and much wider: `192.0.2.0/24` cut to `192.0.2.0/2` would list a quarter of the
/// IPv4 addresses. Such a word counts as a line that is not valid, so a text with nothing else is
/// not a list.
///
/// This rule is only a workaround for a bug of libuclient. A body that was cut short should never
/// be kept, but uclient_notify_eof() reports a chunked body as complete when the connection ends
/// inside a chunk, before the last chunk of size zero. TLS does not help: ustream-ssl with mbedTLS
/// gives a dropped, a reset and a properly closed connection as the same end of data.
///
/// The rule keeps a cut entry from becoming a wrong one. It does not find the entries that are
/// missing after the cut. Its price is that an entry at the very end of a text, with nothing after
/// it, is not read. It can go once libuclient refuses such a body.
///
/// The prefixes are sorted by family, network address and length, so a shorter prefix comes
/// before a longer one that starts at the same address, and a prefix inside the one before it is
/// dropped. What is left is disjoint, so a lookup has one candidate. The order is local to this
/// class, because that of IpAddr compares the bytes before the family and would miss
/// `1.200.0.1` in a list with `1.0.0.0/8` and `150::/16`.
class Blocklist {
  public:
    /// The longest first word that is read. A longer one cannot be an address.
    static constexpr size_t kMaxWordBytes = 64;

    /// Builds a list of @p prefixes, which may be in any order and hold duplicates, and notes
    /// that @p left_out valid lines were not kept. The host bits must be cleared already.
    Blocklist(std::vector<IpPrefix> prefixes, size_t left_out);

    /// Reads the text @p text. At most @p max_entries valid lines are kept, counted before
    /// duplicates and nested prefixes are dropped, and the rest is left out.
    static std::expected<Blocklist, BlocklistError> parse(std::string_view text,
                                                          size_t max_entries);

    /// Reads the file @p path line by line, with the rules of parse().
    static std::expected<Blocklist, BlocklistError> read(const std::string& path,
                                                         size_t max_entries);

    /// Returns the prefix that contains @p ip, if there is one.
    std::optional<IpPrefix> find(const IpAddr& ip) const;

    /// Returns the number of prefixes that are kept.
    size_t size() const { return prefixes_.size(); }

    /// Returns the number of prefixes that the memory holds, which is the size after loading.
    size_t capacity() const { return prefixes_.capacity(); }

    /// Returns the number of valid lines that the limit left out.
    size_t leftOut() const { return left_out_; }

  private:
    std::vector<IpPrefix> prefixes_;  ///< Sorted and disjoint.
    size_t left_out_ = 0;             ///< The valid lines beyond the limit.
};

}  // namespace marmot::flows
