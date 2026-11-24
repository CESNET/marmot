#include "flows/blocklist.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "core/address.h"

namespace marmot::flows {
namespace {

/// The bytes that a file read takes at a time.
constexpr size_t kChunkBytes = 4096;

/// The bits of a byte.
constexpr unsigned kBitsPerByte = 8;

/// Orders by family, then network address, then length.
bool before(const IpPrefix& left, const IpPrefix& right) {
    return std::tie(left.addr.v6, left.addr.bytes, left.len) <
           std::tie(right.addr.v6, right.addr.bytes, right.len);
}

/// Returns @p prefix with the host bits cleared.
IpPrefix masked(IpPrefix prefix) {
    for (size_t i = 0; i < prefix.addr.bytes.size(); ++i) {
        const unsigned first = static_cast<unsigned>(i) * kBitsPerByte;
        if (prefix.len <= first) {
            prefix.addr.bytes[i] = 0;
        } else if (prefix.len < first + kBitsPerByte) {
            const unsigned keep = prefix.len - first;
            prefix.addr.bytes[i] &= static_cast<uint8_t>(0xFFU << (kBitsPerByte - keep));
        }
    }
    return prefix;
}

/// Turns the word of a line into a prefix. A bare address is a host.
std::optional<IpPrefix> parseWord(std::string_view word) {
    if (word.find('/') != std::string_view::npos) {
        return IpPrefix::parse(word);
    }
    const std::optional<IpAddr> addr = IpAddr::parse(word);
    if (!addr) {
        return std::nullopt;
    }
    return IpPrefix{.addr = *addr, .len = static_cast<uint8_t>(addr->v6 ? 128 : 32)};
}

/// Reads text in chunks of any size and keeps the first word of each line.
class Reader {
  public:
    /// Keeps at most @p max_entries valid lines.
    explicit Reader(size_t max_entries) : max_entries_(max_entries) {}

    /// Reads the next part of the text. A line may go on in the next chunk.
    void feed(std::string_view chunk) {
        for (const char c : chunk) {
            step(c);
        }
    }

    /// Ends the last line, which may have no newline, and returns the list. A first word that the
    /// end of the text cuts off is not read, see Blocklist.
    std::expected<Blocklist, BlocklistError> finish() {
        if (state_ == State::kWord) {
            ++bad_lines_;
        } else {
            endLine();
        }
        if (valid_lines_ == 0 && bad_lines_ > 0) {
            return std::unexpected(BlocklistError::kNotAList);
        }
        return Blocklist(std::move(prefixes_), valid_lines_ - kept_);
    }

  private:
    /// Where the reader is in a line.
    enum class State : uint8_t {
        kLeading,  ///< Before the first word.
        kWord,     ///< In the first word.
        kRest,     ///< After the first word or in a comment, up to the end of the line.
    };

    /// Takes one character.
    void step(char c) {
        if (c == '\n') {
            endLine();
            return;
        }
        const bool space = c == ' ' || c == '\t' || c == '\r';
        const bool comment = c == '#' || c == ';';
        if (state_ == State::kLeading) {
            if (comment) {
                state_ = State::kRest;
            } else if (!space) {
                state_ = State::kWord;
                word_.push_back(c);
            }
        } else if (state_ == State::kWord) {
            if (space || comment) {
                state_ = State::kRest;
            } else if (word_.size() < Blocklist::kMaxWordBytes) {
                word_.push_back(c);
            } else {
                too_long_ = true;
            }
        }
    }

    /// Ends the line. A first word is an entry or garbage, a line without one is skipped.
    void endLine() {
        if (!word_.empty()) {
            const std::optional<IpPrefix> prefix = too_long_ ? std::nullopt : parseWord(word_);
            if (!prefix) {
                ++bad_lines_;
            } else {
                ++valid_lines_;
                if (valid_lines_ <= max_entries_) {
                    prefixes_.push_back(masked(*prefix));
                    ++kept_;
                }
            }
        }
        state_ = State::kLeading;
        word_.clear();
        too_long_ = false;
    }

    size_t max_entries_;              ///< The limit of valid lines.
    State state_ = State::kLeading;   ///< Where in the line the reader is.
    std::string word_;                ///< The first word so far, at most kMaxWordBytes.
    bool too_long_ = false;           ///< The first word is longer than kMaxWordBytes.
    size_t valid_lines_ = 0;          ///< The lines with an address or prefix.
    size_t bad_lines_ = 0;            ///< The lines with a first word that is neither.
    size_t kept_ = 0;                 ///< The valid lines within the limit.
    std::vector<IpPrefix> prefixes_;  ///< The prefixes of the lines within the limit.
};

}  // namespace

Blocklist::Blocklist(std::vector<IpPrefix> prefixes, size_t left_out) : left_out_(left_out) {
    std::ranges::sort(prefixes, before);
    // Keeps a prefix unless the last kept one contains it, in place so that no second vector is
    // needed.
    size_t kept = 0;
    for (const IpPrefix& prefix : prefixes) {
        if (kept == 0 || !prefixes[kept - 1].contains(prefix.addr)) {
            prefixes[kept] = prefix;
            ++kept;
        }
    }
    prefixes.resize(kept);
    prefixes.shrink_to_fit();
    prefixes_ = std::move(prefixes);
}

std::expected<Blocklist, BlocklistError> Blocklist::parse(std::string_view text,
                                                          size_t max_entries) {
    Reader reader(max_entries);
    reader.feed(text);
    return reader.finish();
}

std::expected<Blocklist, BlocklistError> Blocklist::read(const std::string& path,
                                                         size_t max_entries) {
    std::FILE* file = std::fopen(path.c_str(), "rb");
    if (file == nullptr) {
        return std::unexpected(BlocklistError::kUnreadable);
    }
    Reader reader(max_entries);
    std::array<char, kChunkBytes> chunk{};
    while (std::feof(file) == 0 && std::ferror(file) == 0) {
        const size_t count = std::fread(chunk.data(), 1, chunk.size(), file);
        reader.feed(std::string_view(chunk.data(), count));
    }
    const bool failed = std::ferror(file) != 0;
    std::fclose(file);
    if (failed) {
        return std::unexpected(BlocklistError::kUnreadable);
    }
    return reader.finish();
}

std::optional<IpPrefix> Blocklist::find(const IpAddr& ip) const {
    // The first prefix that starts after the address, in the order of the list.
    const auto after = std::ranges::upper_bound(
        prefixes_, std::tie(ip.v6, ip.bytes), std::ranges::less{},
        [](const IpPrefix& prefix) { return std::tie(prefix.addr.v6, prefix.addr.bytes); });
    if (after == prefixes_.begin()) {
        return std::nullopt;
    }
    const IpPrefix& candidate = *std::prev(after);
    if (!candidate.contains(ip)) {
        return std::nullopt;
    }
    return candidate;
}

}  // namespace marmot::flows
