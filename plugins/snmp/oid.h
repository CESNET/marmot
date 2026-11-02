#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace marmot::snmp {

/// The most sub-identifiers that an OID may have, in a message and in the OIDs that we send.
inline constexpr size_t kMaxOidLength = 128;

/// An object identifier, such as 1.3.6.1.2.1.1.5.0.
struct Oid {
    std::vector<uint32_t> ids;  ///< The sub-identifiers.

    /// Parses dotted decimal text such as "1.3.6.1.2.1.1.5.0", for constants and tests.
    ///
    /// @return std::nullopt for an empty text, an empty or non-numeric part, a part that does not
    ///         fit uint32, or more than kMaxOidLength parts.
    static std::optional<Oid> parse(std::string_view text);

    /// Orders lexicographically by sub-identifier, which is the order of the MIB.
    auto operator<=>(const Oid&) const = default;

    /// Returns whether @p prefix is the start of this OID, an OID starts with itself.
    bool startsWith(const Oid& prefix) const;
};

}  // namespace marmot::snmp
