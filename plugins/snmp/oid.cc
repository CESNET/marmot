#include "snmp/oid.h"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <system_error>

namespace marmot::snmp {

std::optional<Oid> Oid::parse(std::string_view text) {
    Oid oid;
    while (true) {
        const size_t dot = text.find('.');
        const std::string_view part = text.substr(0, dot);
        uint32_t id = 0;
        const auto [end, ec] = std::from_chars(part.data(), part.data() + part.size(), id);
        if (part.empty() || ec != std::errc() || end != part.data() + part.size() ||
            oid.ids.size() == kMaxOidLength) {
            return std::nullopt;
        }
        oid.ids.push_back(id);
        if (dot == std::string_view::npos) {
            return oid;
        }
        text.remove_prefix(dot + 1);
    }
}

bool Oid::startsWith(const Oid& prefix) const {
    return ids.size() >= prefix.ids.size() &&
           std::equal(prefix.ids.begin(), prefix.ids.end(), ids.begin());
}

}  // namespace marmot::snmp
