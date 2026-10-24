#include "core/utf8.h"

#include <cstddef>
#include <string>
#include <string_view>

namespace marmot {

std::string cutUtf8(std::string_view text, size_t max_bytes) {
    if (text.size() <= max_bytes) {
        return std::string(text);
    }
    // Back up from the cut to the start of the character that would be split.
    size_t end = max_bytes;
    while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0U) == 0x80U) {
        --end;
    }
    return std::string(text.substr(0, end));
}

}  // namespace marmot
