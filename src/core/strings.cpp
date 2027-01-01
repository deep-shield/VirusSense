#include "core/strings.hpp"
#include "cli_api.hpp"

#include <algorithm>

namespace vs {

static inline bool isPrintableAscii(uint8_t c) {
    return c == 0x09 || (c >= 0x20 && c <= 0x7E);
}

std::vector<StringRec> extractStrings(const uint8_t* data, size_t size, size_t minLen,
                                      size_t maxCount, size_t maxLen) {
    std::vector<StringRec> out;
    if (!data || size == 0 || minLen < 2) return out;
    if (analysisCancellationRequested()) return out;
    out.reserve(std::min<size_t>(maxCount, 4096));

    // ASCII pass
    std::string cur;
    uint64_t start = 0;
    for (size_t i = 0; i < size && out.size() < maxCount; ++i) {
        if ((i & 0xFFF) == 0 && analysisCancellationRequested()) return out;
        const uint8_t c = data[i];
        if (isPrintableAscii(c)) {
            if (cur.empty()) start = i;
            if (cur.size() < maxLen) cur.push_back(static_cast<char>(c));
        } else {
            if (cur.size() >= minLen) out.push_back({start, cur, false});
            cur.clear();
        }
    }
    if (cur.size() >= minLen && out.size() < maxCount) out.push_back({start, cur, false});

    // UTF-16LE pass: (printable, 0x00) pairs
    cur.clear();
    size_t i = 0;
    while (i + 1 < size && out.size() < maxCount) {
        if ((i & 0xFFF) == 0 && analysisCancellationRequested()) return out;
        if (isPrintableAscii(data[i]) && data[i + 1] == 0x00) {
            if (cur.empty()) start = i;
            if (cur.size() < maxLen) cur.push_back(static_cast<char>(data[i]));
            i += 2;
        } else {
            if (cur.size() >= minLen) out.push_back({start, cur, true});
            cur.clear();
            i += 1;
        }
    }
    if (cur.size() >= minLen && out.size() < maxCount) out.push_back({start, cur, true});
    return out;
}

} // namespace vs
