#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/types.hpp"

namespace vs {

// Extract printable ASCII runs and UTF-16LE runs. Bounded by maxCount and
// per-string length cap; offsets are byte offsets into the original buffer.
std::vector<StringRec> extractStrings(const uint8_t* data, size_t size, size_t minLen,
                                      size_t maxCount, size_t maxLen = 4096);

} // namespace vs
