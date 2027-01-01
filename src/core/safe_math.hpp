#pragma once
// Checked arithmetic helpers for offsets and sizes read from untrusted files.
#include <cstddef>
#include <cstdint>
#include <limits>

namespace vs {

inline bool checkedAdd64(uint64_t a, uint64_t b, uint64_t& out) {
    if (a > std::numeric_limits<uint64_t>::max() - b) return false;
    out = a + b;
    return true;
}

inline bool checkedSub64(uint64_t a, uint64_t b, uint64_t& out) {
    if (b > a) return false;
    out = a - b;
    return true;
}

inline bool checkedAddSize(size_t a, size_t b, size_t& out) {
    if (a > std::numeric_limits<size_t>::max() - b) return false;
    out = a + b;
    return true;
}

inline bool checkedMulSize(size_t a, size_t b, size_t& out) {
    if (a != 0 && b > std::numeric_limits<size_t>::max() / a) return false;
    out = a * b;
    return true;
}

inline bool rangeInBuffer(size_t off, size_t n, size_t size) {
    return off <= size && n <= size - off;
}

} // namespace vs
