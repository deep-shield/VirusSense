#include "core/entropy.hpp"

#include <algorithm>
#include <array>
#include <cmath>

namespace vs {

double shannonEntropy(const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0.0;
    std::array<uint64_t, 256> hist{};
    for (size_t i = 0; i < size; ++i) ++hist[data[i]];
    double h = 0.0;
    const double n = static_cast<double>(size);
    for (uint64_t c : hist) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / n;
        h -= p * std::log2(p);
    }
    return h;
}

double stringEntropy(const std::string& s) {
    return shannonEntropy(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::vector<std::pair<uint64_t, double>> entropyBlocks(const uint8_t* data, size_t size,
                                                       size_t blockSize) {
    std::vector<std::pair<uint64_t, double>> out;
    if (!data || blockSize == 0) return out;
    for (size_t off = 0; off < size;) {
        const size_t n = std::min(blockSize, size - off);
        out.emplace_back(static_cast<uint64_t>(off), shannonEntropy(data + off, n));
        off += n;
    }
    return out;
}

} // namespace vs
