#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace vs {

// Shannon entropy in bits/byte, range [0, 8].
double shannonEntropy(const uint8_t* data, size_t size);
double stringEntropy(const std::string& s);

// Per-block entropy map; returns (offset, entropy) for blocks of blockSize.
std::vector<std::pair<uint64_t, double>> entropyBlocks(const uint8_t* data, size_t size,
                                                       size_t blockSize);

} // namespace vs
