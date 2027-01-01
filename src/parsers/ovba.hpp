#pragma once
// MS-OVBA 2.4.1 compressed container decompression (VBA module source).
// Strictly bounded: hostile copy tokens cannot read out of bounds.
#include <cstddef>
#include <cstdint>
#include <string>

namespace vs {

bool ovbaDecompress(const uint8_t* data, size_t size, size_t offset, std::string& out,
                    size_t cap);

} // namespace vs
