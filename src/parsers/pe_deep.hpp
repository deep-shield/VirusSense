#pragma once
// Additional bounded, static inspection of PE data directories.
// This pass never executes input and has no Windows API dependency.
#include <cstddef>
#include <cstdint>

#include "core/types.hpp"

namespace vs {

// Call immediately after analyzePe(data, size, opts, r) during integration.
// Invalid or absent PE results are ignored. Only bounded notes/evidence are
// appended.
void analyzePeDeep(const uint8_t* data, size_t size, const Options& opts,
                   AnalysisResult& r);

} // namespace vs
