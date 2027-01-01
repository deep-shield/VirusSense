#pragma once
// Native PE parser (no Windows API dependency - works on any platform).
// DOS/COFF/optional headers, sections + entropy, imports/exports, imphash,
// TLS callbacks, debug/PDB, .NET CLR, overlay, packer heuristics.
// Every read is bounds-checked; malformed samples never crash the tool.
#include <cstddef>
#include <cstdint>

#include "core/types.hpp"

namespace vs {

void analyzePe(const uint8_t* data, size_t size, const Options& opts, AnalysisResult& r);

} // namespace vs
