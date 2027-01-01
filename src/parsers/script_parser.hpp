#pragma once
// Script analysis: dangerous command patterns per language, obfuscation
// heuristics, IOC extraction, and bounded first-level deobfuscation
// (base64 -> ASCII/UTF-16LE, 0xNN arrays, Chr()/fromCharCode chains).
// Decoded content is *scanned as text only* - never executed.
#include <cstddef>
#include <cstdint>

#include "core/types.hpp"

namespace vs {

void analyzeScript(const uint8_t* data, size_t size, const FileFacts& f, const Options& opts,
                   AnalysisResult& r);

// Shared with doc_parser for VBA source scanning.
size_t scanVbaSource(const std::string& source, const std::string& origin, AnalysisResult& r);

} // namespace vs
