#pragma once
// Archive analysis without extraction:
//  - ZIP/ZIP64: native central-directory parser (always available)
//  - RAR4/RAR5: native header walker (names, sizes, encryption, solid)
//  - 7z: signature/header probe natively; full listing with libarchive if built in
// Nothing is ever written to disk and no archive content is executed.
#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/types.hpp"

namespace vs {

void analyzeArchive(const uint8_t* data, size_t size, const FileFacts& f, const Options& opts,
                    AnalysisResult& r);

// Deferred read of a single ZIP entry (stored/deflate), bounded by cap.
// Used by doc_parser for vbaProject.bin / .rels inspection.
bool readZipEntry(const uint8_t* data, size_t size, const ArchiveEntry& e,
                  std::vector<uint8_t>& out, size_t cap);

} // namespace vs
