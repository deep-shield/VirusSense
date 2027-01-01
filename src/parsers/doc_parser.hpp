#pragma once
// Document analysis:
//  - OLE/CFB (.doc/.xls): VBA project extraction via MS-OVBA decompression
//  - OOXML (.docm/.xlsm): vbaProject.bin + external relationships (template injection)
//  - PDF: automatic actions, JavaScript, embedded files, launch actions
//  - RTF: OLE object exploits (\objupdate, Equation Native)
// Macro source is scanned as text only - never executed.
#include <cstddef>
#include <cstdint>

#include "core/types.hpp"

namespace vs {

void analyzeDoc(const uint8_t* data, size_t size, const FileFacts& f, const Options& opts,
                AnalysisResult& r);

} // namespace vs
