#pragma once
// Risk scoring: sum of evidence weights with per-category caps (so a huge
// import list cannot saturate the score alone), clamped to 0..100.
//   0-20 low | 21-50 medium | 51-80 high | 81-100 critical
#include "core/types.hpp"

namespace vs {

void computeScore(AnalysisResult& r);
int kindCap(const std::string& kind);

} // namespace vs
