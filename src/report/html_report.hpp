#pragma once

#include <string>

#include "core/types.hpp"

namespace vs {

// Builds a self-contained HTML report. The input sample is never executed.
std::string buildHtmlReport(const AnalysisResult& r);

} // namespace vs
