#pragma once

#include "cli_api.hpp"

#include <string>

namespace vs {

struct AnalysisRunResult {
    std::string json;
    std::string html;
    std::string error;
    std::string sha256;
    int exitCode = 10;
    bool fromCache = false;
};

// Runs the shared static analyzer in the current process and returns its JSON report.
// Calls are serialized because the shared analyzer has process-wide console/VT state.
AnalysisRunResult runAnalysisInProcess(
    const std::wstring& samplePath,
    const AnalysisCancellationToken& cancellation = nullptr,
    const std::wstring& customRulesPath = L"");

} // namespace vs
