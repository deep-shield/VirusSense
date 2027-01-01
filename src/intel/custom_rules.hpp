#pragma once

#include <cstddef>
#include <string>
#include <vector>

#include "core/types.hpp"

struct CustomRule {
    std::string id, family, description;
    int weight = 0;
    vs::Severity severity = vs::Severity::Info;
    std::vector<std::vector<std::string>> anyOf;
    size_t minEvidence = 1;
};

bool parseCustomRules(const std::string& jsonText, std::vector<CustomRule>& rules,
                      std::string& error);
// Returns false when evaluation exceeds a safety budget. The input result is
// left unchanged in that case; callers must not score or cache partial results.
bool evaluateCustomRules(vs::AnalysisResult& r, const std::vector<CustomRule>& rules);

// The analyzer's other interfaces live in namespace vs. These aliases refer to
// the same API entities rather than introducing duplicate overloads.
namespace vs {
using ::CustomRule;
using ::parseCustomRules;
using ::evaluateCustomRules;
} // namespace vs
