#pragma once

#include <string>
#include <vector>

#include "core/types.hpp"
#include "intel/custom_rules.hpp"

namespace vs {

struct RuleInsightsResult {
    bool success = false;
    std::string error;
    std::vector<RuleIssue> issues;
    std::vector<RuleCoverage> coverage;
};

// Lints custom rules and evaluates a copy of the current result to produce
// deterministic dry-run coverage. The returned object owns all output, so the
// caller cannot accidentally alias base analysis fields during evaluation.
RuleInsightsResult analyzeRuleInsights(const AnalysisResult& base,
                                       const std::vector<CustomRule>& rules);

} // namespace vs
