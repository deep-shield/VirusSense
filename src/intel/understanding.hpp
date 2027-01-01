#pragma once

#include <cstddef>
#include <string>
#include <vector>

#include "core/types.hpp"

namespace vs {

struct UnderstandingFinding {
    size_t evidenceId = 0;
    std::string title;
    std::string explanation;
    std::string detail;
    int weight = 0;
    std::string severity;
};

struct UnderstandingReport {
    std::string headline;
    std::string fileName;
    std::string plainVerdict;
    int confidence = 0;
    std::string confidenceLabel;
    std::vector<std::string> reasons;
    std::vector<std::string> uncertainties;
    std::vector<std::string> nextSteps;
    std::vector<std::string> scoreExplanations;
    std::vector<RuleIssue> ruleIssues;
    std::vector<RuleCoverage> ruleCoverage;
    std::vector<UnderstandingFinding> findings;
};

// Builds a deterministic, bounded, offline explanation of an existing analysis.
// Confidence describes evidence availability, never a probability of safety.
UnderstandingReport buildUnderstandingReport(const AnalysisResult& r);

// Plain-text rendering used by the CLI --explain option.
std::string buildUnderstandingText(const AnalysisResult& r);

} // namespace vs
