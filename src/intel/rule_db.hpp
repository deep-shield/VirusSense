#pragma once
// Behavioral rules: AND-of-OR groups over capability tags produced by parsers,
// API intel and IOC extraction. Each hit explains *why* the score is high.
#include <cstddef>
#include <string>
#include <vector>

#include "core/types.hpp"

namespace vs {

struct BehaviorRule {
    const char* id;
    const char* family;
    const char* description;
    int weight;
    Severity severity;
    std::vector<std::vector<std::string>> anyOf; // each group: at least one tag present
    size_t minEvidence;                          // distinct matched evidence items required
};

const std::vector<BehaviorRule>& behaviorRules();

// Evaluates all rules against collected evidence; appends RuleHit + rule evidence.
void evaluateRules(AnalysisResult& r);

} // namespace vs
