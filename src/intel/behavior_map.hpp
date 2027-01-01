#pragma once
// Deterministic heuristic behavior mapping for static analysis results.
// The IDs are local heuristic identifiers, not official ATT&CK technique IDs.
// Tactic values are ATT&CK-style labels only; a mapping is not an attribution.
#include <string>
#include <vector>

#include "core/types.hpp"

namespace vs {

struct BehaviorMapping {
    std::string id;
    std::string name;
    std::string tactic;
    std::vector<std::string> evidence;
};

// Evidence refs use evidence[N], rule:<id>, tag:<tag>, api:<name>, or
// pe.import:<dll>!<function>. The result is deduplicated, emitted in a fixed
// category order, capped at 128 mappings and 32 evidence refs per mapping.
std::vector<BehaviorMapping> buildBehaviorMap(const vs::AnalysisResult& r);

} // namespace vs
