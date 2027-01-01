#include "core/scoring.hpp"

#include <algorithm>
#include <limits>
#include <map>

namespace vs {

int kindCap(const std::string& kind) {
    static const std::map<std::string, int> caps = {
        {"api", 45},      // suspicious imports
        {"rule", 70},     // behavioral combinations (primary signal)
        {"ioc", 18},      // URLs/IPs/credential paths/notes
        {"obf", 20},      // obfuscation indicators
        {"pack", 12},     // packer indicators
        {"anomaly", 18},  // structural anomalies
        {"script", 45},   // dangerous script commands
        {"archive", 26},  // archive weaponization
        {"doc", 32},      // document weaponization
        {"strings", 12},  // generic string findings
        {"meta", 6},      // metadata findings
    };
    auto it = caps.find(kind);
    return it == caps.end() ? 10 : it->second;
}

void computeScore(AnalysisResult& r) {
    std::map<std::string, int64_t> byKind;
    int64_t raw = 0;
    for (const auto& e : r.evidence) {
        const int64_t weight = std::max(0, e.weight);
        byKind[e.kind] += weight;
        raw += weight;
    }
    int64_t total = 0;
    ScoreBreakdown b;
    b.raw = static_cast<int>(std::min<int64_t>(raw, std::numeric_limits<int>::max()));
    for (const auto& kv : byKind) {
        const int capped = static_cast<int>(std::min<int64_t>(kv.second, kindCap(kv.first)));
        b.cappedByKind.emplace_back(kv.first, capped);
        total += capped;
    }
    std::sort(b.cappedByKind.begin(), b.cappedByKind.end(),
              [](const auto& a, const auto& b2) { return a.second > b2.second; });
    b.total = static_cast<int>(std::max<int64_t>(0, std::min<int64_t>(100, total)));
    r.breakdown = std::move(b);
    r.score = r.breakdown.total;
    r.verdict = verdictFromScore(r.score);

    bool packed = false, anti = false;
    for (const auto& e : r.evidence) {
        for (const auto& t : e.tags) {
            if (t.rfind("pack:", 0) == 0) packed = true;
            if (t.rfind("anti:", 0) == 0) anti = true;
        }
    }
    auto addBehavior = [&](const char* s) {
        if (std::find(r.behaviors.begin(), r.behaviors.end(), s) == r.behaviors.end())
            r.behaviors.emplace_back(s);
    };
    if (packed) addBehavior("Packed / obfuscated binary");
    if (anti) addBehavior("Anti-analysis techniques");
}

} // namespace vs
