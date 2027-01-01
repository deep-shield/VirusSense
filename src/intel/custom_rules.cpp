#include "intel/custom_rules.hpp"

#include "gui_json.hpp"

#include <algorithm>
#include <functional>
#include <limits>
#include <set>
#include <unordered_map>
#include <utility>

namespace {

constexpr size_t kMaxInputBytes = 1024u * 1024u;
constexpr size_t kMaxRules = 256;
constexpr size_t kMaxGroups = 32;
constexpr size_t kMaxTagsPerGroup = 16;
constexpr size_t kMaxJsonDepth = 64;
// Keep custom IDs within the behavior mapper's normalized-key limit.
constexpr size_t kMaxCustomIdBytes = 256;
constexpr size_t kMaxCustomTagBytes = 256;
constexpr size_t kMaxIndexEntries = 1000000;
constexpr size_t kMaxWorkSteps = 2000000;

bool hasCustomPrefix(const std::string& id) {
    return id.size() >= 7 && id.compare(0, 7, "custom:") == 0;
}

bool validCustomId(const std::string& id) {
    return id.size() > 7 && id.size() <= kMaxCustomIdBytes && hasCustomPrefix(id);
}

bool isCustomEvidence(const vs::Evidence& evidence) {
    if (evidence.kind != "rule") return false;
    for (const auto& tag : evidence.tags) {
        if (tag.size() >= 12 && tag.compare(0, 12, "rule:custom:") == 0)
            return true;
    }
    return false;
}

bool validSeverity(vs::Severity severity) {
    switch (severity) {
        case vs::Severity::Info:
        case vs::Severity::Low:
        case vs::Severity::Medium:
        case vs::Severity::High:
        case vs::Severity::Critical:
            return true;
        default:
            return false;
    }
}

// The schema uses JSON integers for these fields. Parsing the original token
// avoids accepting fractional values or losing precision through a double.
bool parseUnsignedInteger(const vs::GuiJsonValue* value, size_t maximum,
                          size_t& output) {
    if (!value || value->type != vs::GuiJsonValue::Type::Number ||
        value->numberText.empty())
        return false;

    size_t result = 0;
    for (char c : value->numberText) {
        if (c < '0' || c > '9') return false;
        const size_t digit = static_cast<size_t>(c - '0');
        if (result > maximum / 10 ||
            (result == maximum / 10 && digit > maximum % 10))
            return false;
        result = result * 10 + digit;
    }
    output = result;
    return true;
}

bool requiredString(const vs::GuiJsonValue& object, const char* key,
                    std::string& output, std::string& error) {
    const vs::GuiJsonValue* value = object.get(key);
    if (!value || value->type != vs::GuiJsonValue::Type::String) {
        error = std::string("missing or non-string '") + key + "'";
        return false;
    }
    output = value->string;
    return true;
}

bool nestingIsBounded(const std::string& text, std::string& error) {
    size_t depth = 0;
    bool inString = false;
    bool escaped = false;
    for (char c : text) {
        if (inString) {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') inString = false;
            continue;
        }
        if (c == '"') {
            inString = true;
            continue;
        }
        if (c == '{' || c == '[') {
            ++depth;
            if (depth > kMaxJsonDepth) {
                error = "JSON nesting exceeds the supported limit";
                return false;
            }
        } else if ((c == '}' || c == ']') && depth > 0) {
            --depth;
        }
    }
    return true;
}

bool parseRule(const vs::GuiJsonValue& value, CustomRule& rule,
               std::string& error) {
    if (value.type != vs::GuiJsonValue::Type::Object) {
        error = "rule must be an object";
        return false;
    }
    if (!requiredString(value, "id", rule.id, error) ||
        !requiredString(value, "family", rule.family, error) ||
        !requiredString(value, "description", rule.description, error))
        return false;
    if (!validCustomId(rule.id)) {
        error = "id must be a custom: identifier of 8 to 256 bytes";
        return false;
    }

    const vs::GuiJsonValue* anyOf = value.get("any_of");
    if (!anyOf || anyOf->type != vs::GuiJsonValue::Type::Array) {
        error = "missing or non-array 'any_of'";
        return false;
    }
    if (anyOf->array.empty()) {
        error = "any_of must contain at least one group";
        return false;
    }
    if (anyOf->array.size() > kMaxGroups) {
        error = "any_of exceeds 32 groups";
        return false;
    }
    rule.anyOf.clear();
    rule.anyOf.reserve(anyOf->array.size());
    for (const auto& groupValue : anyOf->array) {
        if (groupValue.type != vs::GuiJsonValue::Type::Array) {
            error = "each any_of group must be an array";
            return false;
        }
        if (groupValue.array.empty()) {
            error = "each any_of group must contain at least one tag";
            return false;
        }
        if (groupValue.array.size() > kMaxTagsPerGroup) {
            error = "any_of group exceeds 16 tags";
            return false;
        }
        std::vector<std::string> group;
        group.reserve(groupValue.array.size());
        for (const auto& tag : groupValue.array) {
            if (tag.type != vs::GuiJsonValue::Type::String) {
                error = "each any_of tag must be a string";
                return false;
            }
            if (tag.string.empty() || tag.string.size() > kMaxCustomTagBytes) {
                error = "each any_of tag must contain 1 to 256 bytes";
                return false;
            }
            group.push_back(tag.string);
        }
        rule.anyOf.push_back(std::move(group));
    }

    size_t weight = 0;
    if (!parseUnsignedInteger(value.get("weight"), 100, weight)) {
        error = "weight must be an integer from 0 to 100";
        return false;
    }
    rule.weight = static_cast<int>(weight);

    std::string severity;
    if (!requiredString(value, "severity", severity, error)) return false;
    if (severity == "info") rule.severity = vs::Severity::Info;
    else if (severity == "low") rule.severity = vs::Severity::Low;
    else if (severity == "medium") rule.severity = vs::Severity::Medium;
    else if (severity == "high") rule.severity = vs::Severity::High;
    else if (severity == "critical") rule.severity = vs::Severity::Critical;
    else {
        error = "invalid severity";
        return false;
    }

    size_t minEvidence = 0;
    if (!parseUnsignedInteger(value.get("min_evidence"), kMaxGroups, minEvidence)) {
        error = "min_evidence must be an integer from 1 to 32";
        return false;
    }
    if (minEvidence == 0) {
        error = "min_evidence must be at least 1";
        return false;
    }
    if (minEvidence > rule.anyOf.size()) {
        error = "min_evidence exceeds the group count";
        return false;
    }
    rule.minEvidence = minEvidence;
    return true;
}

} // namespace

bool parseCustomRules(const std::string& jsonText, std::vector<CustomRule>& rules,
                      std::string& error) {
    rules.clear();
    error.clear();
    if (jsonText.size() > kMaxInputBytes) {
        error = "custom-rule JSON exceeds the 1 MiB input limit";
        return false;
    }
    if (!nestingIsBounded(jsonText, error)) return false;

    vs::GuiJsonValue root;
    std::string parseError;
    if (!vs::parseGuiJson(jsonText, root, parseError)) {
        error = "invalid custom-rule JSON: " + parseError;
        return false;
    }
    if (root.type != vs::GuiJsonValue::Type::Object) {
        error = "custom-rule JSON root must be an object";
        return false;
    }
    const vs::GuiJsonValue* ruleArray = root.get("rules");
    if (!ruleArray || ruleArray->type != vs::GuiJsonValue::Type::Array) {
        error = "missing or non-array 'rules'";
        return false;
    }
    if (ruleArray->array.size() > kMaxRules) {
        error = "custom-rule count exceeds 256";
        return false;
    }

    std::vector<CustomRule> parsed;
    parsed.reserve(ruleArray->array.size());
    std::set<std::string> ids;
    for (size_t i = 0; i < ruleArray->array.size(); ++i) {
        CustomRule rule;
        std::string ruleError;
        if (!parseRule(ruleArray->array[i], rule, ruleError)) {
            error = "rule " + std::to_string(i) + ": " + ruleError;
            return false;
        }
        if (!ids.insert(rule.id).second) {
            error = "rule " + std::to_string(i) + ": duplicate custom: id";
            return false;
        }
        parsed.push_back(std::move(rule));
    }
    rules = std::move(parsed);
    return true;
}

namespace {

bool evaluateCustomRulesInPlace(vs::AnalysisResult& r, const std::vector<CustomRule>& rules) {
    // Remove only derived custom entries. Built-in rule hits, evidence, and
    // behaviors remain in place; evidence indices are compacted below.
    std::set<std::string> oldCustomFamilies;
    for (const auto& hit : r.rules) {
        if (hasCustomPrefix(hit.id)) oldCustomFamilies.insert(hit.family);
    }
    for (const auto& evidence : r.evidence) {
        if (isCustomEvidence(evidence)) oldCustomFamilies.insert(evidence.title);
    }

    const size_t npos = std::numeric_limits<size_t>::max();
    std::vector<size_t> oldToNew(r.evidence.size(), npos);
    std::vector<vs::Evidence> keptEvidence;
    keptEvidence.reserve(r.evidence.size());
    for (size_t i = 0; i < r.evidence.size(); ++i) {
        if (isCustomEvidence(r.evidence[i])) continue;
        oldToNew[i] = keptEvidence.size();
        keptEvidence.push_back(std::move(r.evidence[i]));
    }
    r.evidence = std::move(keptEvidence);

    std::set<std::string> retainedFamilies;
    std::vector<vs::RuleHit> keptHits;
    keptHits.reserve(r.rules.size());
    for (auto& hit : r.rules) {
        if (hasCustomPrefix(hit.id)) continue;
        std::vector<size_t> remapped;
        remapped.reserve(hit.evidence.size());
        for (size_t index : hit.evidence) {
            if (index < oldToNew.size() && oldToNew[index] != npos)
                remapped.push_back(oldToNew[index]);
        }
        hit.evidence = std::move(remapped);
        retainedFamilies.insert(hit.family);
        keptHits.push_back(std::move(hit));
    }
    r.rules = std::move(keptHits);

    // A behavior shared with a retained hit must stay. Otherwise remove at
    // most one old custom contribution, preserving unrelated behavior entries.
    if (!oldCustomFamilies.empty()) {
        std::set<std::string> removedFamilies;
        std::vector<std::string> keptBehaviors;
        keptBehaviors.reserve(r.behaviors.size());
        for (const auto& behavior : r.behaviors) {
            const bool oldCustom = oldCustomFamilies.find(behavior) != oldCustomFamilies.end();
            const bool retained = retainedFamilies.find(behavior) != retainedFamilies.end();
            if (oldCustom && !retained && removedFamilies.insert(behavior).second)
                continue;
            keptBehaviors.push_back(behavior);
        }
        r.behaviors = std::move(keptBehaviors);
    }

    std::unordered_map<std::string, std::vector<size_t>> byTag;
    size_t indexEntries = 0;
    for (size_t i = 0; i < r.evidence.size(); ++i) {
        if (r.evidence[i].kind == "rule") continue;
        for (const auto& tag : r.evidence[i].tags) {
            if (indexEntries >= kMaxIndexEntries) return false;
            ++indexEntries;
            byTag[tag].push_back(i);
        }
    }

    size_t work = kMaxWorkSteps;
    std::set<std::string> seenIds;
    if (rules.size() > kMaxRules) return false;
    const size_t ruleCount = rules.size();
    for (size_t ruleIndex = 0; ruleIndex < ruleCount && work > 0; ++ruleIndex) {
        const CustomRule& rule = rules[ruleIndex];
        if (!validCustomId(rule.id) || !validSeverity(rule.severity) ||
            rule.weight < 0 || rule.weight > 100 || rule.anyOf.empty() ||
            rule.minEvidence == 0 || rule.anyOf.size() > kMaxGroups ||
            rule.minEvidence > rule.anyOf.size())
            continue;
        bool shapeOk = true;
        for (const auto& group : rule.anyOf) {
            if (group.empty() || group.size() > kMaxTagsPerGroup) {
                shapeOk = false;
                break;
            }
        }
        if (!shapeOk || !seenIds.insert(rule.id).second) continue;

        using Candidate = std::pair<std::string, size_t>;
        std::set<size_t> matched;
        std::set<std::string> matchedTags;
        std::vector<std::vector<Candidate>> presentGroups;
        bool ok = true;
        bool budgetExhausted = false;
        auto consumeWork = [&]() {
            if (work == 0) {
                budgetExhausted = true;
                return false;
            }
            --work;
            return true;
        };

        for (const auto& group : rule.anyOf) {
            std::vector<Candidate> present;
            for (const auto& tag : group) {
                if (!consumeWork()) {
                    ok = false;
                    break;
                }
                auto it = byTag.find(tag);
                if (it == byTag.end()) continue;
                matchedTags.insert(tag);
                for (size_t index : it->second) {
                    if (!consumeWork()) {
                        ok = false;
                        break;
                    }
                    matched.insert(index);
                    present.emplace_back(tag, index);
                }
                if (!ok) break;
            }
            if (!ok) break;
            if (present.empty()) {
                ok = false;
                break;
            }
            presentGroups.push_back(std::move(present));
        }
        if (budgetExhausted) return false;
        if (!ok || matchedTags.size() < rule.minEvidence ||
            matched.size() < rule.minEvidence)
            continue;

        // Each group needs a distinct tag and a distinct evidence record.
        // This is the same assignment rule used by intel/rule_db.cpp.
        std::function<bool(size_t, std::set<std::string>&, std::set<size_t>&)> assign =
            [&](size_t group, std::set<std::string>& usedTags,
                std::set<size_t>& usedEvidence) {
                if (group == presentGroups.size()) return true;
                for (const auto& candidate : presentGroups[group]) {
                    if (!consumeWork()) return false;
                    const auto& tag = candidate.first;
                    const size_t index = candidate.second;
                    if (usedTags.find(tag) != usedTags.end() ||
                        usedEvidence.find(index) != usedEvidence.end())
                        continue;
                    usedTags.insert(tag);
                    usedEvidence.insert(index);
                    if (assign(group + 1, usedTags, usedEvidence)) return true;
                    usedTags.erase(tag);
                    usedEvidence.erase(index);
                }
                return false;
            };
        std::set<std::string> usedTags;
        std::set<size_t> usedEvidence;
        if (!assign(0, usedTags, usedEvidence)) {
            if (budgetExhausted) return false;
            continue;
        }

        vs::RuleHit hit;
        hit.id = rule.id;
        hit.family = rule.family;
        hit.description = rule.description;
        hit.weight = rule.weight;
        hit.severity = rule.severity;
        hit.evidence.assign(matched.begin(), matched.end());
        vs::Evidence* ruleEvidence = vs::addEvidence(
            r, "rules", "rule", rule.family, rule.description, rule.weight,
            rule.severity, { "rule:" + rule.id });
        if (!ruleEvidence) return false;
        r.rules.push_back(std::move(hit));
        if (std::find(r.behaviors.begin(), r.behaviors.end(), rule.family) ==
            r.behaviors.end())
            r.behaviors.push_back(rule.family);
    }
    // A zero remaining budget also means the rule loop may have stopped with
    // unprocessed rules; never report that prefix as a complete evaluation.
    if (work == 0) return false;
    return true;
}

} // namespace

bool evaluateCustomRules(vs::AnalysisResult& r, const std::vector<CustomRule>& rules) {
    // Evaluate on a copy so a budget failure cannot leave partial custom hits,
    // evidence, or behaviors in the caller's result.
    vs::AnalysisResult working = r;
    if (!evaluateCustomRulesInPlace(working, rules)) return false;
    r = std::move(working);
    return true;
}
