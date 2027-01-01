#include "intel/rule_insights.hpp"

#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace vs {
namespace {

constexpr size_t kMaxIssues = 256;
constexpr size_t kMaxRules = 256;

bool customId(const std::string& id) {
    return id.size() > 7 && id.compare(0, 7, "custom:") == 0;
}

void addIssue(std::vector<RuleIssue>& issues, const CustomRule& rule, size_t index,
              const char* code, const std::string& message, bool& truncated) {
    // Reserve one slot for an explicit truncation marker.
    if (issues.size() >= kMaxIssues - 1) {
        truncated = true;
        return;
    }
    RuleIssue issue;
    issue.ruleIndex = index;
    issue.id = rule.id;
    issue.code = code;
    issue.message = message;
    issues.push_back(std::move(issue));
}

std::string ruleSignature(const CustomRule& rule) {
    std::ostringstream out;
    out << rule.minEvidence << '|';
    for (const auto& group : rule.anyOf) {
        out << group.size() << ':';
        for (const auto& tag : group) out << tag.size() << ':' << tag << '|';
        out << ';';
    }
    return out.str();
}

} // namespace

RuleInsightsResult analyzeRuleInsights(const AnalysisResult& base,
                                       const std::vector<CustomRule>& rules) {
    RuleInsightsResult result;
    if (rules.size() > kMaxRules) {
        result.error = "custom rule count exceeds 256";
        return result;
    }
    if (rules.empty()) {
        result.success = true;
        return result;
    }

    bool truncated = false;
    std::set<std::string> ids;
    std::set<std::string> duplicateIds;
    std::set<std::string> signatures;
    for (size_t i = 0; i < rules.size(); ++i) {
        const CustomRule& rule = rules[i];
        if (!customId(rule.id))
            addIssue(result.issues, rule, i, "invalid_id",
                     "Rule ID must use the custom: prefix.", truncated);
        if (!ids.insert(rule.id).second) {
            duplicateIds.insert(rule.id);
            addIssue(result.issues, rule, i, "duplicate_id", "Rule ID is duplicated.", truncated);
        }
        if (rule.anyOf.empty())
            addIssue(result.issues, rule, i, "empty_groups",
                     "Rule has no any_of groups.", truncated);
        if (rule.minEvidence == 0)
            addIssue(result.issues, rule, i, "zero_min_evidence",
                     "min_evidence must be at least one.", truncated);

        std::set<std::string> distinctTags;
        for (const auto& group : rule.anyOf) {
            if (group.empty()) {
                addIssue(result.issues, rule, i, "empty_group",
                         "An any_of group contains no tags.", truncated);
                continue;
            }
            std::set<std::string> groupTags;
            for (const auto& tag : group) {
                if (!groupTags.insert(tag).second)
                    addIssue(result.issues, rule, i, "duplicate_tag",
                             "A tag is repeated inside one group: " + tag, truncated);
                distinctTags.insert(tag);
            }
        }
        if (distinctTags.size() < rule.minEvidence)
            addIssue(result.issues, rule, i, "insufficient_distinct_tags",
                     "min_evidence exceeds the number of distinct tags.", truncated);

        const std::string signature = ruleSignature(rule);
        if (!signatures.insert(signature).second)
            addIssue(result.issues, rule, i, "duplicate_rule",
                     "Another rule has the same groups and min_evidence.", truncated);
    }
    if (truncated) {
        RuleIssue issue;
        issue.ruleIndex = rules.size();
        issue.code = "lint_capped";
        issue.message = "Rule lint output reached its 256-issue cap.";
        result.issues.push_back(std::move(issue));
    }

    // Evaluate a copy so dry-run coverage can never alter scoring or cache state.
    AnalysisResult working = base;
    if (!evaluateCustomRules(working, rules)) {
        result.error = "Custom rule dry-run exceeded its safety budget.";
        result.issues.clear();
        result.coverage.clear();
        return result;
    }
    std::map<std::string, size_t> matchedEvidence;
    for (const auto& hit : working.rules) {
        if (customId(hit.id)) matchedEvidence[hit.id] = hit.evidence.size();
    }
    result.coverage.reserve(rules.size());
    for (size_t i = 0; i < rules.size(); ++i) {
        RuleCoverage item;
        item.ruleIndex = i;
        item.id = rules[i].id;
        // The evaluator emits at most one hit for duplicate IDs. Do not claim
        // that every duplicate matched; the lint issue explains the ambiguity.
        if (duplicateIds.find(rules[i].id) == duplicateIds.end()) {
            const auto found = matchedEvidence.find(rules[i].id);
            if (found != matchedEvidence.end()) {
                item.matched = true;
                item.matchedEvidence = found->second;
            }
        }
        result.coverage.push_back(std::move(item));
    }
    result.success = true;
    return result;
}

} // namespace vs
