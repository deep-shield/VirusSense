#include "intel/understanding.hpp"

#include "core/json.hpp"

#include <algorithm>
#include <sstream>
#include <utility>

namespace vs {
namespace {

constexpr size_t kMaxReasons = 8;
constexpr size_t kMaxUncertainties = 8;
constexpr size_t kMaxNextSteps = 8;
constexpr size_t kMaxFindings = 8;
constexpr size_t kMaxRuleInsights = 256;
constexpr size_t kMaxScoreExplanations = 16;
constexpr size_t kMaxTextBytes = 768;

std::string cleanText(const std::string& value, size_t cap = kMaxTextBytes) {
    std::string out;
    out.reserve(std::min(value.size(), cap));
    for (unsigned char c : value) {
        if (out.size() >= cap) break;
        out.push_back((c < 0x20 || c == 0x7F) ? ' ' : static_cast<char>(c));
    }
    return sanitizeUtf8(out);
}

void addUnique(std::vector<std::string>& values, const std::string& value,
               size_t cap = kMaxReasons) {
    if (values.size() >= cap) return;
    const std::string clean = cleanText(value, 1024);
    if (clean.empty()) return;
    if (std::find(values.begin(), values.end(), clean) == values.end())
        values.push_back(clean);
}

bool hasPrefix(const std::string& value, const char* prefix) {
    const std::string p(prefix);
    return value.size() >= p.size() && value.compare(0, p.size(), p) == 0;
}

int severityRank(Severity severity) {
    switch (severity) {
        case Severity::Critical: return 4;
        case Severity::High: return 3;
        case Severity::Medium: return 2;
        case Severity::Low: return 1;
        case Severity::Info: return 0;
    }
    return 0;
}

std::string tagExplanation(const std::string& tag) {
    if (tag == "api:remote_thread") return "Tries to start code inside another process.";
    if (tag == "api:write_mem") return "Tries to modify memory belonging to another process.";
    if (tag == "api:alloc") return "Allocates memory, which can be used for payload staging.";
    if (tag == "api:open_process") return "Opens another process for inspection or modification.";
    if (tag == "api:read_mem") return "Reads memory from another process.";
    if (tag == "api:hook") return "Installs a hook that can intercept user input or system calls.";
    if (tag == "api:delete_file") return "Attempts to delete files.";
    if (tag == "net:download" || tag == "net:http" || tag == "net:url")
        return "Contains network download or web-address activity.";
    if (tag == "net:listen") return "Opens a network listener that may allow remote access.";
    if (tag == "persist:run" || tag == "persist:startup" || tag == "persist:service")
        return "May try to start automatically again after reboot.";
    if (tag == "steal:browser" || tag == "steal:wallet" || tag == "steal:discord")
        return "May try to access credentials or data stored by another application.";
    if (tag == "cred:lsass") return "Targets sensitive login-data storage.";
    if (tag == "anti:debug" || tag == "anti:vm" || tag == "anti:sandbox")
        return "May try to detect or avoid analysis tools.";
    if (tag == "obf:encoded" || tag == "obf:decoded" || tag == "obf:charcode")
        return "Contains encoded or deliberately difficult-to-read content.";
    if (tag == "pack:high_entropy" || tag == "pack:upx")
        return "May be packed or compressed to hide its contents.";
    if (tag == "arch:encrypted") return "The archive contents are encrypted and cannot be reviewed.";
    if (tag == "arch:traversal") return "The archive contains a suspicious path or traversal pattern.";
    if (tag == "doc:autoexec") return "The document may run a macro automatically when opened.";
    if (tag == "pdf:openaction") return "The PDF may perform an action automatically when opened.";
    if (tag == "crypto:encrypt") return "Uses encryption routines, which can be legitimate or malicious.";
    if (tag == "ransom:shadow") return "Attempts to remove backup or recovery data.";
    if (tag == "wipe:delete") return "May delete large amounts of data.";
    if (hasPrefix(tag, "api:")) return "A Windows API associated with a potentially risky action was used.";
    if (hasPrefix(tag, "net:")) return "Network-related activity was detected.";
    if (hasPrefix(tag, "exec:")) return "The file may start another program or command.";
    if (hasPrefix(tag, "persist:")) return "The file may configure automatic startup.";
    if (hasPrefix(tag, "steal:") || hasPrefix(tag, "cred:"))
        return "The file may access credentials or sensitive data.";
    if (hasPrefix(tag, "anti:")) return "The file may attempt to avoid analysis.";
    if (hasPrefix(tag, "obf:")) return "The content appears encoded or obfuscated.";
    if (hasPrefix(tag, "pack:")) return "The file has packing or compression indicators.";
    if (hasPrefix(tag, "arch:")) return "The archive has a suspicious structure or payload type.";
    if (hasPrefix(tag, "doc:") || hasPrefix(tag, "pdf:") || hasPrefix(tag, "rtf:"))
        return "The document contains a potentially dangerous feature.";
    if (hasPrefix(tag, "crypto:")) return "Encryption-related behavior was detected.";
    if (hasPrefix(tag, "ransom:") || hasPrefix(tag, "wipe:"))
        return "The file may damage, encrypt, or remove data.";
    return {};
}

std::string evidenceExplanation(const Evidence& evidence) {
    for (const auto& tag : evidence.tags) {
        const std::string explanation = tagExplanation(tag);
        if (!explanation.empty()) return explanation;
    }
    if (evidence.kind == "api") return "A Windows API associated with a potentially risky action was used.";
    if (evidence.kind == "rule") return "A detection rule matched. Review the rule and its supporting evidence.";
    if (evidence.kind == "ioc") return "An indicator of compromise was found in the static content.";
    if (evidence.kind == "pack") return "The file has packing or compression indicators.";
    if (evidence.kind == "obf") return "The content appears encoded or obfuscated.";
    if (evidence.kind == "script") return "The script contains a potentially dangerous command or pattern.";
    if (evidence.kind == "archive") return "The archive contains a suspicious structure or payload type.";
    if (evidence.kind == "doc") return "The document contains a potentially dangerous feature.";
    return "A static indicator needs manual review. Check the technical detail and its source.";
}

std::vector<size_t> evidenceOrder(const AnalysisResult& r) {
    std::vector<size_t> order(r.evidence.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        const Evidence& left = r.evidence[a];
        const Evidence& right = r.evidence[b];
        if (left.weight != right.weight) return left.weight > right.weight;
        const int leftRank = severityRank(left.severity);
        const int rightRank = severityRank(right.severity);
        if (leftRank != rightRank) return leftRank > rightRank;
        return a < b;
    });
    return order;
}

const char* confidenceLabel(int confidence) {
    if (confidence >= 75) return "high";
    if (confidence >= 45) return "medium";
    return "low";
}

void appendList(std::ostringstream& out, const char* title,
                const std::vector<std::string>& values) {
    out << title << "\n";
    if (values.empty()) {
        out << "- None recorded.\n";
        return;
    }
    for (const auto& value : values) out << "- " << value << "\n";
}

} // namespace

UnderstandingReport buildUnderstandingReport(const AnalysisResult& r) {
    UnderstandingReport out;
    out.headline = "Plain-language static analysis summary";
    out.fileName = cleanText(r.file.name, 256);

    const bool ruleInsightsTruncated =
        r.ruleIssues.size() > kMaxRuleInsights || r.ruleCoverage.size() > kMaxRuleInsights;
    const size_t issueCount = std::min(r.ruleIssues.size(), kMaxRuleInsights);
    for (size_t i = 0; i < issueCount; ++i) {
        RuleIssue issue = r.ruleIssues[i];
        issue.id = cleanText(issue.id, 256);
        issue.code = cleanText(issue.code, 128);
        issue.message = cleanText(issue.message, 512);
        out.ruleIssues.push_back(std::move(issue));
    }
    const size_t coverageCount = std::min(r.ruleCoverage.size(), kMaxRuleInsights);
    for (size_t i = 0; i < coverageCount; ++i) {
        RuleCoverage coverage = r.ruleCoverage[i];
        coverage.id = cleanText(coverage.id, 256);
        out.ruleCoverage.push_back(std::move(coverage));
    }
    for (const auto& entry : r.breakdown.cappedByKind) {
        if (out.scoreExplanations.size() >= kMaxScoreExplanations - 1) break;
        out.scoreExplanations.push_back("Category '" + cleanText(entry.first, 128) +
                                        "' contributed " + std::to_string(entry.second) +
                                        " capped points.");
    }
    out.scoreExplanations.push_back("Raw evidence points: " + std::to_string(r.breakdown.raw) +
                                    "; final capped score: " + std::to_string(r.breakdown.total) +
                                    "/100.");

    if (r.score < 20) {
        out.plainVerdict = "No strong suspicious signals were found. This does not prove that the file is safe.";
    } else if (r.score < 50) {
        out.plainVerdict = "A few unusual signals were found. Review them before trusting the file.";
    } else if (r.score < 80) {
        out.plainVerdict = "Several suspicious signals were found. Do not run the file until it is reviewed.";
    } else {
        out.plainVerdict = "The scan found strong suspicious signals. Keep the file isolated and review the evidence.";
    }

    int confidence = 50;
    if (r.pe) confidence += r.pe->valid ? 10 : -15;
    else confidence -= 5;
    confidence += static_cast<int>(std::min<size_t>(20, r.evidence.size() * 2));
    if (r.script) {
        confidence += 5;
        if (r.script->scanTruncated) confidence -= 10;
    }
    if (r.archive) {
        confidence += 5;
        if (!r.archive->listingComplete) confidence -= 10;
    }
    if (r.doc) confidence += 5;
    confidence -= static_cast<int>(std::min<size_t>(25, r.limitations.size() * 5));
    if (r.stringCount > r.stringsSample.size()) confidence -= 5;
    out.confidence = std::max(0, std::min(95, confidence));
    out.confidenceLabel = confidenceLabel(out.confidence);

    const std::vector<size_t> order = evidenceOrder(r);
    if (r.evidence.empty()) {
        addUnique(out.reasons, "No suspicious evidence entries were produced by the current rules.");
    } else {
        for (size_t i = 0; i < order.size() && out.reasons.size() < kMaxReasons; ++i) {
            const Evidence& evidence = r.evidence[order[i]];
            addUnique(out.reasons,
                      "Evidence #" + std::to_string(order[i]) + " (" +
                          severityName(evidence.severity) + "): " + evidenceExplanation(evidence),
                      kMaxReasons);
        }
    }

    addUnique(out.uncertainties,
              "Static analysis only: the sample was not executed and no reputation service was consulted.",
              kMaxUncertainties);
    if (r.pe && !r.pe->valid)
        addUnique(out.uncertainties,
                  "The PE structure is invalid or incomplete; structural findings may be incomplete.",
                  kMaxUncertainties);
    if (r.pe && !r.pe->error.empty() && r.pe->valid)
        addUnique(out.uncertainties, "The PE parser recorded a structural warning: " + r.pe->error,
                  kMaxUncertainties);
    if (r.archive && !r.archive->listingComplete)
        addUnique(out.uncertainties,
                  "The archive listing is incomplete; some nested content may be omitted.",
                  kMaxUncertainties);
    if (r.script && r.script->scanTruncated)
        addUnique(out.uncertainties,
                  "The script scan reached its size limit; some commands may not have been reviewed.",
                  kMaxUncertainties);
    if (!r.pe && (r.file.type == "pe" || r.file.type == "pe+zip"))
        addUnique(out.uncertainties,
                  "PE structure analysis is unavailable or incomplete for this input.",
                  kMaxUncertainties);
    if (r.stringCount > r.stringsSample.size())
        addUnique(out.uncertainties,
                  "Only a bounded sample of strings was reviewed; some content may be omitted.",
                  kMaxUncertainties);
    if (ruleInsightsTruncated)
        addUnique(out.uncertainties,
                  "Rule insight output was truncated at the 256-entry display cap.",
                  kMaxUncertainties);
    // Parser coverage warnings are prioritized over generic limitation text so
    // a long limitation list cannot hide them behind the eight-entry cap.
    for (const auto& limitation : r.limitations)
        addUnique(out.uncertainties, limitation, kMaxUncertainties);

    addUnique(out.nextSteps, "Do not execute the sample on a production computer.", kMaxNextSteps);
    if (r.score >= 50)
        addUnique(out.nextSteps, "Keep the file isolated while a qualified analyst reviews it.", kMaxNextSteps);
    if (r.pe)
        addUnique(out.nextSteps, "Compare the SHA-256 hash with a known-good source and inspect the imports.",
                  kMaxNextSteps);
    if (r.archive)
        addUnique(out.nextSteps, "Extract archives only in an isolated environment and review nested payloads.",
                  kMaxNextSteps);
    if (r.script)
        addUnique(out.nextSteps, "Review script commands and decoded layers before running anything.",
                  kMaxNextSteps);
    if (r.doc)
        addUnique(out.nextSteps, "Disable macros and inspect external document targets.", kMaxNextSteps);
    if (!r.iocs.empty())
        addUnique(out.nextSteps, "Check the listed IOCs against your organization's security telemetry.",
                  kMaxNextSteps);
    addUnique(out.nextSteps, "Verify the findings manually; a static score is not a safety guarantee.",
              kMaxNextSteps);

    for (size_t i = 0; i < order.size() && out.findings.size() < kMaxFindings; ++i) {
        const size_t index = order[i];
        const Evidence& evidence = r.evidence[index];
        UnderstandingFinding finding;
        finding.evidenceId = index;
        finding.title = cleanText(evidence.title, 512);
        finding.explanation = cleanText(evidenceExplanation(evidence));
        finding.detail = cleanText(evidence.detail, 512);
        finding.weight = evidence.weight;
        finding.severity = severityName(evidence.severity);
        out.findings.push_back(std::move(finding));
    }
    return out;
}

std::string buildUnderstandingText(const AnalysisResult& r) {
    const UnderstandingReport out = buildUnderstandingReport(r);
    std::ostringstream text;
    text << "VirusSense Understanding Mode\n";
    text << "=============================\n";
    text << "File: " << out.fileName << "\n";
    text << out.headline << "\n\n";
    text << "What this means:\n" << out.plainVerdict << "\n\n";
    text << "Confidence: " << out.confidence << "/100 (" << out.confidenceLabel
         << "). Confidence describes evidence availability, not a probability of safety.\n\n";
    appendList(text, "Why this verdict was reached:", out.reasons);
    text << "\n";
    appendList(text, "Limitations and uncertainty:", out.uncertainties);
    text << "\n";
    appendList(text, "Suggested next steps:", out.nextSteps);
    text << "\n";
    appendList(text, "How the score was calculated:", out.scoreExplanations);
    if (!out.ruleIssues.empty()) {
        text << "\nRule lint findings:\n";
        for (const auto& issue : out.ruleIssues)
            text << "- " << issue.code << " (rule " << issue.ruleIndex << "): "
                 << issue.message << "\n";
    }
    if (!out.ruleCoverage.empty()) {
        text << "\nCustom-rule dry-run coverage:\n";
        for (const auto& coverage : out.ruleCoverage)
            text << "- " << coverage.id << ": "
                 << (coverage.matched ? "matched " + std::to_string(coverage.matchedEvidence) +
                                            " evidence item(s)"
                                      : "not matched")
                 << "\n";
    }
    text << "\nFindings in plain language:\n";
    if (out.findings.empty()) {
        text << "- No evidence entries were available for explanation.\n";
    } else {
        for (const auto& finding : out.findings) {
            text << "#" << finding.evidenceId << " [" << finding.severity << "] "
                 << finding.explanation << "\n";
            text << "  Technical finding: " << finding.title << "\n";
            if (!finding.detail.empty()) text << "  Detail: " << finding.detail << "\n";
            text << "  Points: " << (finding.weight >= 0 ? "+" : "") << finding.weight << "\n";
        }
    }
    return text.str();
}

} // namespace vs
