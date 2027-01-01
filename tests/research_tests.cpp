#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "core/types.hpp"
#include "gui_json.hpp"
#include "intel/behavior_map.hpp"
#include "intel/custom_rules.hpp"
#include "intel/rule_insights.hpp"
#include "intel/understanding.hpp"
#include "parsers/pe_deep.hpp"
#include "parsers/pe_parser.hpp"
#include "diff.hpp"
#include "report/html_report.hpp"
#include "report/json_report.hpp"
#include "report/markdown_report.hpp"

#ifdef _WIN32
#include "workspace.hpp"
#include <filesystem>
#endif

namespace {

int failures = 0;

void expect(bool condition, const char* message) {
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL: %s\n", message);
    }
}

bool behaviorMapsEqual(const std::vector<vs::BehaviorMapping>& a,
                       const std::vector<vs::BehaviorMapping>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].id != b[i].id || a[i].name != b[i].name ||
            a[i].tactic != b[i].tactic || a[i].evidence != b[i].evidence)
            return false;
    }
    return true;
}

bool understandingReportsEqual(const vs::UnderstandingReport& a,
                               const vs::UnderstandingReport& b) {
    if (a.headline != b.headline || a.fileName != b.fileName ||
        a.plainVerdict != b.plainVerdict || a.confidence != b.confidence ||
        a.confidenceLabel != b.confidenceLabel || a.reasons != b.reasons ||
        a.uncertainties != b.uncertainties || a.nextSteps != b.nextSteps ||
        a.scoreExplanations != b.scoreExplanations ||
        a.ruleIssues.size() != b.ruleIssues.size() ||
        a.ruleCoverage.size() != b.ruleCoverage.size() ||
        a.findings.size() != b.findings.size())
        return false;
    for (size_t i = 0; i < a.ruleIssues.size(); ++i) {
        if (a.ruleIssues[i].ruleIndex != b.ruleIssues[i].ruleIndex ||
            a.ruleIssues[i].id != b.ruleIssues[i].id ||
            a.ruleIssues[i].code != b.ruleIssues[i].code ||
            a.ruleIssues[i].message != b.ruleIssues[i].message)
            return false;
    }
    for (size_t i = 0; i < a.ruleCoverage.size(); ++i) {
        if (a.ruleCoverage[i].ruleIndex != b.ruleCoverage[i].ruleIndex ||
            a.ruleCoverage[i].id != b.ruleCoverage[i].id ||
            a.ruleCoverage[i].matched != b.ruleCoverage[i].matched ||
            a.ruleCoverage[i].matchedEvidence != b.ruleCoverage[i].matchedEvidence)
            return false;
    }
    for (size_t i = 0; i < a.findings.size(); ++i) {
        const auto& left = a.findings[i];
        const auto& right = b.findings[i];
        if (left.evidenceId != right.evidenceId || left.title != right.title ||
            left.explanation != right.explanation || left.detail != right.detail ||
            left.weight != right.weight || left.severity != right.severity)
            return false;
    }
    return true;
}

void put16(std::vector<uint8_t>& data, size_t offset, uint16_t value) {
    data[offset] = static_cast<uint8_t>(value);
    data[offset + 1] = static_cast<uint8_t>(value >> 8);
}

void put32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
    for (size_t i = 0; i < 4; ++i) data[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

void put64(std::vector<uint8_t>& data, size_t offset, uint64_t value) {
    for (size_t i = 0; i < 8; ++i) data[offset + i] = static_cast<uint8_t>(value >> (8 * i));
}

void putString(std::vector<uint8_t>& data, size_t offset, const char* text) {
    size_t i = 0;
    for (; text[i] != '\0'; ++i) data[offset + i] = static_cast<uint8_t>(text[i]);
    data[offset + i] = 0;
}

std::vector<uint8_t> minimalPe() {
    std::vector<uint8_t> data(1024, 0);
    data[0] = 'M';
    data[1] = 'Z';
    put32(data, 0x3C, 0x80);
    put32(data, 0x80, 0x00004550);
    const size_t coff = 0x84;
    put16(data, coff, 0x8664);
    put16(data, coff + 2, 1);
    put16(data, coff + 16, 0xF0);
    const size_t opt = coff + 20;
    put16(data, opt, 0x20B);
    put32(data, opt + 16, 0x1000);
    put64(data, opt + 24, 0x140000000ull);
    put32(data, opt + 56, 0x2000);
    put32(data, opt + 60, 0x200);
    put16(data, opt + 68, 3);
    put16(data, opt + 70, 0x4000);
    put32(data, opt + 108, 16);
    const size_t section = opt + 0xF0;
    const char name[] = ".text";
    for (size_t i = 0; i < 5; ++i) data[section + i] = static_cast<uint8_t>(name[i]);
    put32(data, section + 8, 0x100);
    put32(data, section + 12, 0x1000);
    put32(data, section + 16, 0x200);
    put32(data, section + 20, 0x200);
    put32(data, section + 36, 0x60000020);
    return data;
}

std::vector<uint8_t> deepPeFixture() {
    std::vector<uint8_t> data = minimalPe();
    const size_t opt = 0x84 + 20;
    auto directory = [&](size_t index, uint32_t rva, uint32_t size) {
        const size_t off = opt + 112 + index * 8;
        put32(data, off, rva);
        put32(data, off + 4, size);
    };
    directory(13, 0x1000, 32); // delay import descriptor
    directory(3, 0x1100, 12);  // exception entry

    put32(data, 0x200, 1);      // RvaBased delay descriptor
    put32(data, 0x204, 0x1040); // DLL name RVA
    put32(data, 0x210, 0x1080); // import name table RVA
    putString(data, 0x240, "DELAYDLL.dll");
    put64(data, 0x280, 0x10c0); // import-by-name RVA
    put64(data, 0x288, 0);      // terminated INT
    put16(data, 0x2c0, 0);      // hint
    putString(data, 0x2c2, "CreateRemoteThread");
    put32(data, 0x300, 0x1000); // exception begin
    put32(data, 0x304, 0x1010); // exception end
    put32(data, 0x308, 0x1000); // unwind info RVA
    return data;
}

void testCustomRulesAndBehaviorMap() {
    vs::AnalysisResult result;
    vs::addEvidence(result, "test", "api", "api evidence", "test", 1,
                    vs::Severity::Low, {"api:test"});
    vs::addEvidence(result, "test", "net", "network evidence", "test", 1,
                    vs::Severity::Low, {"net:test"});
    const std::string json = R"({"rules":[{"id":"custom:test","family":"Test behavior","description":"test rule","weight":10,"severity":"medium","any_of":[["api:test"],["net:test"]],"min_evidence":2}]})";
    std::vector<CustomRule> rules;
    std::string error;
    expect(parseCustomRules(json, rules, error), "valid custom rules parse");
    expect(rules.size() == 1, "one custom rule parsed");
    expect(evaluateCustomRules(result, rules), "custom rule evaluation succeeds");
    expect(result.rules.size() == 1, "custom rule evaluated");
    expect(!result.behaviors.empty(), "custom behavior appended");
    const auto first = vs::buildBehaviorMap(result);
    const auto second = vs::buildBehaviorMap(result);
    expect(behaviorMapsEqual(first, second), "behavior map is fully deterministic");
    expect(!first.empty(), "behavior map contains heuristic mappings");
    rules.clear();
    expect(!parseCustomRules("{", rules, error), "malformed custom JSON rejected");
    expect(!parseCustomRules(R"({"rules":[{"id":"custom:empty","family":"x","description":"x","weight":1,"severity":"low","any_of":[],"min_evidence":1}]})", rules, error),
           "empty any_of rejected");
    expect(!parseCustomRules(R"({"rules":[{"id":"custom:zero","family":"x","description":"x","weight":1,"severity":"low","any_of":[["api:test"]],"min_evidence":0}]})", rules, error),
           "zero min_evidence rejected");
    expect(!parseCustomRules(R"({"rules":[{"id":"custom:empty-group","family":"x","description":"x","weight":1,"severity":"low","any_of":[[]],"min_evidence":1}]})", rules, error),
           "empty rule group rejected");
    const std::string longId = "custom:" + std::string(300, 'x');
    expect(!parseCustomRules(R"({"rules":[{"id":")" + longId + R"(","family":"x","description":"x","weight":1,"severity":"low","any_of":[["api:test"]],"min_evidence":1}]})", rules, error),
           "overlong custom ID rejected");
}

void testAnalysisIntelligence2() {
    vs::AnalysisResult base;
    vs::addEvidence(base, "test", "api", "api evidence", "test", 1,
                    vs::Severity::Low, {"api:test"});
    vs::addEvidence(base, "test", "net", "network evidence", "test", 1,
                    vs::Severity::Low, {"net:test"});

    CustomRule good;
    good.id = "custom:good";
    good.family = "Good rule";
    good.description = "good rule";
    good.weight = 10;
    good.severity = vs::Severity::Medium;
    good.anyOf = {{"api:test"}, {"net:test"}};
    good.minEvidence = 2;
    CustomRule lint = good;
    lint.id = "custom:lint";
    lint.anyOf = {{"api:test", "api:test"}, {"api:test"}};
    CustomRule repeated = good;
    repeated.id = "custom:repeated";
    repeated.anyOf = {{"api:test", "net:test"}, {"api:test"}};
    const std::vector<CustomRule> rules{good, lint, repeated};
    const auto insight = vs::analyzeRuleInsights(base, rules);
    expect(insight.success, "rule lint and dry-run succeeds");
    const auto& issues = insight.issues;
    const auto& coverage = insight.coverage;
    expect(coverage.size() == 3 && coverage[0].matched && !coverage[1].matched &&
           coverage[2].matched,
           "dry-run coverage handles valid repeated-tag assignment");
    auto hasIssue = [&](const char* code) {
        for (const auto& issue : issues)
            if (issue.code == code) return true;
        return false;
    };
    expect(hasIssue("duplicate_tag") && hasIssue("insufficient_distinct_tags") &&
           !hasIssue("cross_group_tag"),
           "rule lint avoids false cross-group ambiguity warnings");
    expect(base.rules.empty(), "rule dry-run does not mutate the base result");

    const std::vector<CustomRule> duplicates{good, good};
    const auto duplicateInsight = vs::analyzeRuleInsights(base, duplicates);
    expect(duplicateInsight.success && duplicateInsight.coverage.size() == 2 &&
           !duplicateInsight.coverage[0].matched && !duplicateInsight.coverage[1].matched,
           "duplicate rule IDs never produce duplicate matched coverage");

    std::vector<CustomRule> manyRules;
    for (size_t i = 0; i < 40; ++i) {
        CustomRule rule = good;
        rule.id = "custom:rule" + std::to_string(i);
        manyRules.push_back(rule);
    }
    const auto manyInsight = vs::analyzeRuleInsights(base, manyRules);
    expect(manyInsight.success && manyInsight.coverage.size() == 40,
           "rule coverage is not truncated at 32 entries");
    vs::AnalysisResult manyBase = base;
    manyBase.ruleCoverage = manyInsight.coverage;
    const auto manyExplanation = vs::buildUnderstandingReport(manyBase);
    expect(manyExplanation.ruleCoverage.size() == 40,
           "understanding report preserves all rule coverage entries");
    vs::GuiJsonValue manyJson;
    std::string jsonError;
    expect(vs::parseGuiJson(vs::buildJsonReport(manyBase), manyJson, jsonError),
           "rule coverage JSON parses");
    const vs::GuiJsonValue* understandingJson = manyJson.get("understanding");
    const vs::GuiJsonValue* matchedRules = understandingJson ? understandingJson->get("matched_rules") : nullptr;
    expect(matchedRules && matchedRules->type == vs::GuiJsonValue::Type::Number &&
           matchedRules->numberText == "40",
           "matched_rules includes matches after rule 32");

    vs::AnalysisResult overflow;
    overflow.ruleCoverage.resize(300);
    overflow.ruleCoverage[299].matched = true;
    overflow.ruleCoverage[299].matchedEvidence = 1;
    const auto overflowExplanation = vs::buildUnderstandingReport(overflow);
    expect(overflowExplanation.ruleCoverage.size() == 256,
           "understanding coverage remains bounded at 256 entries");
    bool overflowTruncationMarked = false;
    for (const auto& item : overflowExplanation.uncertainties)
        if (item.find("truncated") != std::string::npos) overflowTruncationMarked = true;
    expect(overflowTruncationMarked, "rule coverage truncation is explicitly marked");
    vs::GuiJsonValue overflowJson;
    expect(vs::parseGuiJson(vs::buildJsonReport(overflow), overflowJson, jsonError),
           "overflow rule coverage JSON parses");
    const vs::GuiJsonValue* overflowUnderstanding = overflowJson.get("understanding");
    const vs::GuiJsonValue* overflowMatched = overflowUnderstanding
        ? overflowUnderstanding->get("matched_rules") : nullptr;
    expect(overflowMatched && overflowMatched->type == vs::GuiJsonValue::Type::Number &&
           overflowMatched->numberText == "1",
           "matched_rules counts matches beyond the display cap");

    base.ruleIssues = issues;
    base.ruleCoverage = coverage;
    const auto explanation = vs::buildUnderstandingReport(base);
    expect(explanation.ruleCoverage.size() == 3 && !explanation.scoreExplanations.empty(),
           "understanding report includes rule coverage and score explanations");
    expect(vs::buildJsonReport(base).find("rule_coverage") != std::string::npos,
           "JSON includes rule coverage");

    const std::vector<uint8_t> bytes = deepPeFixture();
    vs::AnalysisResult deep;
    vs::Options options;
    vs::analyzePe(bytes.data(), bytes.size(), options, deep);
    expect(deep.pe && deep.pe->valid, "deep PE fixture parsed");
    if (deep.pe && deep.pe->valid) {
        vs::analyzePeDeep(bytes.data(), bytes.size(), options, deep);
        auto hasNote = [&](const char* text) {
            for (const auto& note : deep.pe->notes)
                if (note.find(text) != std::string::npos) return true;
            return false;
        };
        expect(hasNote("delay import DELAYDLL.dll!CreateRemoteThread"),
               "deep PE resolves delay import function");
        expect(hasNote("exception entries inspected: 1"),
               "deep PE inspects exception entries");
    }

    vs::AnalysisResult first;
    first.file.name = "first.exe";
    first.file.sha256 = std::string(64, 'a');
    first.score = 10;
    first.verdict = "low";
    vs::AnalysisResult second;
    second.file.name = "second.exe";
    second.file.sha256 = std::string(64, 'b');
    second.score = 90;
    second.verdict = "critical";
    std::string diffError;
    const std::string diff = vs::diffJsonReports(vs::buildJsonReport(first),
                                                 vs::buildJsonReport(second), diffError);
    expect(diff.find("Plain-language summary") != std::string::npos &&
           diff.find("higher heuristic risk score") != std::string::npos,
           "diff includes plain-language score explanation");
    second.score = 101;
    const std::string malformedDiff = vs::diffJsonReports(vs::buildJsonReport(first),
                                                          vs::buildJsonReport(second), diffError);
    expect(malformedDiff.find("unavailable or malformed") != std::string::npos,
           "diff rejects out-of-range scores as malformed");
}

void testUnderstandingMode() {
    vs::AnalysisResult result;
    result.file.name = "sample.exe";
    result.file.type = "pe";
    result.score = 85;
    result.verdict = "critical";
    result.pe = vs::PeInfo();
    result.pe->valid = true;
    result.stringCount = 100;
    result.stringsSample.resize(1);
    result.limitations.push_back("Strings sample is truncated");
    vs::addEvidence(result, "pe.imports", "api", "Remote thread <test>",
                    "technical detail", 40, vs::Severity::High, {"api:remote_thread"});
    vs::addEvidence(result, "script", "obf", "Encoded command", "detail", 20,
                    vs::Severity::Medium, {"obf:encoded"});

    const auto first = vs::buildUnderstandingReport(result);
    const auto second = vs::buildUnderstandingReport(result);
    expect(!first.plainVerdict.empty(), "understanding verdict is present");
    expect(first.confidence >= 0 && first.confidence <= 95,
           "understanding confidence is bounded below certainty");
    expect(!first.reasons.empty() && !first.uncertainties.empty() &&
           !first.nextSteps.empty() && !first.findings.empty(),
           "understanding report contains all explanation sections");
    expect(first.findings[0].explanation.find("another process") != std::string::npos,
           "API evidence receives a plain-language explanation");
    expect(understandingReportsEqual(first, second), "understanding report is fully deterministic");
    expect(vs::buildUnderstandingText(result).find("Do not execute") != std::string::npos,
           "understanding text includes safe next steps");

    vs::AnalysisResult capped;
    for (size_t i = 0; i < 100; ++i) {
        vs::addEvidence(capped, "test", "meta", "finding " + std::to_string(i),
                        "detail", 1, vs::Severity::Info, {});
    }
    const auto bounded = vs::buildUnderstandingReport(capped);
    expect(bounded.findings.size() == 8 && bounded.reasons.size() <= 8,
           "understanding findings and reasons are capped");

    vs::AnalysisResult incomplete;
    incomplete.pe = vs::PeInfo();
    incomplete.pe->valid = false;
    incomplete.archive = vs::ArchiveInfo();
    incomplete.archive->listingComplete = false;
    incomplete.script = vs::ScriptInfo();
    incomplete.script->scanTruncated = true;
    for (size_t i = 0; i < 10; ++i)
        incomplete.limitations.push_back("generic limitation " + std::to_string(i));
    const auto incompleteExplanation = vs::buildUnderstandingReport(incomplete);
    auto hasUncertainty = [&](const char* text) {
        for (const auto& item : incompleteExplanation.uncertainties)
            if (item.find(text) != std::string::npos) return true;
        return false;
    };
    expect(hasUncertainty("PE structure") && hasUncertainty("archive listing") &&
           hasUncertainty("script scan"),
           "invalid PE incomplete archive and truncated script add uncertainties");

    const std::string json = vs::buildJsonReport(result);
    expect(json.find("\"understanding\"") != std::string::npos &&
           json.find("\"plain_verdict\"") != std::string::npos,
           "JSON includes Understanding Mode");
    const std::string markdown = vs::buildMarkdownReport(result);
    expect(markdown.find("## Understanding mode") != std::string::npos,
           "Markdown includes Understanding Mode");
}

void testHtmlReport() {
    vs::AnalysisResult result;
    result.file.name = "<script>alert(1)</script>";
    result.file.sha256 = std::string(64, 'a');
    result.verdict = "low";
    result.score = 1;
    vs::addEvidence(result, "test", "meta", "<b>&\"", "detail", 1,
                    vs::Severity::Info, {});
    vs::ScriptInfo script;
    script.language = "<script>alert(2)</script>";
    script.commands.push_back("<img src=x onerror=alert(1)>");
    result.script = script;
    vs::ArchiveInfo archive;
    archive.format = "zip";
    vs::ArchiveEntry entry;
    entry.name = "<archive>&.exe";
    archive.entries.push_back(entry);
    result.archive = archive;
    vs::DocInfo doc;
    doc.kind = "ooxml";
    doc.externalTargets.push_back("https://example.invalid/<target>");
    result.doc = doc;
    const std::string html = vs::buildHtmlReport(result);
    expect(html.find("<script>") == std::string::npos, "HTML script element escaped");
    expect(html.find("&lt;script&gt;") != std::string::npos, "HTML escaped text present");
    expect(html.find("id=\"understanding\"") != std::string::npos,
           "HTML includes Understanding Mode section");
    expect(html.find("id=\"script\"") != std::string::npos &&
           html.find("id=\"archive\"") != std::string::npos &&
           html.find("id=\"doc\"") != std::string::npos,
           "HTML includes script archive and document sections");
    expect(html.find("<archive>") == std::string::npos &&
           html.find("&lt;archive&gt;") != std::string::npos,
           "HTML archive names are escaped");
    expect(html.find("src=\"http") == std::string::npos &&
           html.find("href=\"http") == std::string::npos,
           "HTML report has no external resources");
}

void testDeepPeAndFuzz() {
    const std::vector<uint8_t> bytes = minimalPe();
    vs::AnalysisResult result;
    vs::Options options;
    vs::analyzePe(bytes.data(), bytes.size(), options, result);
    expect(result.pe && result.pe->valid, "synthetic PE parsed");
    if (result.pe) {
        vs::analyzePeDeep(bytes.data(), bytes.size(), options, result);
        expect(!result.pe->notes.empty(), "deep PE pass adds notes");
        const size_t evidenceCount = result.evidence.size();
        const size_t notesCount = result.pe->notes.size();
        vs::analyzePeDeep(bytes.data(), bytes.size(), options, result);
        expect(result.evidence.size() == evidenceCount &&
               result.pe->notes.size() == notesCount,
               "deep PE pass is idempotent on repeat");
    }

    uint32_t state = 0x12345678;
    for (size_t size = 0; size <= 256; ++size) {
        std::vector<uint8_t> input(size);
        for (auto& byte : input) {
            state = state * 1664525u + 1013904223u;
            byte = static_cast<uint8_t>(state >> 24);
        }
        vs::AnalysisResult fuzz;
        fuzz.pe = vs::PeInfo();
        fuzz.pe->valid = true;
        vs::analyzePeDeep(input.data(), input.size(), options, fuzz);
    }
    expect(true, "deterministic malformed-input fuzz completed");
}

void testJsonDepthLimit() {
    const std::string accepted(64, '[');
    const std::string acceptedText = accepted + "0" + std::string(64, ']');
    vs::GuiJsonValue parsed;
    std::string error;
    expect(vs::parseGuiJson(acceptedText, parsed, error),
           "JSON at the nesting limit is accepted");
    const std::string rejectedText = std::string(65, '[') + "0" + std::string(65, ']');
    expect(!vs::parseGuiJson(rejectedText, parsed, error),
           "JSON beyond the nesting limit is rejected");
}

#ifdef _WIN32
void testWorkspaceRoundTrip() {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "virussense-research-workspace-test.json";
    vs::WorkspaceSample sample;
    sample.path = L"C:\\sample.exe";
    sample.sha256 = std::string(64, 'a');
    sample.name = "sample.exe";
    sample.verdict = "low";
    sample.score = 1;
    sample.json = "{\"not_persisted\":true}";
    std::string error;
    expect(vs::saveWorkspace(std::vector<vs::WorkspaceSample>{sample}, path, error),
           "workspace metadata saved");
    const auto loaded = vs::loadWorkspace(path, error);
    expect(loaded.size() == 1 && loaded[0].json.empty(),
           "workspace metadata round trip excludes raw JSON");
    std::error_code ec;
    std::filesystem::remove(path, ec);
}
#endif

} // namespace

int main() {
    testCustomRulesAndBehaviorMap();
    testAnalysisIntelligence2();
    testUnderstandingMode();
    testHtmlReport();
    testDeepPeAndFuzz();
    testJsonDepthLimit();
#ifdef _WIN32
    testWorkspaceRoundTrip();
#endif
    if (failures == 0) std::printf("research tests passed\n");
    return failures == 0 ? 0 : 1;
}
