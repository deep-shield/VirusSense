#include "report/html_report.hpp"

#include "intel/understanding.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <initializer_list>
#include <locale>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace vs {

namespace {

constexpr std::size_t kOutputCapBytes = 8u * 1024u * 1024u;
constexpr std::size_t kFooterReserve = 2048;
constexpr std::size_t kMaxTextBytes = 64u * 1024u;

constexpr std::size_t kMaxSections = 500;
constexpr std::size_t kMaxImports = 500;
constexpr std::size_t kMaxFunctionsPerImport = 500;
constexpr std::size_t kMaxExports = 500;
constexpr std::size_t kMaxEvidence = 500;
constexpr std::size_t kMaxRules = 500;
constexpr std::size_t kMaxRuleEvidence = 500;
constexpr std::size_t kMaxIocs = 500;
constexpr std::size_t kMaxStrings = 200;
constexpr std::size_t kMaxBehaviors = 500;
constexpr std::size_t kMaxLimitations = 500;
constexpr std::size_t kMaxNotes = 500;
constexpr std::size_t kMaxFlags = 100;
constexpr std::size_t kMaxTags = 100;
constexpr std::size_t kMaxBreakdown = 500;
constexpr std::size_t kMaxUnderstandingItems = 256;

// Decode one UTF-8 sequence without accepting overlong encodings, surrogates,
// or values beyond Unicode. Invalid bytes are replaced during HTML escaping.
bool decodeUtf8(const std::string& input, std::size_t pos, std::size_t& length,
                std::uint32_t& codePoint) {
    const unsigned char lead = static_cast<unsigned char>(input[pos]);
    if (lead < 0x80) {
        length = 1;
        codePoint = lead;
        return true;
    }

    std::size_t extra = 0;
    std::uint32_t value = 0;
    std::uint32_t minimum = 0;
    if (lead >= 0xC2 && lead <= 0xDF) {
        extra = 1;
        value = lead & 0x1F;
        minimum = 0x80;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
        extra = 2;
        value = lead & 0x0F;
        minimum = 0x800;
    } else if (lead >= 0xF0 && lead <= 0xF4) {
        extra = 3;
        value = lead & 0x07;
        minimum = 0x10000;
    } else {
        return false;
    }

    if (extra >= input.size() - pos) return false;
    for (std::size_t k = 1; k <= extra; ++k) {
        const unsigned char next = static_cast<unsigned char>(input[pos + k]);
        if ((next & 0xC0) != 0x80) return false;
        value = (value << 6) | (next & 0x3F);
    }
    if (value < minimum || value > 0x10FFFF ||
        (value >= 0xD800 && value <= 0xDFFF)) {
        return false;
    }
    length = extra + 1;
    codePoint = value;
    return true;
}

std::string escapeHtml(const std::string& input) {
    std::string out;
    out.reserve(input.size() * 6 + 16);
    for (std::size_t i = 0; i < input.size();) {
        const unsigned char c = static_cast<unsigned char>(input[i]);
        if (c < 0x80) {
            switch (c) {
                case '&': out += "&amp;"; break;
                case '<': out += "&lt;"; break;
                case '>': out += "&gt;"; break;
                case '"': out += "&quot;"; break;
                case '\'': out += "&#39;"; break;
                default:
                    // HTML text should not contain raw C0/C1 controls.
                    if (c < 0x20 || c == 0x7F) out.push_back(' ');
                    else out.push_back(static_cast<char>(c));
                    break;
            }
            ++i;
            continue;
        }

        std::size_t length = 0;
        std::uint32_t codePoint = 0;
        if (!decodeUtf8(input, i, length, codePoint)) {
            out += "\xEF\xBF\xBD";
            ++i;
            continue;
        }
        if (codePoint >= 0x80 && codePoint <= 0x9F) out.push_back(' ');
        else out.append(input.data() + i, length);
        i += length;
    }
    return out;
}

// All dynamic text goes through text(), while raw() is reserved for static
// markup and internally generated numbers. The content area reserves enough
// space for the final truncation note and closing tags.
class HtmlBuilder {
public:
    HtmlBuilder() : contentCap_(kOutputCapBytes - kFooterReserve) {}

    void raw(const char* value) {
        if (value) append(std::string_view(value));
    }

    void raw(const std::string& value) {
        append(std::string_view(value.data(), value.size()));
    }

    void text(const char* value) {
        if (value) text(std::string(value));
    }

    void text(const std::string& value) {
        if (outputTruncated_) return;
        if (value.size() > kMaxTextBytes) {
            const std::string escaped = escapeHtml(value.substr(0, kMaxTextBytes));
            append(std::string_view(escaped.data(), escaped.size()));
            raw(" [value truncated]");
            return;
        }
        const std::string escaped = escapeHtml(value);
        append(std::string_view(escaped.data(), escaped.size()));
    }

    void beginBlock() {
        if (outputTruncated_) return;
        rollbackPoint_ = out_.size();
        hasRollbackPoint_ = true;
    }

    void endBlock() {
        if (!outputTruncated_) hasRollbackPoint_ = false;
    }

    std::string finish() {
        if (outputTruncated_ && hasRollbackPoint_) out_.resize(rollbackPoint_);
        std::string result = out_;
        if (outputTruncated_) {
            result += "<p class=\"truncation\">Report output truncated at the 8 MiB limit; "
                      "remaining content omitted.</p>\n";
        }
        result += "</main>\n</body>\n</html>\n";
        return result;
    }

private:
    void append(std::string_view piece) {
        if (outputTruncated_ || piece.empty()) return;
        if (out_.size() > contentCap_ || piece.size() > contentCap_ - out_.size()) {
            outputTruncated_ = true;
            return;
        }
        out_.append(piece.data(), piece.size());
    }

    std::size_t contentCap_;
    std::string out_;
    bool outputTruncated_ = false;
    std::size_t rollbackPoint_ = 0;
    bool hasRollbackPoint_ = false;
};

std::string bytesText(std::uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 3) {
        value /= 1024.0;
        ++unit;
    }
    if (unit == 0) return std::to_string(bytes) + " B";
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::fixed << std::setprecision(2) << value;
    return out.str() + " " + units[unit];
}

std::string doubleText(double value) {
    if (!std::isfinite(value)) return "n/a";
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::fixed << std::setprecision(3) << value;
    return out.str();
}

std::string hexText(std::uint64_t value) {
    char buffer[32] = {};
    std::snprintf(buffer, sizeof(buffer), "0x%llX",
                  static_cast<unsigned long long>(value));
    return std::string(buffer);
}

const char* yesNo(bool value) { return value ? "yes" : "no"; }

const char* severityLabel(Severity severity) {
    switch (severity) {
        case Severity::Info: return "info";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "info";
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

// Keep only the best cap entries in a bounded heap. Original indices remain
// available for evidence/rule references, and the index tie-breaker makes
// ordering total and deterministic even when values compare equal.
template <typename T, typename Compare>
std::vector<std::size_t> sortedIndices(const std::vector<T>& values, Compare compare,
                                       std::size_t cap) {
    std::vector<std::size_t> selected;
    if (cap == 0) return selected;
    selected.reserve(std::min(values.size(), cap));
    const auto before = [&](std::size_t a, std::size_t b) {
        if (compare(values[a], values[b])) return true;
        if (compare(values[b], values[a])) return false;
        return a < b;
    };

    for (std::size_t i = 0; i < values.size(); ++i) {
        if (selected.size() < cap) {
            selected.push_back(i);
            std::push_heap(selected.begin(), selected.end(), before);
        } else if (before(i, selected.front())) {
            std::pop_heap(selected.begin(), selected.end(), before);
            selected.back() = i;
            std::push_heap(selected.begin(), selected.end(), before);
        }
    }
    std::sort(selected.begin(), selected.end(), before);
    return selected;
}

std::string capMessage(const char* label, std::size_t total, std::size_t shown,
                       std::size_t cap) {
    std::string message = "Truncated: ";
    message += std::to_string(total - shown);
    message += " ";
    message += label;
    message += " omitted; showing ";
    message += std::to_string(shown);
    message += " of ";
    message += std::to_string(total);
    message += " (cap ";
    message += std::to_string(cap);
    message += ").";
    return message;
}

void appendCapNote(HtmlBuilder& b, const char* label, std::size_t total,
                   std::size_t shown, std::size_t cap) {
    if (total <= shown) return;
    b.raw("<p class=\"truncation\">");
    b.text(capMessage(label, total, shown, cap));
    b.raw("</p>");
}

void appendInlineCapNote(HtmlBuilder& b, const char* label, std::size_t total,
                         std::size_t shown, std::size_t cap) {
    if (total <= shown) return;
    b.raw(" <span class=\"truncation\">");
    b.text(capMessage(label, total, shown, cap));
    b.raw("</span>");
}

void appendStringList(HtmlBuilder& b, const std::vector<std::string>& values,
                      std::size_t cap, const char* itemLabel,
                      const char* emptyMessage = "None recorded.") {
    if (values.empty()) {
        b.raw("<p class=\"empty\">");
        b.text(emptyMessage);
        b.raw("</p>");
        return;
    }
    const auto order = sortedIndices(values, [](const std::string& a, const std::string& c) {
        return a < c;
    }, cap);
    const std::size_t shown = std::min(order.size(), cap);
    b.raw("<ul>");
    for (std::size_t k = 0; k < shown; ++k) {
        b.raw("<li>");
        b.text(values[order[k]]);
        b.raw("</li>");
    }
    b.raw("</ul>");
    appendCapNote(b, itemLabel, values.size(), shown, cap);
}

void appendInlineStrings(HtmlBuilder& b, const std::vector<std::string>& values,
                         std::size_t cap, const char* itemLabel) {
    if (values.empty()) {
        b.raw("<span class=\"empty\">None</span>");
        return;
    }
    const auto order = sortedIndices(values, [](const std::string& a, const std::string& c) {
        return a < c;
    }, cap);
    const std::size_t shown = std::min(order.size(), cap);
    for (std::size_t k = 0; k < shown; ++k) {
        if (k != 0) b.raw(", ");
        b.text(values[order[k]]);
    }
    appendInlineCapNote(b, itemLabel, values.size(), shown, cap);
}

void appendIndices(HtmlBuilder& b, const std::vector<std::size_t>& values,
                   std::size_t cap) {
    if (values.empty()) {
        b.raw("<span class=\"empty\">None</span>");
        return;
    }
    const auto order = sortedIndices(values, [](std::size_t a, std::size_t c) {
        return a < c;
    }, cap);
    const std::size_t shown = std::min(order.size(), cap);
    for (std::size_t k = 0; k < shown; ++k) {
        if (k != 0) b.raw(", ");
        b.raw(std::to_string(values[order[k]]));
    }
    appendInlineCapNote(b, "evidence references", values.size(), shown, cap);
}

void sectionStart(HtmlBuilder& b, const char* id, const char* title) {
    b.beginBlock();
    b.raw("<section id=\"");
    b.text(id);
    b.raw("\"><h2>");
    b.text(title);
    b.raw("</h2>");
}

void sectionEnd(HtmlBuilder& b) {
    b.raw("</section>\n");
    b.endBlock();
}

void tableHeader(HtmlBuilder& b, std::initializer_list<const char*> headers) {
    b.raw("<table><thead><tr>");
    for (const char* header : headers) {
        b.raw("<th scope=\"col\">");
        b.text(header);
        b.raw("</th>");
    }
    b.raw("</tr></thead><tbody>");
}

void tableEnd(HtmlBuilder& b) { b.raw("</tbody></table>\n"); }

void beginFields(HtmlBuilder& b) { b.raw("<table class=\"fields\"><tbody>"); }
void endFields(HtmlBuilder& b) { b.raw("</tbody></table>\n"); }

void fieldRow(HtmlBuilder& b, const char* label, const std::string& value) {
    b.raw("<tr><th scope=\"row\">");
    b.text(label);
    b.raw("</th><td>");
    if (value.empty()) b.text("n/a");
    else b.text(value);
    b.raw("</td></tr>");
}

void fieldRow(HtmlBuilder& b, const char* label, const char* value) {
    fieldRow(b, label, std::string(value ? value : ""));
}

bool sectionLess(const PeSection& a, const PeSection& b) {
    if (a.vaddr != b.vaddr) return a.vaddr < b.vaddr;
    if (a.rawptr != b.rawptr) return a.rawptr < b.rawptr;
    return a.name < b.name;
}

bool importLess(const PeImport& a, const PeImport& b) { return a.dll < b.dll; }

bool evidenceLess(const Evidence& a, const Evidence& b) {
    const int aRank = severityRank(a.severity);
    const int bRank = severityRank(b.severity);
    if (aRank != bRank) return aRank > bRank;
    if (a.weight != b.weight) return a.weight > b.weight;
    if (a.source != b.source) return a.source < b.source;
    if (a.kind != b.kind) return a.kind < b.kind;
    if (a.title != b.title) return a.title < b.title;
    return a.detail < b.detail;
}

bool ruleLess(const RuleHit& a, const RuleHit& b) {
    if (a.id != b.id) return a.id < b.id;
    if (a.family != b.family) return a.family < b.family;
    return a.description < b.description;
}

bool iocLess(const Ioc& a, const Ioc& b) {
    if (a.kind != b.kind) return a.kind < b.kind;
    if (a.value != b.value) return a.value < b.value;
    return a.source < b.source;
}

bool stringRecLess(const StringRec& a, const StringRec& b) {
    if (a.offset != b.offset) return a.offset < b.offset;
    if (a.wide != b.wide) return a.wide < b.wide;
    return a.value < b.value;
}

bool breakdownLess(const std::pair<std::string, int>& a,
                   const std::pair<std::string, int>& b) {
    if (a.first != b.first) return a.first < b.first;
    return a.second < b.second;
}

bool archiveEntryLess(const ArchiveEntry& a, const ArchiveEntry& b) {
    if (a.name != b.name) return a.name < b.name;
    if (a.localOffset != b.localOffset) return a.localOffset < b.localOffset;
    return a.size < b.size;
}

void appendScriptSection(HtmlBuilder& b, const ScriptInfo& script) {
    sectionStart(b, "script", "Script analysis");
    beginFields(b);
    fieldRow(b, "Language", script.language);
    fieldRow(b, "Lines", std::to_string(script.lineCount));
    fieldRow(b, "Entropy", doubleText(script.entropy));
    fieldRow(b, "Scan truncated", yesNo(script.scanTruncated));
    fieldRow(b, "Decoded layers", std::to_string(script.decodedLayers));
    endFields(b);
    b.raw("<h3>Decoded notes</h3>");
    appendStringList(b, script.decodedNotes, kMaxNotes, "decoded notes");
    b.raw("<h3>Commands</h3>");
    appendStringList(b, script.commands, kMaxStrings, "commands");
    sectionEnd(b);
}

void appendArchiveSection(HtmlBuilder& b, const ArchiveInfo& archive) {
    sectionStart(b, "archive", "Archive analysis");
    beginFields(b);
    fieldRow(b, "Format", archive.format);
    fieldRow(b, "Listing complete", yesNo(archive.listingComplete));
    fieldRow(b, "Encrypted", yesNo(archive.encrypted));
    fieldRow(b, "Solid", yesNo(archive.solid));
    fieldRow(b, "Total uncompressed", std::to_string(archive.totalUncompressed) + " bytes");
    fieldRow(b, "Nested entries", std::to_string(archive.nestedCount));
    fieldRow(b, "Executable entries", std::to_string(archive.execCount));
    fieldRow(b, "Script entries", std::to_string(archive.scriptCount));
    fieldRow(b, "VBA", yesNo(archive.hasVba));
    fieldRow(b, "OOXML", yesNo(archive.isOoxml));
    endFields(b);

    b.raw("<h3>Entries</h3>");
    if (archive.entries.empty()) {
        b.raw("<p class=\"empty\">No archive entries recorded.</p>");
    } else {
        const auto order = sortedIndices(archive.entries, archiveEntryLess, kMaxSections);
        const std::size_t shown = std::min(order.size(), kMaxSections);
        tableHeader(b, {"Name", "Size", "Compressed", "Method", "CRC", "Encrypted",
                        "Directory", "Name entropy", "Flags"});
        for (std::size_t k = 0; k < shown; ++k) {
            const ArchiveEntry& entry = archive.entries[order[k]];
            b.raw("<tr><td>");
            b.text(entry.name);
            b.raw("</td><td>");
            b.raw(std::to_string(entry.size));
            b.raw("</td><td>");
            b.raw(std::to_string(entry.compSize));
            b.raw("</td><td>");
            b.raw(std::to_string(entry.method));
            b.raw("</td><td>");
            b.raw(hexText(entry.crc));
            b.raw("</td><td>");
            b.text(yesNo(entry.encrypted));
            b.raw("</td><td>");
            b.text(yesNo(entry.directory));
            b.raw("</td><td>");
            b.text(doubleText(entry.nameEntropy));
            b.raw("</td><td>");
            appendInlineStrings(b, entry.flags, kMaxFlags, "flags");
            b.raw("</td></tr>");
        }
        tableEnd(b);
        appendCapNote(b, "archive entries", archive.entries.size(), shown, kMaxSections);
    }
    b.raw("<h3>Archive notes</h3>");
    appendStringList(b, archive.notes, kMaxNotes, "archive notes");
    sectionEnd(b);
}

void appendDocSection(HtmlBuilder& b, const DocInfo& doc) {
    sectionStart(b, "doc", "Document analysis");
    beginFields(b);
    fieldRow(b, "Kind", doc.kind);
    endFields(b);
    b.raw("<h3>Macro modules</h3>");
    appendStringList(b, doc.macroModules, kMaxNotes, "macro modules");
    b.raw("<h3>Auto-execute hooks</h3>");
    appendStringList(b, doc.autoExec, kMaxNotes, "auto-execute hooks");
    b.raw("<h3>Macro snippets</h3>");
    appendStringList(b, doc.macroSnippets, kMaxStrings, "macro snippets");
    b.raw("<h3>Streams</h3>");
    appendStringList(b, doc.streams, kMaxNotes, "streams");
    b.raw("<h3>PDF flags</h3>");
    appendStringList(b, doc.pdfFlags, kMaxFlags, "PDF flags");
    b.raw("<h3>RTF flags</h3>");
    appendStringList(b, doc.rtfFlags, kMaxFlags, "RTF flags");
    b.raw("<h3>External targets</h3>");
    appendStringList(b, doc.externalTargets, kMaxNotes, "external targets");
    b.raw("<h3>Document notes</h3>");
    appendStringList(b, doc.notes, kMaxNotes, "document notes");
    sectionEnd(b);
}

void appendUnderstandingSection(HtmlBuilder& b, const AnalysisResult& r) {
    const UnderstandingReport understanding = buildUnderstandingReport(r);
    sectionStart(b, "understanding", "Understanding mode (plain language)");
    beginFields(b);
    fieldRow(b, "Headline", understanding.headline);
    fieldRow(b, "File", understanding.fileName);
    fieldRow(b, "What this means", understanding.plainVerdict);
    fieldRow(b, "Confidence", std::to_string(understanding.confidence) + "/100 (" +
                                   understanding.confidenceLabel + ")");
    endFields(b);
    b.raw("<p class=\"note\">Confidence describes evidence availability, not a probability of safety. "
          "The sample was not executed.</p>");
    b.raw("<h3>Why this verdict was reached</h3>");
    appendStringList(b, understanding.reasons, kMaxUnderstandingItems, "reasons");
    b.raw("<h3>Limitations and uncertainty</h3>");
    appendStringList(b, understanding.uncertainties, kMaxUnderstandingItems, "uncertainties");
    b.raw("<h3>Suggested next steps</h3>");
    appendStringList(b, understanding.nextSteps, kMaxUnderstandingItems, "next steps");
    b.raw("<h3>How the score was calculated</h3>");
    appendStringList(b, understanding.scoreExplanations, kMaxUnderstandingItems,
                     "score explanations");
    if (!understanding.ruleIssues.empty()) {
        b.raw("<h3>Rule lint findings</h3>");
        tableHeader(b, {"Rule", "Code", "Message"});
        const std::size_t shown = std::min(understanding.ruleIssues.size(), kMaxUnderstandingItems);
        for (std::size_t i = 0; i < shown; ++i) {
            const RuleIssue& issue = understanding.ruleIssues[i];
            b.raw("<tr><td>");
            b.raw(std::to_string(issue.ruleIndex));
            b.raw("</td><td>");
            b.text(issue.code);
            b.raw("</td><td>");
            b.text(issue.message);
            b.raw("</td></tr>");
        }
        tableEnd(b);
    }
    if (!understanding.ruleCoverage.empty()) {
        b.raw("<h3>Custom-rule dry-run coverage</h3>");
        tableHeader(b, {"Rule", "ID", "Matched", "Evidence items"});
        const std::size_t shown = std::min(understanding.ruleCoverage.size(), kMaxUnderstandingItems);
        for (std::size_t i = 0; i < shown; ++i) {
            const RuleCoverage& coverage = understanding.ruleCoverage[i];
            b.raw("<tr><td>");
            b.raw(std::to_string(coverage.ruleIndex));
            b.raw("</td><td>");
            b.text(coverage.id);
            b.raw("</td><td>");
            b.text(coverage.matched ? "yes" : "no");
            b.raw("</td><td>");
            b.raw(std::to_string(coverage.matchedEvidence));
            b.raw("</td></tr>");
        }
        tableEnd(b);
    }
    b.raw("<h3>Findings in plain language</h3>");
    if (understanding.findings.empty()) {
        b.raw("<p class=\"empty\">No evidence entries were available for explanation.</p>");
    } else {
        tableHeader(b, {"ID", "Severity", "Explanation", "Technical finding", "Detail", "Points"});
        const std::size_t shown = std::min(understanding.findings.size(), kMaxUnderstandingItems);
        for (std::size_t i = 0; i < shown; ++i) {
            const UnderstandingFinding& finding = understanding.findings[i];
            b.raw("<tr><td>");
            b.raw(std::to_string(finding.evidenceId));
            b.raw("</td><td>");
            b.text(finding.severity);
            b.raw("</td><td>");
            b.text(finding.explanation);
            b.raw("</td><td>");
            b.text(finding.title);
            b.raw("</td><td>");
            b.text(finding.detail);
            b.raw("</td><td>");
            b.raw(std::to_string(finding.weight));
            b.raw("</td></tr>");
        }
        tableEnd(b);
        appendCapNote(b, "understanding findings", understanding.findings.size(), shown,
                      kMaxUnderstandingItems);
    }
    sectionEnd(b);
}

} // namespace

std::string buildHtmlReport(const AnalysisResult& r) {
    HtmlBuilder b;
    b.raw("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    b.raw("<meta charset=\"utf-8\">\n");
    b.raw("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    b.raw("<title>VirusSense offline triage report</title>\n<style>\n");
    b.raw(
        "body { font-family: sans-serif; margin: 2rem; color: #17202a; background: #f7f9fb; }\n"
        "main { max-width: 1200px; margin: auto; }\n"
        "section { background: #fff; padding: 1rem; margin: 1rem 0; border: 1px solid #d5dce4; }\n"
        "table { border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; }\n"
        "th, td { border: 1px solid #d5dce4; padding: .35rem; text-align: left; vertical-align: top; }\n"
        "th { background: #eef2f6; }\n"
        ".fields th { width: 16rem; }\n"
        ".truncation { color: #8a4b00; font-weight: bold; }\n"
        ".error { color: #a00000; font-weight: bold; }\n"
        ".empty, .note { color: #5d6d7e; }\n"
        "code { overflow-wrap: anywhere; }\n");
    b.raw("</style>\n</head>\n<body>\n<main>\n");
    b.beginBlock();
    b.raw("<header><h1>VirusSense offline triage report</h1>");
    b.raw("<p>Static analysis only. The sample was not executed; verify findings before action.</p></header>\n");
    b.endBlock();

    sectionStart(b, "file-identity", "File identity and hashes");
    beginFields(b);
    fieldRow(b, "Path", r.file.path);
    fieldRow(b, "Name", r.file.name);
    fieldRow(b, "Extension", r.file.extension);
    fieldRow(b, "Size", std::to_string(r.file.size) + " bytes (" + bytesText(r.file.size) + ")");
    fieldRow(b, "MD5", r.file.md5);
    fieldRow(b, "SHA-256", r.file.sha256);
    fieldRow(b, "Type ID", r.file.type);
    fieldRow(b, "Type label", r.file.typeLabel);
    fieldRow(b, "Script language", r.file.scriptLang);
    fieldRow(b, "Extension mismatch", yesNo(r.file.extensionMismatch));
    fieldRow(b, "Entropy", doubleText(r.file.entropy));
    endFields(b);
    sectionEnd(b);

    sectionStart(b, "verdict", "Verdict, score, and behaviors");
    beginFields(b);
    fieldRow(b, "Score", std::to_string(r.score) + " / 100");
    fieldRow(b, "Verdict", r.verdict);
    fieldRow(b, "Raw score", std::to_string(r.breakdown.raw));
    fieldRow(b, "Total score", std::to_string(r.breakdown.total));
    endFields(b);
    b.raw("<h3>Behaviors</h3>");
    appendStringList(b, r.behaviors, kMaxBehaviors, "behaviors");
    b.raw("<h3>Capped score by kind</h3>");
    if (r.breakdown.cappedByKind.empty()) {
        b.raw("<p class=\"empty\">None recorded.</p>");
    } else {
        const auto order = sortedIndices(r.breakdown.cappedByKind, breakdownLess, kMaxBreakdown);
        const std::size_t shown = std::min(order.size(), kMaxBreakdown);
        tableHeader(b, {"Kind", "Points"});
        for (std::size_t k = 0; k < shown; ++k) {
            const auto& entry = r.breakdown.cappedByKind[order[k]];
            b.raw("<tr><td>");
            b.text(entry.first);
            b.raw("</td><td>");
            b.raw(std::to_string(entry.second));
            b.raw("</td></tr>");
        }
        tableEnd(b);
        appendCapNote(b, "breakdown entries", r.breakdown.cappedByKind.size(), shown,
                      kMaxBreakdown);
    }
    sectionEnd(b);

    appendUnderstandingSection(b, r);

    if (r.pe) {
        const PeInfo& pe = *r.pe;
        sectionStart(b, "pe", "PE metadata, sections, imports, and exports");
        if (!pe.valid || !pe.error.empty()) {
            b.raw("<p class=\"error\">");
            b.text(pe.valid ? "PE parser note" : "Invalid PE metadata");
            if (!pe.error.empty()) {
                b.raw(": ");
                b.text(pe.error);
            }
            b.raw("</p>");
        }
        beginFields(b);
        fieldRow(b, "Valid", yesNo(pe.valid));
        fieldRow(b, "Machine", std::to_string(pe.machine));
        fieldRow(b, "Machine name", pe.machineName);
        fieldRow(b, "Timestamp", std::to_string(pe.timestamp));
        fieldRow(b, "Timestamp UTC", pe.timestampUtc);
        fieldRow(b, "Characteristics", std::to_string(pe.characteristics));
        fieldRow(b, "DLL characteristics", std::to_string(pe.dllCharacteristics));
        fieldRow(b, "Subsystem", std::to_string(pe.subsystem));
        fieldRow(b, "Subsystem name", pe.subsystemName);
        fieldRow(b, "Image base", hexText(pe.imageBase));
        fieldRow(b, "Entry point RVA", hexText(pe.entryPointRva));
        fieldRow(b, "Size of image", std::to_string(pe.sizeOfImage));
        fieldRow(b, "Size of headers", std::to_string(pe.sizeOfHeaders));
        fieldRow(b, "Format", pe.pe32plus ? "PE32+" : "PE32");
        fieldRow(b, "ASLR", yesNo(pe.aslr));
        fieldRow(b, "DEP", yesNo(pe.dep));
        fieldRow(b, "CFG", yesNo(pe.cfg));
        fieldRow(b, ".NET managed", yesNo(pe.dotNet));
        fieldRow(b, "CLR version", pe.clrVersion);
        fieldRow(b, "TLS callbacks", std::to_string(pe.tlsCallbacks));
        fieldRow(b, "Overlay size", std::to_string(pe.overlaySize) + " bytes (" +
                                          bytesText(pe.overlaySize) + ")");
        fieldRow(b, "Overlay entropy", doubleText(pe.overlayEntropy));
        fieldRow(b, "PDB path", pe.pdbPath);
        fieldRow(b, "Imphash", pe.imphash);
        fieldRow(b, "Rich header", yesNo(pe.richHeader));
        fieldRow(b, "Export name", pe.exportName);
        endFields(b);

        b.raw("<h3>Sections</h3>");
        if (pe.sections.empty()) {
            b.raw("<p class=\"empty\">No PE sections recorded.</p>");
        } else {
            const auto order = sortedIndices(pe.sections, sectionLess, kMaxSections);
            const std::size_t shown = std::min(order.size(), kMaxSections);
            tableHeader(b, {"Name", "Virtual size", "Virtual address", "Raw size",
                            "Raw pointer", "Characteristics", "Entropy", "Permissions", "Flags"});
            for (std::size_t k = 0; k < shown; ++k) {
                const PeSection& section = pe.sections[order[k]];
                std::string permissions;
                if (section.read) permissions += "R";
                if (section.write) permissions += "W";
                if (section.exec) permissions += "X";
                if (permissions.empty()) permissions = "none";
                b.raw("<tr><td>");
                b.text(section.name);
                b.raw("</td><td>");
                b.raw(std::to_string(section.vsize));
                b.raw("</td><td>");
                b.raw(std::to_string(section.vaddr));
                b.raw("</td><td>");
                b.raw(std::to_string(section.rawsize));
                b.raw("</td><td>");
                b.raw(std::to_string(section.rawptr));
                b.raw("</td><td>");
                b.raw(std::to_string(section.chars));
                b.raw("</td><td>");
                b.raw(doubleText(section.entropy));
                b.raw("</td><td>");
                b.text(permissions);
                b.raw("</td><td>");
                appendInlineStrings(b, section.flags, kMaxFlags, "flags");
                b.raw("</td></tr>");
            }
            tableEnd(b);
            appendCapNote(b, "sections", pe.sections.size(), shown, kMaxSections);
        }

        b.raw("<h3>Imports</h3>");
        if (pe.imports.empty()) {
            b.raw("<p class=\"empty\">No PE imports recorded.</p>");
        } else {
            const auto order = sortedIndices(pe.imports, importLess, kMaxImports);
            const std::size_t shown = std::min(order.size(), kMaxImports);
            tableHeader(b, {"DLL", "Functions"});
            for (std::size_t k = 0; k < shown; ++k) {
                const PeImport& import = pe.imports[order[k]];
                b.raw("<tr><td>");
                b.text(import.dll);
                b.raw("</td><td>");
                appendInlineStrings(b, import.funcs, kMaxFunctionsPerImport, "functions");
                b.raw("</td></tr>");
            }
            tableEnd(b);
            appendCapNote(b, "imports", pe.imports.size(), shown, kMaxImports);
        }

        b.raw("<h3>Exports</h3>");
        appendStringList(b, pe.exports, kMaxExports, "exports", "No exports recorded.");
        b.raw("<h3>PE notes</h3>");
        appendStringList(b, pe.notes, kMaxNotes, "notes", "No PE notes recorded.");
        sectionEnd(b);
    }

    if (r.script) appendScriptSection(b, *r.script);
    if (r.archive) appendArchiveSection(b, *r.archive);
    if (r.doc) appendDocSection(b, *r.doc);

    sectionStart(b, "iocs", "Indicators of compromise");
    if (r.iocs.empty()) {
        b.raw("<p class=\"empty\">No IOCs recorded.</p>");
    } else {
        const auto order = sortedIndices(r.iocs, iocLess, kMaxIocs);
        const std::size_t shown = std::min(order.size(), kMaxIocs);
        tableHeader(b, {"Kind", "Value", "Source"});
        for (std::size_t k = 0; k < shown; ++k) {
            const Ioc& ioc = r.iocs[order[k]];
            b.raw("<tr><td>");
            b.text(ioc.kind);
            b.raw("</td><td>");
            b.text(ioc.value);
            b.raw("</td><td>");
            b.text(ioc.source);
            b.raw("</td></tr>");
        }
        tableEnd(b);
        appendCapNote(b, "IOCs", r.iocs.size(), shown, kMaxIocs);
    }
    sectionEnd(b);

    sectionStart(b, "evidence", "Evidence");
    if (r.evidence.empty()) {
        b.raw("<p class=\"empty\">No evidence entries recorded.</p>");
    } else {
        const auto order = sortedIndices(r.evidence, evidenceLess, kMaxEvidence);
        const std::size_t shown = std::min(order.size(), kMaxEvidence);
        tableHeader(b, {"ID", "Severity", "Source", "Kind", "Title", "Detail", "Weight", "Tags"});
        for (std::size_t k = 0; k < shown; ++k) {
            const std::size_t index = order[k];
            const Evidence& evidence = r.evidence[index];
            b.raw("<tr><td>");
            b.raw(std::to_string(index));
            b.raw("</td><td>");
            b.text(severityLabel(evidence.severity));
            b.raw("</td><td>");
            b.text(evidence.source);
            b.raw("</td><td>");
            b.text(evidence.kind);
            b.raw("</td><td>");
            b.text(evidence.title);
            b.raw("</td><td>");
            b.text(evidence.detail);
            b.raw("</td><td>");
            b.raw(std::to_string(evidence.weight));
            b.raw("</td><td>");
            appendInlineStrings(b, evidence.tags, kMaxTags, "tags");
            b.raw("</td></tr>");
        }
        tableEnd(b);
        appendCapNote(b, "evidence entries", r.evidence.size(), shown, kMaxEvidence);
    }
    sectionEnd(b);

    sectionStart(b, "rules", "Rules");
    if (r.rules.empty()) {
        b.raw("<p class=\"empty\">No rules recorded.</p>");
    } else {
        const auto order = sortedIndices(r.rules, ruleLess, kMaxRules);
        const std::size_t shown = std::min(order.size(), kMaxRules);
        tableHeader(b, {"ID", "Family", "Description", "Severity", "Weight", "Evidence IDs"});
        for (std::size_t k = 0; k < shown; ++k) {
            const RuleHit& hit = r.rules[order[k]];
            b.raw("<tr><td>");
            b.text(hit.id);
            b.raw("</td><td>");
            b.text(hit.family);
            b.raw("</td><td>");
            b.text(hit.description);
            b.raw("</td><td>");
            b.text(severityLabel(hit.severity));
            b.raw("</td><td>");
            b.raw(std::to_string(hit.weight));
            b.raw("</td><td>");
            appendIndices(b, hit.evidence, kMaxRuleEvidence);
            b.raw("</td></tr>");
        }
        tableEnd(b);
        appendCapNote(b, "rules", r.rules.size(), shown, kMaxRules);
    }
    sectionEnd(b);

    sectionStart(b, "strings-sample", "Strings sample");
    beginFields(b);
    fieldRow(b, "Total extracted", std::to_string(r.stringCount));
    fieldRow(b, "Sample entries", std::to_string(r.stringsSample.size()));
    endFields(b);
    if (r.stringCount > r.stringsSample.size()) {
        b.raw("<p class=\"note\">Strings sample is partial: ");
        b.raw(std::to_string(r.stringCount - r.stringsSample.size()));
        b.raw(" extracted string(s) are not included in the sample.</p>");
    }
    if (r.stringsSample.empty()) {
        b.raw("<p class=\"empty\">No strings sample recorded.</p>");
    } else {
        const auto order = sortedIndices(r.stringsSample, stringRecLess, kMaxStrings);
        const std::size_t shown = std::min(order.size(), kMaxStrings);
        tableHeader(b, {"Offset", "Encoding", "Value"});
        for (std::size_t k = 0; k < shown; ++k) {
            const StringRec& string = r.stringsSample[order[k]];
            b.raw("<tr><td>");
            b.raw(hexText(string.offset));
            b.raw("</td><td>");
            b.text(string.wide ? "UTF-16" : "ASCII");
            b.raw("</td><td>");
            b.text(string.value);
            b.raw("</td></tr>");
        }
        tableEnd(b);
        appendCapNote(b, "strings", r.stringsSample.size(), shown, kMaxStrings);
    }
    sectionEnd(b);

    sectionStart(b, "limitations", "Limitations");
    b.raw("<p class=\"note\">Static analysis only: no sample execution, network access, or "
          "trust-store changes are performed by this report.</p>");
    appendStringList(b, r.limitations, kMaxLimitations, "limitations",
                     "No additional limitations recorded.");
    sectionEnd(b);

    b.beginBlock();
    b.raw("<footer><p>VirusSense ");
    b.text(kVersion);
    b.raw(" | Started UTC: ");
    if (r.startedUtc.empty()) b.text("n/a");
    else b.text(r.startedUtc);
    b.raw(" | Duration ms: ");
    b.raw(doubleText(r.durationMs));
    b.raw("</p></footer>\n");
    b.endBlock();

    return b.finish();
}

} // namespace vs
