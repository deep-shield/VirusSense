#include "report/markdown_report.hpp"

#include "core/json.hpp"
#include "intel/understanding.hpp"

#include <algorithm>
#include <cstdio>

namespace vs {

namespace {

std::string mdEscapeImpl(const std::string& s, bool codeSpan) {
    const std::string clean = sanitizeUtf8(s);
    std::string out;
    out.reserve(clean.size());
    for (unsigned char c : clean) {
        if (c < 0x20 || c == 0x7F) {
            out += ' ';
        } else if (c == '|') {
            out += codeSpan ? "&#124;" : "\\|";
        } else if (c == '[' && !codeSpan) {
            out += "&#91;";
        } else if (c == ']' && !codeSpan) {
            out += "&#93;";
        } else if (c == '\\' && !codeSpan) {
            out += "\\\\";
        } else if (c == '`') {
            out += "&#96;";
        } else if (c == '&') {
            out += "&amp;";
        } else if (c == '<') {
            out += "&lt;";
        } else if (c == '>') {
            out += "&gt;";
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string mdEscape(const std::string& s) {
    return mdEscapeImpl(s, false);
}

std::string mdCodeEscape(const std::string& s) {
    return mdEscapeImpl(s, true);
}

std::string upper(std::string s) {
    for (char& c : s)
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    return s;
}

} // namespace

std::string buildMarkdownReport(const AnalysisResult& r) {
    std::string m;
    m += "# VirusSense report: " + mdEscape(r.file.name) + "\n\n";
    m += "> Offline static analysis. The sample was **not executed**. Verify findings before acting.\n\n";

    m += "## Summary\n\n";
    m += "| Field | Value |\n|---|---|\n";
    m += "| Risk score | **" + std::to_string(r.score) + "/100 (" + upper(r.verdict) + ")** |\n";
    m += "| File | `" + mdCodeEscape(r.file.path) + "` |\n";
    m += "| Size | " + formatBytes(r.file.size) + " |\n";
    m += "| Type | " + mdEscape(r.file.typeLabel) + " |\n";
    m += "| Entropy | " + std::to_string(r.file.entropy).substr(0, 5) + " / 8.0 |\n";
    m += "| MD5 | `" + mdCodeEscape(r.file.md5) + "` |\n";
    m += "| SHA-256 | `" + mdCodeEscape(r.file.sha256) + "` |\n";
    if (r.pe && !r.pe->imphash.empty()) m += "| Imphash | `" + mdCodeEscape(r.pe->imphash) + "` |\n";
    if (r.file.extensionMismatch) m += "| Extension mismatch | **yes** |\n";
    m += "\n";
    if (!r.behaviors.empty()) {
        m += "**Behaviors:** ";
        for (size_t i = 0; i < r.behaviors.size(); ++i)
            m += (i ? ", " : "") + mdEscape(r.behaviors[i]);
        m += "\n\n";
    }

    const UnderstandingReport understanding = buildUnderstandingReport(r);
    m += "## Understanding mode (plain language)\n\n";
    m += "**" + mdEscape(understanding.headline) + "**\n\n";
    m += mdEscape(understanding.plainVerdict) + "\n\n";
    m += "Confidence: **" + std::to_string(understanding.confidence) + "/100 (" +
         mdEscape(understanding.confidenceLabel) +
         ")**. Confidence describes evidence availability, not a probability of safety.\n\n";
    auto appendUnderstandingItems = [&m](const char* title,
                                         const std::vector<std::string>& values) {
        m += "### " + std::string(title) + "\n\n";
        if (values.empty()) {
            m += "None recorded.\n\n";
            return;
        }
        const size_t shown = std::min(values.size(), static_cast<size_t>(256));
        for (size_t i = 0; i < shown; ++i) m += "- " + mdEscape(values[i]) + "\n";
        if (shown < values.size()) m += "- ... items omitted ...\n";
        m += "\n";
    };
    appendUnderstandingItems("Why this verdict was reached", understanding.reasons);
    appendUnderstandingItems("Limitations and uncertainty", understanding.uncertainties);
    appendUnderstandingItems("Suggested next steps", understanding.nextSteps);
    appendUnderstandingItems("How the score was calculated", understanding.scoreExplanations);
    if (!understanding.ruleIssues.empty()) {
        m += "### Rule lint findings\n\n";
        m += "| Rule | Code | Message |\n|---|---|---|\n";
        const size_t shown = std::min(understanding.ruleIssues.size(), static_cast<size_t>(256));
        for (size_t i = 0; i < shown; ++i) {
            const auto& issue = understanding.ruleIssues[i];
            m += "| " + std::to_string(issue.ruleIndex) + " | " + mdEscape(issue.code) +
                 " | " + mdEscape(issue.message) + " |\n";
        }
        m += "\n";
    }
    if (!understanding.ruleCoverage.empty()) {
        m += "### Custom-rule dry-run coverage\n\n";
        m += "| Rule | ID | Matched | Evidence items |\n|---|---|---|---|\n";
        const size_t shown = std::min(understanding.ruleCoverage.size(), static_cast<size_t>(256));
        for (size_t i = 0; i < shown; ++i) {
            const auto& coverage = understanding.ruleCoverage[i];
            m += "| " + std::to_string(coverage.ruleIndex) + " | " + mdEscape(coverage.id) +
                 " | " + (coverage.matched ? "yes" : "no") + " | " +
                 std::to_string(coverage.matchedEvidence) + " |\n";
        }
        m += "\n";
    }
    m += "### Findings in plain language\n\n";
    if (understanding.findings.empty()) {
        m += "No evidence entries were available for explanation.\n\n";
    } else {
        m += "| ID | Severity | Explanation | Technical finding | Points |\n|---|---|---|---|---|\n";
        const size_t shown = std::min(understanding.findings.size(), static_cast<size_t>(256));
        for (size_t i = 0; i < shown; ++i) {
            const auto& finding = understanding.findings[i];
            m += "| " + std::to_string(finding.evidenceId) + " | " +
                 mdEscape(finding.severity) + " | " + mdEscape(finding.explanation) + " | " +
                 mdEscape(finding.title) + " | " + std::to_string(finding.weight) + " |\n";
        }
        m += "\n";
    }

    if (!r.rules.empty()) {
        m += "## Behavioral rules\n\n";
        m += "| Rule | Severity | Points | Explanation |\n|---|---|---|---|\n";
        for (const auto& hit : r.rules) {
            m += "| " + mdEscape(hit.family) + " | " + severityName(hit.severity) + " | +" +
                 std::to_string(hit.weight) + " | " + mdEscape(hit.description) + " |\n";
        }
        m += "\n";
    }

    m += "## Findings\n\n";
    if (r.evidence.empty()) {
        m += "No suspicious indicators found.\n\n";
    } else {
        std::vector<size_t> idx(r.evidence.size());
        for (size_t i = 0; i < idx.size(); ++i) idx[i] = i;
        std::stable_sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
            return r.evidence[a].weight > r.evidence[b].weight;
        });
        m += "| Severity | Points | Finding | Detail | Source |\n|---|---|---|---|---|\n";
        const size_t limit = std::min<size_t>(idx.size(), 60);
        for (size_t k = 0; k < limit; ++k) {
            const auto& e = r.evidence[idx[k]];
            m += "| " + std::string(severityName(e.severity)) + " | +" + std::to_string(e.weight) +
                 " | " + mdEscape(e.title) + " | " + mdEscape(e.detail) + " | " +
                     mdEscape(e.source) + " |\n";
        }
        if (idx.size() > limit) m += "_... " + std::to_string(idx.size() - limit) +
                                      " more findings omitted._\n";
        m += "\n";
    }

    if (r.pe && !r.pe->valid) {
        m += "## PE structure\n\n**Invalid PE:** " + mdEscape(r.pe->error) + "\n\n";
    }
    if (r.pe && r.pe->valid) {
        const auto& pe = *r.pe;
        m += "## PE structure\n\n";
        m += "- Machine: " + pe.machineName + ", " + (pe.pe32plus ? "PE32+" : "PE32") +
             ", subsystem " + pe.subsystemName + "\n";
        m += "- Compiled: " + pe.timestampUtc + ", ImageBase 0x" +
             ([&] { char b[32]; std::snprintf(b, sizeof(b), "%llX", static_cast<unsigned long long>(pe.imageBase)); return std::string(b); }()) +
             ", EP RVA 0x" + ([&] { char b[16]; std::snprintf(b, sizeof(b), "%X", pe.entryPointRva); return std::string(b); }()) + "\n";
        m += "- ASLR: " + std::string(pe.aslr ? "yes" : "no") + ", DEP: " +
             (pe.dep ? "yes" : "no") + ", CFG: " + (pe.cfg ? "yes" : "no") +
             ", TLS callbacks: " + std::to_string(pe.tlsCallbacks) + "\n";
        if (pe.dotNet) m += "- .NET managed assembly " + mdEscape(pe.clrVersion) + "\n";
        if (!pe.pdbPath.empty()) m += "- PDB: `" + mdCodeEscape(pe.pdbPath) + "`\n";
        if (pe.overlaySize) m += "- Overlay: " + formatBytes(pe.overlaySize) + "\n";
        m += "\n| Section | Virtual size | Raw size | Entropy | Flags |\n|---|---|---|---|---|\n";
        for (const auto& s : pe.sections) {
            std::string flags;
            for (size_t i = 0; i < s.flags.size(); ++i) flags += (i ? ", " : "") + s.flags[i];
            m += "| " + mdEscape(s.name) + " | " + std::to_string(s.vsize) + " | " +
                 std::to_string(s.rawsize) + " | " + std::to_string(s.entropy).substr(0, 5) +
                 " | " + mdEscape(flags) + " |\n";
        }
        m += "\n";
        size_t funcs = 0;
        for (const auto& i : pe.imports) funcs += i.funcs.size();
        m += "Imports: " + std::to_string(pe.imports.size()) + " DLL(s), " +
             std::to_string(funcs) + " function(s). Exports: " +
             std::to_string(pe.exports.size()) + ".\n\n";
    }

    if (r.script) {
        const auto& s = *r.script;
        m += "## Script\n\n";
        m += "- Language: " + s.language + ", lines: " + std::to_string(s.lineCount) +
             ", entropy: " + std::to_string(s.entropy).substr(0, 5) + "\n";
        if (s.decodedLayers) {
            m += "- Decoded layers: " + std::to_string(s.decodedLayers) + "\n";
            for (const auto& n : s.decodedNotes) m += "  - " + mdEscape(n) + "\n";
        }
        if (!s.commands.empty()) {
            m += "\nSuspicious commands:\n";
            for (const auto& c : s.commands) m += "- " + mdEscape(c) + "\n";
        }
        m += "\n";
    }

    if (r.archive) {
        const auto& a = *r.archive;
        m += "## Archive\n\n";
        m += "- Format: " + a.format + ", entries: " + std::to_string(a.entries.size()) +
             ", declared unpacked: " + formatBytes(a.totalUncompressed) + "\n";
        m += "- Encrypted: " + std::string(a.encrypted ? "yes" : "no") + ", solid: " +
             (a.solid ? "yes" : "no") + ", executables: " + std::to_string(a.execCount) +
             ", scripts: " + std::to_string(a.scriptCount) + ", nested: " +
             std::to_string(a.nestedCount) + "\n";
        if (!a.listingComplete) m += "- **Listing incomplete:** some entries or metadata could not be read.\n";
        for (const auto& note : a.notes) m += "- Note: " + mdEscape(note) + "\n";
        m += "\n";
        if (!a.entries.empty()) {
            m += "| Name | Size | Packed | Flags |\n|---|---|---|---|\n";
            const size_t limit = std::min<size_t>(a.entries.size(), 100);
            for (size_t i = 0; i < limit; ++i) {
                const auto& e = a.entries[i];
                std::string flags;
                for (size_t k = 0; k < e.flags.size(); ++k) flags += (k ? ", " : "") + e.flags[k];
                m += "| " + mdEscape(e.name) + " | " + std::to_string(e.size) + " | " +
                     std::to_string(e.compSize) + " | " + mdEscape(flags) + " |\n";
            }
            if (a.entries.size() > limit) m += "_... " + std::to_string(a.entries.size() - limit) +
                                                  " more entries omitted._\n";
            m += "\n";
        }
    }

    if (r.doc) {
        const auto& d = *r.doc;
        m += "## Document\n\n";
        m += "- Kind: " + mdEscape(d.kind) + "\n";
        if (!d.macroModules.empty()) {
            m += "- VBA modules: ";
            for (size_t i = 0; i < d.macroModules.size(); ++i)
                m += (i ? ", " : "") + mdEscape(d.macroModules[i]);
            m += "\n";
        }
        for (const auto& a : d.autoExec) m += "- **AUTO-EXEC:** " + mdEscape(a) + "\n";
        for (const auto& t : d.externalTargets) m += "- External target: `" + mdCodeEscape(t) + "`\n";
        if (!d.pdfFlags.empty()) {
            m += "- PDF tokens: ";
            for (size_t i = 0; i < d.pdfFlags.size(); ++i)
                m += (i ? ", " : "") + mdEscape(d.pdfFlags[i]);
            m += "\n";
        }
        if (!d.rtfFlags.empty()) {
            m += "- RTF tokens: ";
            for (size_t i = 0; i < d.rtfFlags.size(); ++i)
                m += (i ? ", " : "") + mdEscape(d.rtfFlags[i]);
            m += "\n";
        }
        m += "\n";
    }

    if (!r.iocs.empty()) {
        m += "## IOCs\n\n| Kind | Value | Source |\n|---|---|---|\n";
        const size_t limit = std::min<size_t>(r.iocs.size(), 100);
        for (size_t i = 0; i < limit; ++i) {
            const auto& ioc = r.iocs[i];
            m += "| " + mdEscape(ioc.kind) + " | `" + mdCodeEscape(ioc.value) + "` | " +
                 mdEscape(ioc.source) + " |\n";
        }
        if (r.iocs.size() > limit) m += "_... " + std::to_string(r.iocs.size() - limit) +
                                          " more IOCs omitted._\n";
        m += "\n";
    }

    if (!r.limitations.empty()) {
        m += "## Limitations\n\n";
        for (const auto& l : r.limitations) m += "- " + mdEscape(l) + "\n";
        m += "\n";
    }

    m += "---\n*VirusSense " + std::string(kVersion) + ", analyzed in " +
         std::to_string(r.durationMs).substr(0, 6) + " ms at " + mdEscape(r.startedUtc) + "*\n";
    return m;
}

} // namespace vs
