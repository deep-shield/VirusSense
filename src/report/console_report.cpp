#include "report/console_report.hpp"

#include "core/json.hpp"

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace vs {

void enableWindowsVtMode() {
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode))
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
#endif
}

bool stdoutIsTty() {
#ifdef _WIN32
    return _isatty(_fileno(stdout)) != 0;
#else
    return isatty(fileno(stdout)) != 0;
#endif
}

namespace {

const char* kReset = "\x1b[0m";
const char* kBold = "\x1b[1m";
const char* kDim = "\x1b[90m";
const char* kRed = "\x1b[31m";
const char* kBoldRed = "\x1b[1;31m";
const char* kYellow = "\x1b[33m";
const char* kGreen = "\x1b[32m";
const char* kCyan = "\x1b[36m";

std::string consoleSafe(const std::string& s) {
    const std::string clean = sanitizeUtf8(s);
    std::string out;
    out.reserve(clean.size());
    for (unsigned char c : clean) {
        if (c < 0x20 || c == 0x7F) out.push_back(' ');
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string paint(const std::string& s, const char* code, bool on) {
    const std::string safe = consoleSafe(s);
    if (!on) return safe;
    return std::string(code) + safe + kReset;
}

const char* sevColor(Severity s) {
    switch (s) {
        case Severity::Critical: return kBoldRed;
        case Severity::High: return kRed;
        case Severity::Medium: return kYellow;
        case Severity::Low: return kGreen;
        default: return kDim;
    }
}

const char* verdictColor(const std::string& v) {
    if (v == "critical") return kBoldRed;
    if (v == "high") return kRed;
    if (v == "medium") return kYellow;
    return kGreen;
}

void hr(bool color) {
    std::printf("%s\n", paint(std::string(78, '-'), kDim, color).c_str());
}

void heading(const char* title, bool color) {
    std::printf("\n%s\n", paint(std::string("== ") + title + " ==", kBold, color).c_str());
}

std::string scoreBar(int score, bool color) {
    const int filled = score / 5;
    std::string bar = "[";
    for (int i = 0; i < 20; ++i) bar += i < filled ? '#' : '.';
    bar += "]";
    const char* c = score > 80 ? kBoldRed : score > 50 ? kRed : score > 20 ? kYellow : kGreen;
    return paint(bar, c, color);
}

void printEvidence(const AnalysisResult& r, bool color, bool verbose) {
    std::vector<size_t> idx;
    idx.reserve(r.evidence.size());
    for (size_t i = 0; i < r.evidence.size(); ++i) {
        if (verbose || r.evidence[i].weight != 0) idx.push_back(i);
    }
    std::stable_sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
        return r.evidence[a].weight > r.evidence[b].weight;
    });
    const size_t limit = verbose ? idx.size() : std::min<size_t>(idx.size(), 25);
    for (size_t k = 0; k < limit; ++k) {
        const auto& e = r.evidence[idx[k]];
        std::printf("  %s %s %s\n",
                    paint(std::string("[") + severityName(e.severity) + "]", sevColor(e.severity),
                          color).c_str(),
                    paint("+" + std::to_string(e.weight), kCyan, color).c_str(),
                    consoleSafe(e.title).c_str());
        if (!e.detail.empty())
            std::printf("      %s\n", paint(e.detail, kDim, color).c_str());
    }
    if (!verbose && idx.size() > limit)
        std::printf("  %s\n",
                    paint("... " + std::to_string(idx.size() - limit) +
                              " more findings (use --verbose)", kDim, color).c_str());
}

} // namespace

std::string consoleSafeText(const std::string& s) {
    return consoleSafe(s);
}

void printConsoleReport(const AnalysisResult& r, bool color, bool verbose) {
    std::printf("%s\n", paint("VirusSense " + std::string(kVersion) +
                                  " - offline static triage (sample never executed)",
                              kBold, color).c_str());
    hr(color);
    std::printf("File     : %s\n", consoleSafe(r.file.path).c_str());
    std::printf("Size     : %s (%llu bytes)\n", formatBytes(r.file.size).c_str(),
                static_cast<unsigned long long>(r.file.size));
    std::printf("Type     : %s\n", consoleSafe(r.file.typeLabel).c_str());
    std::printf("Entropy  : %.3f / 8.0\n", r.file.entropy);
    std::printf("MD5      : %s\n", r.file.md5.c_str());
    std::printf("SHA-256  : %s\n", r.file.sha256.c_str());
    if (r.pe && !r.pe->imphash.empty()) std::printf("Imphash  : %s\n", r.pe->imphash.c_str());
    if (r.file.extensionMismatch)
        std::printf("%s\n", paint("WARNING  : extension does not match file content", kRed, color).c_str());

    heading("VERDICT", color);
    std::printf("Risk     : %s %d/100  %s\n", scoreBar(r.score, color).c_str(), r.score,
                paint(std::string(r.verdict), verdictColor(r.verdict), color).c_str());
    if (!r.behaviors.empty()) {
        std::printf("Behavior : ");
        for (size_t i = 0; i < r.behaviors.size(); ++i)
            std::printf("%s%s", i ? ", " : "", consoleSafe(r.behaviors[i]).c_str());
        std::printf("\n");
    }
    std::printf("Breakdown: ");
    for (const auto& kv : r.breakdown.cappedByKind)
        std::printf("%s=%d ", consoleSafe(kv.first).c_str(), kv.second);
    std::printf("(raw %d)\n", r.breakdown.raw);

    if (!r.rules.empty()) {
        heading("BEHAVIORAL RULES", color);
        for (const auto& hit : r.rules) {
            std::printf("  %s %s (+%d)\n",
                        paint(std::string("[") + severityName(hit.severity) + "]",
                              sevColor(hit.severity), color).c_str(),
                        paint(hit.family, kBold, color).c_str(), hit.weight);
            std::printf("      %s\n", paint(hit.description, kDim, color).c_str());
        }
    }

    heading("FINDINGS (why this score)", color);
    if (r.evidence.empty()) std::printf("  no suspicious indicators found\n");
    else printEvidence(r, color, verbose);

    if (r.pe) {
        const auto& pe = *r.pe;
        heading("PE STRUCTURE", color);
        if (!pe.valid) {
            std::printf("  invalid: %s\n", consoleSafe(pe.error).c_str());
        } else {
            std::printf("  Machine: %s | Subsystem: %s | %s\n", pe.machineName.c_str(),
                        pe.subsystemName.c_str(), pe.pe32plus ? "PE32+" : "PE32");
            std::printf("  Compiled: %s | ImageBase: 0x%llX | EP RVA: 0x%X\n",
                        consoleSafe(pe.timestampUtc).c_str(),
                        static_cast<unsigned long long>(pe.imageBase), pe.entryPointRva);
            std::printf("  Mitigations: ASLR=%s DEP=%s CFG=%s | TLS callbacks: %u%s\n",
                        pe.aslr ? "yes" : "no", pe.dep ? "yes" : "no", pe.cfg ? "yes" : "no",
                        pe.tlsCallbacks, pe.dotNet ? " | .NET managed" : "");
            if (!pe.pdbPath.empty()) std::printf("  PDB: %s\n", consoleSafe(pe.pdbPath).c_str());
            if (pe.overlaySize > 0)
                std::printf("  Overlay: %s (entropy %.2f)\n", formatBytes(pe.overlaySize).c_str(),
                            pe.overlayEntropy);
            std::printf("\n  %-10s %10s %10s %10s %8s  %s\n", "SECTION", "VIRT.SIZE",
                        "RAW.SIZE", "RAW.PTR", "ENTROPY", "FLAGS");
            for (const auto& s : pe.sections) {
                std::string flags;
                for (size_t i = 0; i < s.flags.size(); ++i)
                    flags += (i ? "," : "") + s.flags[i];
                char ent[16];
                std::snprintf(ent, sizeof(ent), "%.3f", s.entropy);
                const bool hot = s.entropy > 7.0;
                std::printf("  %-10s %10u %10u %10u %8s  %s\n", consoleSafe(s.name).c_str(), s.vsize,
                            s.rawsize, s.rawptr,
                            paint(ent, hot ? kRed : kReset, color && hot).c_str(),
                            consoleSafe(flags).c_str());
            }
            size_t dlls = pe.imports.size(), funcs = 0;
            for (const auto& i : pe.imports) funcs += i.funcs.size();
            std::printf("\n  Imports: %zu DLL(s), %zu function(s) | Exports: %zu\n", dlls, funcs,
                        pe.exports.size());
            if (verbose) {
                for (const auto& i : pe.imports) {
                    std::printf("    %s (%zu)\n", consoleSafe(i.dll).c_str(), i.funcs.size());
                    for (const auto& f : i.funcs) std::printf("      %s\n", consoleSafe(f).c_str());
                }
            }
            for (const auto& n : pe.notes) std::printf("  note: %s\n", consoleSafe(n).c_str());
        }
    }

    if (r.script) {
        const auto& s = *r.script;
        heading("SCRIPT", color);
        std::printf("  Language: %s | Lines: %zu | Entropy: %.3f%s\n", consoleSafe(s.language).c_str(),
                    s.lineCount, s.entropy, s.scanTruncated ? " (scan truncated)" : "");
        if (s.decodedLayers > 0) {
            std::printf("  Decoded layers: %zu\n", s.decodedLayers);
            for (const auto& n : s.decodedNotes) std::printf("    %s\n", consoleSafe(n).c_str());
        }
        if (!s.commands.empty()) {
            std::printf("  Suspicious commands:\n");
            for (const auto& c : s.commands) std::printf("    - %s\n", consoleSafe(c).c_str());
        }
    }

    if (r.archive) {
        const auto& a = *r.archive;
        heading("ARCHIVE", color);
        std::printf("  Format: %s | Entries: %zu | Declared unpacked: %s%s%s\n",
                    consoleSafe(a.format).c_str(), a.entries.size(), formatBytes(a.totalUncompressed).c_str(),
                    a.encrypted ? " | ENCRYPTED" : "", a.solid ? " | SOLID" : "");
        std::printf("  Executables: %zu | Scripts: %zu | Nested archives: %zu%s\n", a.execCount,
                    a.scriptCount, a.nestedCount, a.listingComplete ? "" : " | listing incomplete");
        const size_t limit = verbose ? a.entries.size() : std::min<size_t>(a.entries.size(), 40);
        if (!a.entries.empty()) {
            std::printf("\n  %-52s %12s %12s  %s\n", "NAME", "SIZE", "PACKED", "FLAGS");
            for (size_t i = 0; i < limit; ++i) {
                const auto& e = a.entries[i];
                std::string name = e.name.size() > 52 ? e.name.substr(0, 49) + "..." : e.name;
                std::string flags;
                for (size_t k = 0; k < e.flags.size(); ++k)
                    flags += (k ? "," : "") + e.flags[k];
                std::printf("  %-52s %12llu %12llu  %s\n", consoleSafe(name).c_str(),
                            static_cast<unsigned long long>(e.size),
                            static_cast<unsigned long long>(e.compSize),
                            paint(flags, kYellow, color && !flags.empty()).c_str());
            }
            if (a.entries.size() > limit)
                std::printf("  ... %zu more entries\n", a.entries.size() - limit);
        }
        for (const auto& n : a.notes) std::printf("  note: %s\n", consoleSafe(n).c_str());
    }

    if (r.doc) {
        const auto& d = *r.doc;
        heading("DOCUMENT", color);
        std::printf("  Kind: %s\n", consoleSafe(d.kind).c_str());
        if (!d.macroModules.empty()) {
            std::printf("  VBA modules: ");
            for (size_t i = 0; i < d.macroModules.size(); ++i)
                std::printf("%s%s", i ? ", " : "", consoleSafe(d.macroModules[i]).c_str());
            std::printf("\n");
        }
        for (const auto& a : d.autoExec)
            std::printf("  %s\n", paint("AUTO-EXEC: " + a, kRed, color).c_str());
        for (const auto& t : d.externalTargets)
            std::printf("  external target: %s\n", consoleSafe(t).c_str());
        if (!d.pdfFlags.empty()) {
            std::printf("  PDF tokens: ");
            for (size_t i = 0; i < d.pdfFlags.size(); ++i)
                std::printf("%s%s", i ? ", " : "", consoleSafe(d.pdfFlags[i]).c_str());
            std::printf("\n");
        }
        if (!d.rtfFlags.empty()) {
            std::printf("  RTF tokens: ");
            for (size_t i = 0; i < d.rtfFlags.size(); ++i)
                std::printf("%s%s", i ? ", " : "", consoleSafe(d.rtfFlags[i]).c_str());
            std::printf("\n");
        }
        if (!d.streams.empty())
            std::printf("  OLE streams: %zu (verbose for list)\n", d.streams.size());
        if (verbose) {
            for (const auto& s : d.streams) std::printf("    %s\n", consoleSafe(s).c_str());
            for (const auto& s : d.macroSnippets) {
                std::printf("  --- macro snippet ---\n%s\n", consoleSafe(s).c_str());
            }
        }
        for (const auto& n : d.notes) std::printf("  note: %s\n", consoleSafe(n).c_str());
    }

    if (!r.iocs.empty()) {
        heading("IOCs", color);
        const size_t limit = verbose ? r.iocs.size() : std::min<size_t>(r.iocs.size(), 40);
        for (size_t i = 0; i < limit; ++i) {
            const auto& ioc = r.iocs[i];
            std::string v = ioc.value.size() > 120 ? ioc.value.substr(0, 117) + "..." : ioc.value;
            std::printf("  %-12s %s\n", consoleSafe(ioc.kind).c_str(), consoleSafe(v).c_str());
        }
        if (r.iocs.size() > limit)
            std::printf("  ... %zu more IOCs\n", r.iocs.size() - limit);
    }

    if (verbose && !r.stringsSample.empty()) {
        heading("STRINGS (sample)", color);
        std::printf("  total extracted: %zu\n", r.stringCount);
        for (const auto& s : r.stringsSample) {
            const std::string value = s.value.size() > 120 ? s.value.substr(0, 117) + "..." : s.value;
            std::printf("  %08llX %s %s\n", static_cast<unsigned long long>(s.offset),
                        s.wide ? "U16" : "ASC", consoleSafe(value).c_str());
        }
    }

    if (!r.limitations.empty()) {
        heading("LIMITATIONS", color);
        for (const auto& l : r.limitations) std::printf("  - %s\n", consoleSafe(l).c_str());
    }
    hr(color);
    std::printf("%s\n",
                paint("Static analysis only. No execution, no disassembly. "
                      "Verify findings before acting.", kDim, color).c_str());
    std::printf("Analyzed in %.1f ms at %s\n", r.durationMs, consoleSafe(r.startedUtc).c_str());
}

} // namespace vs
