// VirusSense - offline static malware triage.
// The sample is only read as bytes: never executed, never extracted to disk.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <new>
#include <regex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "cli_api.hpp"
#include "core/entropy.hpp"
#include "core/file_type.hpp"
#include "core/hashing.hpp"
#include "core/scoring.hpp"
#include "core/strings.hpp"
#include "core/types.hpp"
#include "intel/ioc_patterns.hpp"
#include "intel/rule_db.hpp"
#include "intel/custom_rules.hpp"
#include "intel/understanding.hpp"
#include "intel/rule_insights.hpp"
#include "parsers/archive_parser.hpp"
#include "parsers/doc_parser.hpp"
#include "parsers/pe_parser.hpp"
#include "parsers/pe_deep.hpp"
#include "parsers/script_parser.hpp"
#include "report/console_report.hpp"
#include "report/json_report.hpp"
#include "report/markdown_report.hpp"
#include "report/html_report.hpp"

namespace {

void usage(std::FILE* out) {
    std::fprintf(out,
        "VirusSense %s - offline static malware triage (no execution, user mode)\n"
        "\n"
        "Usage: virussense <file> [options]\n"
        "\n"
        "Options:\n"
        "  --json <path>       write JSON report ('-' for stdout)\n"
        "  --md, --markdown <path>\n"
        "                      write Markdown report ('-' for stdout)\n"
        "  --html <path>       write self-contained HTML report ('-' for stdout)\n"
        "  --explain           print a plain-language Understanding Mode report\n"
        "  --rules <path>      load custom JSON detection rules\n"
        "  --no-color          disable ANSI colors\n"
        "  --verbose, -v       full findings, imports, strings, entries\n"
        "  --quiet, -q         one-line verdict only\n"
        "  --no-decode         disable base64/char-array deobfuscation layer\n"
        "  --strings <n>       max strings to extract (default 60000)\n"
        "  --min-len <n>       min string length, 2..4096 (default 5)\n"
        "  --scan-limit <mb>   script scan limit in MB (default 16)\n"
        "  --max-entries <n>   max archive entries listed (default 20000)\n"
        "  --help, -h          this help\n"
        "  --version, -V       version\n"
        "\n"
        "Limits: input <= 500 MB; archive listing only (200 MB unpack guard).\n"
        "Exit codes: 0 low, 1 medium, 2 high, 3 critical, 4 usage error,\n"
        "            10 I/O error, 11 file too large.\n"
        "\n"
        "Supported: PE (exe/dll/sys/scr), scripts (bat/cmd/ps1/py/js/vbs/hta),\n"
        "           ZIP/RAR/7z archives, DOC/XLS macros, OOXML, PDF, RTF.\n",
        vs::kVersion);
}

struct Cli {
    std::string file;
    std::string jsonPath;
    std::string mdPath;
    std::string htmlPath;
    std::vector<CustomRule> customRules;
    vs::Options opts;
    bool help = false;
    bool version = false;
    bool noColor = false;
    bool explain = false;
};

constexpr size_t kHardMaxStrings = 1000000;
constexpr size_t kHardMaxStringLen = 4096;
constexpr size_t kMinStringLen = 2;
constexpr size_t kHardMaxArchiveEntries = 20000;
constexpr size_t kBytesPerMegabyte = 1024 * 1024;

bool parseSize(const char* s, size_t& out) {
    if (!s || !s[0]) return false;
    for (const char* p = s; *p; ++p)
        if (*p < '0' || *p > '9') return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(s, &end, 10);
    if (errno == ERANGE || !end || *end || v == 0 ||
        v > static_cast<unsigned long long>(std::numeric_limits<size_t>::max()))
        return false;
    out = static_cast<size_t>(v);
    return true;
}

#ifdef _WIN32
int ordinalCompareIgnoreCase(const std::wstring& a, const std::wstring& b) {
    if (a.size() > static_cast<size_t>(INT_MAX) ||
        b.size() > static_cast<size_t>(INT_MAX))
        return 0; // API-error sentinel: fail closed
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
                                b.data(), static_cast<int>(b.size()), TRUE);
}

// FileCaseSensitiveInfo is value 23 in the stable Windows handle-info enum.
// Some SDK target macros hide the enumerator even though the API is available.
constexpr FILE_INFO_BY_HANDLE_CLASS kFileCaseSensitiveInfoClass =
    static_cast<FILE_INFO_BY_HANDLE_CLASS>(23);
constexpr ULONG kFileCaseSensitiveDirectoryFlag = 0x00000001;

bool missingWindowsPathAlias(const std::filesystem::path& a,
                             const std::filesystem::path& b) {
    const int comparison = ordinalCompareIgnoreCase(a.native(), b.native());
    if (comparison == 0) return true;
    if (comparison != CSTR_EQUAL) return false;

    std::error_code ec;
    const bool parentsEquivalent =
        std::filesystem::equivalent(a.parent_path(), b.parent_path(), ec);
    if (ec) return true;
    if (!parentsEquivalent) return false;

    const std::wstring finalA = a.filename().native();
    const std::wstring finalB = b.filename().native();
    if (finalA == finalB) return true;
    // Exact final equality was handled above. If the full paths folded equal
    // but final names do not, the result is inconsistent; fail closed.
    // Case-only differences still depend on the parent's case sensitivity.
    if (ordinalCompareIgnoreCase(finalA, finalB) != CSTR_EQUAL) return true;

    const std::filesystem::path& parent = a.parent_path();
    if (parent.empty()) return true;
    HANDLE handle = CreateFileW(parent.c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return true;
    FILE_CASE_SENSITIVE_INFO info{};
    const BOOL ok = GetFileInformationByHandleEx(handle, kFileCaseSensitiveInfoClass,
                                                 &info, sizeof(info));
    CloseHandle(handle);
    if (!ok) return true;
    return (info.Flags & kFileCaseSensitiveDirectoryFlag) == 0;
}
#endif

bool samePath(const std::string& a, const std::string& b) {
    if (a == b) return true;
    std::error_code ec;
    const auto pa = std::filesystem::absolute(std::filesystem::path(a), ec);
    if (ec) return true; // fail closed: an alias cannot be ruled out
    const auto pb = std::filesystem::absolute(std::filesystem::path(b), ec);
    if (ec) return true;
    const auto ca = std::filesystem::weakly_canonical(pa, ec);
    if (ec) return true;
    const auto cb = std::filesystem::weakly_canonical(pb, ec);
    if (ec) return true;
    if (ca == cb) return true;

    std::error_code equivalentEc;
    const bool equivalent = std::filesystem::equivalent(ca, cb, equivalentEc);
    if (!equivalentEc) return equivalent;
    if (equivalentEc == std::errc::no_such_file_or_directory) {
#ifdef _WIN32
        // Use Unicode ordinal case folding and the parent directory's actual
        // case-sensitivity instead of assuming every Windows directory folds case.
        return missingWindowsPathAlias(ca, cb);
#else
        // A missing final component cannot be a hard-link alias on POSIX.
        return false;
#endif
    }
    return true;
}

bool parseArgs(int argc, char** argv, Cli& cli) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&](const char* name) -> const char* {
            if (i + 1 >= argc || (argv[i + 1][0] == '-' && argv[i + 1][1] != '\0')) {
                std::fprintf(stderr, "error: %s requires a value\n", name);
                return nullptr;
            }
            return argv[++i];
        };
        if (a == "--help" || a == "-h") cli.help = true;
        else if (a == "--version" || a == "-V") cli.version = true;
        else if (a == "--no-color") cli.noColor = true;
        else if (a == "--verbose" || a == "-v") cli.opts.verbose = true;
        else if (a == "--quiet" || a == "-q") cli.opts.quiet = true;
        else if (a == "--no-decode") cli.opts.decodeLayers = false;
        else if (a == "--explain") cli.explain = true;
        else if (a == "--json") {
            const char* v = next("--json");
            if (!v || !*v) return false;
            cli.jsonPath = v;
        }
        else if (a.rfind("--json=", 0) == 0) {
            cli.jsonPath = a.substr(7);
            if (cli.jsonPath.empty()) return false;
        }
        else if (a == "--md" || a == "--markdown") {
            const char* v = next("--md");
            if (!v || !*v) return false;
            cli.mdPath = v;
        }
        else if (a.rfind("--md=", 0) == 0) {
            cli.mdPath = a.substr(5);
            if (cli.mdPath.empty()) return false;
        }
        else if (a.rfind("--markdown=", 0) == 0) {
            cli.mdPath = a.substr(11);
            if (cli.mdPath.empty()) return false;
        }
        else if (a == "--html") {
            const char* v = next("--html");
            if (!v || !*v) return false;
            cli.htmlPath = v;
        }
        else if (a.rfind("--html=", 0) == 0) {
            cli.htmlPath = a.substr(7);
            if (cli.htmlPath.empty()) return false;
        }
        else if (a == "--rules") {
            const char* v = next("--rules");
            if (!v || !*v) return false;
            cli.opts.customRulesPath = v;
        }
        else if (a.rfind("--rules=", 0) == 0) {
            cli.opts.customRulesPath = a.substr(8);
            if (cli.opts.customRulesPath.empty()) return false;
        }
        else if (a == "--strings") {
            const char* v = next("--strings");
            size_t n = 0;
            if (!v || !parseSize(v, n) || n > kHardMaxStrings) return false;
            cli.opts.maxStrings = n;
        }
        else if (a == "--min-len") {
            const char* v = next("--min-len");
            size_t n = 0;
            if (!v || !parseSize(v, n)) return false;
            if (n < kMinStringLen || n > kHardMaxStringLen) {
                std::fprintf(stderr, "error: --min-len must be between 2 and 4096\n");
                return false;
            }
            cli.opts.minStringLen = n;
        }
        else if (a == "--scan-limit") {
            const char* v = next("--scan-limit");
            size_t n = 0;
            if (!v || !parseSize(v, n) || n > vs::kMaxFileSize / kBytesPerMegabyte) return false;
            cli.opts.scriptScanLimit = n * kBytesPerMegabyte;
        }
        else if (a == "--max-entries") {
            const char* v = next("--max-entries");
            size_t n = 0;
            if (!v || !parseSize(v, n) || n > kHardMaxArchiveEntries) return false;
            cli.opts.maxArchiveEntries = n;
        }
        else if (!a.empty() && a[0] == '-') {
            std::fprintf(stderr, "error: unknown option '%s'\n", a.c_str());
            return false;
        } else {
            if (!cli.file.empty()) {
                std::fprintf(stderr, "error: only one input file is supported\n");
                return false;
            }
            cli.file = a;
        }
    }
    return true;
}

// Returns: 0 ok, 10 io error, 11 too large.
int loadFile(const std::string& path, std::vector<uint8_t>& data) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        std::fprintf(stderr, "error: cannot open '%s'\n", path.c_str());
        return 10;
    }
    const std::streamoff sz = in.tellg();
    if (sz < 0) {
        std::fprintf(stderr, "error: cannot determine size of '%s'\n", path.c_str());
        return 10;
    }
    if (static_cast<uint64_t>(sz) > vs::kMaxFileSize) {
        std::fprintf(stderr, "error: file is %s - exceeds the 500 MB input limit\n",
                     vs::formatBytes(static_cast<uint64_t>(sz)).c_str());
        return 11;
    }
    in.seekg(0);
    try {
        data.resize(static_cast<size_t>(sz));
    } catch (const std::bad_alloc&) {
        std::fprintf(stderr, "error: not enough memory to read '%s'\n", path.c_str());
        return 10;
    } catch (const std::length_error&) {
        std::fprintf(stderr, "error: input is too large to read '%s'\n", path.c_str());
        return 11;
    }
    size_t total = 0;
    while (total < data.size()) {
        if (vs::analysisCancellationRequested()) return 20;
        const size_t chunk = std::min<size_t>(1024u * 1024u, data.size() - total);
        in.read(reinterpret_cast<char*>(data.data() + total),
                static_cast<std::streamsize>(chunk));
        const std::streamsize received = in.gcount();
        if (received <= 0 || static_cast<size_t>(received) != chunk) {
            std::fprintf(stderr, "error: read failure on '%s'\n", path.c_str());
            return 10;
        }
        total += static_cast<size_t>(received);
    }
    return 0;
}

bool loadCustomRulesConfiguration(Cli& cli, std::string& error) {
    cli.customRules.clear();
    cli.opts.customRulesSha256.clear();
    if (cli.opts.customRulesPath.empty()) return true;

    std::ifstream in(cli.opts.customRulesPath, std::ios::binary | std::ios::ate);
    if (!in) {
        error = "cannot open custom rules file '" + cli.opts.customRulesPath + "'";
        return false;
    }
    const std::streamoff size = in.tellg();
    if (size < 0 || size > 1024 * 1024) {
        error = "custom rules file must be readable and no larger than 1 MiB";
        return false;
    }
    std::string text(static_cast<size_t>(size), '\0');
    in.seekg(0);
    if (size > 0) {
        in.read(text.data(), static_cast<std::streamsize>(size));
        if (!in) {
            error = "failed while reading custom rules file";
            return false;
        }
    }
    cli.opts.customRulesSha256 = vs::sha256Hex(
        reinterpret_cast<const uint8_t*>(text.data()), text.size());
    if (!parseCustomRules(text, cli.customRules, error)) return false;
    return true;
}

bool interestingString(const std::string& s) {
    static const char* k[] = {"://", "\\\\", ".exe", ".dll", "Software\\", "powershell",
                              "http", "wallet", "token", "Startup", "\\Run", "cmd", "script"};
    const std::string low = vs::toLowerAscii(s);
    for (const char* p : k)
        if (low.find(vs::toLowerAscii(p)) != std::string::npos) return true;
    return false;
}

bool writeReport(const std::string& path, const std::string& content,
                 const std::string& inputPath) {
    if (content.size() > static_cast<size_t>(std::numeric_limits<std::streamsize>::max()))
        return false;
    if (path == "-") {
        if (!content.empty() && std::fwrite(content.data(), 1, content.size(), stdout) != content.size())
            return false;
        return std::fputc('\n', stdout) != EOF && std::fflush(stdout) == 0;
    }
    if (samePath(path, inputPath)) {
        std::fprintf(stderr, "error: report path must not overwrite the input sample\n");
        return false;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::fprintf(stderr, "error: cannot write report '%s'\n", path.c_str());
        return false;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    if (!out.good()) {
        std::fprintf(stderr, "error: failed to write report '%s'\n", path.c_str());
        return false;
    }
    return true;
}

} // namespace

#ifdef VIRUSSENSE_NO_MAIN
int virusSenseCliMain(int argc, char** argv, const vs::AnalysisCancellationToken& cancellation) {
#else
int main(int argc, char** argv) {
    const vs::AnalysisCancellationToken cancellation = nullptr;
#endif
    vs::AnalysisCancellationScope cancellationScope(cancellation);
    (void)cancellationScope;
    const auto cancellationRequested = []() {
        return vs::analysisCancellationRequested();
    };
    Cli cli;
    if (!parseArgs(argc, argv, cli)) {
        usage(stderr);
        return 4;
    }
    if (cli.help) { usage(stdout); return 0; }
    if (cli.version) { std::printf("VirusSense %s\n", vs::kVersion); return 0; }
    if (cli.file.empty()) { usage(stderr); return 4; }
    if (cli.explain && (cli.jsonPath == "-" || cli.mdPath == "-" || cli.htmlPath == "-")) {
        std::fprintf(stderr, "error: --explain cannot be combined with a stdout report\n");
        return 4;
    }
    if (!cli.opts.customRulesPath.empty() &&
        (samePath(cli.opts.customRulesPath, cli.file) ||
         (!cli.jsonPath.empty() && samePath(cli.opts.customRulesPath, cli.jsonPath)) ||
         (!cli.mdPath.empty() && samePath(cli.opts.customRulesPath, cli.mdPath)) ||
         (!cli.htmlPath.empty() && samePath(cli.opts.customRulesPath, cli.htmlPath)))) {
        std::fprintf(stderr, "error: custom rules path must differ from the input and every report path\n");
        return 10;
    }
    std::string rulesError;
    if (!loadCustomRulesConfiguration(cli, rulesError)) {
        std::fprintf(stderr, "error: %s\n", rulesError.c_str());
        return 4;
    }
    if ((!cli.jsonPath.empty() && samePath(cli.jsonPath, cli.file)) ||
        (!cli.mdPath.empty() && samePath(cli.mdPath, cli.file)) ||
        (!cli.htmlPath.empty() && samePath(cli.htmlPath, cli.file))) {
        std::fprintf(stderr, "error: report path must not overwrite the input sample\n");
        return 10;
    }
    if ((!cli.jsonPath.empty() && !cli.mdPath.empty() && samePath(cli.jsonPath, cli.mdPath)) ||
        (!cli.jsonPath.empty() && !cli.htmlPath.empty() && samePath(cli.jsonPath, cli.htmlPath)) ||
        (!cli.mdPath.empty() && !cli.htmlPath.empty() && samePath(cli.mdPath, cli.htmlPath))) {
        std::fprintf(stderr, "error: JSON, Markdown, and HTML report paths must differ\n");
        return 10;
    }

    vs::enableWindowsVtMode();
    cli.opts.color = !cli.noColor && vs::stdoutIsTty();

    std::vector<uint8_t> data;
    const int loadRc = loadFile(cli.file, data);
    if (loadRc != 0) return loadRc;
    if (cancellationRequested()) return 20;

    const auto t0 = std::chrono::steady_clock::now();
    vs::AnalysisResult r;
    r.opts = cli.opts;
    r.startedUtc = vs::utcNowIso8601();

    vs::FileFacts& f = r.file;
    f.path = cli.file;
    const size_t slash = cli.file.find_last_of("/\\");
    f.name = slash == std::string::npos ? cli.file : cli.file.substr(slash + 1);
    const size_t dot = f.name.find_last_of('.');
    if (dot != std::string::npos && dot + 1 < f.name.size())
        f.extension = vs::toLowerAscii(f.name.substr(dot + 1));
    f.size = data.size();

    vs::classifyFile(data.data(), data.size(), f);
    f.md5 = vs::md5Hex(data.data(), data.size());
    if (cancellationRequested()) return 20;
    f.sha256 = vs::sha256Hex(data.data(), data.size());
    if (cancellationRequested()) return 20;
    f.entropy = vs::shannonEntropy(data.data(), data.size());
    if (cancellationRequested()) return 20;

    static const std::regex reDoubleExt(
        R"(\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|pptm|dotm|xltm|dot|xlt|jpe?g|png|gif|txt|rtf|mp3|mp4|avi|csv)\.(exe|scr|bat|cmd|ps1|psm1|py|vbs|vbe|js|jse|com|pif|hta|dll|wsf|wsh|sh|lnk)$)",
        std::regex::icase | std::regex::optimize);
    const bool doubleExtension = std::regex_search(f.name, reDoubleExt);
    if (doubleExtension) f.extensionMismatch = true;
    if (f.extensionMismatch) {
        vs::addEvidence(r, "meta", "meta", "Extension does not match content",
                        "file is '" + f.typeLabel + "' but named *." + f.extension +
                            " - masquerading",
                        6, vs::Severity::High, {"meta:mismatch"});
    }
    if (doubleExtension) {
        vs::addEvidence(r, "meta", "meta", "Double extension in filename", f.name, 5,
                        vs::Severity::Medium, {"meta:double_ext"});
    }

    const std::string& t = f.type;
    if (t == "pe" || t == "pe+zip") {
        vs::analyzePe(data.data(), data.size(), cli.opts, r);
        vs::analyzePeDeep(data.data(), data.size(), cli.opts, r);
    }
    if (t == "zip" || t == "pe+zip" || t == "rar" || t == "7z")
        vs::analyzeArchive(data.data(), data.size(), f, cli.opts, r);
    if (t == "script")
        vs::analyzeScript(data.data(), data.size(), f, cli.opts, r);
    if (t == "ole" || t == "pdf" || t == "rtf")
        vs::analyzeDoc(data.data(), data.size(), f, cli.opts, r);
    if (t == "zip" && r.archive &&
        (vs::isOoxmlExt(f.extension) || r.archive->hasVba || r.archive->isOoxml))
        vs::analyzeDoc(data.data(), data.size(), f, cli.opts, r);
    if (cancellationRequested()) return 20;

    // Strings + IOC for binary formats (scripts are scanned as text directly).
    if (t == "pe" || t == "pe+zip" || t == "ole" || t == "pdf" || t == "rtf" || t == "data" ||
        t == "elf" || t == "macho" || t == "cab" || t == "gzip") {
        auto strs = vs::extractStrings(data.data(), data.size(), cli.opts.minStringLen,
                                       cli.opts.maxStrings);
        r.stringCount = strs.size();
        vs::scanStringsForIocs(strs, t, r);
        std::vector<bool> selected(strs.size(), false);
        for (size_t i = 0; i < strs.size() && r.stringsSample.size() < 40; ++i) {
            if ((i & 0xFFF) == 0 && cancellationRequested()) return 20;
            if (!interestingString(strs[i].value)) continue;
            r.stringsSample.push_back(strs[i]);
            selected[i] = true;
        }
        for (size_t i = 0; i < strs.size() && r.stringsSample.size() < 40; ++i) {
            if ((i & 0xFFF) == 0 && cancellationRequested()) return 20;
            if (!selected[i]) r.stringsSample.push_back(strs[i]);
        }
        if (t == "data" && f.entropy > 7.2 && data.size() > 1024) {
            vs::addEvidence(r, "meta", "pack", "High overall entropy",
                            "entropy=" + std::to_string(f.entropy).substr(0, 5) +
                                " - packed/encrypted blob",
                            3, vs::Severity::Low, {"pack:high_entropy"});
        }
        if (t == "elf" || t == "macho")
            r.limitations.push_back("ELF/Mach-O: strings/IOC analysis only in this build.");
    }

    if (cancellationRequested()) return 20;
    vs::evaluateRules(r);
    vs::RuleInsightsResult ruleInsights = vs::analyzeRuleInsights(r, cli.customRules);
    if (!ruleInsights.success) {
        std::fprintf(stderr, "error: %s\n", ruleInsights.error.c_str());
        return 10;
    }
    r.ruleIssues = std::move(ruleInsights.issues);
    r.ruleCoverage = std::move(ruleInsights.coverage);
    if (!vs::evaluateCustomRules(r, cli.customRules)) {
        std::fprintf(stderr, "error: custom rule evaluation exceeded its safety budget; partial results discarded\n");
        return 10;
    }
    vs::computeScore(r);
    if (cancellationRequested()) return 20;

    const auto t1 = std::chrono::steady_clock::now();
    r.durationMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

    const bool reportToStdout = cli.jsonPath == "-" || cli.mdPath == "-" || cli.htmlPath == "-";
    if (!reportToStdout && !cli.explain) {
        if (cli.opts.quiet) {
            std::printf("score=%d verdict=%s file=%s\n", r.score, r.verdict.c_str(),
                        vs::consoleSafeText(f.path).c_str());
        } else {
            vs::printConsoleReport(r, cli.opts.color, cli.opts.verbose);
        }
    }
    bool reportsOk = true;
    if (!cli.jsonPath.empty() && !writeReport(cli.jsonPath, vs::buildJsonReport(r), cli.file))
        reportsOk = false;
    if (!cli.mdPath.empty() && !writeReport(cli.mdPath, vs::buildMarkdownReport(r), cli.file))
        reportsOk = false;
    if (!cli.htmlPath.empty() && !writeReport(cli.htmlPath, vs::buildHtmlReport(r), cli.file))
        reportsOk = false;
    if (!reportsOk) return 10;
    if (cli.explain) {
        const std::string explanation = vs::buildUnderstandingText(r);
        if (!explanation.empty() &&
            std::fwrite(explanation.data(), 1, explanation.size(), stdout) != explanation.size())
            return 10;
        if (std::fflush(stdout) != 0) return 10;
    }

    if (r.verdict == "critical") return 3;
    if (r.verdict == "high") return 2;
    if (r.verdict == "medium") return 1;
    return 0;
}
