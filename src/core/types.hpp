#pragma once
// VirusSense - shared analysis model. Static analysis only: samples are never executed.
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vs {

constexpr const char* kVersion = "1.0.0";
constexpr uint64_t kMaxFileSize = 500ull * 1024 * 1024;        // hard input limit
constexpr uint64_t kArchiveUnpackLimit = 200ull * 1024 * 1024; // zip-bomb guard (listing only)

enum class Severity { Info, Low, Medium, High, Critical };
const char* severityName(Severity s);

struct Evidence {
    std::string source;   // module: "pe", "script", "archive", "doc", "ioc", "meta"
    std::string kind;     // scoring bucket: api / rule / ioc / obf / pack / anomaly / script / archive / doc / strings / meta
    std::string title;
    std::string detail;
    int weight = 0;
    Severity severity = Severity::Info;
    std::vector<std::string> tags;
};

struct Ioc {
    std::string kind;
    std::string value;
    std::string source;
};

struct StringRec {
    uint64_t offset = 0;
    std::string value;
    bool wide = false;
};

struct Options {
    size_t minStringLen = 5;
    size_t maxStrings = 60000;
    size_t maxIocStrings = 20000;
    size_t scriptScanLimit = 16ull * 1024 * 1024;
    size_t iocTextLimit = 4ull * 1024 * 1024;
    size_t maxArchiveEntries = 20000;
    bool decodeLayers = true;
    bool color = true;
    bool verbose = false;
    bool quiet = false;
    std::string customRulesPath;
    std::string customRulesSha256;
};

struct FileFacts {
    std::string path;
    std::string name;
    std::string extension; // lowercase, no dot
    uint64_t size = 0;
    std::string md5;
    std::string sha256;
    std::string type;      // machine id: pe, script, zip, rar, 7z, ole, pdf, rtf, pe+zip, data...
    std::string typeLabel; // human label
    std::string scriptLang;
    bool extensionMismatch = false;
    double entropy = 0.0;
};

struct PeSection {
    std::string name;
    uint32_t vsize = 0, vaddr = 0, rawsize = 0, rawptr = 0, chars = 0;
    double entropy = 0.0;
    bool exec = false, write = false, read = false;
    std::vector<std::string> flags;
};

struct PeImport {
    std::string dll;
    std::vector<std::string> funcs; // "FuncName" or "ord123"
};

struct PeInfo {
    bool valid = false;
    std::string error;
    uint16_t machine = 0;
    std::string machineName;
    uint32_t timestamp = 0;
    std::string timestampUtc;
    uint16_t characteristics = 0, dllCharacteristics = 0;
    uint16_t subsystem = 0;
    std::string subsystemName;
    uint64_t imageBase = 0;
    uint32_t entryPointRva = 0;
    uint32_t sizeOfImage = 0, sizeOfHeaders = 0;
    bool pe32plus = false;
    std::vector<PeSection> sections;
    std::vector<PeImport> imports;
    std::vector<std::string> exports;
    std::string exportName;
    std::string imphash;
    bool dotNet = false;
    std::string clrVersion;
    uint32_t tlsCallbacks = 0;
    uint64_t overlaySize = 0;
    double overlayEntropy = 0.0;
    std::string pdbPath;
    bool aslr = false, dep = false, cfg = false;
    bool richHeader = false;
    std::vector<std::string> notes;
};

struct ScriptInfo {
    std::string language;
    size_t lineCount = 0;
    double entropy = 0.0;
    bool scanTruncated = false;
    size_t decodedLayers = 0;
    std::vector<std::string> decodedNotes;
    std::vector<std::string> commands;
};

struct ArchiveEntry {
    std::string name;
    uint64_t size = 0, compSize = 0;
    uint32_t crc = 0;
    uint16_t method = 0;
    bool encrypted = false, directory = false;
    double nameEntropy = 0.0;
    uint64_t localOffset = 0; // ZIP only: local header offset for deferred reads
    std::vector<std::string> flags;
};

struct ArchiveInfo {
    std::string format;
    std::vector<ArchiveEntry> entries;
    uint64_t totalUncompressed = 0;
    bool listingComplete = true;
    bool encrypted = false;
    bool solid = false;
    size_t nestedCount = 0, execCount = 0, scriptCount = 0;
    bool hasVba = false, isOoxml = false;
    std::vector<std::string> notes;
};

struct DocInfo {
    std::string kind; // ooxml / ole / pdf / rtf
    std::vector<std::string> macroModules;
    std::vector<std::string> autoExec;
    std::vector<std::string> macroSnippets;
    std::vector<std::string> streams;
    std::vector<std::string> pdfFlags;
    std::vector<std::string> rtfFlags;
    std::vector<std::string> externalTargets;
    std::vector<std::string> notes;
};

struct RuleHit {
    std::string id, family, description;
    int weight = 0;
    Severity severity = Severity::Info;
    std::vector<size_t> evidence; // indices into AnalysisResult::evidence
};

struct ScoreBreakdown {
    int raw = 0;
    std::vector<std::pair<std::string, int>> cappedByKind;
    int total = 0;
};

struct RuleIssue {
    size_t ruleIndex = 0;
    std::string id;
    std::string code;
    std::string message;
};

struct RuleCoverage {
    size_t ruleIndex = 0;
    std::string id;
    bool matched = false;
    size_t matchedEvidence = 0;
};

struct AnalysisResult {
    FileFacts file;
    Options opts;
    std::optional<PeInfo> pe;
    std::optional<ScriptInfo> script;
    std::optional<ArchiveInfo> archive;
    std::optional<DocInfo> doc;
    std::vector<Evidence> evidence;
    std::vector<Ioc> iocs;
    size_t stringCount = 0;
    std::vector<StringRec> stringsSample;
    std::vector<RuleHit> rules;
    std::vector<RuleIssue> ruleIssues;
    std::vector<RuleCoverage> ruleCoverage;
    int score = 0;
    std::string verdict = "low";
    std::vector<std::string> behaviors;
    ScoreBreakdown breakdown;
    double durationMs = 0.0;
    std::string startedUtc;
    std::vector<std::string> limitations;
};

Evidence* addEvidence(AnalysisResult& r, const std::string& source, const std::string& kind,
                      const std::string& title, const std::string& detail, int weight,
                      Severity sev, std::vector<std::string> tags);

const char* verdictFromScore(int score);
std::string toLowerAscii(std::string s);
bool iequals(const std::string& a, const std::string& b);
bool endsWith(const std::string& s, const std::string& suffix);
std::string formatBytes(uint64_t n);
std::string utcNowIso8601();
std::string timestampToUtc(uint32_t unixTime);

} // namespace vs
