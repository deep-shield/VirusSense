#include "intel/behavior_map.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace vs {
namespace {

// Input scans are bounded as well as the public output. These limits are
// deliberately larger than the normal parser output, but prevent malformed or
// synthetic AnalysisResult objects from causing unbounded work.
constexpr size_t kMaxMappings = 128;
constexpr size_t kMaxEvidenceRefs = 32;
constexpr size_t kMaxRefsPerClass = kMaxEvidenceRefs;
constexpr size_t kMaxRuleRefs = 8;
constexpr size_t kMaxEvidenceScan = 8192;
constexpr size_t kMaxRuleScan = 8192;
constexpr size_t kMaxRuleObservations = 16384;
constexpr size_t kMaxImportRecords = 8192;
constexpr size_t kMaxImportFunctions = 8192;
constexpr size_t kMaxRuleEvidenceScan = 256;
constexpr size_t kMaxTagsPerEvidence = 64;
constexpr size_t kMaxTagScanPerEvidence = 256;
constexpr size_t kMaxTagsPerSignal = 128;
constexpr size_t kMaxApisPerSignal = 32;
constexpr size_t kMaxTextBytes = 4096;
constexpr size_t kMaxTokenBytes = 128;
constexpr size_t kMaxTagBytes = 256;
constexpr size_t kMaxRuleKeyBytes = 256;
constexpr size_t kMaxDisplayBytes = 160;
constexpr size_t kMaxRefBytes = 512;
constexpr size_t kMaxGenericIdStem = 96;

std::string lowerAsciiBounded(const std::string& value, size_t cap) {
    const size_t n = std::min(value.size(), cap);
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        char c = value[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        out.push_back(c);
    }
    return out;
}

std::string boundedDisplay(const std::string& value, size_t cap) {
    const size_t n = std::min(value.size(), cap);
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(value[i]);
        // Keep evidence refs on one line, including refs made from input text.
        out.push_back((c < 0x20 || c == 0x7f) ? ' ' : value[i]);
    }
    return out;
}

bool hasPrefix(const std::string& value, const char* prefix) {
    return value.rfind(prefix, 0) == 0;
}

std::string normalizeTag(const std::string& tag) {
    if (tag.empty() || tag.size() > kMaxTagBytes) return {};
    return lowerAsciiBounded(tag, tag.size());
}

std::string normalizeKey(const std::string& value) {
    if (value.empty() || value.size() > kMaxRuleKeyBytes) return {};
    return lowerAsciiBounded(value, value.size());
}

struct ApiSignal {
    const char* name;
    const char* tag;
    bool scriptName = false;
    bool exfil = false;
};

// This is a fallback for results whose API evidence has no tags. Normal parser
// output already carries these tags; the names mirror the existing API intel.
const std::vector<ApiSignal>& apiCatalog() {
    static const std::vector<ApiSignal> value = {
        // Process injection and memory manipulation.
        {"VirtualAlloc", "api:alloc"},
        {"VirtualAllocEx", "api:alloc"},
        {"VirtualProtect", "api:protect"},
        {"VirtualProtectEx", "api:protect"},
        {"WriteProcessMemory", "api:write_mem"},
        {"ReadProcessMemory", "api:read_mem"},
        {"CreateRemoteThread", "api:remote_thread"},
        {"CreateRemoteThreadEx", "api:remote_thread"},
        {"NtCreateThreadEx", "api:remote_thread"},
        {"RtlCreateUserThread", "api:remote_thread"},
        {"QueueUserAPC", "api:apc"},
        {"NtQueueApcThread", "api:apc"},
        {"SetThreadContext", "api:set_context"},
        {"GetThreadContext", "api:set_context"},
        {"ResumeThread", "api:set_context"},
        {"SuspendThread", "api:set_context"},
        {"NtUnmapViewOfSection", "api:unmap"},
        {"ZwUnmapViewOfSection", "api:unmap"},
        {"NtMapViewOfSection", "api:map_view"},
        {"ZwMapViewOfSection", "api:map_view"},
        {"MapViewOfFile", "api:map_view"},
        {"CreateFileMapping", "api:map_view"},
        {"OpenProcess", "api:open_process"},
        {"NtOpenProcess", "api:open_process"},

        // Network APIs and indicators.
        {"InternetOpen", "net:http"},
        {"InternetOpenUrl", "net:http"},
        {"InternetConnect", "net:http"},
        {"HttpOpenRequest", "net:http"},
        {"HttpSendRequest", "net:http"},
        {"InternetReadFile", "net:http"},
        {"InternetWriteFile", "net:http", false, true},
        {"WinHttpOpen", "net:http"},
        {"WinHttpConnect", "net:http"},
        {"WinHttpOpenRequest", "net:http"},
        {"WinHttpSendRequest", "net:http"},
        {"WinHttpReceiveResponse", "net:http"},
        {"WinHttpReadData", "net:http"},
        {"URLDownloadToFile", "net:download"},
        {"URLDownloadToCacheFile", "net:download"},
        {"WSAStartup", "net:socket"},
        {"socket", "net:socket"},
        {"connect", "net:socket"},
        {"WSAConnect", "net:socket"},
        {"send", "net:socket", false, true},
        {"recv", "net:socket"},
        {"WSASend", "net:socket", false, true},
        {"WSARecv", "net:socket"},
        {"bind", "net:listen"},
        {"listen", "net:listen"},
        {"accept", "net:listen"},
        {"gethostbyname", "net:dns"},
        {"getaddrinfo", "net:dns"},
        {"DnsQuery", "net:dns"},
        {"InternetCrackUrl", "net:http"},

        // Command execution and dynamic loading.
        {"ShellExecute", "exec:shell"},
        {"ShellExecuteEx", "exec:shell"},
        {"WinExec", "exec:shell"},
        {"CreateProcess", "exec:createprocess"},
        {"CreateProcessAsUser", "exec:createprocess"},
        {"CreateProcessWithLogonW", "exec:createprocess"},
        {"LoadLibrary", "exec:loadlib"},
        {"LoadLibraryEx", "exec:loadlib"},
        {"GetProcAddress", "exec:loadlib"},
        {"LdrLoadDll", "exec:loadlib"},
        {"system", "exec:shell"},
        {"CreatePipe", "exec:pipe"},
        {"PeekNamedPipe", "exec:pipe"},

        // Anti-analysis APIs.
        {"IsDebuggerPresent", "anti:debug"},
        {"CheckRemoteDebuggerPresent", "anti:debug"},
        {"NtQueryInformationProcess", "anti:debug"},
        {"NtSetInformationThread", "anti:debug"},
        {"OutputDebugString", "anti:debug"},
        {"SetUnhandledExceptionFilter", "anti:debug"},
        {"NtDelayExecution", "anti:sandbox"},
        {"GetTickCount", "anti:sandbox"},
        {"QueryPerformanceCounter", "anti:sandbox"},
        {"GetLastInputInfo", "anti:sandbox"},
        {"GetCursorPos", "anti:sandbox"},
        {"GlobalMemoryStatusEx", "anti:vm"},
        {"GetDiskFreeSpaceEx", "anti:vm"},
        {"GetSystemFirmwareTable", "anti:vm"},

        // Persistence and service APIs.
        {"RegSetValueEx", "persist:reg"},
        {"RegCreateKeyEx", "persist:reg"},
        {"RegOpenKeyEx", "persist:reg"},
        {"RegDeleteValue", "persist:reg"},
        {"RegDeleteKey", "persist:reg"},
        {"OpenSCManager", "persist:service"},
        {"CreateService", "persist:service"},
        {"OpenService", "persist:service"},
        {"StartService", "persist:service"},
        {"ChangeServiceConfig", "persist:service"},
        {"DeleteService", "persist:service"},
        {"ControlService", "persist:service"},

        // Sensitive data access primitives.
        {"GetClipboardData", "steal:clipboard"},
        {"SetClipboardData", "steal:clipboard"},
        {"OpenClipboard", "steal:clipboard"},
        {"BitBlt", "steal:screen"},
        {"GetDC", "steal:screen"},
        {"GetDesktopWindow", "steal:screen"},
        {"CreateCompatibleDC", "steal:screen"},
        {"CreateCompatibleBitmap", "steal:screen"},

        // Script and command names seen in script evidence. The scriptName
        // flag supplies context only; it does not assert malicious intent.
        {"powershell", "exec:shell", true},
        {"powershell.exe", "exec:shell", true},
        {"cmd.exe", "exec:shell", true},
        {"wscript.exe", "exec:shell", true},
        {"cscript.exe", "exec:shell", true},
        {"mshta.exe", "exec:shell", true},
        {"rundll32.exe", "exec:shell", true},
        {"python.exe", "exec:shell", true},
        {"wscript.shell", "exec:shell", true},
        {"shell.application", "exec:shell", true},
        {"activexobject", "exec:shell", true},
        {"adodb.stream", "net:download", true},
        {"msxml2.xmlhttp", "net:http", true},
        {"winhttp.winhttprequest", "net:http", true},
        {"urlmon", "net:download", true},
        {"frombase64string", "obf:base64", true},
        {"invoke-expression", "exec:shell", true},
        {"invoke-webrequest", "net:download", true},
        {"downloadstring", "net:download", true},
        {"downloadfile", "net:download", true},
        {"requests.post", "net:http", true, true},
        {"invoke-mimikatz", "cred:lsass", true},
        {"amsiscanbuffer", "anti:amsi", true},
        {"amsiinitfailed", "anti:amsi", true}
    };
    return value;
}

const std::map<std::string, const ApiSignal*>& apiIndex() {
    static const std::map<std::string, const ApiSignal*> value = [] {
        std::map<std::string, const ApiSignal*> index;
        for (const auto& api : apiCatalog()) {
            index.emplace(lowerAsciiBounded(api.name, kMaxTokenBytes), &api);
        }
        return index;
    }();
    return value;
}

std::string apiKey(const ApiSignal& api) {
    return lowerAsciiBounded(api.name, kMaxTokenBytes);
}

const ApiSignal* lookupApiToken(const std::string& token) {
    if (token.empty() || token.size() > kMaxTokenBytes) return nullptr;
    auto it = apiIndex().find(token);
    if (it != apiIndex().end()) return it->second;
    // Import names commonly have an A/W suffix. Try the unsuffixed name only
    // after the complete name has failed, preserving names such as LogonW.
    if (token.size() > 3 && (token.back() == 'a' || token.back() == 'w')) {
        const std::string base = token.substr(0, token.size() - 1);
        it = apiIndex().find(base);
        if (it != apiIndex().end()) return it->second;
    }
    return nullptr;
}

struct BehaviorSpec {
    const char* id;
    const char* name;
    const char* tactic;
    std::vector<std::string> tags;
    std::vector<std::string> apis;
    std::vector<std::string> rules;
};

const std::vector<BehaviorSpec>& behaviorSpecs() {
    static const std::vector<BehaviorSpec> value = {
        {"heuristic:process_injection",
         "Possible process injection or hollowing (heuristic)",
         "Defense Evasion",
         {"api:remote_thread", "api:write_mem", "api:apc", "api:set_context", "api:unmap"},
         {"virtualallocex", "virtualprotectex"},
         {"rat_injection", "process_hollowing"}},
        {"heuristic:command_execution",
         "Possible command execution (heuristic)",
         "Execution",
         {"exec:shell", "exec:createprocess", "exec:loadlib", "exec:shellcode", "exec:lolbin", "exec:pipe"},
         {},
         {"dropper", "backdoor_listener"}},
        {"heuristic:scripting",
         "Possible script or macro behavior (heuristic)",
         "Execution",
         {"context:script", "doc:autoexec", "pdf:js", "pdf:js_exploit", "pdf:launch", "pdf:openaction", "pdf:aa", "pdf:xfa"},
         {},
         {"script_downloader", "macro_autoexec", "pdf_autojs", "dropper"}},
        {"heuristic:obfuscation",
         "Possible obfuscated or encoded content (heuristic)",
         "Defense Evasion",
         {"obf:encoded", "obf:decoded", "obf:base64", "obf:hex", "obf:charcode", "obf:charjoin",
          "obf:concat", "obf:eval", "obf:unescape", "obf:marshal", "obf:compressed",
          "obf:embedded_pe", "obf:hidden", "obf:bypass", "obf:backtick", "obf:reverse",
          "obf:substr", "obf:arith", "obf:longline", "obf:high_entropy", "obf:crypto_string"},
         {},
         {"script_downloader"}},
        {"heuristic:network_communication",
         "Possible network communication or indicator (heuristic)",
         "Command and Control",
         {"net:http", "net:socket", "net:listen", "net:dns", "net:url", "net:ip", "net:domain",
          "net:onion", "net:download", "exfil:webhook"},
         {},
         {"rat_injection", "backdoor_listener", "script_downloader", "exfil_webhook"}},
        {"heuristic:network_download",
         "Possible payload download (heuristic)",
         "Command and Control",
         {"net:download"},
         {},
         {"dropper", "script_downloader"}},
        {"heuristic:credential_access",
         "Possible credential or sensitive-memory access (heuristic)",
         "Credential Access",
         {"cred:lsass", "steal:browser", "steal:wallet", "steal:discord", "steal:ftp",
          "steal:clipboard", "steal:screen", "api:read_mem"},
         {},
         {"stealer_combo", "stealer_single", "lsass_theft"}},
        {"heuristic:persistence",
         "Possible persistence mechanism (heuristic)",
         "Persistence",
         {"persist:run", "persist:startup", "persist:service", "persist:reg", "persist:account"},
         {},
         {"persistence", "backdoor_listener"}},
        {"heuristic:exfiltration",
         "Possible data exfiltration channel (heuristic)",
         "Exfiltration",
         {"exfil:webhook", "exfil:upload"},
         {},
         {"exfil_webhook"}},
        {"heuristic:packing",
         "Possible packing or obfuscated binary layout (heuristic)",
         "Defense Evasion",
         {"pack:upx", "pack:high_entropy", "pack:section", "pack:dynamic_api", "pack:ratio",
          "pack:overlay", "pack:pyinstaller", "anomaly:no_imports"},
         {},
         {"packed_suspicious"}},
        {"heuristic:anti_analysis",
         "Possible anti-analysis technique (heuristic)",
         "Defense Evasion",
         {"anti:debug", "anti:vm", "anti:sandbox", "anti:taskmgr", "anti:amsi", "anti:av", "anti:logs"},
         {},
         {"anti_analysis"}}
    };
    return value;
}

std::set<std::string> knownRuleKeys() {
    std::set<std::string> out;
    for (const auto& spec : behaviorSpecs()) {
        out.insert(spec.rules.begin(), spec.rules.end());
    }
    return out;
}

struct Signal {
    std::string ref;
    std::set<std::string> tags;
    std::set<std::string> explicitTags;
    std::set<std::string> apis;
};

void addTag(Signal& signal, const std::string& tag) {
    const std::string normalized = normalizeTag(tag);
    if (normalized.empty()) return;
    if (signal.tags.find(normalized) == signal.tags.end() &&
        signal.tags.size() >= kMaxTagsPerSignal) return;
    signal.tags.insert(normalized);
}

void addApiToSignal(const ApiSignal* api, Signal& signal, std::set<std::string>& seenApis) {
    if (!api) return;
    const std::string key = apiKey(*api);
    if (key.empty()) return;
    if (signal.apis.find(key) == signal.apis.end() && signal.apis.size() >= kMaxApisPerSignal)
        return;
    if (!signal.apis.insert(key).second) return;
    seenApis.insert(key);
    addTag(signal, api->tag);
    if (api->scriptName) addTag(signal, "context:script");
    if (api->exfil) addTag(signal, "exfil:upload");
}

bool isApiTokenChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == '-';
}

void processApiToken(const std::string& token, bool allowShort, Signal& signal,
                     std::set<std::string>& seenApis) {
    if (token.empty() || token.size() > kMaxTokenBytes) return;
    std::string normalized = token;
    while (!normalized.empty() && normalized.front() == '.') normalized.erase(normalized.begin());
    while (!normalized.empty() && normalized.back() == '.') normalized.pop_back();
    const ApiSignal* api = lookupApiToken(normalized);
    if (!api) return;
    const std::string key = apiKey(*api);
    // Short names such as send/system are ambiguous in prose. They are accepted
    // for API records, imports, simple titles, or explicit script names only.
    if (!allowShort && key.size() < 8 && !api->scriptName) return;
    addApiToSignal(api, signal, seenApis);
}

void extractApisFromText(const std::string& text, bool allowShort, Signal& signal,
                         std::set<std::string>& seenApis) {
    const std::string low = lowerAsciiBounded(text, kMaxTextBytes);
    size_t pos = 0;
    while (pos < low.size()) {
        while (pos < low.size() && !isApiTokenChar(low[pos])) ++pos;
        if (pos >= low.size()) break;
        const size_t start = pos;
        while (pos < low.size() && isApiTokenChar(low[pos])) ++pos;
        const std::string token = low.substr(start, pos - start);
        if (token.empty() || token.size() > kMaxTokenBytes) continue;
        processApiToken(token, allowShort, signal, seenApis);
        // Also recognize qualified names such as example.requests.post and
        // DLL prefixes without scanning the whole text once per API.
        size_t dot = token.find('.');
        while (dot != std::string::npos) {
            processApiToken(token.substr(dot + 1), allowShort, signal, seenApis);
            dot = token.find('.', dot + 1);
        }
    }
}

Signal makeEvidenceSignal(size_t index, const Evidence& evidence,
                          std::set<std::string>& seenApis) {
    Signal signal;
    signal.ref = "evidence[" + std::to_string(index) + "]";
    const std::string title = boundedDisplay(evidence.title, kMaxDisplayBytes);
    if (!title.empty()) signal.ref += " " + title;

    size_t tagScan = 0;
    for (const auto& tag : evidence.tags) {
        if (tagScan >= kMaxTagScanPerEvidence ||
            signal.explicitTags.size() >= kMaxTagsPerEvidence) break;
        ++tagScan;
        const std::string normalized = normalizeTag(tag);
        if (normalized.empty()) continue;
        signal.explicitTags.insert(normalized);
        addTag(signal, normalized);
    }

    const std::string source = lowerAsciiBounded(evidence.source, kMaxTagBytes);
    const std::string kind = lowerAsciiBounded(evidence.kind, kMaxTagBytes);
    bool scriptLike = hasPrefix(source, "script") || hasPrefix(source, "doc") ||
                      kind == "script" || kind == "doc";
    for (const auto& tag : signal.explicitTags) {
        if (hasPrefix(tag, "pdf:") || hasPrefix(tag, "doc:")) scriptLike = true;
    }
    if (scriptLike) addTag(signal, "context:script");

    const bool nonRule = kind != "rule" && source != "rules";
    if (nonRule) {
        const bool apiRecord = kind == "api" || source.find("import") != std::string::npos;
        const bool simpleTitle = !evidence.title.empty() &&
                                 evidence.title.size() <= kMaxTokenBytes &&
                                 evidence.title.find_first_of(" \t\r\n") == std::string::npos;
        const bool allowShort = apiRecord || simpleTitle;
        extractApisFromText(evidence.title, allowShort, signal, seenApis);
        extractApisFromText(evidence.detail, allowShort, signal, seenApis);

        const std::string titleLow = lowerAsciiBounded(evidence.title, kMaxTextBytes);
        const std::string detailLow = lowerAsciiBounded(evidence.detail, kMaxTextBytes);
        if (titleLow.find("possible exfiltration") != std::string::npos ||
            detailLow.find("possible exfiltration") != std::string::npos ||
            titleLow.find("http post") != std::string::npos ||
            detailLow.find("http post") != std::string::npos) {
            addTag(signal, "exfil:upload");
        }
    }
    return signal;
}

void appendImportSignals(const AnalysisResult& r, std::vector<Signal>& signals,
                         std::set<std::string>& seenApis) {
    if (!r.pe) return;
    size_t records = 0;
    size_t functions = 0;
    std::set<std::string> importRefs;
    for (const auto& import : r.pe->imports) {
        if (records >= kMaxImportRecords) break;
        ++records;
        for (const auto& function : import.funcs) {
            if (functions >= kMaxImportFunctions) return;
            ++functions;
            if (function.empty() || function.size() > kMaxTokenBytes) continue;
            const std::string token = lowerAsciiBounded(function, kMaxTokenBytes);
            const ApiSignal* api = lookupApiToken(token);
            if (!api) continue;
            const std::string key = apiKey(*api);
            // Prefer the original evidence ref when both sources describe the
            // same API, avoiding duplicate support for one imported function.
            if (seenApis.find(key) != seenApis.end()) continue;
            const std::string dll = boundedDisplay(import.dll, kMaxTokenBytes);
            const std::string ref = "pe.import:" + (dll.empty() ? "unknown" : dll) +
                                    "!" + boundedDisplay(function, kMaxTokenBytes);
            if (!importRefs.insert(ref).second) continue;
            Signal signal;
            signal.ref = ref;
            addApiToSignal(api, signal, seenApis);
            if (!signal.apis.empty()) signals.push_back(std::move(signal));
        }
    }
}

struct RuleObservation {
    std::string key;
    std::string ref;
    std::string label;
    std::vector<size_t> evidence;
};

std::vector<RuleObservation> makeRuleObservations(const AnalysisResult& r,
                                                  const std::vector<Signal>& signals,
                                                  size_t normalEvidenceCount) {
    std::vector<RuleObservation> observations;
    std::set<std::string> hitKeys;
    const size_t ruleCount = std::min(r.rules.size(), kMaxRuleScan);
    for (size_t i = 0; i < ruleCount; ++i) {
        const RuleHit& hit = r.rules[i];
        const std::string& raw = hit.id.empty() ? hit.family : hit.id;
        const std::string key = normalizeKey(raw);
        if (key.empty()) continue;
        hitKeys.insert(key);
        if (observations.size() >= kMaxRuleObservations) break;
        RuleObservation observation;
        observation.key = key;
        observation.ref = "rule:" + key;
        observation.label = boundedDisplay(hit.family.empty() ? hit.id : hit.family,
                                           kMaxDisplayBytes);
        for (size_t j = 0; j < hit.evidence.size() && j < kMaxRuleEvidenceScan; ++j) {
            const size_t index = hit.evidence[j];
            if (index < normalEvidenceCount) observation.evidence.push_back(index);
        }
        observations.push_back(std::move(observation));
    }

    // Rule evidence is also accepted on its own. This keeps the mapper useful
    // for partially constructed results while avoiding duplicate observations
    // when a full RuleHit for the same ID is present.
    for (size_t i = 0; i < normalEvidenceCount && observations.size() < kMaxRuleObservations; ++i) {
        for (const auto& tag : signals[i].explicitTags) {
            if (!hasPrefix(tag, "rule:")) continue;
            const std::string key = normalizeKey(tag.substr(5));
            if (key.empty() || hitKeys.find(key) != hitKeys.end()) continue;
            RuleObservation observation;
            observation.key = key;
            observation.ref = "rule:" + key;
            observation.label = key;
            observation.evidence.push_back(i);
            observations.push_back(std::move(observation));
            if (observations.size() >= kMaxRuleObservations) break;
        }
    }
    return observations;
}

struct MappingBuilder {
    std::string id;
    std::string name;
    std::string tactic;
    std::set<std::string> ruleRefs;
    std::set<std::string> primary;
    std::set<std::string> secondary;
};

using BuilderMap = std::map<std::string, MappingBuilder>;

void addBoundedRef(std::set<std::string>& refs, const std::string& ref,
                   size_t cap = kMaxRefsPerClass) {
    if (cap == 0 || ref.empty() || ref.size() > kMaxRefBytes || refs.find(ref) != refs.end()) return;
    if (refs.size() < cap) {
        refs.insert(ref);
        return;
    }
    // Retain the lexicographically smallest refs, making the cap independent
    // of the order in which signals were encountered.
    auto last = refs.end();
    --last;
    if (ref < *last) {
        refs.erase(last);
        refs.insert(ref);
    }
}

MappingBuilder& ensureBuilder(BuilderMap& builders, const std::string& id,
                              const std::string& name, const std::string& tactic) {
    auto it = builders.find(id);
    if (it == builders.end()) {
        MappingBuilder builder;
        builder.id = id;
        builder.name = name;
        builder.tactic = tactic;
        it = builders.emplace(id, std::move(builder)).first;
    }
    return it->second;
}

bool specHasTag(const BehaviorSpec& spec, const std::string& tag) {
    return std::find(spec.tags.begin(), spec.tags.end(), tag) != spec.tags.end();
}

bool specHasApi(const BehaviorSpec& spec, const std::string& api) {
    return std::find(spec.apis.begin(), spec.apis.end(), api) != spec.apis.end();
}

bool specHasRule(const BehaviorSpec& spec, const std::string& rule) {
    return std::find(spec.rules.begin(), spec.rules.end(), rule) != spec.rules.end();
}

bool signalMatches(const Signal& signal, const BehaviorSpec& spec) {
    for (const auto& tag : spec.tags) {
        if (signal.tags.find(tag) != signal.tags.end()) return true;
    }
    for (const auto& api : spec.apis) {
        if (signal.apis.find(api) != signal.apis.end()) return true;
    }
    return false;
}

void addSignalRefs(MappingBuilder& builder, const Signal& signal, const BehaviorSpec& spec) {
    addBoundedRef(builder.primary, signal.ref);
    for (const auto& tag : spec.tags) {
        if (hasPrefix(tag, "context:")) continue;
        if (signal.explicitTags.find(tag) != signal.explicitTags.end())
            addBoundedRef(builder.secondary, "tag:" + tag);
    }
    for (const auto& key : signal.apis) {
        auto it = apiIndex().find(key);
        if (it == apiIndex().end()) continue;
        const ApiSignal* api = it->second;
        bool relevant = specHasApi(spec, key) || specHasTag(spec, api->tag);
        if (api->scriptName && specHasTag(spec, "context:script")) relevant = true;
        if (api->exfil && specHasTag(spec, "exfil:upload")) relevant = true;
        if (relevant)
            addBoundedRef(builder.secondary, "api:" + boundedDisplay(api->name, kMaxTokenBytes));
    }
}

void addRuleRefs(MappingBuilder& builder, const RuleObservation& observation,
                 const std::vector<Signal>& signals, size_t normalEvidenceCount) {
    addBoundedRef(builder.ruleRefs, observation.ref, kMaxRuleRefs);
    for (size_t index : observation.evidence) {
        if (index < normalEvidenceCount) addBoundedRef(builder.primary, signals[index].ref);
    }
}

std::string genericMappingId(const std::string& key) {
    const std::string prefix = "heuristic:rule:";
    std::string id = prefix;
    for (char c : key) {
        if (id.size() - prefix.size() >= kMaxGenericIdStem) break;
        const bool keep = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                          c == '_' || c == '-' || c == '.';
        id.push_back(keep ? c : '_');
    }
    // A short deterministic hash prevents distinct long or punctuation-heavy
    // rule IDs from collapsing onto one sanitized identifier.
    uint32_t hash = 2166136261u;
    for (unsigned char c : key) {
        hash ^= c;
        hash *= 16777619u;
    }
    static const char digits[] = "0123456789abcdef";
    id.push_back('-');
    for (int shift = 28; shift >= 0; shift -= 4)
        id.push_back(digits[(hash >> shift) & 0x0fu]);
    return id;
}

BehaviorMapping finalizeMapping(const MappingBuilder& builder) {
    BehaviorMapping out;
    out.id = builder.id;
    out.name = builder.name;
    out.tactic = builder.tactic;
    out.evidence.reserve(kMaxEvidenceRefs);
    for (const auto& ref : builder.ruleRefs) {
        if (out.evidence.size() >= kMaxEvidenceRefs) break;
        out.evidence.push_back(ref);
    }
    for (const auto& ref : builder.primary) {
        if (out.evidence.size() >= kMaxEvidenceRefs) break;
        out.evidence.push_back(ref);
    }
    for (const auto& ref : builder.secondary) {
        if (out.evidence.size() >= kMaxEvidenceRefs) break;
        out.evidence.push_back(ref);
    }
    return out;
}

} // namespace

std::vector<BehaviorMapping> buildBehaviorMap(const vs::AnalysisResult& r) {
    std::vector<Signal> signals;
    const size_t normalEvidenceCount = std::min(r.evidence.size(), kMaxEvidenceScan);
    signals.reserve(normalEvidenceCount + kMaxImportFunctions);
    std::set<std::string> seenApis;
    for (size_t i = 0; i < normalEvidenceCount; ++i)
        signals.push_back(makeEvidenceSignal(i, r.evidence[i], seenApis));
    appendImportSignals(r, signals, seenApis);

    const std::vector<RuleObservation> observations =
        makeRuleObservations(r, signals, normalEvidenceCount);
    const std::set<std::string> knownRules = knownRuleKeys();
    BuilderMap builders;

    // Known categories are emitted in a fixed order and are given priority over
    // generic rule fallbacks when the mapping cap is reached.
    for (const auto& spec : behaviorSpecs()) {
        for (const auto& signal : signals) {
            if (!signalMatches(signal, spec)) continue;
            MappingBuilder& builder =
                ensureBuilder(builders, spec.id, spec.name, spec.tactic);
            addSignalRefs(builder, signal, spec);
        }
        for (const auto& observation : observations) {
            if (!specHasRule(spec, observation.key)) continue;
            MappingBuilder& builder =
                ensureBuilder(builders, spec.id, spec.name, spec.tactic);
            addRuleRefs(builder, observation, signals, normalEvidenceCount);
        }
    }

    // Unknown rules remain explainable without inventing an ATT&CK technique.
    // Group them by normalized ID so duplicate hits share one mapping.
    std::map<std::string, std::vector<const RuleObservation*>> genericRules;
    for (const auto& observation : observations) {
        if (knownRules.find(observation.key) == knownRules.end())
            genericRules[observation.key].push_back(&observation);
    }
    for (const auto& entry : genericRules) {
        if (builders.size() >= kMaxMappings) break;
        const std::string id = genericMappingId(entry.first);
        if (builders.find(id) != builders.end()) continue;
        std::string label;
        for (const RuleObservation* observation : entry.second) {
            if (label.empty() || observation->label < label) label = observation->label;
        }
        if (label.empty()) label = entry.first;
        const std::string name = "Observed rule: " +
                                 boundedDisplay(label, kMaxDisplayBytes) + " (heuristic)";
        MappingBuilder& builder = ensureBuilder(builders, id, name, "Unclassified");
        for (const RuleObservation* observation : entry.second)
            addRuleRefs(builder, *observation, signals, normalEvidenceCount);
    }

    std::vector<BehaviorMapping> result;
    result.reserve(std::min(builders.size(), kMaxMappings));
    std::set<std::string> emitted;
    for (const auto& spec : behaviorSpecs()) {
        if (result.size() >= kMaxMappings) break;
        auto it = builders.find(spec.id);
        if (it == builders.end()) continue;
        result.push_back(finalizeMapping(it->second));
        emitted.insert(spec.id);
    }
    for (const auto& entry : builders) {
        if (result.size() >= kMaxMappings) break;
        if (!emitted.insert(entry.first).second) continue;
        result.push_back(finalizeMapping(entry.second));
    }
    return result;
}

} // namespace vs
