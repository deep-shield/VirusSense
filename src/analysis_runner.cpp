#include "analysis_runner.hpp"

#include "cli_api.hpp"
#include "core/hashing.hpp"
#include "core/types.hpp"
#include "gui_json.hpp"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace vs {
namespace {

const size_t kMaxInputSize = 500ull * 1024u * 1024u;
const size_t kMaxJsonSize = 64u * 1024u * 1024u;
const size_t kAnalysisCacheEntries = 8;

std::mutex g_cacheMutex;
std::mutex g_analyzerMutex;
std::map<std::string, AnalysisRunResult> g_analysisCache;

bool cancellationRequested(const AnalysisCancellationToken& cancellation) {
    return analysisCancellationRequested() || (cancellation && cancellation->load());
}

AnalysisRunResult cancelledResult() {
    AnalysisRunResult result;
    result.error = "Analysis cancelled.";
    result.exitCode = 20;
    return result;
}

std::string wideToUtf8(const std::wstring& text) {
    if (text.empty()) return {};
    const int inputSize = static_cast<int>(text.size());
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(), inputSize,
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string result(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), inputSize, result.data(), needed,
                        nullptr, nullptr);
    return result;
}

std::string nameFromPath(const std::string& path) {
    const size_t slash = path.find_last_of("/\\");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string extensionFromName(const std::string& name) {
    const size_t dot = name.find_last_of('.');
    return dot == std::string::npos || dot + 1 >= name.size()
        ? std::string() : toLowerAscii(name.substr(dot + 1));
}

std::string optionsKey(const Options& options) {
    std::ostringstream out;
    out << "min-len=" << options.minStringLen
        << "|max-strings=" << options.maxStrings
        << "|max-ioc-strings=" << options.maxIocStrings
        << "|ioc-text-limit=" << options.iocTextLimit
        << "|script-scan-limit=" << options.scriptScanLimit
        << "|max-archive-entries=" << options.maxArchiveEntries
        << "|decode=" << (options.decodeLayers ? 1 : 0)
        << "|color=" << (options.color ? 1 : 0)
        << "|quiet=" << (options.quiet ? 1 : 0)
        << "|verbose=" << (options.verbose ? 1 : 0)
        << "|rules-path=" << options.customRulesPath.size() << ':' << options.customRulesPath
        << "|rules-sha256=" << options.customRulesSha256;
    return out.str();
}

std::string reportString(const GuiJsonValue* object, const char* key) {
    if (!object) return {};
    const GuiJsonValue* value = object->get(key);
    return value && value->type == GuiJsonValue::Type::String ? value->string : std::string();
}

bool reportMatchesSnapshot(const std::string& json, const Options& options,
                           const std::string& hash, const std::string& path,
                           const std::string& name, const std::string& extension,
                           std::string& error) {
    GuiJsonValue root;
    std::string parseError;
    if (!parseGuiJson(json, root, parseError)) {
        error = "Analysis produced invalid JSON: " + parseError;
        return false;
    }
    const GuiJsonValue* file = root.get("file");
    const std::string reportHash = reportString(file, "sha256");
    const std::string reportPath = reportString(file, "path");
    const std::string reportName = reportString(file, "name");
    const std::string reportExtension = reportString(file, "extension");
    if (reportHash != hash || reportPath != path || reportName != name ||
        reportExtension != extension) {
        error = "The input file changed or its identity did not match the analysis report; report discarded.";
        return false;
    }
    const GuiJsonValue* analysis = root.get("analysis");
    const GuiJsonValue* reportOptions = analysis ? analysis->get("options") : nullptr;
    if (reportString(reportOptions, "custom_rules_path") != options.customRulesPath ||
        reportString(reportOptions, "custom_rules_sha256") != options.customRulesSha256) {
        error = "The custom rules file changed during analysis or did not match the report; report discarded.";
        return false;
    }
    return true;
}

bool readBinaryFile(const std::wstring& path, std::vector<uint8_t>& data,
                    const AnalysisCancellationToken& cancellation) {
    data.clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > kMaxInputSize) {
        CloseHandle(file);
        return false;
    }
    try {
        data.resize(static_cast<size_t>(size.QuadPart));
    } catch (...) {
        CloseHandle(file);
        return false;
    }
    size_t total = 0;
    while (total < data.size()) {
        if (cancellationRequested(cancellation)) {
            CloseHandle(file);
            data.clear();
            return false;
        }
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - total, 1024u * 1024u));
        DWORD received = 0;
        if (!ReadFile(file, data.data() + total, chunk, &received, nullptr) || received == 0) {
            CloseHandle(file);
            data.clear();
            return false;
        }
        total += received;
    }
    if (cancellationRequested(cancellation)) {
        CloseHandle(file);
        data.clear();
        return false;
    }
    CloseHandle(file);
    return true;
}

bool rulesMatchSnapshot(const std::wstring& path, const Options& options,
                        const AnalysisCancellationToken& cancellation) {
    if (options.customRulesPath.empty()) return true;
    if (path.empty()) return false;
    std::vector<uint8_t> current;
    if (!readBinaryFile(path, current, cancellation) ||
        current.size() > 1024u * 1024u)
        return false;
    return sha256Hex(current.data(), current.size()) == options.customRulesSha256;
}

bool readTextFile(const std::wstring& path, std::string& output,
                  const AnalysisCancellationToken& cancellation) {
    output.clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    char buffer[8192];
    bool ok = true;
    while (output.size() <= kMaxJsonSize) {
        if (cancellationRequested(cancellation)) {
            ok = false;
            break;
        }
        const size_t remaining = kMaxJsonSize + 1 - output.size();
        const DWORD requested = static_cast<DWORD>(std::min(sizeof(buffer), remaining));
        DWORD received = 0;
        if (!ReadFile(file, buffer, requested, &received, nullptr)) {
            ok = false;
            break;
        }
        if (received == 0) break;
        output.append(buffer, received);
    }
    CloseHandle(file);
    if (!ok || output.size() > kMaxJsonSize) {
        output.clear();
        return false;
    }
    return true;
}

bool makeTempPath(std::wstring& path) {
    path.clear();
    wchar_t directory[MAX_PATH + 1];
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (length == 0 || length >= MAX_PATH) return false;
    wchar_t file[MAX_PATH + 1];
    if (!GetTempFileNameW(directory, L"vsj", 0, file)) return false;
    path = file;
    return true;
}

} // namespace

AnalysisRunResult runAnalysisInProcess(const std::wstring& samplePath,
                                       const AnalysisCancellationToken& cancellation,
                                       const std::wstring& customRulesPath) {
    AnalysisRunResult result;
    if (samplePath.empty()) {
        result.error = "Select a file before starting analysis.";
        return result;
    }
    if (cancellationRequested(cancellation)) return cancelledResult();

    std::vector<uint8_t> bytes;
    if (!readBinaryFile(samplePath, bytes, cancellation)) {
        if (cancellationRequested(cancellation)) return cancelledResult();
        result.error = "Unable to read the selected file for analysis.";
        return result;
    }
    if (cancellationRequested(cancellation)) return cancelledResult();
    Sha256 sha;
    for (size_t offset = 0; offset < bytes.size();) {
        if (cancellationRequested(cancellation)) return cancelledResult();
        const size_t chunk = std::min<size_t>(1024u * 1024u, bytes.size() - offset);
        sha.update(bytes.data() + offset, chunk);
        offset += chunk;
    }
    const std::string hash = sha.finalHex();
    result.sha256 = hash;
    const std::string inputPath = wideToUtf8(samplePath);
    if (inputPath.empty()) {
        result.error = "Unable to convert the input path for analysis.";
        return result;
    }
    const std::string name = nameFromPath(inputPath);
    const std::string extension = extensionFromName(name);

    Options options;
    options.color = false;
    options.quiet = true;
    if (!customRulesPath.empty()) {
        options.customRulesPath = wideToUtf8(customRulesPath);
        std::vector<uint8_t> rulesBytes;
        if (options.customRulesPath.empty() ||
            !readBinaryFile(customRulesPath, rulesBytes, cancellation) ||
            rulesBytes.size() > 1024u * 1024u) {
            if (cancellationRequested(cancellation)) return cancelledResult();
            result.error = "Unable to read the custom rules file (maximum 1 MiB).";
            return result;
        }
        options.customRulesSha256 = sha256Hex(rulesBytes.data(), rulesBytes.size());
    }
    std::ostringstream keyBuilder;
    keyBuilder << "v3|sha256=" << hash
               << "|path=" << inputPath.size() << ':' << inputPath
               << "|name=" << name.size() << ':' << name
               << "|extension=" << extension
               << "|options=" << optionsKey(options);
    const std::string cacheKey = keyBuilder.str();
    {
        std::lock_guard<std::mutex> lock(g_cacheMutex);
        const auto it = g_analysisCache.find(cacheKey);
        if (it != g_analysisCache.end()) {
            if (cancellationRequested(cancellation)) return cancelledResult();
            if (!rulesMatchSnapshot(customRulesPath, options, cancellation)) {
                if (cancellationRequested(cancellation)) return cancelledResult();
                result.error = "The custom rules file changed while analysis was queued; cached report discarded.";
                return result;
            }
            result = it->second;
            result.fromCache = true;
            result.sha256 = hash;
            return result;
        }
    }
    if (cancellationRequested(cancellation)) return cancelledResult();

    std::wstring jsonPath;
    if (!makeTempPath(jsonPath)) {
        result.error = "Unable to create a temporary JSON report path.";
        return result;
    }
    const std::string jsonPathUtf8 = wideToUtf8(jsonPath);
    if (jsonPathUtf8.empty()) {
        DeleteFileW(jsonPath.c_str());
        result.error = "Unable to convert the temporary JSON path.";
        return result;
    }
    std::wstring htmlPath;
    if (!makeTempPath(htmlPath)) {
        DeleteFileW(jsonPath.c_str());
        result.error = "Unable to create a temporary HTML report path.";
        return result;
    }
    const std::string htmlPathUtf8 = wideToUtf8(htmlPath);
    if (htmlPathUtf8.empty()) {
        DeleteFileW(htmlPath.c_str());
        DeleteFileW(jsonPath.c_str());
        result.error = "Unable to convert the temporary HTML path.";
        return result;
    }
    struct HtmlTempCleanup {
        std::wstring path;
        ~HtmlTempCleanup() {
            if (!path.empty()) DeleteFileW(path.c_str());
        }
    } htmlCleanup{htmlPath};

    std::vector<std::string> arguments = {
        "virussense", inputPath,
        "--no-color", "--quiet",
        "--min-len", std::to_string(options.minStringLen),
        "--strings", std::to_string(options.maxStrings),
        "--scan-limit", std::to_string((options.scriptScanLimit + 1024u * 1024u - 1) /
                                       (1024u * 1024u)),
        "--max-entries", std::to_string(options.maxArchiveEntries),
        "--json", jsonPathUtf8,
        "--html", htmlPathUtf8,
    };
    if (!options.customRulesPath.empty()) {
        arguments.push_back("--rules");
        arguments.push_back(options.customRulesPath);
    }
    if (!options.decodeLayers) arguments.push_back("--no-decode");
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (std::string& argument : arguments) argv.push_back(argument.data());
    argv.push_back(nullptr);

    try {
        std::unique_lock<std::mutex> analyzerLock(g_analyzerMutex, std::defer_lock);
        while (!analyzerLock.try_lock()) {
            if (cancellationRequested(cancellation)) {
                DeleteFileW(jsonPath.c_str());
                return cancelledResult();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (cancellationRequested(cancellation)) {
            DeleteFileW(jsonPath.c_str());
            return cancelledResult();
        }
        // The shared analyzer uses process-wide console and VT state. The
        // per-job token is also visible to its long-running parser loops.
        result.exitCode = virusSenseCliMain(static_cast<int>(arguments.size()), argv.data(),
                                            cancellation);
    } catch (...) {
        DeleteFileW(jsonPath.c_str());
        result.error = "The in-process analyzer failed with an unexpected error.";
        result.exitCode = 10;
        return result;
    }
    if (cancellationRequested(cancellation)) {
        DeleteFileW(jsonPath.c_str());
        return cancelledResult();
    }
    if (result.exitCode < 0 || result.exitCode > 3) {
        DeleteFileW(jsonPath.c_str());
        result.json.clear();
        result.html.clear();
        result.error = "In-process analysis failed with exit code " +
                       std::to_string(result.exitCode) + "; partial reports discarded.";
        return result;
    }

    const bool jsonRead = readTextFile(jsonPath, result.json, cancellation);
    DeleteFileW(jsonPath.c_str());
    if (cancellationRequested(cancellation)) return cancelledResult();
    if (!jsonRead || result.json.empty()) {
        result.error = "In-process analysis failed with exit code " +
                       std::to_string(result.exitCode) + ". No JSON report was produced.";
        result.json.clear();
        return result;
    }

    std::string reportError;
    if (!reportMatchesSnapshot(result.json, options, hash, inputPath, name, extension, reportError)) {
        result.json.clear();
        result.error = reportError;
        return result;
    }
    if (cancellationRequested(cancellation)) return cancelledResult();
    const bool htmlRead = readTextFile(htmlPath, result.html, cancellation);
    if (cancellationRequested(cancellation)) return cancelledResult();
    if (!htmlRead || result.html.empty()) {
        result.json.clear();
        result.html.clear();
        result.error = "In-process analysis did not produce an HTML report.";
        return result;
    }
    if (!rulesMatchSnapshot(customRulesPath, options, cancellation)) {
        result.json.clear();
        result.html.clear();
        if (cancellationRequested(cancellation)) return cancelledResult();
        result.error = "The custom rules file changed during analysis; report discarded.";
        return result;
    }

    if (result.exitCode >= 0 && result.exitCode <= 3) {
        std::lock_guard<std::mutex> lock(g_cacheMutex);
        if (g_analysisCache.size() >= kAnalysisCacheEntries) g_analysisCache.erase(g_analysisCache.begin());
        g_analysisCache[cacheKey] = result;
    }
    return result;
}

} // namespace vs
