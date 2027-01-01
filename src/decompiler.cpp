#include "decompiler.hpp"

#include <windows.h>

#include "core/hashing.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace vs {

namespace {
std::atomic<bool> g_ghidraCancelRequested{false};

struct PersistentProject {
    bool active = false;
    std::wstring directory;
    std::wstring name;
    std::wstring samplePath;
    std::string sampleHash;
    std::wstring home;
    std::wstring script;
    std::string scriptHash;
};
std::mutex g_persistentProjectMutex;
PersistentProject g_persistentProject;

const DWORD kGhidraTimeoutMs = 300000;
const size_t kMaxPseudocodeBytes = 8 * 1024 * 1024;
const size_t kMaxDiagnosticsBytes = 64 * 1024;

bool isDirectory(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool isFile(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring moduleDirectory() {
    wchar_t path[MAX_PATH + 1];
    const DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring result(path, length);
    const size_t slash = result.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    result.resize(slash);
    return result;
}

bool validGhidraHome(const std::wstring& path) {
    return isFile(path + L"\\support\\analyzeHeadless.bat");
}

std::wstring environmentVariable(const wchar_t* name) {
    wchar_t buffer[32768];
    const DWORD length = GetEnvironmentVariableW(name, buffer, static_cast<DWORD>(std::size(buffer)));
    if (length == 0 || length >= std::size(buffer)) return {};
    return std::wstring(buffer, length);
}

std::wstring findJavaExecutable() {
    const std::wstring javaHome = environmentVariable(L"JAVA_HOME");
    if (!javaHome.empty()) {
        const std::wstring candidate = javaHome + L"\\bin\\java.exe";
        if (isFile(candidate)) return candidate;
    }
    wchar_t path[MAX_PATH + 1];
    const DWORD length = SearchPathW(nullptr, L"java.exe", nullptr, MAX_PATH, path, nullptr);
    if (length > 0 && length < MAX_PATH) return std::wstring(path, length);
    return {};
}

std::string windowsError(DWORD error) {
    std::ostringstream out;
    out << "Windows error " << error << " (0x" << std::hex << error << std::dec << ")";
    switch (error) {
        case ERROR_FILE_NOT_FOUND:
            out << " - file not found";
            break;
        case ERROR_PATH_NOT_FOUND:
            out << " - path not found";
            break;
        case ERROR_ACCESS_DENIED:
            out << " - access denied or blocked by policy";
            break;
        case ERROR_BAD_EXE_FORMAT:
            out << " - invalid executable format";
            break;
        case ERROR_INVALID_PARAMETER:
            out << " - invalid parameter";
            break;
        default:
            break;
    }
    return out.str();
}

std::wstring quoteWindowsArg(const std::wstring& value) {
    if (value.empty()) return L"\"\"";
    if (value.find_first_of(L" \t\"") == std::wstring::npos) return value;

    std::wstring quoted = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : value) {
        if (c == L'\\') {
            ++backslashes;
            continue;
        }
        if (c == L'\"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(L'\"');
        } else {
            quoted.append(backslashes, L'\\');
            quoted.push_back(c);
        }
        backslashes = 0;
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'\"');
    return quoted;
}

bool makeTempPath(const wchar_t* prefix, std::wstring& path) {
    path.clear();
    wchar_t directory[MAX_PATH + 1];
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (length == 0 || length >= MAX_PATH) return false;
    wchar_t file[MAX_PATH + 1];
    if (!GetTempFileNameW(directory, prefix, 0, file)) return false;
    path = file;
    return true;
}

bool openInheritableOutput(const std::wstring& path, HANDLE& handle) {
    handle = nullptr;
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE output = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &security,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (output == INVALID_HANDLE_VALUE) return false;
    handle = output;
    return true;
}

bool readTextFile(const std::wstring& path, std::string& output, size_t maxBytes,
                  bool& truncated) {
    output.clear();
    truncated = false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    char buffer[8192];
    const size_t readLimit = maxBytes + 1;
    bool readOk = true;
    while (output.size() < readLimit) {
        const size_t remaining = readLimit - output.size();
        const DWORD requested = static_cast<DWORD>(std::min(sizeof(buffer), remaining));
        DWORD received = 0;
        if (!ReadFile(file, buffer, requested, &received, nullptr)) {
            readOk = false;
            break;
        }
        if (received == 0) break;
        output.append(buffer, received);
    }
    CloseHandle(file);
    if (!readOk) return false;
    if (output.size() > maxBytes) {
        output.resize(maxBytes);
        truncated = true;
    }
    return true;
}

bool fileSha256(const std::wstring& path, std::string& hash) {
    hash.clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > 500ull * 1024u * 1024u) {
        CloseHandle(file);
        return false;
    }
    Sha256 sha;
    uint8_t buffer[64 * 1024];
    for (;;) {
        if (g_ghidraCancelRequested.load()) {
            CloseHandle(file);
            return false;
        }
        DWORD received = 0;
        if (!ReadFile(file, buffer, static_cast<DWORD>(sizeof(buffer)), &received, nullptr)) {
            CloseHandle(file);
            return false;
        }
        if (received == 0) break;
        sha.update(buffer, received);
    }
    CloseHandle(file);
    hash = sha.finalHex();
    return !hash.empty();
}

void removeTree(const std::wstring& path) {
    if (path.empty()) return;
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW((path + L"\\*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(path.c_str());
        return;
    }
    do {
        if (std::wstring(data.cFileName) == L"." || std::wstring(data.cFileName) == L"..") {
            continue;
        }
        const std::wstring child = path + L"\\" + data.cFileName;
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                RemoveDirectoryW(child.c_str());
            } else {
                removeTree(child);
            }
        } else {
            DeleteFileW(child.c_str());
        }
    } while (FindNextFileW(find, &data));
    FindClose(find);
    RemoveDirectoryW(path.c_str());
}

} // namespace

void shutdownGhidra() {
    requestGhidraCancellation();
    std::lock_guard<std::mutex> lock(g_persistentProjectMutex);
    if (g_persistentProject.active && !g_persistentProject.directory.empty()) {
        removeTree(g_persistentProject.directory);
    }
    g_persistentProject = PersistentProject();
}

namespace {

std::wstring parentPath(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring fileName(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

} // namespace

void requestGhidraCancellation() {
    g_ghidraCancelRequested.store(true);
}

void clearGhidraCancellation() {
    g_ghidraCancelRequested.store(false);
}

std::wstring findGhidraHome() {
    wchar_t environment[32768];
    const DWORD length = GetEnvironmentVariableW(L"VIRUSSENSE_GHIDRA_HOME", environment,
                                                 static_cast<DWORD>(std::size(environment)));
    if (length > 0 && length < std::size(environment)) {
        const std::wstring configured(environment, length);
        if (validGhidraHome(configured)) return configured;
    }

    const std::wstring module = moduleDirectory();
    const std::wstring candidates[] = {
        module + L"\\ghidra",
        module + L"\\..\\..\\tools\\ghidra",
        module + L"\\..\\tools\\ghidra",
        L"C:\\Tools\\Ghidra",
    };
    for (const auto& candidate : candidates) {
        if (validGhidraHome(candidate)) return candidate;
    }
    return {};
}

std::wstring findGhidraScript() {
    const std::wstring module = moduleDirectory();
    const std::wstring candidates[] = {
        module + L"\\ghidra_scripts\\DecompileVirusSense.java",
        module + L"\\..\\..\\ghidra_scripts\\DecompileVirusSense.java",
        module + L"\\..\\ghidra_scripts\\DecompileVirusSense.java",
    };
    for (const auto& candidate : candidates) {
        if (isFile(candidate)) return candidate;
    }
    return {};
}

GhidraDecompileResult decompileWithGhidra(const std::wstring& samplePath,
                                          const std::wstring& ghidraHome,
                                          const std::wstring& scriptPath,
                                          int maxFunctions,
                                          const std::wstring& functionRva) {
    GhidraDecompileResult result;
    if (samplePath.empty()) {
        result.error = "Select a PE file before starting decompilation.";
        return result;
    }
    if (g_ghidraCancelRequested.load()) {
        result.error = "Ghidra analysis cancelled.";
        return result;
    }

    const std::wstring home = ghidraHome.empty() ? findGhidraHome() : ghidraHome;
    if (!validGhidraHome(home)) {
        result.error = "Ghidra was not found. Set VIRUSSENSE_GHIDRA_HOME or configure "
                       "Ghidra home in Settings. Expected support\\analyzeHeadless.bat.";
        return result;
    }
    const std::wstring script = scriptPath.empty() ? findGhidraScript() : scriptPath;
    if (!isFile(script)) {
        result.error = "VirusSense Ghidra script was not found. Expected "
                       "ghidra_scripts\\DecompileVirusSense.java.";
        return result;
    }

    const std::wstring scriptDirectory = parentPath(script);
    const std::wstring scriptName = fileName(script);
    maxFunctions = std::max(1, std::min(500, maxFunctions));

    std::string sampleHash;
    std::string scriptHash;
    if (!fileSha256(samplePath, sampleHash) || !fileSha256(script, scriptHash)) {
        result.error = "Unable to hash the sample or Ghidra script for project reuse.";
        return result;
    }
    std::unique_lock<std::mutex> projectLock(g_persistentProjectMutex, std::defer_lock);
    while (!projectLock.try_lock()) {
        if (g_ghidraCancelRequested.load()) {
            result.error = "Ghidra analysis cancelled.";
            return result;
        }
        Sleep(50);
    }
    if (g_ghidraCancelRequested.load()) {
        result.error = "Ghidra analysis cancelled.";
        return result;
    }

    std::wstring projectDirectory;
    std::wstring projectName;
    std::wstring outputPath;
    std::wstring logPath;
    HANDLE logHandle = nullptr;
    bool projectCreated = false;
    bool projectReused = false;
    bool projectKeep = false;
    auto cleanup = [&]() {
        if (logHandle) {
            CloseHandle(logHandle);
            logHandle = nullptr;
        }
        if (!outputPath.empty()) DeleteFileW(outputPath.c_str());
        if (!logPath.empty()) DeleteFileW(logPath.c_str());
        if (!projectKeep && !projectDirectory.empty() && (projectCreated || projectReused)) {
            removeTree(projectDirectory);
            if (projectReused) g_persistentProject = PersistentProject();
        }
    };

    if (g_persistentProject.active && g_persistentProject.samplePath == samplePath &&
        g_persistentProject.sampleHash == sampleHash && g_persistentProject.home == home &&
        g_persistentProject.script == script && g_persistentProject.scriptHash == scriptHash) {
        projectDirectory = g_persistentProject.directory;
        projectName = g_persistentProject.name;
        projectReused = true;
        const bool validProject = isDirectory(projectDirectory) &&
            isFile(projectDirectory + L"\\" + projectName + L".gpr") &&
            isDirectory(projectDirectory + L"\\" + projectName + L".rep");
        if (!validProject) {
            removeTree(projectDirectory);
            g_persistentProject = PersistentProject();
            projectDirectory.clear();
            projectName.clear();
            projectReused = false;
        }
    }
    if (!projectReused) {
        if (!makeTempPath(L"vsg", projectDirectory) || !DeleteFileW(projectDirectory.c_str()) ||
            !CreateDirectoryW(projectDirectory.c_str(), nullptr)) {
            result.error = "Unable to create a temporary Ghidra project directory.";
            cleanup();
            return result;
        }
        projectCreated = true;
        projectName = L"vs_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
                      std::to_wstring(GetTickCount64());
    }
    if (!makeTempPath(L"vsp", outputPath) || !makeTempPath(L"vsl", logPath) ||
        !openInheritableOutput(logPath, logHandle)) {
        result.error = "Unable to create temporary Ghidra output files.";
        cleanup();
        return result;
    }

    const std::wstring javaExecutable = findJavaExecutable();
    const std::wstring utilityJar = home + L"\\Ghidra\\Framework\\Utility\\lib\\Utility.jar";
    if (javaExecutable.empty() || !isFile(utilityJar)) {
        result.error = "Unable to locate java.exe or the Ghidra Utility.jar. Set JAVA_HOME and use a complete Ghidra installation.";
        cleanup();
        return result;
    }
    std::vector<std::wstring> arguments = {
        L"-Xmx2G", L"-XX:ParallelGCThreads=2", L"-XX:CICompilerCount=2",
        L"-Djava.system.class.loader=ghidra.GhidraClassLoader",
    };
    const std::wstring userProfile = environmentVariable(L"USERPROFILE");
    if (!userProfile.empty()) arguments.push_back(L"-Duser.home=" + userProfile);
    arguments.push_back(L"-cp");
    arguments.push_back(utilityJar);
    arguments.push_back(L"ghidra.Ghidra");
    arguments.push_back(L"ghidra.app.util.headless.AnalyzeHeadless");
    arguments.push_back(projectDirectory);
    arguments.push_back(projectName);
    if (projectReused) {
        arguments.push_back(L"-process");
        arguments.push_back(fileName(samplePath));
        arguments.push_back(L"-noanalysis");
    } else {
        arguments.push_back(L"-import");
        arguments.push_back(samplePath);
    }
    arguments.push_back(L"-scriptPath");
    arguments.push_back(scriptDirectory);
    arguments.push_back(L"-postScript");
    arguments.push_back(scriptName);
    arguments.push_back(outputPath);
    arguments.push_back(std::to_wstring(maxFunctions));
    if (!functionRva.empty()) arguments.push_back(functionRva);

    std::wstring command = quoteWindowsArg(javaExecutable);
    for (const auto& argument : arguments) command += L" " + quoteWindowsArg(argument);
    std::vector<wchar_t> commandBuffer(command.begin(), command.end());
    commandBuffer.push_back(L'\0');

    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE nullInput = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (nullInput == INVALID_HANDLE_VALUE) {
        result.error = "Unable to open the null input device for Ghidra.";
        cleanup();
        return result;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    startup.wShowWindow = SW_HIDE;
    startup.hStdInput = nullInput;
    startup.hStdOutput = logHandle;
    startup.hStdError = logHandle;

    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) {
        result.error = "Unable to create a Ghidra process job. " + windowsError(GetLastError());
        cleanup();
        return result;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION information{};
    information.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &information,
                                 sizeof(information))) {
        const DWORD error = GetLastError();
        CloseHandle(job);
        result.error = "Unable to configure the Ghidra process job. " + windowsError(error);
        cleanup();
        return result;
    }

    PROCESS_INFORMATION process{};
    const BOOL created = CreateProcessW(javaExecutable.c_str(), commandBuffer.data(), nullptr,
                                        nullptr, TRUE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                                        nullptr, nullptr, &startup, &process);
    const DWORD createError = created ? 0 : GetLastError();
    CloseHandle(nullInput);
    if (logHandle) {
        CloseHandle(logHandle);
        logHandle = nullptr;
    }
    if (!created) {
        CloseHandle(job);
        result.error = "Unable to start Ghidra headless. " + windowsError(createError);
        cleanup();
        return result;
    }
    if (!AssignProcessToJobObject(job, process.hProcess)) {
        const DWORD error = GetLastError();
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
        CloseHandle(job);
        result.error = "Unable to assign Ghidra to its process job. " + windowsError(error);
        cleanup();
        return result;
    }
    if (ResumeThread(process.hThread) == static_cast<DWORD>(-1)) {
        const DWORD error = GetLastError();
        TerminateJobObject(job, 1);
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
        CloseHandle(job);
        result.error = "Unable to resume Ghidra headless. " + windowsError(error);
        cleanup();
        return result;
    }

    const ULONGLONG started = GetTickCount64();
    bool timedOut = false;
    bool cancelled = false;
    bool waitFailed = false;
    for (;;) {
        const DWORD waitResult = WaitForSingleObject(process.hProcess, 250);
        if (waitResult == WAIT_FAILED) {
            waitFailed = true;
            break;
        }
        if (waitResult != WAIT_TIMEOUT) break;
        if (g_ghidraCancelRequested.load()) {
            cancelled = true;
            break;
        }
        if (GetTickCount64() - started >= kGhidraTimeoutMs) {
            timedOut = true;
            break;
        }
    }
    bool terminationFailed = false;
    if (timedOut || cancelled || waitFailed) {
        if (!TerminateJobObject(job, 1) && !TerminateProcess(process.hProcess, 1))
            terminationFailed = true;
        if (WaitForSingleObject(process.hProcess, 5000) != WAIT_OBJECT_0)
            terminationFailed = true;
    }
    DWORD exitCode = 1;
    const bool exitCodeRead = GetExitCodeProcess(process.hProcess, &exitCode) != FALSE;
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    if (!CloseHandle(job)) terminationFailed = true;
    job = nullptr;

    bool outputTruncated = false;
    bool diagnosticsTruncated = false;
    const bool outputRead = readTextFile(outputPath, result.pseudocode, kMaxPseudocodeBytes,
                                         outputTruncated);
    const bool diagnosticsRead = readTextFile(logPath, result.diagnostics, kMaxDiagnosticsBytes,
                                              diagnosticsTruncated);
    result.truncated = outputTruncated || diagnosticsTruncated;

    const bool processSucceeded = !terminationFailed && !cancelled && !timedOut && !waitFailed &&
                                  exitCodeRead && exitCode == 0 && outputRead &&
                                  !result.pseudocode.empty();
    if (processSucceeded) {
        if (result.pseudocode.rfind("VirusSense-Status: OK", 0) != 0) {
            if (result.diagnostics.empty()) result.diagnostics = result.pseudocode;
            result.pseudocode.clear();
            result.error = "Ghidra did not produce a successful pseudocode result.";
        } else {
            std::string currentSampleHash;
            std::string currentScriptHash;
            if (!fileSha256(samplePath, currentSampleHash) ||
                !fileSha256(script, currentScriptHash) || currentSampleHash != sampleHash ||
                currentScriptHash != scriptHash) {
                result.pseudocode.clear();
                result.error = "The sample or Ghidra script changed during decompilation; project discarded.";
            }
        }
    }

    if (terminationFailed) {
        result.error = "Unable to stop the Ghidra process cleanly; its output was discarded.";
    } else if (cancelled) {
        result.error = "Ghidra analysis cancelled.";
    } else if (timedOut) {
        result.error = "Ghidra analysis timed out after 300000 ms.";
    } else if (waitFailed) {
        result.error = "Unable to wait for the Ghidra process.";
    } else if (!exitCodeRead) {
        result.error = "Unable to read the Ghidra process exit code.";
    } else if (exitCode != 0) {
        result.error = "Ghidra headless exited with code " + std::to_string(exitCode) + ".";
    } else if (result.error.empty() && (!outputRead || result.pseudocode.empty())) {
        result.error = "Ghidra completed without a pseudocode output file.";
    }
    if (!result.error.empty() && !diagnosticsRead) {
        result.error += " Diagnostics could not be read.";
    }

    if (result.error.empty()) {
        projectKeep = true;
        if (projectCreated) {
            if (g_persistentProject.active && !g_persistentProject.directory.empty() &&
                g_persistentProject.directory != projectDirectory) {
                removeTree(g_persistentProject.directory);
            }
            g_persistentProject.active = true;
            g_persistentProject.directory = projectDirectory;
            g_persistentProject.name = projectName;
            g_persistentProject.samplePath = samplePath;
            g_persistentProject.sampleHash = sampleHash;
            g_persistentProject.home = home;
            g_persistentProject.script = script;
            g_persistentProject.scriptHash = scriptHash;
        }
    }
    cleanup();
    return result;
}

} // namespace vs
