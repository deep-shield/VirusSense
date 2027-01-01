#include "workspace.hpp"

#include "gui_json.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace vs {
namespace {

constexpr size_t kMaxSamples = 64;
constexpr size_t kMaxNameBytes = 256;
constexpr size_t kMaxPathUnits = 32767;
constexpr size_t kMaxPathUtf8Bytes = kMaxPathUnits * 4;
constexpr size_t kMaxJsonBytes = 64u * 1024u * 1024u;
constexpr size_t kMaxJsonDepth = 64;
constexpr unsigned kMaxDirectoryDepth = 128;

std::string windowsError(const char* action, DWORD code) {
    return std::string(action) + " (Windows error " +
           std::to_string(static_cast<unsigned long>(code)) + ").";
}

std::wstring localAppData() {
    wchar_t buffer[32768];
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", buffer, 32768);
    if (length == 0 || length >= 32768) return {};
    return std::wstring(buffer, length);
}

std::wstring storageDirectory() {
    const std::wstring base = localAppData();
    if (base.empty()) return {};
    return base + L"\\VirusSense";
}

// Converts UTF-16 to UTF-8 with the Windows API. Unpaired surrogates are
// rejected so that conversion never silently alters a path.
bool wideToUtf8(const std::wstring& input, std::string& output) {
    output.clear();
    if (input.empty()) return true;
    for (size_t i = 0; i < input.size(); ++i) {
        const uint32_t unit = static_cast<uint16_t>(input[i]);
        if (unit >= 0xD800 && unit <= 0xDBFF) {
            if (i + 1 >= input.size()) return false;
            const uint32_t low = static_cast<uint16_t>(input[i + 1]);
            if (low < 0xDC00 || low > 0xDFFF) return false;
            ++i;
        } else if (unit >= 0xDC00 && unit <= 0xDFFF) {
            return false;
        }
    }
    if (input.size() > 0x7FFFFFFF) return false;
    const int inputSize = static_cast<int>(input.size());
    const int needed = WideCharToMultiByte(CP_UTF8, 0, input.data(), inputSize,
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return false;
    output.assign(static_cast<size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, input.data(), inputSize, output.data(), needed,
                            nullptr, nullptr) != needed) {
        output.clear();
        return false;
    }
    return true;
}

// Converts UTF-8 to UTF-16 with the Windows API, rejecting invalid sequences.
bool utf8ToWide(const std::string& input, std::wstring& output) {
    output.clear();
    if (input.empty()) return true;
    if (input.size() > 0x7FFFFFFF) return false;
    const int inputSize = static_cast<int>(input.size());
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
                                           inputSize, nullptr, 0);
    if (needed <= 0) return false;
    output.assign(static_cast<size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), inputSize,
                            output.data(), needed) != needed) {
        output.clear();
        return false;
    }
    return true;
}

// Checks the path constraints that matter to the Win32 file APIs. Separators
// and drive colons are allowed; control characters and reserved name chars are
// not. The extended-length prefix is the one permitted use of a question mark.
bool validWidePath(const std::wstring& value) {
    if (value.empty() || value.size() > kMaxPathUnits) return false;
    for (size_t i = 0; i < value.size(); ++i) {
        const uint32_t unit = static_cast<uint16_t>(value[i]);
        if (unit == 0 || unit < 0x20 || unit == 0x7F) return false;
        if (unit == L'<' || unit == L'>' || unit == L'"' || unit == L'|' ||
            unit == L'?' || unit == L'*') {
            const bool extendedPrefix = unit == L'?' && i == 2 &&
                                        value[0] == L'\\' && value[1] == L'\\';
            if (!extendedPrefix) return false;
        }
        if (unit >= 0xD800 && unit <= 0xDBFF) {
            if (i + 1 >= value.size()) return false;
            const uint32_t low = static_cast<uint16_t>(value[i + 1]);
            if (low < 0xDC00 || low > 0xDFFF) return false;
            ++i;
        } else if (unit >= 0xDC00 && unit <= 0xDFFF) {
            return false;
        }
    }
    return true;
}

bool validStoragePath(const std::wstring& path) {
    if (!validWidePath(path)) return false;
    const wchar_t last = path[path.size() - 1];
    return last != L'\\' && last != L'/';
}

bool pathFromUtf8(const std::string& input, std::wstring& output) {
    output.clear();
    if (input.empty() || input.size() > kMaxPathUtf8Bytes) return false;
    std::wstring converted;
    if (!utf8ToWide(input, converted) || !validWidePath(converted)) {
        output.clear();
        return false;
    }
    output = std::move(converted);
    return true;
}

bool validName(const std::string& value) {
    if (value.size() > kMaxNameBytes || value.find('\0') != std::string::npos) {
        return false;
    }
    std::wstring converted;
    return utf8ToWide(value, converted);
}

bool validSha256(const std::string& value) {
    if (value.size() != 64) return false;
    for (char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

bool validVerdict(const std::string& value) {
    return value == "low" || value == "medium" || value == "high" ||
           value == "critical";
}

// Escapes a string for JSON without altering its UTF-8 bytes.
std::string jsonEscape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 8);
    for (unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    const char* digits = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(digits[(c >> 4) & 0x0F]);
                    out.push_back(digits[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

// Reads only an exact non-negative integer literal. In particular, decimal
// and exponent forms are not accepted as scores.
bool jsonNumberToInt(const GuiJsonValue& value, int& result) {
    if (value.type != GuiJsonValue::Type::Number || value.numberText.empty() ||
        value.numberText.size() > 3) return false;
    int number = 0;
    for (char c : value.numberText) {
        if (c < '0' || c > '9') return false;
        number = number * 10 + (c - '0');
    }
    result = number;
    return true;
}

// The shared parser is recursive. Reject excessive nesting before calling it;
// valid workspace documents need only a few levels.
bool jsonNestingWithinLimit(const std::string& text) {
    size_t depth = 0;
    bool inString = false;
    bool escaped = false;
    for (unsigned char c : text) {
        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                inString = false;
            }
            continue;
        }
        if (c == '"') {
            inString = true;
        } else if (c == '{' || c == '[') {
            ++depth;
            if (depth > kMaxJsonDepth) return false;
        } else if ((c == '}' || c == ']') && depth != 0) {
            --depth;
        }
    }
    return true;
}

// Reads a text file with a size cap. A missing file is reported through
// notFound instead of an error.
bool readTextFile(const std::wstring& path, std::string& output, bool& notFound,
                  std::string& error) {
    output.clear();
    notFound = false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
            notFound = true;
            return true;
        }
        error = windowsError("Cannot open the workspace file", code);
        return false;
    }
    char buffer[8192];
    while (output.size() <= kMaxJsonBytes) {
        const size_t remaining = kMaxJsonBytes + 1 - output.size();
        const size_t amount = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
        DWORD received = 0;
        if (!ReadFile(file, buffer, static_cast<DWORD>(amount), &received, nullptr)) {
            error = windowsError("Cannot read the workspace file", GetLastError());
            CloseHandle(file);
            output.clear();
            return false;
        }
        if (received == 0) break;
        output.append(buffer, received);
    }
    CloseHandle(file);
    if (output.size() > kMaxJsonBytes) {
        error = "The workspace file is too large: the limit is 64 MiB.";
        output.clear();
        return false;
    }
    return true;
}

bool writeAll(HANDLE file, const std::string& data, std::string& error) {
    size_t total = 0;
    while (total < data.size()) {
        const size_t remaining = data.size() - total;
        const size_t amount = remaining < (1024u * 1024u) ? remaining : (1024u * 1024u);
        DWORD written = 0;
        if (!WriteFile(file, data.data() + total, static_cast<DWORD>(amount), &written,
                       nullptr)) {
            error = windowsError("Cannot write the workspace file", GetLastError());
            return false;
        }
        if (written == 0) {
            error = "Cannot write the workspace file: no progress was made.";
            return false;
        }
        total += written;
    }
    return true;
}

// Creates a unique temporary file next to the destination so the final
// MoveFileExW stays on the same volume.
bool createTempFile(const std::wstring& destination, HANDLE& handle, std::wstring& tempPath,
                    std::string& error) {
    handle = nullptr;
    tempPath.clear();
    static std::atomic<unsigned long> counter{0};
    const unsigned long pid = GetCurrentProcessId();
    DWORD lastCode = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 128; ++attempt) {
        const unsigned long value = counter.fetch_add(1, std::memory_order_relaxed);
        std::wstring candidate = destination + L".tmp." + std::to_wstring(pid) + L"." +
                                 std::to_wstring(value);
        HANDLE created = CreateFileW(candidate.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                     FILE_ATTRIBUTE_NORMAL, nullptr);
        if (created != INVALID_HANDLE_VALUE) {
            handle = created;
            tempPath = std::move(candidate);
            return true;
        }
        lastCode = GetLastError();
        if (lastCode != ERROR_FILE_EXISTS && lastCode != ERROR_ALREADY_EXISTS) break;
    }
    error = windowsError("Cannot create a temporary workspace file", lastCode);
    return false;
}

std::wstring parentDirectory(const std::wstring& path) {
    const size_t separator = path.find_last_of(L"\\/");
    if (separator == std::wstring::npos) return {};
    if (separator == 0) return path.substr(0, 1);
    if (separator == 2 && path[1] == L':') return path.substr(0, 3);
    return path.substr(0, separator);
}

// Creates missing parent directories without recursing without a bound.
bool ensureDirectory(const std::wstring& directory, std::string& error,
                     unsigned depth = 0) {
    if (directory.empty()) return true;
    const DWORD attributes = GetFileAttributesW(directory.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return true;
        error = "A file exists where the workspace data directory is required.";
        return false;
    }
    const DWORD attributeError = GetLastError();
    if (attributeError != ERROR_FILE_NOT_FOUND && attributeError != ERROR_PATH_NOT_FOUND) {
        error = windowsError("Cannot inspect the workspace data directory", attributeError);
        return false;
    }
    if (depth >= kMaxDirectoryDepth) {
        error = "The workspace data directory path is too deep.";
        return false;
    }
    const std::wstring parent = parentDirectory(directory);
    if (!parent.empty() && parent != directory &&
        !ensureDirectory(parent, error, depth + 1)) return false;
    if (CreateDirectoryW(directory.c_str(), nullptr)) return true;
    const DWORD code = GetLastError();
    if (code == ERROR_ALREADY_EXISTS) {
        const DWORD current = GetFileAttributesW(directory.c_str());
        if (current != INVALID_FILE_ATTRIBUTES &&
            (current & FILE_ATTRIBUTE_DIRECTORY) != 0) return true;
    }
    error = windowsError("Cannot create the workspace data directory", code);
    return false;
}

class BoundedJsonWriter {
public:
    bool append(const std::string& text, std::string& error) {
        if (data_.size() > kMaxJsonBytes ||
            text.size() > kMaxJsonBytes - data_.size()) {
            error = "Serialized workspace exceeds the 64 MiB limit.";
            return false;
        }
        data_.append(text);
        return true;
    }

    std::string take() { return std::move(data_); }

private:
    std::string data_;
};

bool serializeWorkspace(const std::vector<WorkspaceSample>& samples,
                        const std::vector<std::string>& pathsUtf8,
                        std::string& output, std::string& error) {
    output.clear();
    if (pathsUtf8.size() != samples.size()) {
        error = "Internal workspace path metadata mismatch.";
        return false;
    }
    BoundedJsonWriter writer;
    const auto append = [&writer, &error](const std::string& text) {
        return writer.append(text, error);
    };
    if (!append("{\n  \"samples\": [")) return false;
    for (size_t i = 0; i < samples.size(); ++i) {
        const WorkspaceSample& sample = samples[i];
        if (i != 0 && !append(",")) return false;
        if (!append("\n    {\"path\": \"") ||
            !append(jsonEscape(pathsUtf8[i])) ||
            !append("\", \"sha256\": \"") ||
            !append(jsonEscape(sample.sha256)) ||
            !append("\", \"name\": \"") ||
            !append(jsonEscape(sample.name)) ||
            !append("\", \"verdict\": \"") ||
            !append(jsonEscape(sample.verdict)) ||
            !append("\", \"score\": ") ||
            !append(std::to_string(sample.score)) ||
            !append("}")) return false;
    }
    if (!append("\n  ]\n}\n")) return false;
    output = writer.take();
    if (output.size() > kMaxJsonBytes) {
        error = "Serialized workspace exceeds the 64 MiB limit.";
        output.clear();
        return false;
    }
    return true;
}

bool parseWorkspaceSample(const GuiJsonValue& item, WorkspaceSample& sample,
                          std::string& error) {
    sample.json.clear();
    if (item.type != GuiJsonValue::Type::Object) {
        error = "expected a JSON object.";
        return false;
    }
    const GuiJsonValue* path = item.get("path");
    if (!path || path->type != GuiJsonValue::Type::String || path->string.empty()) {
        error = "'path' must be a nonempty string.";
        return false;
    }
    if (!pathFromUtf8(path->string, sample.path)) {
        error = "'path' must be a valid UTF-8 Windows path.";
        return false;
    }
    const GuiJsonValue* hash = item.get("sha256");
    if (!hash || hash->type != GuiJsonValue::Type::String || !validSha256(hash->string)) {
        error = "'sha256' must be a 64-character hexadecimal string.";
        return false;
    }
    sample.sha256 = hash->string;
    const GuiJsonValue* name = item.get("name");
    if (!name || name->type != GuiJsonValue::Type::String || !validName(name->string)) {
        error = "'name' must be valid UTF-8 and at most 256 bytes.";
        return false;
    }
    sample.name = name->string;
    const GuiJsonValue* verdict = item.get("verdict");
    if (!verdict || verdict->type != GuiJsonValue::Type::String ||
        !validVerdict(verdict->string)) {
        error = "'verdict' must be low, medium, high, or critical.";
        return false;
    }
    sample.verdict = verdict->string;
    const GuiJsonValue* score = item.get("score");
    int parsedScore = 0;
    if (!score || !jsonNumberToInt(*score, parsedScore) || parsedScore < 0 ||
        parsedScore > 100) {
        error = "'score' must be an integer from 0 to 100.";
        return false;
    }
    sample.score = parsedScore;
    // Raw analysis JSON is intentionally neither loaded nor persisted.
    sample.json.clear();
    return true;
}

} // namespace

std::wstring workspaceStoragePath() {
    const std::wstring directory = storageDirectory();
    if (directory.empty()) return {};
    return directory + L"\\workspace.json";
}

std::vector<WorkspaceSample> loadWorkspace(const std::wstring& path, std::string& error) {
    error.clear();
    std::vector<WorkspaceSample> samples;
    if (!validStoragePath(path)) {
        error = "Workspace storage path must be a nonempty valid file path.";
        return samples;
    }
    std::string json;
    bool notFound = false;
    if (!readTextFile(path, json, notFound, error)) return {};
    if (notFound) return samples;
    if (!jsonNestingWithinLimit(json)) {
        error = "Malformed workspace JSON: nesting exceeds 64 levels.";
        return {};
    }

    GuiJsonValue root;
    std::string parseError;
    if (!parseGuiJson(json, root, parseError)) {
        error = "Malformed workspace JSON: " + parseError;
        return {};
    }
    if (root.type != GuiJsonValue::Type::Object) {
        error = "Malformed workspace JSON: expected a top-level object.";
        return {};
    }
    const GuiJsonValue* items = root.get("samples");
    if (items == nullptr || items->type != GuiJsonValue::Type::Array) {
        error = "Malformed workspace JSON: missing 'samples' array.";
        return {};
    }
    if (items->array.size() > kMaxSamples) {
        error = "The workspace file has too many entries: the limit is 64.";
        return {};
    }
    samples.reserve(items->array.size());
    for (size_t i = 0; i < items->array.size(); ++i) {
        WorkspaceSample sample;
        if (!parseWorkspaceSample(items->array[i], sample, error)) {
            error = "Sample " + std::to_string(i + 1) + ": " + error;
            return {};
        }
        samples.push_back(std::move(sample));
    }
    return samples;
}

bool saveWorkspace(const std::vector<WorkspaceSample>& samples,
                   const std::wstring& path, std::string& error) {
    error.clear();
    if (!validStoragePath(path)) {
        error = "Workspace storage path must be a nonempty valid file path.";
        return false;
    }
    if (samples.size() > kMaxSamples) {
        error = "Too many workspace samples: the limit is 64 entries.";
        return false;
    }

    std::vector<std::string> pathsUtf8;
    pathsUtf8.reserve(samples.size());
    for (size_t i = 0; i < samples.size(); ++i) {
        const WorkspaceSample& item = samples[i];
        if (!validWidePath(item.path)) {
            error = "Sample " + std::to_string(i + 1) +
                    ": path must be a nonempty valid Windows path.";
            return false;
        }
        std::string utf8Path;
        if (!wideToUtf8(item.path, utf8Path) || utf8Path.empty() ||
            utf8Path.size() > kMaxPathUtf8Bytes) {
            error = "Sample " + std::to_string(i + 1) +
                    ": path cannot be converted to bounded UTF-8.";
            return false;
        }
        if (!validSha256(item.sha256)) {
            error = "Sample " + std::to_string(i + 1) +
                    ": sha256 must be a 64-character hexadecimal string.";
            return false;
        }
        if (!validName(item.name)) {
            error = "Sample " + std::to_string(i + 1) +
                    ": name must be valid UTF-8 and at most 256 bytes.";
            return false;
        }
        if (!validVerdict(item.verdict)) {
            error = "Sample " + std::to_string(i + 1) +
                    ": verdict must be low, medium, high, or critical.";
            return false;
        }
        if (item.score < 0 || item.score > 100) {
            error = "Sample " + std::to_string(i + 1) +
                    ": score must be from 0 to 100.";
            return false;
        }
        pathsUtf8.push_back(std::move(utf8Path));
    }

    std::string json;
    if (!serializeWorkspace(samples, pathsUtf8, json, error)) return false;

    const std::wstring parent = parentDirectory(path);
    if (!parent.empty() && !ensureDirectory(parent, error)) return false;

    HANDLE tempFile = nullptr;
    std::wstring tempPath;
    if (!createTempFile(path, tempFile, tempPath, error)) return false;

    bool written = writeAll(tempFile, json, error);
    if (written && !FlushFileBuffers(tempFile)) {
        error = windowsError("Cannot flush the workspace file", GetLastError());
        written = false;
    }
    CloseHandle(tempFile);
    if (!written) {
        DeleteFileW(tempPath.c_str());
        return false;
    }

    // The temporary file is on the same volume, so replacement is atomic and
    // the previous file survives every earlier failure.
    if (!MoveFileExW(tempPath.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD code = GetLastError();
        DeleteFileW(tempPath.c_str());
        error = windowsError(
            "Cannot replace the workspace file; the previous file was preserved", code);
        return false;
    }
    return true;
}

} // namespace vs
