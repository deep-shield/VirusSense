#include "bookmarks.hpp"

#include "gui_json.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cmath>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace vs {
namespace {

// Limits for the persisted bookmarks file.
constexpr size_t kMaxBookmarks = 1024;
constexpr size_t kMaxNoteBytes = 4096;
constexpr size_t kMaxJsonBytes = 64u * 1024u * 1024u;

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
// rejected so that conversion never silently alters the path; valid surrogate
// pairs are combined by WideCharToMultiByte.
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

bool validUtf8(const std::string& value) {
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

// Escapes a string for JSON without altering its bytes, so arbitrary UTF-8
// content survives a save/load round trip exactly.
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

// Reads a non-negative 64-bit integer from a JSON number, keeping full
// precision for plain integer literals.
bool jsonNumberToU64(const GuiJsonValue& value, uint64_t& result) {
    if (value.type != GuiJsonValue::Type::Number || value.numberText.empty()) return false;
    uint64_t number = 0;
    for (char c : value.numberText) {
        if (c < '0' || c > '9') return false;
        const uint32_t digit = static_cast<uint32_t>(c - '0');
        if (number > (UINT64_MAX - digit) / 10) return false;
        number = number * 10 + digit;
    }
    result = number;
    return true;
}

std::string serializeBookmarks(const std::vector<Bookmark>& bookmarks,
                               const std::vector<std::string>& pathsUtf8) {
    std::string out = "{\n  \"bookmarks\": [";
    for (size_t i = 0; i < bookmarks.size(); ++i) {
        if (i != 0) out += ",";
        out += "\n    {\"path\": \"";
        out += jsonEscape(pathsUtf8[i]);
        out += "\", \"sha256\": \"";
        out += jsonEscape(bookmarks[i].sha256);
        out += "\", \"function_rva\": ";
        out += std::to_string(static_cast<unsigned long long>(bookmarks[i].functionRva));
        out += ", \"note\": \"";
        out += jsonEscape(bookmarks[i].note);
        out += "\"}";
    }
    if (!bookmarks.empty()) out += "\n  ";
    out += "]}\n";
    return out;
}

bool parseBookmark(const GuiJsonValue& item, Bookmark& bookmark, std::string& error) {
    if (item.type != GuiJsonValue::Type::Object) {
        error = "expected a JSON object.";
        return false;
    }
    const GuiJsonValue* path = item.get("path");
    if (!path || path->type != GuiJsonValue::Type::String || path->string.empty()) {
        error = "'path' must be a nonempty string.";
        return false;
    }
    if (!utf8ToWide(path->string, bookmark.samplePath) || bookmark.samplePath.empty()) {
        error = "'path' is not valid UTF-8.";
        return false;
    }
    const GuiJsonValue* hash = item.get("sha256");
    if (!hash || hash->type != GuiJsonValue::Type::String || !validSha256(hash->string)) {
        error = "'sha256' must be a 64-character hexadecimal string.";
        return false;
    }
    bookmark.sha256 = hash->string;
    const GuiJsonValue* rva = item.get("function_rva");
    if (!rva || !jsonNumberToU64(*rva, bookmark.functionRva)) {
        error = "'function_rva' must be an exact non-negative 64-bit integer literal.";
        return false;
    }
    if (const GuiJsonValue* note = item.get("note")) {
        if (note->type != GuiJsonValue::Type::String) {
            error = "'note' must be a string.";
            return false;
        }
        if (note->string.size() > kMaxNoteBytes) {
            error = "note exceeds the 4096-byte limit.";
            return false;
        }
        if (!validUtf8(note->string)) {
            error = "'note' is not valid UTF-8.";
            return false;
        }
        bookmark.note = note->string;
    }
    return true;
}

// Reads a text file with a size cap. A missing file is reported through
// notFound instead of an error.
bool readTextFile(const std::wstring& path, std::string& output, bool& notFound,
                  std::string& error) {
    output.clear();
    notFound = false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
            notFound = true;
            return true;
        }
        error = windowsError("Cannot open the bookmarks file", code);
        return false;
    }
    char buffer[8192];
    while (output.size() <= kMaxJsonBytes) {
        const size_t remaining = kMaxJsonBytes + 1 - output.size();
        const size_t amount = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
        DWORD received = 0;
        if (!ReadFile(file, buffer, static_cast<DWORD>(amount), &received, nullptr)) {
            error = windowsError("Cannot read the bookmarks file", GetLastError());
            CloseHandle(file);
            output.clear();
            return false;
        }
        if (received == 0) break;
        output.append(buffer, received);
    }
    CloseHandle(file);
    if (output.size() > kMaxJsonBytes) {
        error = "The bookmarks file is too large.";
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
                       nullptr) || written == 0) {
            error = windowsError("Cannot write the bookmarks file", GetLastError());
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
    error = windowsError("Cannot create a temporary bookmarks file", lastCode);
    return false;
}

} // namespace

std::wstring bookmarksStoragePath() {
    const std::wstring directory = storageDirectory();
    if (directory.empty()) return {};
    return directory + L"\\bookmarks.json";
}

std::vector<Bookmark> loadBookmarks(std::string& error) {
    error.clear();
    std::vector<Bookmark> bookmarks;
    const std::wstring path = bookmarksStoragePath();
    if (path.empty()) {
        error = "Local application data directory is not available.";
        return bookmarks;
    }
    std::string json;
    bool notFound = false;
    if (!readTextFile(path, json, notFound, error)) return {};
    if (notFound) return bookmarks;

    GuiJsonValue root;
    std::string parseError;
    if (!parseGuiJson(json, root, parseError)) {
        error = "Malformed bookmarks JSON: " + parseError;
        return {};
    }
    if (root.type != GuiJsonValue::Type::Object) {
        error = "Malformed bookmarks JSON: expected a top-level object.";
        return {};
    }
    const GuiJsonValue* items = root.get("bookmarks");
    if (items == nullptr || items->type != GuiJsonValue::Type::Array) {
        error = "Malformed bookmarks JSON: missing 'bookmarks' array.";
        return {};
    }
    if (items->array.size() > kMaxBookmarks) {
        error = "The bookmarks file has too many entries: the limit is 1024.";
        return {};
    }
    bookmarks.reserve(items->array.size());
    for (size_t i = 0; i < items->array.size(); ++i) {
        Bookmark bookmark;
        if (!parseBookmark(items->array[i], bookmark, error)) {
            error = "Bookmark " + std::to_string(i + 1) + ": " + error;
            return {};
        }
        bookmarks.push_back(std::move(bookmark));
    }
    return bookmarks;
}

bool saveBookmarks(const std::vector<Bookmark>& bookmarks, std::string& error) {
    error.clear();
    if (bookmarks.size() > kMaxBookmarks) {
        error = "Too many bookmarks: the limit is 1024 entries.";
        return false;
    }
    std::vector<std::string> pathsUtf8;
    pathsUtf8.reserve(bookmarks.size());
    for (size_t i = 0; i < bookmarks.size(); ++i) {
        const Bookmark& item = bookmarks[i];
        if (item.note.size() > kMaxNoteBytes) {
            error = "Bookmark " + std::to_string(i + 1) +
                    ": note exceeds the 4096-byte limit.";
            return false;
        }
        if (!validSha256(item.sha256)) {
            error = "Bookmark " + std::to_string(i + 1) +
                    ": sha256 must be a 64-character hexadecimal string.";
            return false;
        }
        std::wstring noteUtf16;
        if (!utf8ToWide(item.note, noteUtf16)) {
            error = "Bookmark " + std::to_string(i + 1) + ": note is not valid UTF-8.";
            return false;
        }
        std::string utf8Path;
        if (!wideToUtf8(item.samplePath, utf8Path)) {
            error = "Bookmark " + std::to_string(i + 1) +
                    ": path contains an unpaired UTF-16 surrogate.";
            return false;
        }
        pathsUtf8.push_back(std::move(utf8Path));
    }

    const std::wstring directory = storageDirectory();
    if (directory.empty()) {
        error = "Local application data directory is not available.";
        return false;
    }
    const std::wstring destination = directory + L"\\bookmarks.json";

    if (!CreateDirectoryW(directory.c_str(), nullptr)) {
        const DWORD code = GetLastError();
        if (code != ERROR_ALREADY_EXISTS) {
            error = windowsError("Cannot create the VirusSense data directory", code);
            return false;
        }
    }

    const std::string json = serializeBookmarks(bookmarks, pathsUtf8);
    if (json.size() > kMaxJsonBytes) {
        error = "Serialized bookmarks exceed the 64 MiB limit.";
        return false;
    }

    HANDLE tempFile = nullptr;
    std::wstring tempPath;
    if (!createTempFile(destination, tempFile, tempPath, error)) return false;

    bool written = writeAll(tempFile, json, error);
    if (written && !FlushFileBuffers(tempFile)) {
        error = windowsError("Cannot flush the bookmarks file", GetLastError());
        written = false;
    }
    CloseHandle(tempFile);
    if (!written) {
        DeleteFileW(tempPath.c_str());
        return false;
    }

    // The temporary file lives in the same directory, so replacing the
    // destination is atomic and the old file survives any earlier failure.
    if (!MoveFileExW(tempPath.c_str(), destination.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD code = GetLastError();
        DeleteFileW(tempPath.c_str());
        error = windowsError(
            "Cannot replace the bookmarks file; the previous file was preserved", code);
        return false;
    }
    return true;
}

} // namespace vs
