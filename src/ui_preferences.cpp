#include "ui_preferences.hpp"

#include "gui_json.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

namespace vs {
namespace {

constexpr size_t kMaxRecentFiles = 32;
constexpr size_t kMaxProfiles = 32;
constexpr size_t kMaxProfileNameBytes = 512;
constexpr size_t kMaxProfileNameUnits = 128;
constexpr size_t kMaxPathUnits = 32767;
constexpr size_t kMaxPathUtf8Bytes = kMaxPathUnits * 3;
constexpr size_t kMaxSerializedBytes = 8u * 1024u * 1024u;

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

// Converts UTF-16 to UTF-8, rejecting unpaired surrogates rather than
// silently replacing them.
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

// Converts UTF-8 to UTF-16 with strict validation of malformed sequences.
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

// Windows paths cannot contain NUL or ASCII control characters. The same
// restriction keeps profile names safe to display in a UI.
bool validWideText(const std::wstring& value) {
    for (wchar_t c : value) {
        const uint16_t unit = static_cast<uint16_t>(c);
        if (unit == 0 || unit < 0x20) return false;
    }
    return true;
}

bool decodeProfileName(const std::string& name, std::wstring& wide) {
    if (name.empty() || name.size() > kMaxProfileNameBytes) return false;
    if (!utf8ToWide(name, wide)) return false;
    return wide.size() <= kMaxProfileNameUnits && validWideText(wide);
}

bool preparePath(const std::wstring& path, bool allowEmpty, const char* field,
                 std::string& output, std::string& error) {
    if (path.size() > kMaxPathUnits) {
        error = std::string(field) + " exceeds the 32767-code-unit limit.";
        return false;
    }
    if ((!allowEmpty && path.empty()) || !validWideText(path)) {
        error = std::string(field) + " is empty or contains a control character.";
        return false;
    }
    if (!wideToUtf8(path, output)) {
        error = std::string(field) + " contains an unpaired UTF-16 surrogate.";
        output.clear();
        return false;
    }
    return true;
}

struct PreparedProfile {
    std::string name;
    bool showAvatar = true;
    bool lightTheme = false;
    std::string ghidraHome;
    std::string customRulesPath;
};

struct PreparedPreferences {
    bool showAvatar = true;
    bool lightTheme = false;
    std::string ghidraHome;
    std::string customRulesPath;
    std::vector<std::string> recentFiles;
    std::vector<PreparedProfile> profiles;
};

std::string profileError(size_t index, const std::string& message) {
    return "Profile " + std::to_string(index + 1) + ": " + message;
}

bool preparePreferences(const UiPreferences& source, PreparedPreferences& target,
                        std::string& error) {
    if (source.recentFiles.size() > kMaxRecentFiles) {
        error = "Too many recent files: the limit is 32.";
        return false;
    }
    if (source.profiles.size() > kMaxProfiles) {
        error = "Too many profiles: the limit is 32.";
        return false;
    }

    target.showAvatar = source.showAvatar;
    target.lightTheme = source.lightTheme;
    if (!preparePath(source.ghidraHome, true, "ghidraHome", target.ghidraHome, error) ||
        !preparePath(source.customRulesPath, true, "customRulesPath",
                     target.customRulesPath, error)) {
        return false;
    }

    target.recentFiles.reserve(source.recentFiles.size());
    for (size_t i = 0; i < source.recentFiles.size(); ++i) {
        std::string path;
        if (!preparePath(source.recentFiles[i], false, "recent file path", path, error)) {
            error = "Recent file " + std::to_string(i + 1) + ": " + error;
            return false;
        }
        target.recentFiles.push_back(std::move(path));
    }

    target.profiles.reserve(source.profiles.size());
    for (size_t i = 0; i < source.profiles.size(); ++i) {
        const UiProfile& sourceProfile = source.profiles[i];
        PreparedProfile profile;
        std::wstring wideName;
        if (!decodeProfileName(sourceProfile.name, wideName)) {
            error = profileError(i, "name must be nonempty, valid UTF-8, bounded, and free of control characters.");
            return false;
        }
        profile.name = sourceProfile.name;
        profile.showAvatar = sourceProfile.showAvatar;
        profile.lightTheme = sourceProfile.lightTheme;
        if (!preparePath(sourceProfile.ghidraHome, true, "profile ghidraHome",
                         profile.ghidraHome, error) ||
            !preparePath(sourceProfile.customRulesPath, true, "profile customRulesPath",
                         profile.customRulesPath, error)) {
            error = profileError(i, error);
            return false;
        }
        target.profiles.push_back(std::move(profile));
    }
    return true;
}

bool validateKeys(const GuiJsonValue& value, std::initializer_list<const char*> allowed,
                  std::string& error) {
    for (const auto& entry : value.object) {
        bool known = false;
        for (const char* key : allowed) {
            if (entry.first == key) {
                known = true;
                break;
            }
        }
        if (!known) {
            error = "unknown field in JSON object.";
            return false;
        }
    }
    return true;
}

bool readBoolMember(const GuiJsonValue& object, const char* key, bool& output,
                    std::string& error) {
    const GuiJsonValue* value = object.get(key);
    if (!value || value->type != GuiJsonValue::Type::Bool) {
        error = std::string("expected boolean '") + key + "'.";
        return false;
    }
    output = value->boolean;
    return true;
}

bool readPathValue(const GuiJsonValue& value, bool allowEmpty, const char* field,
                   std::wstring& output, std::string& error) {
    if (value.type != GuiJsonValue::Type::String) {
        error = std::string("expected string for ") + field + ".";
        return false;
    }
    if (value.string.size() > kMaxPathUtf8Bytes) {
        error = std::string(field) + " exceeds the UTF-8 input bound.";
        return false;
    }
    std::wstring converted;
    if (!utf8ToWide(value.string, converted)) {
        error = std::string(field) + " is not valid UTF-8.";
        return false;
    }
    if (converted.size() > kMaxPathUnits) {
        error = std::string(field) + " exceeds the 32767-code-unit limit.";
        return false;
    }
    if ((!allowEmpty && converted.empty()) || !validWideText(converted)) {
        error = std::string(field) + " is empty or contains a control character.";
        return false;
    }
    output = std::move(converted);
    return true;
}

bool readPathMember(const GuiJsonValue& object, const char* key, bool allowEmpty,
                    const char* field, std::wstring& output, std::string& error) {
    const GuiJsonValue* value = object.get(key);
    if (!value) {
        error = std::string("missing field '") + key + "'.";
        return false;
    }
    return readPathValue(*value, allowEmpty, field, output, error);
}

bool readProfileName(const GuiJsonValue& object, std::string& output, std::string& error) {
    const GuiJsonValue* value = object.get("name");
    if (!value || value->type != GuiJsonValue::Type::String) {
        error = "expected string 'name'.";
        return false;
    }
    std::wstring wideName;
    if (!decodeProfileName(value->string, wideName)) {
        error = "name must be nonempty, valid UTF-8, bounded, and free of control characters.";
        return false;
    }
    output = value->string;
    return true;
}

bool parseProfileValue(const GuiJsonValue& value, UiProfile& output, std::string& error) {
    if (value.type != GuiJsonValue::Type::Object) {
        error = "expected a JSON object.";
        return false;
    }
    if (!validateKeys(value, {"name", "show_avatar", "light_theme", "ghidra_home",
                              "custom_rules_path"}, error)) {
        return false;
    }

    UiProfile profile;
    if (!readProfileName(value, profile.name, error) ||
        !readBoolMember(value, "show_avatar", profile.showAvatar, error) ||
        !readBoolMember(value, "light_theme", profile.lightTheme, error) ||
        !readPathMember(value, "ghidra_home", true, "profile ghidraHome",
                        profile.ghidraHome, error) ||
        !readPathMember(value, "custom_rules_path", true, "profile customRulesPath",
                        profile.customRulesPath, error)) {
        return false;
    }
    output = std::move(profile);
    return true;
}

bool parsePreferencesValue(const GuiJsonValue& root, UiPreferences& output,
                           std::string& error) {
    if (root.type != GuiJsonValue::Type::Object) {
        error = "expected a top-level object.";
        return false;
    }
    if (!validateKeys(root, {"show_avatar", "light_theme", "ghidra_home",
                             "custom_rules_path", "recent_files", "profiles"}, error)) {
        return false;
    }

    UiPreferences preferences;
    if (!readBoolMember(root, "show_avatar", preferences.showAvatar, error) ||
        !readBoolMember(root, "light_theme", preferences.lightTheme, error) ||
        !readPathMember(root, "ghidra_home", true, "ghidraHome",
                        preferences.ghidraHome, error) ||
        !readPathMember(root, "custom_rules_path", true, "customRulesPath",
                        preferences.customRulesPath, error)) {
        return false;
    }

    const GuiJsonValue* recent = root.get("recent_files");
    if (!recent || recent->type != GuiJsonValue::Type::Array) {
        error = "expected array 'recent_files'.";
        return false;
    }
    if (recent->array.size() > kMaxRecentFiles) {
        error = "too many recent files: the limit is 32.";
        return false;
    }
    preferences.recentFiles.reserve(recent->array.size());
    for (size_t i = 0; i < recent->array.size(); ++i) {
        std::wstring path;
        if (!readPathValue(recent->array[i], false, "recent file path", path, error)) {
            error = "Recent file " + std::to_string(i + 1) + ": " + error;
            return false;
        }
        preferences.recentFiles.push_back(std::move(path));
    }

    const GuiJsonValue* profiles = root.get("profiles");
    if (!profiles || profiles->type != GuiJsonValue::Type::Array) {
        error = "expected array 'profiles'.";
        return false;
    }
    if (profiles->array.size() > kMaxProfiles) {
        error = "too many profiles: the limit is 32.";
        return false;
    }
    preferences.profiles.reserve(profiles->array.size());
    for (size_t i = 0; i < profiles->array.size(); ++i) {
        UiProfile profile;
        if (!parseProfileValue(profiles->array[i], profile, error)) {
            error = profileError(i, error);
            return false;
        }
        preferences.profiles.push_back(std::move(profile));
    }

    output = std::move(preferences);
    return true;
}

// Escapes a validated UTF-8 string for JSON without changing its bytes.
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

// All appends are capped so serialization cannot grow beyond the persisted
// file limit, even when many maximum-size paths are present.
class JsonOutput {
public:
    void literal(const char* text) {
        append(text, std::char_traits<char>::length(text));
    }

    void text(const std::string& text) {
        append(text.data(), text.size());
    }

    void quoted(const std::string& value) {
        literal("\"");
        text(jsonEscape(value));
        literal("\"");
    }

    bool ok() const { return ok_; }
    const std::string& str() const { return out_; }

private:
    void append(const char* data, size_t size) {
        if (!ok_) return;
        if (size > kMaxSerializedBytes || out_.size() > kMaxSerializedBytes - size) {
            ok_ = false;
            out_.clear();
            return;
        }
        out_.append(data, size);
    }

    std::string out_;
    bool ok_ = true;
};

void writeProfileJson(JsonOutput& out, const PreparedProfile& profile, size_t index) {
    if (index != 0) out.literal(",");
    out.literal("\n    {\n      \"name\": ");
    out.quoted(profile.name);
    out.literal(",\n      \"show_avatar\": ");
    out.literal(profile.showAvatar ? "true" : "false");
    out.literal(",\n      \"light_theme\": ");
    out.literal(profile.lightTheme ? "true" : "false");
    out.literal(",\n      \"ghidra_home\": ");
    out.quoted(profile.ghidraHome);
    out.literal(",\n      \"custom_rules_path\": ");
    out.quoted(profile.customRulesPath);
    out.literal("\n    }");
}

bool serializePreferences(const PreparedPreferences& preferences, std::string& output,
                          std::string& error) {
    JsonOutput out;
    out.literal("{\n  \"show_avatar\": ");
    out.literal(preferences.showAvatar ? "true" : "false");
    out.literal(",\n  \"light_theme\": ");
    out.literal(preferences.lightTheme ? "true" : "false");
    out.literal(",\n  \"ghidra_home\": ");
    out.quoted(preferences.ghidraHome);
    out.literal(",\n  \"custom_rules_path\": ");
    out.quoted(preferences.customRulesPath);
    out.literal(",\n  \"recent_files\": [");
    for (size_t i = 0; i < preferences.recentFiles.size(); ++i) {
        if (i != 0) out.literal(",");
        out.literal("\n    ");
        out.quoted(preferences.recentFiles[i]);
    }
    if (!preferences.recentFiles.empty()) out.literal("\n  ");
    out.literal("],\n  \"profiles\": [");
    for (size_t i = 0; i < preferences.profiles.size(); ++i) {
        writeProfileJson(out, preferences.profiles[i], i);
    }
    if (!preferences.profiles.empty()) out.literal("\n  ");
    out.literal("]\n}\n");

    if (!out.ok()) {
        error = "Serialized preferences exceed the 8 MiB limit.";
        output.clear();
        return false;
    }
    output = out.str();
    return true;
}

// Reads a text file with a hard size cap. A missing file is reported through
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
        error = windowsError("Cannot open the UI preferences file", code);
        return false;
    }
    char buffer[8192];
    while (output.size() <= kMaxSerializedBytes) {
        const size_t remaining = kMaxSerializedBytes + 1 - output.size();
        const size_t amount = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
        DWORD received = 0;
        if (!ReadFile(file, buffer, static_cast<DWORD>(amount), &received, nullptr)) {
            error = windowsError("Cannot read the UI preferences file", GetLastError());
            CloseHandle(file);
            output.clear();
            return false;
        }
        if (received == 0) break;
        output.append(buffer, received);
    }
    CloseHandle(file);
    if (output.size() > kMaxSerializedBytes) {
        error = "The UI preferences file exceeds the 8 MiB limit.";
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
        const BOOL result = WriteFile(file, data.data() + total, static_cast<DWORD>(amount),
                                      &written, nullptr);
        if (result == 0 || written == 0) {
            DWORD code = GetLastError();
            if (result != 0 && code == ERROR_SUCCESS) code = ERROR_WRITE_FAULT;
            error = windowsError("Cannot write the UI preferences file", code);
            return false;
        }
        total += written;
    }
    return true;
}

bool ensureStorageDirectory(const std::wstring& directory, std::string& error) {
    if (!CreateDirectoryW(directory.c_str(), nullptr)) {
        const DWORD code = GetLastError();
        if (code != ERROR_ALREADY_EXISTS) {
            error = windowsError("Cannot create the VirusSense data directory", code);
            return false;
        }
    }
    const DWORD attributes = GetFileAttributesW(directory.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        error = windowsError("Cannot access the VirusSense data directory", GetLastError());
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        error = "The VirusSense data path is not a directory.";
        return false;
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
    error = windowsError("Cannot create a temporary UI preferences file", lastCode);
    return false;
}

} // namespace

std::wstring uiPreferencesStoragePath() {
    const std::wstring directory = storageDirectory();
    if (directory.empty()) return {};
    return directory + L"\\ui_preferences.json";
}

UiPreferences loadUiPreferences(std::string& error) {
    error.clear();
    const std::wstring path = uiPreferencesStoragePath();
    if (path.empty()) {
        error = "Local application data directory is not available.";
        return {};
    }

    std::string json;
    bool notFound = false;
    if (!readTextFile(path, json, notFound, error)) return {};
    if (notFound) return {};

    GuiJsonValue root;
    std::string parseError;
    if (!parseGuiJson(json, root, parseError)) {
        error = "Malformed UI preferences JSON: " + parseError;
        return {};
    }

    UiPreferences preferences;
    if (!parsePreferencesValue(root, preferences, error)) {
        error = "Invalid UI preferences: " + error;
        return {};
    }
    return preferences;
}

bool saveUiPreferences(const UiPreferences& preferences, std::string& error) {
    error.clear();
    PreparedPreferences prepared;
    if (!preparePreferences(preferences, prepared, error)) return false;

    std::string json;
    if (!serializePreferences(prepared, json, error)) return false;

    const std::wstring directory = storageDirectory();
    if (directory.empty()) {
        error = "Local application data directory is not available.";
        return false;
    }
    if (!ensureStorageDirectory(directory, error)) return false;
    const std::wstring destination = directory + L"\\ui_preferences.json";

    HANDLE tempFile = nullptr;
    std::wstring tempPath;
    if (!createTempFile(destination, tempFile, tempPath, error)) return false;

    bool written = writeAll(tempFile, json, error);
    if (written && !FlushFileBuffers(tempFile)) {
        error = windowsError("Cannot flush the UI preferences file", GetLastError());
        written = false;
    }
    const BOOL closeResult = CloseHandle(tempFile);
    if (closeResult == 0 && written) {
        error = windowsError("Cannot close the UI preferences file", GetLastError());
        written = false;
    }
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
            "Cannot replace the UI preferences file; the previous file was preserved", code);
        return false;
    }
    return true;
}

} // namespace vs
