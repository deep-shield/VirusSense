#pragma once

#include <string>
#include <vector>

namespace vs {

struct UiProfile {
    std::string name;
    bool showAvatar = true;
    bool lightTheme = false;
    std::wstring ghidraHome;
    std::wstring customRulesPath;
};

struct UiPreferences {
    bool showAvatar = true;
    bool lightTheme = false;
    std::wstring ghidraHome;
    std::wstring customRulesPath;
    std::vector<std::wstring> recentFiles;
    std::vector<UiProfile> profiles;
};

// Returns %LOCALAPPDATA%\VirusSense\ui_preferences.json, or an empty path when
// LOCALAPPDATA is unavailable.
std::wstring uiPreferencesStoragePath();

// Loads preferences from the storage file. A missing file yields default
// preferences without error; malformed JSON, invalid values, and I/O failures
// are reported in error. The loader requires all schema fields and rejects
// unknown fields.
UiPreferences loadUiPreferences(std::string& error);

// Writes preferences as UTF-8 JSON, creating the data directory when needed
// and atomically replacing the previous file. At most 32 recent files and 32
// profiles are accepted. Profile names are limited to 128 UTF-16 code units
// and 512 UTF-8 bytes; paths are limited to 32767 UTF-16 code units. Empty
// ghidraHome and customRulesPath values are allowed, but recent file paths and
// profile names must be nonempty. The serialized file is limited to 8 MiB.
bool saveUiPreferences(const UiPreferences& preferences, std::string& error);

} // namespace vs
