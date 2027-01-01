#pragma once

#include <string>
#include <vector>

namespace vs {

struct WorkspaceSample {
    std::wstring path;
    std::string sha256;
    std::string name;
    std::string verdict;
    int score = 0;
    std::string json;
};

// Returns %LOCALAPPDATA%\VirusSense\workspace.json, or an empty path when
// LOCALAPPDATA is unavailable.
std::wstring workspaceStoragePath();

// Loads metadata from path. A missing file yields an empty vector without
// error. Names are limited to 256 UTF-8 bytes, and the json member is always
// empty after loading so the UI can reanalyze the sample.
std::vector<WorkspaceSample> loadWorkspace(const std::wstring& path,
                                           std::string& error);

// Saves metadata as UTF-8 JSON, creating the parent directory when needed and
// atomically replacing the previous file. At most 64 samples and 64 MiB of
// serialized JSON are accepted. The json member is never persisted.
bool saveWorkspace(const std::vector<WorkspaceSample>& samples,
                   const std::wstring& path, std::string& error);

} // namespace vs
