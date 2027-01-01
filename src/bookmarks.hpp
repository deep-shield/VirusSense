#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace vs {

// A saved reference to a function inside an analyzed sample.
struct Bookmark {
    std::wstring samplePath;
    std::string sha256;
    uint64_t functionRva = 0;
    std::string note;
};

// Returns %LOCALAPPDATA%\VirusSense\bookmarks.json, or an empty path when
// LOCALAPPDATA is unavailable.
std::wstring bookmarksStoragePath();

// Loads bookmarks from the storage file. A missing file yields an empty
// vector without error; malformed JSON and I/O failures are reported in
// error.
std::vector<Bookmark> loadBookmarks(std::string& error);

// Writes bookmarks as UTF-8 JSON, creating the data directory when needed
// and atomically replacing the previous file. At most 1024 bookmarks and
// 4096 bytes per note are accepted; invalid entries are rejected.
bool saveBookmarks(const std::vector<Bookmark>& bookmarks, std::string& error);

} // namespace vs
