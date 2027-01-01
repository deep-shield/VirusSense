#pragma once

#include <string>

namespace vs {

struct TextFileView {
    std::string text;
    std::string error;
    bool truncated = false;
};

// Reads a text script for display only. UTF-8, UTF-16LE and UTF-16BE are supported.
TextFileView readTextFile(const std::wstring& path);

} // namespace vs
