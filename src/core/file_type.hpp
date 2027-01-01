#pragma once
// Magic-byte based file classification with extension cross-check.
#include <cstddef>
#include <cstdint>
#include <string>

namespace vs {

struct FileFacts;

// Fills type/typeLabel/scriptLang/extensionMismatch on `f` (path/name/extension
// must already be set). Never throws on malformed input.
void classifyFile(const uint8_t* data, size_t size, FileFacts& f);

bool isExecutableExt(const std::string& ext);
bool isScriptExt(const std::string& ext);
bool isArchiveExt(const std::string& ext);
bool isOfficeExt(const std::string& ext);
bool isOoxmlExt(const std::string& ext);

} // namespace vs
