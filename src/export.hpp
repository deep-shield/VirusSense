#pragma once

#include "disasm.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace vs {

struct ExportFunctionNode {
    uint64_t address = 0;
    std::string section;
    std::vector<uint64_t> calls;
    std::vector<std::string> apiCalls;
};

std::string callGraphDot(const FunctionMap& map);
std::string callGraphGraphML(const FunctionMap& map);
std::string functionMapJson(const FunctionMap& map);
std::string workspaceMarkdown(const std::wstring& path, const std::string& summary,
                              const std::vector<std::string>& tabs, const FunctionMap& map);

} // namespace vs
