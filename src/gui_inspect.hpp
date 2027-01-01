#pragma once

#include <string>
#include <vector>

namespace vs {

// Returns UTF-8 sections in this order: PE, Script, Archive, Strings, IOCs,
// Documents, Evidence. On a JSON parse error returns an empty vector.
std::vector<std::string> buildInspectionTabs(const std::string& jsonText,
                                             std::string& error);

// Formats the plain-language Understanding Mode object from a JSON report.
// Returns an empty string only when the JSON cannot be parsed.
std::string buildUnderstandingTab(const std::string& jsonText, std::string& error);

} // namespace vs
