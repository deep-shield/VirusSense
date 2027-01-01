#pragma once

#include <string>

namespace vs {

// Compares semantic fields of two VirusSense JSON reports without executing either input file.
std::string diffJsonReports(const std::string& firstJson, const std::string& secondJson,
                            std::string& error);

} // namespace vs
