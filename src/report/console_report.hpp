#pragma once
#include "core/types.hpp"

namespace vs {

void printConsoleReport(const AnalysisResult& r, bool color, bool verbose);
void enableWindowsVtMode();
bool stdoutIsTty();
std::string consoleSafeText(const std::string& s);

} // namespace vs
