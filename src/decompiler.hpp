#pragma once

#include <string>

namespace vs {

struct GhidraDecompileResult {
    std::string pseudocode;
    std::string diagnostics;
    std::string error;
    bool truncated = false;
};

// Returns an existing Ghidra installation, or an empty path when none is configured.
std::wstring findGhidraHome();

// Returns the bundled VirusSense headless script, or an empty path when not found.
std::wstring findGhidraScript();

// Imports or reuses an official Ghidra headless project and exports C-like pseudocode.
// The analyzed sample is never executed. Reuse is keyed by sample/script identity.
GhidraDecompileResult decompileWithGhidra(const std::wstring& samplePath,
                                          const std::wstring& ghidraHome,
                                          const std::wstring& scriptPath,
                                          int maxFunctions,
                                          const std::wstring& functionRva = L"");

// Cooperative cancellation for the external headless process.
void requestGhidraCancellation();
void clearGhidraCancellation();

// Releases the reusable headless project during application shutdown.
void shutdownGhidra();

} // namespace vs
