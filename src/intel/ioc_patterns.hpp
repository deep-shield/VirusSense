#pragma once
// IOC extraction: URLs, IPs, domains, registry autorun keys, credential paths,
// mining pools, ransom notes, obfuscation blobs. Regex cost is bounded by
// Options::maxIocStrings / Options::iocTextLimit.
#include <string>
#include <vector>

#include "core/types.hpp"

namespace vs {

void scanStringsForIocs(const std::vector<StringRec>& strs, const std::string& source,
                        AnalysisResult& r);
void scanTextForIocs(const std::string& text, const std::string& source, AnalysisResult& r);

} // namespace vs
