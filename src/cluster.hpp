#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace vs {

struct SampleFingerprint {
    std::wstring path;
    std::string sha256;
    std::string imphash;
    std::vector<std::string> imports;
    std::vector<std::string> sections;
    std::vector<std::string> strings;
};

struct SampleCluster {
    size_t id = 0;
    std::vector<size_t> members;
    std::vector<std::string> reasons;
};

std::vector<SampleCluster> clusterSamples(const std::vector<SampleFingerprint>& samples);

} // namespace vs
