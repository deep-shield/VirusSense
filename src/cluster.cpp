#include "cluster.hpp"

#include <algorithm>
#include <iomanip>
#include <locale>
#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace vs {

namespace {

// These high thresholds avoid joining samples on weak incidental overlap.
constexpr double kImportThreshold = 0.80;
constexpr double kSectionThreshold = 0.85;
constexpr double kStringThreshold = 0.75;

using StringSet = std::set<std::string>;

struct PreparedFingerprint {
    StringSet imports;
    StringSet sections;
    StringSet strings;
};

StringSet makeStringSet(const std::vector<std::string>& values) {
    StringSet result;
    for (const auto& value : values) {
        // Empty entries are missing data, not evidence of similarity.
        if (!value.empty()) result.insert(value);
    }
    return result;
}

struct JaccardResult {
    double score = 0.0;
    size_t intersection = 0;
    size_t unionSize = 0;
};

JaccardResult jaccard(const StringSet& left, const StringSet& right) {
    if (left.empty() || right.empty()) return {};
    JaccardResult result;
    for (const auto& value : left) {
        if (right.find(value) != right.end()) ++result.intersection;
    }
    result.unionSize = left.size() + right.size() - result.intersection;
    if (result.unionSize == 0) return result;
    result.score = static_cast<double>(result.intersection) /
                   static_cast<double>(result.unionSize);
    return result;
}

std::string similarityReason(const char* field, const JaccardResult& result,
                             double threshold) {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << field << " Jaccard similarity " << std::fixed << std::setprecision(3)
        << result.score << " (threshold " << threshold << ")";
    return out.str();
}

std::vector<std::string> compareSamples(const SampleFingerprint& left,
                                        const SampleFingerprint& right,
                                        const PreparedFingerprint& preparedLeft,
                                        const PreparedFingerprint& preparedRight) {
    std::vector<std::string> reasons;
    if (!left.sha256.empty() && left.sha256 == right.sha256) {
        reasons.push_back("exact SHA-256 duplicate");
    }
    if (!left.imphash.empty() && left.imphash == right.imphash) {
        reasons.push_back("equal nonempty imphash");
    }

    const JaccardResult imports = jaccard(preparedLeft.imports, preparedRight.imports);
    if (imports.unionSize != 0 && imports.score >= kImportThreshold) {
        reasons.push_back(similarityReason("import", imports, kImportThreshold));
    }
    const JaccardResult sections = jaccard(preparedLeft.sections, preparedRight.sections);
    if (sections.unionSize != 0 && sections.score >= kSectionThreshold) {
        reasons.push_back(similarityReason("section", sections, kSectionThreshold));
    }
    const JaccardResult strings = jaccard(preparedLeft.strings, preparedRight.strings);
    if (strings.unionSize != 0 && strings.score >= kStringThreshold) {
        reasons.push_back(similarityReason("string", strings, kStringThreshold));
    }
    return reasons;
}

class UnionFind {
public:
    explicit UnionFind(size_t count) : parent_(count), size_(count, 1) {
        for (size_t i = 0; i < count; ++i) parent_[i] = i;
    }

    size_t find(size_t value) {
        size_t root = value;
        while (parent_[root] != root) root = parent_[root];
        while (value != root) {
            const size_t next = parent_[value];
            parent_[value] = root;
            value = next;
        }
        return root;
    }

    void unite(size_t left, size_t right) {
        left = find(left);
        right = find(right);
        if (left == right) return;
        if (size_[left] < size_[right]) std::swap(left, right);
        parent_[right] = left;
        size_[left] += size_[right];
    }

private:
    std::vector<size_t> parent_;
    std::vector<size_t> size_;
};

struct PairReason {
    size_t left = 0;
    size_t right = 0;
    std::vector<std::string> reasons;
};

void addUnique(std::vector<std::string>& target, const std::string& value) {
    if (std::find(target.begin(), target.end(), value) == target.end()) {
        target.push_back(value);
    }
}

} // namespace

std::vector<SampleCluster> clusterSamples(const std::vector<SampleFingerprint>& samples) {
    if (samples.empty()) return {};

    std::vector<PreparedFingerprint> prepared;
    prepared.reserve(samples.size());
    for (const auto& sample : samples) {
        PreparedFingerprint item;
        item.imports = makeStringSet(sample.imports);
        item.sections = makeStringSet(sample.sections);
        item.strings = makeStringSet(sample.strings);
        prepared.push_back(std::move(item));
    }

    UnionFind components(samples.size());
    std::vector<PairReason> matches;
    for (size_t i = 0; i < samples.size(); ++i) {
        for (size_t j = i + 1; j < samples.size(); ++j) {
            std::vector<std::string> reasons = compareSamples(
                samples[i], samples[j], prepared[i], prepared[j]);
            if (reasons.empty()) continue;
            components.unite(i, j);
            matches.push_back(PairReason{i, j, std::move(reasons)});
        }
    }

    std::map<size_t, std::vector<std::string>> reasonsByRoot;
    for (const auto& match : matches) {
        const size_t root = components.find(match.left);
        for (const auto& reason : match.reasons) {
            addUnique(reasonsByRoot[root], reason);
        }
    }

    std::map<size_t, std::vector<size_t>> membersByRoot;
    for (size_t i = 0; i < samples.size(); ++i) {
        membersByRoot[components.find(i)].push_back(i);
    }
    std::vector<std::vector<size_t>> groups;
    groups.reserve(membersByRoot.size());
    for (auto& item : membersByRoot) groups.push_back(std::move(item.second));
    std::sort(groups.begin(), groups.end(),
              [](const std::vector<size_t>& left, const std::vector<size_t>& right) {
                  return left.front() < right.front();
              });

    std::vector<SampleCluster> result;
    result.reserve(groups.size());
    for (const auto& group : groups) {
        SampleCluster cluster;
        cluster.id = result.size();
        cluster.members = group;
        const size_t root = components.find(group.front());
        const auto reasons = reasonsByRoot.find(root);
        if (reasons != reasonsByRoot.end()) cluster.reasons = reasons->second;
        result.push_back(std::move(cluster));
    }
    return result;
}

} // namespace vs
