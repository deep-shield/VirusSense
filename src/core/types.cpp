#include "core/types.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>


namespace vs {

const char* severityName(Severity s) {
    switch (s) {
        case Severity::Info: return "info";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "info";
}

Evidence* addEvidence(AnalysisResult& r, const std::string& source, const std::string& kind,
                      const std::string& title, const std::string& detail, int weight,
                      Severity sev, std::vector<std::string> tags) {
    constexpr size_t kMaxEvidence = 8192;
    if (r.evidence.size() >= kMaxEvidence) return nullptr;
    Evidence e;
    e.source = source;
    e.kind = kind;
    e.title = title;
    e.detail = detail;
    e.weight = weight;
    e.severity = sev;
    e.tags = std::move(tags);
    r.evidence.push_back(std::move(e));
    return &r.evidence.back();
}

const char* verdictFromScore(int score) {
    if (score <= 20) return "low";
    if (score <= 50) return "medium";
    if (score <= 80) return "high";
    return "critical";
}

std::string toLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

bool endsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string formatBytes(uint64_t n) {
    char buf[64];
    const char* units[] = {"B", "KB", "MB", "GB"};
    double v = static_cast<double>(n);
    int u = 0;
    while (v >= 1024.0 && u < 3) { v /= 1024.0; ++u; }
    if (u == 0) std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(n));
    else std::snprintf(buf, sizeof(buf), "%.2f %s", v, units[u]);
    return buf;
}

static std::string tmToIso(const std::tm& tm) {
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec);
    return buf;
}

std::string utcNowIso8601() {
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    return tmToIso(tm);
}

std::string timestampToUtc(uint32_t unixTime) {
    const std::time_t t = static_cast<std::time_t>(unixTime);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    return tmToIso(tm);
}

} // namespace vs
