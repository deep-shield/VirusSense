#include "cli_api.hpp"

namespace vs {
namespace {
std::atomic<bool> g_analysisCancelRequested{false};
thread_local const std::atomic<bool>* t_analysisCancellation = nullptr;
} // namespace

AnalysisCancellationScope::AnalysisCancellationScope(const AnalysisCancellationToken& token)
    : previous_(t_analysisCancellation) {
    t_analysisCancellation = token ? token.get() : nullptr;
}

AnalysisCancellationScope::~AnalysisCancellationScope() {
    t_analysisCancellation = previous_;
}

void requestAnalysisCancellation() {
    g_analysisCancelRequested.store(true);
}

void clearAnalysisCancellation() {
    g_analysisCancelRequested.store(false);
}

bool analysisCancellationRequested() {
    return g_analysisCancelRequested.load() ||
           (t_analysisCancellation && t_analysisCancellation->load());
}

} // namespace vs
