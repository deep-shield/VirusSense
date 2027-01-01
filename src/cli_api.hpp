#pragma once

#include <atomic>
#include <memory>

namespace vs {

using AnalysisCancellationToken = std::shared_ptr<std::atomic<bool>>;

// Legacy process-wide cancellation for the console entry point.
void requestAnalysisCancellation();
void clearAnalysisCancellation();
bool analysisCancellationRequested();

// Installs a per-thread token for the duration of one in-process analysis.
class AnalysisCancellationScope {
public:
    explicit AnalysisCancellationScope(const AnalysisCancellationToken& token);
    ~AnalysisCancellationScope();

private:
    const std::atomic<bool>* previous_;
};

} // namespace vs

// Entry point shared by the console target and the in-process ImGui analyzer.
// A non-null token isolates cancellation for one background analysis job.
int virusSenseCliMain(int argc, char** argv,
                      const vs::AnalysisCancellationToken& cancellation = nullptr);
