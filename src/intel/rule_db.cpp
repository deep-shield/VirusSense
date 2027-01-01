#include "intel/rule_db.hpp"
#include "cli_api.hpp"

#include <algorithm>
#include <functional>
#include <set>
#include <unordered_map>
#include <utility>

namespace vs {

const std::vector<BehaviorRule>& behaviorRules() {
    static const std::vector<BehaviorRule> t = {
        {"rat_injection", "RAT / Remote Access",
         "Remote-thread injection + foreign-process write + network channel: classic RAT pipeline.",
         40, Severity::High,
         {{"api:remote_thread"}, {"api:write_mem"}, {"net:http", "net:download", "net:socket"}}, 3},
        {"process_hollowing", "Process injection / hollowing",
         "Image unmapping / context hijack / APC combined with payload staging in memory.",
         40, Severity::High,
         {{"api:unmap", "api:apc", "api:set_context"}, {"api:write_mem", "api:remote_thread", "api:alloc"}}, 2},
        {"keylogger", "Keylogger",
         "Keyboard hooks or raw-input capture combined with key-state polling / file logging.",
         35, Severity::High,
         {{"api:hook", "api:rawinput"}, {"api:keystate", "file:write", "api:foreground"}}, 2},
        {"ransomware_crypto", "Ransomware (encryption)",
         "Encryption APIs combined with drive sweep / shadow-copy deletion / ransom note.",
         55, Severity::Critical,
         {{"crypto:encrypt", "crypto:key"}, {"ransom:shadow", "ransom:drives", "api:delete_file", "ransom:note"}}, 2},
        {"ransomware_script", "Ransomware / destructive script",
         "Shadow-copy deletion plus boot-recovery sabotage or mass deletion.",
         55, Severity::Critical,
         {{"ransom:shadow"}, {"boot:bcdedit", "ransom:catalog", "wipe:delete"}}, 2},
        {"locker", "Screen locker / winlocker",
         "Input blocking / system-parameter abuse combined with cursor trapping or task-manager suppression.",
         35, Severity::High,
         {{"locker:blockinput", "locker:spi", "locker:note"}, {"locker:clip", "locker:enable", "anti:taskmgr", "ui:window"}}, 2},
        {"dropper", "Dropper / downloader",
         "Downloads a payload, executes it and stages it in a user-writable directory.",
         25, Severity::High,
         {{"net:download"}, {"exec:shell", "exec:createprocess", "exec:loadlib"}, {"path:temp", "path:appdata"}}, 3},
        {"stealer_combo", "Infostealer",
         "Multiple independent credential sources targeted (browser/wallet/chat/FTP/LSASS).",
         35, Severity::High,
         {{"steal:browser", "steal:wallet", "steal:discord", "steal:ftp", "cred:lsass"},
          {"steal:browser", "steal:wallet", "steal:discord", "steal:ftp", "cred:lsass", "steal:clipboard", "steal:screen"}}, 2},
        {"stealer_single", "Credential access",
         "Targets browser credentials, crypto wallets or LSASS memory.",
         18, Severity::Medium,
         {{"steal:browser", "steal:wallet", "cred:lsass"}}, 1},
        {"wiper", "Wiper / destructive",
         "Mass deletion + file moving/process killing + boot recovery sabotage.",
         50, Severity::Critical,
         {{"api:delete_file", "wipe:delete"}, {"wipe:move", "wipe:kill", "wipe:shutdown"}, {"boot:bcdedit", "ransom:shadow"}}, 3},
        {"miner", "Cryptominer",
         "Mining pool protocol or known miner artifacts.",
         30, Severity::High,
         {{"mine:pool", "mine:xmrig"}}, 1},
        {"backdoor_listener", "Backdoor (bind shell)",
         "Listens on a socket, pipes a command shell and installs persistence.",
         35, Severity::High,
         {{"net:listen"}, {"exec:pipe", "exec:shell", "exec:createprocess"}, {"persist:run", "persist:service", "persist:reg"}}, 3},
        {"anti_analysis", "Anti-analysis cluster",
         "Three or more independent anti-debug / anti-VM / anti-sandbox techniques.",
         15, Severity::Medium,
         {{"anti:debug", "anti:vm", "anti:sandbox", "anti:taskmgr"}}, 3},
        {"script_downloader", "Obfuscated script downloader",
         "Encoded/obfuscated payload in a script that reaches out to the network.",
         30, Severity::High,
         {{"obf:encoded", "obf:decoded", "obf:charcode"}, {"net:download", "net:url", "net:http"}}, 2},
        {"pdf_autojs", "PDF automatic action",
         "PDF with automatic open action and JavaScript / launch / embedded file.",
         22, Severity::High,
         {{"pdf:openaction"}, {"pdf:js", "pdf:launch", "pdf:embedded"}}, 2},
        {"macro_autoexec", "Malicious document macro",
         "Auto-executing VBA macro that launches commands or downloads payloads.",
         30, Severity::High,
         {{"doc:autoexec"}, {"exec:shell", "net:download", "obf:encoded", "obf:base64"}}, 2},
        {"persistence", "Persistence",
         "Autorun registry key, Startup folder or service installation.",
         12, Severity::Medium,
         {{"persist:run", "persist:startup", "persist:service"}}, 1},
        {"exfil_webhook", "Exfiltration via webhook/bot",
         "Discord webhook / Telegram bot endpoint used as exfiltration channel.",
         25, Severity::High,
         {{"exfil:webhook"}, {"net:http", "net:url", "steal:browser", "steal:discord"}}, 2},
        {"lsass_theft", "LSASS credential theft",
         "LSASS/mimikatz artifacts combined with cross-process memory reads.",
         35, Severity::High,
         {{"cred:lsass"}, {"api:open_process", "api:read_mem"}}, 2},
        {"packed_suspicious", "Packed + suspicious capability",
         "Packer indicators combined with injection/download/crypto capabilities.",
         20, Severity::Medium,
         {{"pack:upx", "pack:high_entropy", "pack:section"},
          {"api:remote_thread", "api:write_mem", "net:download", "crypto:encrypt", "anti:debug"}}, 2},
        {"archive_payload", "Weaponized archive",
         "Archive with traversal/encryption/double-extension tricks carrying executables or scripts.",
         20, Severity::Medium,
         {{"arch:traversal", "arch:encrypted", "arch:double_ext"}, {"arch:exec", "arch:script"}}, 2},
    };
    return t;
}

void evaluateRules(AnalysisResult& r) {
    if (analysisCancellationRequested()) return;
    // Rule evidence and behaviors are derived state. Remove the previous
    // derivation so repeated evaluation is idempotent and frees evidence slots.
    r.evidence.erase(std::remove_if(r.evidence.begin(), r.evidence.end(),
                                    [](const Evidence& e) { return e.kind == "rule"; }),
                     r.evidence.end());
    r.rules.clear();
    r.behaviors.clear();

    std::unordered_map<std::string, std::vector<size_t>> byTag;
    for (size_t i = 0; i < r.evidence.size(); ++i) {
        if (analysisCancellationRequested()) return;
        if (r.evidence[i].kind == "rule") continue;
        for (const auto& tag : r.evidence[i].tags) byTag[tag].push_back(i);
    }

    for (const auto& rule : behaviorRules()) {
        if (analysisCancellationRequested()) return;
        using Candidate = std::pair<std::string, size_t>;
        std::set<size_t> matched;
        std::set<std::string> matchedTags;
        std::vector<std::vector<Candidate>> presentGroups;
        bool ok = true;
        for (const auto& group : rule.anyOf) {
            std::vector<Candidate> present;
            for (const auto& tag : group) {
                auto it = byTag.find(tag);
                if (it != byTag.end()) {
                    matchedTags.insert(tag);
                    matched.insert(it->second.begin(), it->second.end());
                    for (size_t index : it->second) present.emplace_back(tag, index);
                }
            }
            if (present.empty()) { ok = false; break; }
            presentGroups.push_back(std::move(present));
        }
        if (!ok || matchedTags.size() < rule.minEvidence || matched.size() < rule.minEvidence)
            continue;

        // Groups need distinct capabilities and distinct supporting evidence.
        // This rejects both repeated tags and one multi-tag evidence record.
        std::function<bool(size_t, std::set<std::string>&, std::set<size_t>&)> assign =
            [&](size_t group, std::set<std::string>& usedTags, std::set<size_t>& usedEvidence) {
                if (analysisCancellationRequested()) return false;
                if (group == presentGroups.size()) return true;
                for (const auto& candidate : presentGroups[group]) {
                    const auto& tag = candidate.first;
                    const size_t index = candidate.second;
                    if (usedTags.find(tag) != usedTags.end() ||
                        usedEvidence.find(index) != usedEvidence.end())
                        continue;
                    usedTags.insert(tag);
                    usedEvidence.insert(index);
                    if (assign(group + 1, usedTags, usedEvidence)) return true;
                    usedTags.erase(tag);
                    usedEvidence.erase(index);
                }
                return false;
            };
        std::set<std::string> usedTags;
        std::set<size_t> usedEvidence;
        if (!assign(0, usedTags, usedEvidence)) {
            if (analysisCancellationRequested()) return;
            continue;
        }

        RuleHit hit;
        hit.id = rule.id;
        hit.family = rule.family;
        hit.description = rule.description;
        hit.weight = rule.weight;
        hit.severity = rule.severity;
        hit.evidence.assign(matched.begin(), matched.end());
        Evidence* ruleEvidence = addEvidence(r, "rules", "rule", rule.family, rule.description,
                                             rule.weight, rule.severity,
                                             {"rule:" + std::string(rule.id)});
        if (!ruleEvidence) continue;
        r.rules.push_back(hit);
        if (std::find(r.behaviors.begin(), r.behaviors.end(), hit.family) == r.behaviors.end())
            r.behaviors.push_back(hit.family);
    }
}

} // namespace vs
