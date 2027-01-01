#include "intel/ioc_patterns.hpp"
#include "cli_api.hpp"
#include "core/types.hpp"

#include <algorithm>
#include <regex>
#include <unordered_map>
#include <unordered_set>

namespace vs {

namespace {

Severity sevFromWeight(int w) {
    if (w >= 6) return Severity::High;
    if (w >= 3) return Severity::Medium;
    if (w >= 1) return Severity::Low;
    return Severity::Info;
}

struct RegexIoc {
    const char* kind;
    std::regex re;
    int weight;
    const char* tag;
    const char* title;
    int evidenceCap;
};

struct LiteralIoc {
    const char* needle; // lowercase
    const char* kind;
    int weight;
    const char* tag;
    const char* title;
};

const std::vector<RegexIoc>& regexIocs() {
    static const std::vector<RegexIoc> t = [] {
        std::vector<RegexIoc> v;
        const auto ic = std::regex::icase | std::regex::optimize;
        v.push_back({"url", std::regex(R"((?:https?|ftp)://[^\s"'<>`]{4,})", ic),
                     2, "net:url", "Embedded URL", 8});
        v.push_back({"ip", std::regex(R"(\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b)", std::regex::optimize),
                     1, "net:ip", "Embedded IP address", 6});
        v.push_back({"onion", std::regex(R"(\b[a-z2-7]{16,56}\.onion\b)", ic),
                     6, "net:onion", "Tor hidden service address", 4});
        v.push_back({"domain", std::regex(R"(\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|ru|su|cn|top|xyz|info|biz|cc|tk|ml|ga|cf|gq|pw|club|site|online|fun|icu|buzz|live|shop|store|space|website|host|press|pro|me|io|in|co)\b)", ic),
                     1, "net:domain", "Embedded domain", 6});
        v.push_back({"autorun-key", std::regex(R"(currentversion\\run(?:once)?|winlogon\\shell|winlogon\\userinit|image file execution options|appinit_dlls)", ic),
                     5, "persist:run", "Registry autorun key reference", 4});
        v.push_back({"base64", std::regex(R"([A-Za-z0-9+/]{60,}={0,2})", std::regex::optimize),
                     2, "obf:base64", "Long base64 blob", 6});
        v.push_back({"hex", std::regex(R"([0-9a-fA-F]{80,})", std::regex::optimize),
                     2, "obf:hex", "Long hex blob", 4});
        return v;
    }();
    return t;
}

const std::vector<LiteralIoc>& literalIocs() {
    static const std::vector<LiteralIoc> t = {
        {"discord.com/api/webhooks", "webhook", 6, "exfil:webhook", "Discord webhook (exfiltration channel)"},
        {"discordapp.com/api/webhooks", "webhook", 6, "exfil:webhook", "Discord webhook (exfiltration channel)"},
        {"api.telegram.org/bot", "webhook", 6, "exfil:webhook", "Telegram bot API (exfiltration channel)"},
        {"login data", "cred-path", 5, "steal:browser", "Chrome 'Login Data' credential store"},
        {"cookies.sqlite", "cred-path", 4, "steal:browser", "Firefox cookie store"},
        {"logins.json", "cred-path", 4, "steal:browser", "Firefox saved logins"},
        {"\\cookies", "cred-path", 3, "steal:browser", "Browser cookie store path"},
        {"wallet.dat", "cred-path", 5, "steal:wallet", "Bitcoin Core wallet"},
        {"wallet.aes.json", "cred-path", 5, "steal:wallet", "Blockchain wallet"},
        {"exodus.wallet", "cred-path", 4, "steal:wallet", "Exodus wallet"},
        {"electrum", "cred-path", 3, "steal:wallet", "Electrum wallet reference"},
        {"metamask", "cred-path", 3, "steal:wallet", "MetaMask wallet reference"},
        {"discord\\local storage", "cred-path", 4, "steal:discord", "Discord token storage"},
        {"discordcanary", "cred-path", 3, "steal:discord", "Discord Canary token storage"},
        {"discordptb", "cred-path", 3, "steal:discord", "Discord PTB token storage"},
        {"filezilla", "cred-path", 4, "steal:ftp", "FileZilla FTP credentials"},
        {"recentservers.xml", "cred-path", 4, "steal:ftp", "FileZilla recent servers"},
        {"sitemanager.xml", "cred-path", 4, "steal:ftp", "FileZilla site manager"},
        {"wcx_ftp.ini", "cred-path", 4, "steal:ftp", "Total Commander FTP credentials"},
        {"lsass", "cred-access", 5, "cred:lsass", "LSASS credential memory reference"},
        {"mimikatz", "cred-access", 6, "cred:lsass", "Mimikatz artifact"},
        {"sekurlsa", "cred-access", 6, "cred:lsass", "Mimikatz sekurlsa module"},
        {"logonpasswords", "cred-access", 5, "cred:lsass", "Mimikatz logonpasswords command"},
        {"wdigest", "cred-access", 4, "cred:lsass", "WDigest credential provider"},
        {"stratum+tcp", "mining", 6, "mine:pool", "Stratum mining pool protocol"},
        {"stratum+ssl", "mining", 6, "mine:pool", "Stratum mining pool protocol (TLS)"},
        {"xmrig", "mining", 5, "mine:xmrig", "XMRig miner artifact"},
        {"minerd", "mining", 4, "mine:xmrig", "cpuminer artifact"},
        {"cryptonight", "mining", 4, "mine:xmrig", "CryptoNight algorithm reference"},
        {"nicehash", "mining", 3, "mine:xmrig", "NiceHash pool reference"},
        {"your files have been encrypted", "ransom-note", 6, "ransom:note", "Ransom note text"},
        {"files have been encrypted", "ransom-note", 6, "ransom:note", "Ransom note text"},
        {"how to decrypt", "ransom-note", 5, "ransom:note", "Ransom note text"},
        {"how_to_decrypt", "ransom-note", 5, "ransom:note", "Ransom note filename"},
        {"decrypt_instructions", "ransom-note", 5, "ransom:note", "Ransom note filename"},
        {"restore_files", "ransom-note", 4, "ransom:note", "Ransom note filename"},
        {"readme_to_decrypt", "ransom-note", 5, "ransom:note", "Ransom note filename"},
        {"bitcoin", "ransom-payment", 2, "ransom:payment", "Bitcoin payment reference"},
        {"your computer has been locked", "locker-note", 6, "locker:note", "Screen locker text"},
        {"computer is locked", "locker-note", 5, "locker:note", "Screen locker text"},
        {"unlock code", "locker-note", 4, "locker:note", "Screen locker unlock prompt"},
        {"disabletaskmgr", "anti-taskmgr", 5, "anti:taskmgr", "Task Manager suppression policy"},
        {"requireadministrator", "manifest", 3, "priv:admin", "Admin elevation manifest"},
        {"highestavailable", "manifest", 2, "priv:admin", "Elevation manifest"},
        {"%temp%", "path", 1, "path:temp", "Temp directory staging path"},
        {"\\temp\\", "path", 1, "path:temp", "Temp directory staging path"},
        {"gettemppath", "path", 1, "path:temp", "Temp directory resolution"},
        {"%appdata%", "path", 1, "path:appdata", "AppData staging path"},
        {"\\appdata\\roaming", "path", 1, "path:appdata", "AppData staging path"},
        {"\\appdata\\local", "path", 1, "path:appdata", "AppData staging path"},
        {"programs\\startup", "autorun", 4, "persist:startup", "Startup folder persistence"},
        {"\\startup\\", "autorun", 3, "persist:startup", "Startup folder persistence"},
        {"schtasks", "autorun", 3, "persist:run", "Scheduled task persistence"},
        {"delete shadows", "shadow-copy", 7, "ransom:shadow", "Shadow copy deletion"},
        {"delete catalog", "shadow-copy", 6, "ransom:catalog", "Backup catalog deletion"},
        {"shadowcopy", "shadow-copy", 5, "ransom:shadow", "Shadow copy access"},
        {"vssadmin", "shadow-copy", 4, "ransom:shadow", "Volume Shadow Copy utility"},
        {"recoveryenabled", "boot-recovery", 5, "boot:bcdedit", "Boot recovery sabotage"},
        {"bootstatuspolicy", "boot-recovery", 4, "boot:bcdedit", "Boot status policy sabotage"},
        {"bcdedit", "boot-recovery", 4, "boot:bcdedit", "Boot configuration editing"},
        {"wevtutil", "log-clearing", 3, "anti:logs", "Event log clearing utility"},
        {"taskkill", "process-kill", 3, "wipe:kill", "Process termination command"},
        {"net stop", "service-stop", 2, "wipe:kill", "Service stop command"},
        {"cipher /w", "wipe", 4, "wipe:delete", "Free-space wiping"},
        {"del /f", "wipe", 3, "wipe:delete", "Forced file deletion"},
        {"del /s", "wipe", 3, "wipe:delete", "Recursive file deletion"},
        {"cmd.exe", "command", 2, "exec:shell", "Command shell reference"},
        {"cmd /c", "command", 2, "exec:shell", "Command execution"},
        {"powershell", "command", 2, "exec:shell", "PowerShell reference"},
    };
    return t;
}

constexpr size_t kMaxScanUrls = 400;

struct ScanState {
    std::unordered_set<std::string> seen;
    std::unordered_set<std::string> urlSeen;
    std::unordered_map<std::string, int> evidenceCount;
    std::vector<std::string> urls;
    explicit ScanState(const AnalysisResult& r) {
        for (const auto& i : r.iocs) {
            seen.insert(i.kind + "|" + i.value);
            if (i.kind == "url" && urls.size() < kMaxScanUrls && urlSeen.insert(i.value).second)
                urls.push_back(i.value);
        }
    }
};

bool validIp(const std::string& s) {
    if (s.empty()) return false;
    int parts[4] = {0, 0, 0, 0};
    size_t part = 0;
    size_t digits = 0;
    for (char c : s) {
        if (c == '.') {
            if (part >= 3 || digits == 0) return false;
            ++part;
            digits = 0;
        } else if (c >= '0' && c <= '9') {
            if (part >= 4 || digits >= 3) return false;
            parts[part] = parts[part] * 10 + (c - '0');
            if (parts[part] > 255) return false;
            ++digits;
        } else {
            return false;
        }
    }
    if (part != 3 || digits == 0) return false;
    if (parts[0] == 0 || (parts[0] == 127 && parts[1] == 0) ||
        (parts[0] == 255 && parts[1] == 255)) return false;
    return true;
}

bool benignDomain(const std::string& d) {
    static const char* allow[] = {
        "microsoft.com", "windows.com", "windowsupdate.com", "digicert.com",
        "verisign.com", "symantec.com", "globalsign.com", "sectigo.com",
        "usertrust.com", "comodo.net", "entrust.net", "godaddy.com", "msn.com",
        "live.com", "office.com", "office.net", "skype.com", "bing.com"
    };
    for (const char* a : allow) {
        const std::string suf = std::string(".") + a;
        if (d == a || endsWith(d, suf)) return true;
    }
    return false;
}

void recordIoc(AnalysisResult& r, ScanState& st, const std::string& kind,
               const std::string& value, const std::string& source, int weight,
               const char* tag, const std::string& title, int cap) {
    if (value.empty() || r.iocs.size() >= 400) return;
    const std::string key = kind + "|" + value;
    if (!st.seen.insert(key).second) return;
    r.iocs.push_back({kind, value, source});

    int& cnt = st.evidenceCount[tag];
    if (cnt < cap) {
        ++cnt;
        addEvidence(r, source, "ioc", title, value, weight, sevFromWeight(weight), {tag});
    }
}

void scanChunk(const std::string& text, const std::string& source, AnalysisResult& r,
               ScanState& st) {
    if (analysisCancellationRequested()) return;
    for (const auto& p : regexIocs()) {
        auto begin = std::sregex_iterator(text.begin(), text.end(), p.re);
        auto end = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) {
            if (analysisCancellationRequested()) return;
            std::string v = it->str();
            if (p.kind == std::string("url")) {
                while (!v.empty() && std::string(".,;:)]}'\"").find(v.back()) != std::string::npos)
                    v.pop_back();
                if (v.size() > 300) v.resize(300);
                if (st.urls.size() < kMaxScanUrls && st.urlSeen.insert(v).second)
                    st.urls.push_back(v);
                recordIoc(r, st, "url", v, source, p.weight, p.tag, p.title, p.evidenceCap);
            } else if (p.kind == std::string("ip")) {
                if (!validIp(v)) continue;
                recordIoc(r, st, "ip", v, source, p.weight, p.tag, p.title, p.evidenceCap);
            } else if (p.kind == std::string("domain")) {
                const std::string low = toLowerAscii(v);
                if (benignDomain(low)) continue;
                bool inUrl = false;
                for (const auto& u : st.urls) {
                    if (toLowerAscii(u).find(low) != std::string::npos) { inUrl = true; break; }
                }
                if (inUrl) continue;
                recordIoc(r, st, "domain", low, source, p.weight, p.tag, p.title, p.evidenceCap);
            } else if (p.kind == std::string("base64") || p.kind == std::string("hex")) {
                std::string shown = v.size() > 80 ? v.substr(0, 80) + "..." : v;
                recordIoc(r, st, p.kind, shown, source, p.weight, p.tag, p.title, p.evidenceCap);
            } else {
                recordIoc(r, st, p.kind, v, source, p.weight, p.tag, p.title, p.evidenceCap);
            }
            if (r.iocs.size() >= 400) return;
        }
    }
    const std::string low = toLowerAscii(text);
    for (const auto& l : literalIocs()) {
        if (analysisCancellationRequested()) return;
        if (low.find(l.needle) != std::string::npos) {
            recordIoc(r, st, l.kind, l.needle, source, l.weight, l.tag, l.title, 4);
        }
    }
}

} // namespace

void scanStringsForIocs(const std::vector<StringRec>& strs, const std::string& source,
                        AnalysisResult& r) {
    if (analysisCancellationRequested()) return;
    ScanState st(r);
    const size_t n = std::min(strs.size(), r.opts.maxIocStrings);
    size_t budget = r.opts.iocTextLimit;
    if (budget == 0) return;
    for (size_t i = 0; i < n && budget != 0; ++i) {
        if (analysisCancellationRequested()) return;
        const std::string& value = strs[i].value;
        const size_t take = std::min(value.size(), budget);
        if (take == 0) continue;
        scanChunk(value.substr(0, take), source, r, st);
        budget -= take;
        if (r.iocs.size() >= 400) break;
    }
}

void scanTextForIocs(const std::string& text, const std::string& source, AnalysisResult& r) {
    if (analysisCancellationRequested()) return;
    ScanState st(r);
    const size_t limit = r.opts.iocTextLimit;
    if (limit == 0 || text.empty()) return;
    const size_t scanSize = std::min(text.size(), limit);
    if (scanSize == text.size()) {
        scanChunk(text, source, r, st);
        return;
    }
    // Scan only the configured byte budget, with overlap for boundary matches.
    const size_t overlap = 4096;
    const size_t step = std::max<size_t>(1, scanSize / 4);
    for (size_t off = 0; off < scanSize;) {
        if (analysisCancellationRequested()) return;
        const size_t base = std::min(step, scanSize - off);
        const size_t extra = std::min(overlap, scanSize - off - base);
        scanChunk(text.substr(off, base + extra), source, r, st);
        if (r.iocs.size() >= 400 || base == 0) break;
        off += base;
    }
}

} // namespace vs
