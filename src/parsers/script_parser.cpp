#include "parsers/script_parser.hpp"
#include "cli_api.hpp"

#include <algorithm>
#include <cstdlib>
#include <limits>
#include <new>
#include <regex>
#include <stdexcept>
#include <unordered_set>

#include "core/buffer.hpp"
#include "core/entropy.hpp"
#include "intel/ioc_patterns.hpp"

namespace vs {

namespace {

struct CmdPattern {
    const char* needle; // lowercase
    int weight;
    const char* tag;
    const char* title;
    const char* langs; // space-separated: ps bat vbs js py hta sh all
};

const std::vector<CmdPattern>& cmdPatterns() {
    static const std::vector<CmdPattern> t = {
        // PowerShell
        {"-encodedcommand", 8, "obf:encoded", "PowerShell -EncodedCommand", "ps bat all"},
        {"-enc ", 6, "obf:encoded", "PowerShell -enc (encoded command)", "ps bat all"},
        {"frombase64string", 5, "obf:base64", "Base64 decoding via .NET", "ps vbs js py hta all"},
        {"invoke-expression", 6, "exec:shell", "Invoke-Expression (dynamic code execution)", "ps all"},
        {"iex(", 5, "exec:shell", "IEX alias (dynamic code execution)", "ps"},
        {"iex (", 5, "exec:shell", "IEX alias (dynamic code execution)", "ps"},
        {"|iex", 5, "exec:shell", "Piped IEX (download cradle)", "ps"},
        {"| iex", 5, "exec:shell", "Piped IEX (download cradle)", "ps"},
        {"downloadstring", 6, "net:download", "WebClient.DownloadString (download cradle)", "ps vbs js hta all"},
        {"downloadfile", 6, "net:download", "WebClient.DownloadFile", "ps vbs js hta all"},
        {"net.webclient", 4, "net:http", "Net.WebClient usage", "ps hta all"},
        {"invoke-webrequest", 4, "net:download", "Invoke-WebRequest download", "ps"},
        {"start-bitstransfer", 4, "net:download", "BITS transfer download", "ps"},
        {"invoke-shellcode", 8, "exec:shellcode", "Invoke-Shellcode (in-memory shellcode)", "ps"},
        {"invoke-mimikatz", 8, "cred:lsass", "Invoke-Mimikatz", "ps"},
        {"amsiscanbuffer", 7, "anti:amsi", "AMSI bypass (AmsiScanBuffer patch)", "ps"},
        {"amsiinitfailed", 7, "anti:amsi", "AMSI bypass (amsiInitFailed)", "ps"},
        {"amsiutils", 6, "anti:amsi", "AMSI internals reflection", "ps"},
        {"reflection.assembly", 5, "exec:loadlib", "In-memory assembly load", "ps"},
        {"-disablerealtimeMonitoring", 7, "anti:av", "Defender real-time protection disabled", "ps bat all"},
        {"add-mppreference", 4, "anti:av", "Defender exclusion added", "ps"},
        {"-exclusionpath", 5, "anti:av", "Defender exclusion path", "ps bat all"},
        {"-windowstyle hidden", 4, "obf:hidden", "Hidden window execution", "ps bat all"},
        {"-w hidden", 4, "obf:hidden", "Hidden window execution", "ps bat all"},
        {"-executionpolicy bypass", 4, "obf:bypass", "ExecutionPolicy bypass", "ps bat all"},
        {"-ep bypass", 4, "obf:bypass", "ExecutionPolicy bypass", "ps bat all"},
        {"-nop ", 2, "obf:hidden", "NoProfile execution", "ps bat all"},
        {"virtualalloc", 5, "api:alloc", "Inline P/Invoke VirtualAlloc", "ps py"},
        {"createthread", 5, "exec:shellcode", "Inline P/Invoke CreateThread", "ps py"},
        {"getprocaddress", 3, "exec:loadlib", "Inline P/Invoke GetProcAddress", "ps py"},
        {"win32_shadowcopy", 6, "ransom:shadow", "WMI shadow copy access", "ps bat all"},
        {"stop-service", 2, "wipe:kill", "Service stop", "ps"},
        {"stop-process", 2, "wipe:kill", "Process kill", "ps"},
        {"clear-eventlog", 3, "anti:logs", "Event log clearing", "ps"},
        {"register-scheduledtask", 5, "persist:run", "Scheduled task persistence", "ps"},
        {"new-service", 5, "persist:service", "Service installation", "ps"},
        {"io.compression", 3, "obf:compressed", "In-memory decompression", "ps"},
        {"deflatestream", 3, "obf:compressed", "In-memory decompression", "ps"},
        {"gzipstream", 3, "obf:compressed", "In-memory decompression", "ps"},
        {"tvqqaam", 7, "obf:embedded_pe", "Base64-encoded PE payload (TVqQAAM... MZ prefix)", "all"},
        {"h4si", 3, "obf:compressed", "Base64-encoded gzip payload (H4sI prefix)", "all"},
        {"[array]::reverse", 4, "obf:reverse", "String reversal obfuscation", "ps"},
        {"-join", 2, "obf:charjoin", "Character join construction", "ps"},
        {"[char]", 2, "obf:charcode", "Char-code construction", "ps"},

        // Batch / LOLBins (also seen inside other scripts)
        {"certutil", 4, "exec:lolbin", "certutil LOLBin usage", "bat ps vbs js hta all"},
        {"-urlcache", 7, "net:download", "certutil -urlcache download", "bat ps all"},
        {"bitsadmin", 5, "net:download", "bitsadmin download", "bat ps all"},
        {"/transfer", 4, "net:download", "BITS /transfer job", "bat ps all"},
        {"mshta", 5, "exec:shell", "mshta remote script execution", "bat ps vbs js all"},
        {"rundll32", 3, "exec:shell", "rundll32 execution", "bat ps vbs js all"},
        {"regsvr32 /i:", 6, "net:download", "regsvr32 scriptlet (squiblydoo)", "bat ps all"},
        {"wmic process call create", 6, "exec:createprocess", "WMIC remote process creation", "bat ps all"},
        {"reg add", 4, "persist:reg", "Registry value write", "bat ps all"},
        {"schtasks /create", 6, "persist:run", "Scheduled task creation", "bat ps all"},
        {"schtasks", 4, "persist:run", "Scheduled task utility", "bat ps all"},
        {"vssadmin delete shadows", 9, "ransom:shadow", "Shadow copy deletion (ransomware)", "bat ps all"},
        {"wbadmin delete catalog", 8, "ransom:catalog", "Backup catalog deletion (ransomware)", "bat ps all"},
        {"bcdedit", 5, "boot:bcdedit", "Boot configuration editing", "bat ps all"},
        {"recoveryenabled no", 7, "boot:bcdedit", "Boot recovery disabled (ransomware)", "bat ps all"},
        {"bootstatuspolicy ignoreallfailures", 6, "boot:bcdedit", "Boot failure policy ignored", "bat ps all"},
        {"net user", 3, "recon:account", "Account enumeration/manipulation", "bat ps all"},
        {"/add", 2, "persist:account", "Account/user addition", "bat"},
        {"net localgroup administrators", 6, "priv:admin", "Admin group modification", "bat ps all"},
        {"net stop", 3, "wipe:kill", "Service stop (AV/DB kill)", "bat ps all"},
        {"taskkill /f", 4, "wipe:kill", "Forced process kill", "bat ps all"},
        {"wevtutil cl", 5, "anti:logs", "Event log clearing", "bat ps all"},
        {"attrib +h", 3, "obf:hidden", "File hiding", "bat all"},
        {"attrib +s", 3, "obf:hidden", "System attribute (hiding)", "bat all"},
        {"del /f /s /q", 6, "wipe:delete", "Recursive forced deletion", "bat all"},
        {"del /f/s/q", 6, "wipe:delete", "Recursive forced deletion", "bat all"},
        {"del /s /q", 5, "wipe:delete", "Recursive deletion", "bat all"},
        {"rd /s /q", 5, "wipe:delete", "Recursive directory removal", "bat all"},
        {"cipher /w", 5, "wipe:delete", "Free-space wiping", "bat all"},
        {"sc create", 5, "persist:service", "Service creation", "bat ps all"},
        {"powershell -", 3, "exec:shell", "PowerShell launched from script", "bat vbs js hta all"},
        {"cmd /c", 2, "exec:shell", "Command execution", "bat vbs js hta all"},
        {"start /min", 2, "obf:hidden", "Minimized execution", "bat"},
        {"ping -n", 1, "anti:sandbox", "Ping-based sleep evasion", "bat"},
        {"timeout /t", 1, "anti:sandbox", "Sleep evasion", "bat"},

        // VBS / JS / HTA / WSH
        {"wscript.shell", 5, "exec:shell", "WScript.Shell command execution", "vbs js hta all"},
        {"shell.application", 4, "exec:shell", "Shell.Application execution", "vbs js hta all"},
        {"adodb.stream", 5, "net:download", "ADODB.Stream payload drop", "vbs js hta all"},
        {"msxml2.xmlhttp", 5, "net:http", "XMLHTTP download", "vbs js hta all"},
        {"winhttp.winhttprequest", 5, "net:http", "WinHttpRequest download", "vbs js hta all"},
        {"scripting.filesystemobject", 3, "file:write", "FileSystemObject access", "vbs js hta all"},
        {"savetofile", 4, "file:write", "Payload saved to disk", "vbs js hta all"},
        {"eval(", 4, "obf:eval", "Dynamic eval", "js py hta all"},
        {"execute(", 4, "obf:eval", "VBS Execute (dynamic code)", "vbs hta all"},
        {"executeglobal", 4, "obf:eval", "VBS ExecuteGlobal", "vbs hta all"},
        {"unescape(", 4, "obf:unescape", "unescape shellcode decoding", "js hta all"},
        {"string.fromcharcode", 4, "obf:charcode", "fromCharCode string construction", "js hta all"},
        {"charcodeat", 2, "obf:charcode", "charCodeAt usage", "js hta"},
        {"activexobject", 3, "exec:shell", "ActiveXObject instantiation", "js hta all"},
        {"document.write", 2, "exec:shell", "Dynamic HTML/script write", "js hta"},
        {"getspecialfolder", 3, "path:temp", "Special folder resolution (Temp)", "vbs js hta all"},
        {"createobject", 2, "exec:shell", "COM object creation", "vbs hta all"},
        {".run(", 3, "exec:shell", "Shell.Run execution", "vbs js hta all"},
        {".exec(", 3, "exec:shell", "Shell.Exec execution", "vbs js hta all"},

        // Python
        {"base64.b64decode", 4, "obf:base64", "Base64 decoding", "py all"},
        {"marshal.loads", 6, "obf:marshal", "Marshalled code loading", "py"},
        {"zlib.decompress", 3, "obf:compressed", "Compressed payload", "py"},
        {"pickle.loads", 4, "obf:eval", "Pickle deserialization (code execution risk)", "py"},
        {"subprocess", 3, "exec:createprocess", "Subprocess execution", "py"},
        {"os.system", 4, "exec:shell", "os.system command execution", "py"},
        {"os.popen", 4, "exec:shell", "os.popen command execution", "py"},
        {"socket.socket", 3, "net:socket", "Raw socket usage", "py"},
        {"urllib.request", 3, "net:http", "HTTP download", "py"},
        {"requests.post", 3, "net:http", "HTTP POST (possible exfiltration)", "py"},
        {"ctypes.windll", 5, "exec:loadlib", "Direct WinAPI via ctypes", "py"},
        {"__import__", 3, "obf:eval", "Dynamic import", "py"},
        {"pyinstaller", 2, "pack:pyinstaller", "PyInstaller-packed executable", "py"},

        // VBA (scanned from documents)
        {"autoopen", 6, "doc:autoexec", "Auto-executing macro (AutoOpen)", "vba"},
        {"auto_open", 6, "doc:autoexec", "Auto-executing macro (Auto_Open)", "vba"},
        {"document_open", 6, "doc:autoexec", "Auto-executing macro (Document_Open)", "vba"},
        {"workbook_open", 6, "doc:autoexec", "Auto-executing macro (Workbook_Open)", "vba"},
        {"autoexec", 6, "doc:autoexec", "Auto-executing macro (AutoExec)", "vba"},
        {"autoclose", 4, "doc:autoexec", "Auto-executing macro (AutoClose)", "vba"},
        {"document_close", 4, "doc:autoexec", "Auto-executing macro (Document_Close)", "vba"},
        {"shell(", 5, "exec:shell", "VBA Shell() command execution", "vba vbs all"},
        {"environ(", 2, "recon:path", "Environment probing", "vba vbs"},
        {"urlmon", 5, "net:download", "urlmon URLDownloadToFile declaration", "vba vbs all"},
        {"urldownloadtofile", 7, "net:download", "URLDownloadToFile API call", "vba vbs all"},
        {"winhttp", 4, "net:http", "WinHttpRequest usage", "vba vbs all"},
        {"powershell", 4, "exec:shell", "PowerShell launched from macro/script", "vba"},
        {"chr(", 1, "obf:charcode", "Chr() construction", "vba vbs"},
        {"callbyname", 4, "obf:eval", "CallByName dynamic dispatch", "vba vbs"},
    };
    return t;
}

std::string langToken(const std::string& lang) {
    if (lang == "powershell") return "ps";
    if (lang == "batch") return "bat";
    if (lang == "vbs" || lang == "wsh") return "vbs";
    if (lang == "js") return "js";
    if (lang == "python") return "py";
    if (lang == "hta") return "hta";
    if (lang == "shell") return "sh";
    if (lang == "vba") return "vba";
    return "txt";
}

bool langMatches(const std::string& langs, const std::string& tok) {
    if (langs.find("all") != std::string::npos) return true;
    if (langs.find(tok) != std::string::npos) return true;
    if (tok == "hta") return langs.find("vbs") != std::string::npos || langs.find("js") != std::string::npos;
    if (tok == "vba") return langs.find("vbs") != std::string::npos;
    return false;
}

Severity sevFromWeight(int w) {
    if (w >= 7) return Severity::High;
    if (w >= 4) return Severity::Medium;
    return Severity::Low;
}

bool boundaryOk(const std::string& text, size_t pos, const char* needle) {
    const char c0 = needle[0];
    const bool letterStart = (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z');
    if (!letterStart || pos == 0) return true;
    const char prev = text[pos - 1];
    const bool alnum = (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
                       (prev >= '0' && prev <= '9') || prev == '_';
    return !alnum;
}

size_t lineNumberAt(const std::string& text, size_t pos) {
    size_t line = 1;
    for (size_t i = 0; i < pos && i < text.size(); ++i)
        if (text[i] == '\n') ++line;
    return line;
}

// Returns number of distinct pattern hits; appends evidence (kind "script").
size_t scanCommands(const std::string& lower, const std::string& tok, const std::string& source,
                    AnalysisResult& r, std::vector<std::string>* commands) {
    size_t hits = 0;
    size_t added = 0;
    for (const auto& p : cmdPatterns()) {
        if (!langMatches(p.langs, tok)) continue;
        size_t pos = lower.find(p.needle);
        if (pos == std::string::npos) continue;
        if (!boundaryOk(lower, pos, p.needle)) {
            // try later occurrences
            size_t next = pos;
            bool ok = false;
            while ((next = lower.find(p.needle, next + 1)) != std::string::npos) {
                if (boundaryOk(lower, next, p.needle)) { pos = next; ok = true; break; }
            }
            if (!ok) continue;
        }
        int count = 1;
        size_t scan = pos;
        while (count < 8 && (scan = lower.find(p.needle, scan + 1)) != std::string::npos) ++count;
        ++hits;
        if (added < 60) {
            ++added;
            addEvidence(r, source, "script", p.title,
                        "line " + std::to_string(lineNumberAt(lower, pos)) + ", " +
                            std::to_string(count) + " occurrence(s)",
                        p.weight, sevFromWeight(p.weight), {p.tag});
        }
        if (commands && commands->size() < 40) commands->push_back(p.title);
    }
    return hits;
}

std::string buildText(const uint8_t* data, size_t size, size_t maxSize, bool& truncated) {
    std::string text;
    truncated = false;
    if (!data || size == 0) return text;
    if (maxSize == 0) {
        truncated = true;
        return text;
    }

    size_t start = 0;
    bool wideLE = false, wideBE = false;
    if (size >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
        start = 2;
        wideLE = true;
    } else if (size >= 2 && data[0] == 0xFE && data[1] == 0xFF) {
        start = 2;
        wideBE = true;
    } else if (size >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
        start = 3;
    }
    const size_t available = size - start;
    if (!wideLE && !wideBE) {
        const size_t take = std::min(available, maxSize);
        text.assign(reinterpret_cast<const char*>(data) + start, take);
        truncated = take < available;
        return text;
    }

    const size_t inputCap = maxSize > std::numeric_limits<size_t>::max() / 2
                                ? std::numeric_limits<size_t>::max()
                                : maxSize * 2;
    const size_t take = std::min(available, inputCap);
    text.reserve(std::min(maxSize, take / 2));
    for (size_t i = 0; i + 1 < take && text.size() < maxSize; i += 2) {
        if ((i & 0xFFF) == 0 && analysisCancellationRequested()) return text;
        if (wideLE) text.push_back(data[start + i + 1] == 0 ? static_cast<char>(data[start + i]) : '?');
        else text.push_back(data[start + i] == 0 ? static_cast<char>(data[start + i + 1]) : '?');
    }
    truncated = take < available || (take % 2 != 0);
    return text;
}

size_t countMatches(const std::string& text, const std::regex& re, size_t cap) {
    size_t n = 0;
    auto it = std::sregex_iterator(text.begin(), text.end(), re);
    const auto end = std::sregex_iterator();
    for (; it != end && n < cap; ++it) ++n;
    return n;
}

} // namespace

size_t scanVbaSource(const std::string& source, const std::string& origin, AnalysisResult& r) {
    const std::string lower = toLowerAscii(source);
    return scanCommands(lower, "vba", origin, r, nullptr);
}

void analyzeScript(const uint8_t* data, size_t size, const FileFacts& f, const Options& opts,
                   AnalysisResult& r) {
    if (analysisCancellationRequested()) return;
    ScriptInfo info;
    info.language = f.scriptLang.empty() ? "text" : f.scriptLang;

    std::string text;
    bool scanTruncated = false;
    try {
        text = buildText(data, size, opts.scriptScanLimit, scanTruncated);
    } catch (const std::bad_alloc&) {
        info.scanTruncated = true;
        r.limitations.push_back("Script text allocation failed; content was not scanned.");
        r.script = std::move(info);
        return;
    } catch (const std::length_error&) {
        info.scanTruncated = true;
        r.limitations.push_back("Script text exceeds the allocation limit; content was not scanned.");
        r.script = std::move(info);
        return;
    }
    info.scanTruncated = scanTruncated;
    if (scanTruncated) {
        r.limitations.push_back("Script text truncated to scan limit (" +
                                std::to_string(opts.scriptScanLimit / (1024 * 1024)) + " MB).");
    }
    info.lineCount = static_cast<size_t>(std::count(text.begin(), text.end(), '\n')) + 1;
    info.entropy = stringEntropy(text);
    const std::string lower = toLowerAscii(text);
    const std::string tok = langToken(info.language);

    scanCommands(lower, tok, "script", r, &info.commands);

    // --- obfuscation metrics ---
    const auto ic = std::regex::icase | std::regex::optimize;
    if (info.entropy > 6.2 && text.size() > 2000) {
        addEvidence(r, "script", "obf", "High script entropy",
                    "entropy=" + std::to_string(info.entropy).substr(0, 5) +
                        " (encoded/encrypted content)",
                    4, Severity::Medium, {"obf:high_entropy"});
    }
    {
        size_t longest = 0, cur = 0;
        for (char c : text) {
            if (c == '\n') { longest = std::max(longest, cur); cur = 0; }
            else ++cur;
        }
        longest = std::max(longest, cur);
        if (longest > 4000) {
            addEvidence(r, "script", "obf", "Extremely long line",
                        std::to_string(longest) + " chars (one-liner payload)", 3, Severity::Low,
                        {"obf:longline"});
        }
    }
    static const std::regex reHexArr(R"(0x[0-9a-f]{2}(?:\s*,\s*0x[0-9a-f]{2}){15,})", ic);
    static const std::regex reChrChain(R"(chr\(\d+\)(?:\s*[&+]\s*chr\(\d+\)){15,})", ic);
    static const std::regex reFromChar(R"(fromcharcode\(([\d\s,]{40,})\))", ic);
    static const std::regex reBacktick(R"(`[a-z])", ic);
    static const std::regex reConcat(R"(['"][a-z0-9]{1,3}['"]\s*\+\s*['"][a-z0-9]{1,3}['"])", ic);
    static const std::regex reSubstr(R"(%[a-z_][a-z0-9_]*:~\d+(?:,\d+)?%)", ic);
    static const std::regex reSetA(R"(set\s+/a\s)", ic);

    if (countMatches(text, reHexArr, 1) > 0)
        addEvidence(r, "script", "obf", "Hex byte array construction", "0xNN,0xNN,... chain", 5,
                    Severity::Medium, {"obf:charcode"});
    if (countMatches(text, reChrChain, 1) > 0)
        addEvidence(r, "script", "obf", "Chr() chain construction", "Chr(n)&Chr(n)... chain", 5,
                    Severity::Medium, {"obf:charcode"});
    if (countMatches(text, reFromChar, 1) > 0)
        addEvidence(r, "script", "obf", "fromCharCode construction", "long numeric argument list",
                    5, Severity::Medium, {"obf:charcode"});
    if (tok == "ps" && countMatches(text, reBacktick, 8) >= 8)
        addEvidence(r, "script", "obf", "Backtick insertion obfuscation",
                    "backticks inside identifiers", 4, Severity::Medium, {"obf:backtick"});
    if (countMatches(text, reConcat, 10) >= 10)
        addEvidence(r, "script", "obf", "String concatenation obfuscation",
                    "many short fragment concatenations", 4, Severity::Medium, {"obf:concat"});
    if (tok == "bat" && countMatches(text, reSubstr, 6) >= 6)
        addEvidence(r, "script", "obf", "Environment substring obfuscation",
                    "%VAR:~n,m% slicing", 5, Severity::Medium, {"obf:substr"});
    if (tok == "bat" && countMatches(text, reSetA, 5) >= 5)
        addEvidence(r, "script", "obf", "Arithmetic obfuscation", "repeated set /a", 3,
                    Severity::Low, {"obf:arith"});

    // --- first-level deobfuscation (text scan only, never executed) ---
    if (opts.decodeLayers) {
        std::unordered_set<std::string> candidates;
        size_t candidateBudget = 2 * 1024 * 1024;
        size_t decodedBudget = 2 * 1024 * 1024;
        size_t decodeOperations = 0;
        size_t collectOperations = 0;
        static const std::regex rePsEnc(
            R"((?:-enc(?:odedcommand)?|-e)\s+["']?([A-Za-z0-9+/]{40,}={0,2}))", ic);
        static const std::regex reFromB64(
            R"(frombase64string\(\s*["']([A-Za-z0-9+/]{40,}={0,2})["'])", ic);
        static const std::regex reB64(R"([A-Za-z0-9+/]{60,}={0,2})", std::regex::optimize);

        const auto collectFail = [&]() {
            candidateBudget = 0;
            decodedBudget = 0;
            decodeOperations = 100;
            candidates.clear();
            try {
                r.limitations.push_back("Script decode candidate allocation failed; decoding skipped.");
            } catch (const std::bad_alloc&) {
            } catch (const std::length_error&) {
            }
        };
        const auto decodeFail = [&]() {
            decodedBudget = 0;
            decodeOperations = 100;
            try {
                r.limitations.push_back("Script decode allocation failed; remaining decoding skipped.");
            } catch (const std::bad_alloc&) {
            } catch (const std::length_error&) {
            }
        };
        auto collect = [&](const std::regex& re, int group) {
            if (decodedBudget == 0) return;
            try {
                auto it = std::sregex_iterator(text.begin(), text.end(), re);
                const auto end = std::sregex_iterator();
                for (; it != end && candidates.size() < 100 && candidateBudget > 0 &&
                       collectOperations < 100; ++it) {
                    if (analysisCancellationRequested()) return;
                    ++collectOperations;
                    const size_t len = it->length(group);
                    if (len == 0 || len > 1024 * 1024 || len > candidateBudget) continue;
                    std::string blob = (*it)[group].str();
                    if (candidates.find(blob) != candidates.end()) continue;
                    candidateBudget -= len;
                    candidates.insert(std::move(blob));
                }
            } catch (const std::bad_alloc&) {
                collectFail();
            } catch (const std::length_error&) {
                collectFail();
            }
        };
        collect(rePsEnc, 1);
        collect(reFromB64, 1);
        collect(reB64, 0);

        bool decodedSuspicious = false;
        try {
        for (const auto& blob : candidates) {
            if (analysisCancellationRequested()) return;
            if (decodedBudget == 0 || decodeOperations >= 100) break;
            ++decodeOperations;
            const size_t rawCap = std::min<size_t>(2 * 1024 * 1024, decodedBudget);
            std::string raw;
            if (!base64Decode(blob, raw, rawCap)) continue;
            const size_t rawUsed = std::min(raw.size(), decodedBudget);
            decodedBudget -= rawUsed;
            std::string decoded;
            if (!utf16ToAsciiIfPrintable(raw, decoded)) {
                if (printableRatio(raw) < 0.85) continue;
                decoded = raw;
            }
            if (decoded.size() < 20 || rawUsed == 0) continue;
            const size_t use = std::min(decoded.size(), rawUsed);
            const std::string piece = decoded.substr(0, use);
            const std::string dlow = toLowerAscii(piece);
            const size_t hits = scanCommands(dlow, tok, "script.decoded", r, &info.commands);
            if (hits > 0) {
                decodedSuspicious = true;
                ++info.decodedLayers;
                info.decodedNotes.push_back("base64 layer: " + std::to_string(piece.size()) +
                                            " chars -> " + std::to_string(hits) +
                                            " suspicious command(s)");
            }
            scanTextForIocs(piece, "script.decoded", r);
        }
        } catch (const std::bad_alloc&) {
            decodeFail();
        } catch (const std::length_error&) {
            decodeFail();
        }

        // Char-array reconstruction shares the same byte and operation budgets.
        auto reconstructAndScan = [&](const std::regex& outer, const std::regex& inner,
                                      int base) {
            try {
            auto it = std::sregex_iterator(text.begin(), text.end(), outer);
            const auto end = std::sregex_iterator();
            for (; it != end && decodedBudget > 0 && decodeOperations < 100; ++it) {
                if (analysisCancellationRequested()) return;
                if (it->length() > 1024 * 1024) continue;
                ++decodeOperations;
                const std::string m = it->str();
                const size_t builtLimit = std::min<size_t>(65536, decodedBudget);
                if (builtLimit < 20) break;
                std::string built;
                auto innerIt = std::sregex_iterator(m.begin(), m.end(), inner);
                for (; innerIt != std::sregex_iterator() && built.size() < builtLimit; ++innerIt) {
                    if (analysisCancellationRequested()) return;
                    const long v = std::strtol((*innerIt)[1].str().c_str(), nullptr, base);
                    if (v >= 0 && v <= 255) built.push_back(static_cast<char>(v));
                }
                if (built.empty()) continue;
                const size_t used = std::min(built.size(), decodedBudget);
                decodedBudget -= used;
                if (built.size() < 20 || printableRatio(built) < 0.85) continue;
                const std::string piece = built.substr(0, used);
                const size_t hits = scanCommands(toLowerAscii(piece), tok, "script.decoded",
                                                 r, &info.commands);
                if (hits > 0) {
                    decodedSuspicious = true;
                    ++info.decodedLayers;
                    info.decodedNotes.push_back("char-array layer: " +
                                                std::to_string(piece.size()) + " chars -> " +
                                                std::to_string(hits) +
                                                " suspicious command(s)");
                }
                scanTextForIocs(piece, "script.decoded", r);
            }
            } catch (const std::bad_alloc&) {
                decodeFail();
            } catch (const std::length_error&) {
                decodeFail();
            }
        };
        static const std::regex reHexInner(R"(0x([0-9a-f]{2}))", ic);
        static const std::regex reChrInner(R"(chr\((\d+)\))", ic);
        static const std::regex reNumInner(R"((\d+))", std::regex::optimize);
        reconstructAndScan(reHexArr, reHexInner, 16);
        reconstructAndScan(reChrChain, reChrInner, 10);
        reconstructAndScan(reFromChar, reNumInner, 10);

        if (decodedSuspicious) {
            addEvidence(r, "script", "obf", "Obfuscated payload decoded",
                        "decoded layer contains suspicious commands (static scan only)", 6,
                        Severity::High, {"obf:decoded"});
        }
    }

    scanTextForIocs(text, "script", r);
    r.script = std::move(info);
}

} // namespace vs
