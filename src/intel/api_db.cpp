#include "intel/api_db.hpp"
#include "core/types.hpp"

#include <unordered_map>
#include <unordered_set>

namespace vs {

const std::vector<ApiInfo>& apiTable() {
    static const std::vector<ApiInfo> t = {
        // --- process injection / memory manipulation ---
        {"VirtualAlloc", 3, "api:alloc", "allocation of (potentially executable) memory"},
        {"VirtualAllocEx", 4, "api:alloc", "memory allocation inside another process"},
        {"VirtualProtect", 3, "api:protect", "changes memory protection (RWX transitions)"},
        {"VirtualProtectEx", 4, "api:protect", "changes memory protection in another process"},
        {"WriteProcessMemory", 8, "api:write_mem", "writes code/data into a foreign process"},
        {"ReadProcessMemory", 5, "api:read_mem", "reads memory of another process (credential theft)"},
        {"CreateRemoteThread", 10, "api:remote_thread", "classic remote-thread code injection"},
        {"CreateRemoteThreadEx", 10, "api:remote_thread", "remote-thread code injection (extended)"},
        {"NtCreateThreadEx", 10, "api:remote_thread", "native remote-thread injection"},
        {"RtlCreateUserThread", 10, "api:remote_thread", "undocumented remote-thread injection"},
        {"QueueUserAPC", 7, "api:apc", "APC injection into another thread"},
        {"NtQueueApcThread", 8, "api:apc", "native APC injection"},
        {"SetThreadContext", 7, "api:set_context", "hijacks thread execution context"},
        {"GetThreadContext", 5, "api:set_context", "reads thread context (hollowing setup)"},
        {"ResumeThread", 4, "api:set_context", "resumes hijacked/suspended thread"},
        {"SuspendThread", 3, "api:set_context", "suspends a thread (hollowing setup)"},
        {"NtUnmapViewOfSection", 8, "api:unmap", "unmaps original image - process hollowing"},
        {"ZwUnmapViewOfSection", 8, "api:unmap", "unmaps original image - process hollowing"},
        {"NtMapViewOfSection", 7, "api:map_view", "maps section into remote process"},
        {"ZwMapViewOfSection", 7, "api:map_view", "maps section into remote process"},
        {"MapViewOfFile", 3, "api:map_view", "maps shared memory (RWX payload staging)"},
        {"CreateFileMapping", 3, "api:map_view", "creates shared memory section"},
        {"OpenProcess", 4, "api:open_process", "opens handle to another process"},
        {"NtOpenProcess", 5, "api:open_process", "native open of another process"},
        {"CreateToolhelp32Snapshot", 3, "recon:info", "process enumeration (target selection)"},
        {"Process32First", 3, "recon:info", "process enumeration"},
        {"Process32Next", 3, "recon:info", "process enumeration"},
        {"EnumProcesses", 3, "recon:info", "process enumeration"},
        {"EnumWindows", 2, "recon:window", "window enumeration"},
        {"FindWindow", 3, "recon:window", "searches for specific windows (taskmgr/AV)"},
        {"FindWindowEx", 3, "recon:window", "searches for specific windows"},

        // --- hooking / keylogging ---
        {"SetWindowsHookEx", 8, "api:hook", "global hook - keylogging / message interception"},
        {"CallNextHookEx", 2, "api:hook", "hook chain plumbing"},
        {"UnhookWindowsHookEx", 1, "api:hook", "hook teardown"},
        {"GetAsyncKeyState", 7, "api:keystate", "polls keyboard state - keylogger"},
        {"GetKeyState", 4, "api:keystate", "keyboard state polling"},
        {"GetKeyboardState", 5, "api:keystate", "full keyboard state snapshot"},
        {"RegisterRawInputDevices", 5, "api:rawinput", "raw input capture - keylogger"},
        {"GetRawInputData", 5, "api:rawinput", "raw input capture - keylogger"},
        {"AttachThreadInput", 4, "api:hook", "attaches to another thread's input queue"},
        {"GetForegroundWindow", 3, "api:foreground", "tracks active window (keylogger context)"},
        {"GetWindowText", 3, "api:foreground", "reads window titles (context capture)"},

        // --- network ---
        {"InternetOpen", 3, "net:http", "WinINet session init"},
        {"InternetOpenUrl", 5, "net:http", "opens URL directly"},
        {"InternetConnect", 5, "net:http", "connects to HTTP/FTP server"},
        {"HttpOpenRequest", 4, "net:http", "builds HTTP request"},
        {"HttpSendRequest", 5, "net:http", "sends HTTP request (C2 traffic)"},
        {"InternetReadFile", 4, "net:http", "downloads response body"},
        {"InternetWriteFile", 4, "net:http", "uploads data (exfiltration)"},
        {"InternetSetOption", 2, "net:http", "tweaks WinINet options"},
        {"WinHttpOpen", 3, "net:http", "WinHTTP session init"},
        {"WinHttpConnect", 4, "net:http", "connects to HTTP server"},
        {"WinHttpOpenRequest", 4, "net:http", "builds HTTP request"},
        {"WinHttpSendRequest", 5, "net:http", "sends HTTP request (C2 traffic)"},
        {"WinHttpReceiveResponse", 3, "net:http", "receives HTTP response"},
        {"WinHttpReadData", 4, "net:http", "downloads response body"},
        {"URLDownloadToFile", 8, "net:download", "downloads a file to disk - dropper primitive"},
        {"URLDownloadToCacheFile", 6, "net:download", "downloads to IE cache - dropper primitive"},
        {"WSAStartup", 2, "net:socket", "raw sockets init"},
        {"socket", 3, "net:socket", "raw socket creation"},
        {"connect", 4, "net:socket", "outbound socket connection (C2)"},
        {"WSAConnect", 4, "net:socket", "outbound socket connection"},
        {"send", 3, "net:socket", "sends data over socket"},
        {"recv", 3, "net:socket", "receives data from socket"},
        {"WSASend", 3, "net:socket", "sends data over socket"},
        {"WSARecv", 3, "net:socket", "receives data from socket"},
        {"bind", 3, "net:listen", "binds socket to port (backdoor)"},
        {"listen", 4, "net:listen", "listens for inbound connections (bind shell)"},
        {"accept", 3, "net:listen", "accepts inbound connections"},
        {"gethostbyname", 3, "net:dns", "resolves C2 hostname"},
        {"getaddrinfo", 3, "net:dns", "resolves C2 hostname"},
        {"DnsQuery", 4, "net:dns", "DNS queries (possible DNS tunneling)"},
        {"InternetCrackUrl", 2, "net:http", "URL parsing"},

        // --- execution ---
        {"ShellExecute", 2, "exec:shell", "launches files/URLs"},
        {"ShellExecuteEx", 3, "exec:shell", "launches files/URLs (extended)"},
        {"WinExec", 4, "exec:shell", "legacy command execution"},
        {"CreateProcess", 4, "exec:createprocess", "spawns a new process"},
        {"CreateProcessAsUser", 5, "exec:createprocess", "spawns process as another user"},
        {"CreateProcessWithLogonW", 5, "exec:createprocess", "spawns process with stolen credentials"},
        {"LoadLibrary", 2, "exec:loadlib", "dynamic library loading"},
        {"LoadLibraryEx", 2, "exec:loadlib", "dynamic library loading"},
        {"GetProcAddress", 2, "exec:loadlib", "dynamic API resolution (import hiding)"},
        {"LdrLoadDll", 4, "exec:loadlib", "native dynamic library loading"},
        {"system", 3, "exec:shell", "CRT command execution"},
        {"CreatePipe", 2, "exec:pipe", "pipes for remote cmd shell"},
        {"PeekNamedPipe", 2, "exec:pipe", "reads cmd shell output via pipe"},

        // --- cryptography ---
        {"CryptEncrypt", 6, "crypto:encrypt", "encrypts data - ransomware primitive"},
        {"CryptDecrypt", 4, "crypto:decrypt", "decrypts data (payload/config)"},
        {"CryptGenKey", 5, "crypto:key", "generates encryption keys"},
        {"CryptDeriveKey", 5, "crypto:key", "derives encryption keys"},
        {"CryptImportKey", 4, "crypto:key", "imports encryption keys"},
        {"CryptExportKey", 4, "crypto:key", "exports encryption keys"},
        {"CryptAcquireContext", 3, "crypto:key", "crypto provider init"},
        {"CryptCreateHash", 2, "crypto:hash", "hashing"},
        {"CryptHashData", 2, "crypto:hash", "hashing"},
        {"BCryptEncrypt", 6, "crypto:encrypt", "CNG encryption - ransomware primitive"},
        {"BCryptDecrypt", 4, "crypto:decrypt", "CNG decryption"},
        {"BCryptGenRandom", 2, "crypto:key", "CNG random generation"},
        {"CryptStringToBinary", 2, "obf:crypto_string", "base64/hex decoding via CryptoAPI"},
        {"CryptBinaryToString", 2, "obf:crypto_string", "base64/hex encoding via CryptoAPI"},

        // --- anti-analysis ---
        {"IsDebuggerPresent", 4, "anti:debug", "debugger detection"},
        {"CheckRemoteDebuggerPresent", 5, "anti:debug", "remote debugger detection"},
        {"NtQueryInformationProcess", 4, "anti:debug", "ProcessDebugPort/flags checks"},
        {"NtSetInformationThread", 6, "anti:debug", "ThreadHideFromDebugger"},
        {"OutputDebugString", 2, "anti:debug", "debugger presence trick"},
        {"SetUnhandledExceptionFilter", 2, "anti:debug", "exception-based anti-debug"},
        {"NtDelayExecution", 3, "anti:sandbox", "sleep-based sandbox evasion"},
        {"GetTickCount", 2, "anti:sandbox", "timing check (sandbox evasion)"},
        {"QueryPerformanceCounter", 1, "anti:sandbox", "timing check"},
        {"GetLastInputInfo", 3, "anti:sandbox", "waits for real user input"},
        {"GetCursorPos", 2, "anti:sandbox", "checks mouse movement (sandbox evasion)"},
        {"GlobalMemoryStatusEx", 2, "anti:vm", "RAM size check (VM/sandbox detection)"},
        {"GetDiskFreeSpaceEx", 2, "anti:vm", "disk size check (VM/sandbox detection)"},
        {"GetSystemFirmwareTable", 3, "anti:vm", "firmware/VM fingerprinting"},

        // --- persistence / services / registry ---
        {"RegSetValueEx", 4, "persist:reg", "writes registry values (autorun)"},
        {"RegCreateKeyEx", 3, "persist:reg", "creates registry keys (autorun)"},
        {"RegOpenKeyEx", 2, "persist:reg", "opens registry keys"},
        {"RegDeleteValue", 2, "persist:reg", "deletes registry values"},
        {"RegDeleteKey", 2, "persist:reg", "deletes registry keys"},
        {"OpenSCManager", 5, "persist:service", "service control manager access"},
        {"CreateService", 6, "persist:service", "installs a service (persistence/kernel)"},
        {"OpenService", 4, "persist:service", "opens existing service"},
        {"StartService", 4, "persist:service", "starts a service"},
        {"ChangeServiceConfig", 4, "persist:service", "reconfigures a service"},
        {"DeleteService", 3, "persist:service", "removes a service"},
        {"ControlService", 3, "persist:service", "stops/controls services (AV kill)"},
        {"SHGetFolderPath", 2, "recon:path", "locates special folders (AppData/Startup)"},
        {"SHGetSpecialFolderPath", 2, "recon:path", "locates special folders"},
        {"GetStartupInfo", 1, "recon:info", "startup context"},

        // --- privileges / tokens ---
        {"AdjustTokenPrivileges", 5, "priv:token", "enables privileges (SeDebug etc.)"},
        {"LookupPrivilegeValue", 4, "priv:token", "resolves privilege LUID"},
        {"OpenProcessToken", 4, "priv:token", "opens process token"},
        {"OpenThreadToken", 3, "priv:token", "opens thread token"},
        {"DuplicateTokenEx", 4, "priv:token", "duplicates token (impersonation)"},
        {"ImpersonateLoggedOnUser", 4, "priv:token", "impersonates another user"},
        {"SetTokenInformation", 4, "priv:token", "manipulates token"},
        {"GetTokenInformation", 3, "priv:token", "inspects token (elevation check)"},

        // --- locker / UI abuse ---
        {"BlockInput", 8, "locker:blockinput", "blocks keyboard/mouse - winlocker"},
        {"SystemParametersInfo", 4, "locker:spi", "SPI_SETSCREENSAVERRUNNING etc. - locker"},
        {"ClipCursor", 5, "locker:clip", "traps mouse cursor - winlocker"},
        {"EnableWindow", 3, "locker:enable", "disables windows - winlocker"},
        {"SetWindowPos", 1, "ui:window", "window positioning (topmost abuse possible)"},
        {"ShowWindow", 1, "ui:window", "window visibility control"},
        {"SetCursorPos", 2, "ui:window", "cursor control"},
        {"ExitWindowsEx", 5, "wipe:shutdown", "forces shutdown/reboot"},
        {"InitiateSystemShutdown", 5, "wipe:shutdown", "forces system shutdown"},

        // --- file system / destructive ---
        {"DeleteFile", 2, "api:delete_file", "deletes files"},
        {"MoveFileEx", 3, "wipe:move", "moves/renames files (delayed delete possible)"},
        {"MoveFile", 2, "wipe:move", "moves/renames files"},
        {"CopyFile", 2, "file:write", "copies files (self-copy/spread)"},
        {"CreateFile", 1, "file:write", "file creation/open"},
        {"WriteFile", 1, "file:write", "writes files"},
        {"ReadFile", 1, "file:write", "reads files"},
        {"FindFirstFile", 2, "ransom:drives", "file enumeration (encryption sweep)"},
        {"FindNextFile", 2, "ransom:drives", "file enumeration (encryption sweep)"},
        {"FindFirstFileEx", 2, "ransom:drives", "file enumeration"},
        {"GetLogicalDriveStrings", 3, "ransom:drives", "enumerates all drives - ransomware sweep"},
        {"GetDriveType", 3, "ransom:drives", "classifies drives - ransomware sweep"},
        {"SetFileAttributes", 2, "file:write", "changes attributes (hide files)"},
        {"SHFileOperation", 3, "wipe:delete", "bulk file operations (delete/copy)"},
        {"RemoveDirectory", 2, "wipe:delete", "removes directories"},
        {"TerminateProcess", 4, "wipe:kill", "kills processes (AV/DB/apps before encryption)"},
        {"EmptyClipboard", 2, "wipe:clipboard", "clears clipboard (ransomware hygiene)"},

        // --- stealing / surveillance ---
        {"BitBlt", 3, "steal:screen", "screen capture primitive"},
        {"GetDC", 2, "steal:screen", "device context for screen capture"},
        {"GetDesktopWindow", 2, "steal:screen", "desktop capture target"},
        {"CreateCompatibleDC", 2, "steal:screen", "screen capture plumbing"},
        {"CreateCompatibleBitmap", 2, "steal:screen", "screen capture plumbing"},
        {"GetClipboardData", 3, "steal:clipboard", "reads clipboard (passwords/crypto addresses)"},
        {"SetClipboardData", 2, "steal:clipboard", "clipboard replacement (clipper)"},
        {"OpenClipboard", 2, "steal:clipboard", "clipboard access"},

        // --- misc recon / kernel ---
        {"CreateMutex", 2, "recon:mutex", "infection marker mutex"},
        {"DeviceIoControl", 4, "kernel:ioctl", "driver communication (BYOVD/kill AV)"},
        {"NtLoadDriver", 7, "kernel:ioctl", "loads kernel driver"},
        {"ZwLoadDriver", 7, "kernel:ioctl", "loads kernel driver"},
        {"GetUserName", 2, "recon:info", "user fingerprinting"},
        {"GetComputerName", 2, "recon:info", "host fingerprinting"},
        {"GetVolumeInformation", 2, "recon:info", "volume serial (victim ID/mutex)"},
        {"GetAdaptersInfo", 2, "recon:info", "network fingerprinting"},
        {"GetNativeSystemInfo", 1, "recon:info", "system fingerprinting"},
        {"IsWow64Process", 1, "recon:info", "architecture check"},
        {"ExpandEnvironmentStrings", 1, "recon:path", "expands %TEMP%/%APPDATA% paths"},
    };
    return t;
}

const ApiInfo* lookupApi(const std::string& name) {
    static const std::unordered_map<std::string, const ApiInfo*> index = [] {
        std::unordered_map<std::string, const ApiInfo*> m;
        for (const auto& a : apiTable()) m[toLowerAscii(a.name)] = &a;
        return m;
    }();
    if (name.empty()) return nullptr;
    const std::string low = toLowerAscii(name);
    auto it = index.find(low);
    if (it != index.end()) return it->second;
    const char last = low.back();
    if ((last == 'a' || last == 'w') && low.size() > 3) {
        static const std::unordered_set<std::string> suffixFamilies = {
            "urldownloadtofile", "setwindowshookex", "shellexecute", "shellexecuteex",
            "createprocess", "createprocessasuser", "loadlibrary", "loadlibraryex",
            "regsetvalueex", "regcreatekeyex", "regopenkeyex", "regdeletevalue", "regdeletekey",
            "copyfile", "movefile", "movefileex", "deletefile", "createfile",
            "getlogicaldrivestrings", "findfirstfile", "findnextfile", "findfirstfileex",
            "getwindowtext", "findwindow", "findwindowex", "createmutex",
            "getusername", "getcomputername", "getvolumeinformation", "expandenvironmentstrings",
            "shgetfolderpath", "shgetspecialfolderpath", "openscmanager", "createservice",
            "openservice", "changeserviceconfig", "deleteservice"
        };
        const std::string base = low.substr(0, low.size() - 1);
        if (suffixFamilies.find(base) != suffixFamilies.end()) {
            it = index.find(base);
            if (it != index.end()) return it->second;
        }
    }
    return nullptr;
}

} // namespace vs
