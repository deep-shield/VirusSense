#include "core/file_type.hpp"
#include "core/types.hpp"

#include <algorithm>
#include <cstring>

namespace vs {

bool isExecutableExt(const std::string& ext) {
    static const char* k[] = {"exe","dll","sys","scr","com","ocx","cpl","drv","efi","msi"};
    return std::find(std::begin(k), std::end(k), ext) != std::end(k);
}
bool isScriptExt(const std::string& ext) {
    static const char* k[] = {"bat","cmd","ps1","psm1","py","js","jse","vbs","vbe","hta","wsf","wsh","sh","lnk"};
    return std::find(std::begin(k), std::end(k), ext) != std::end(k);
}
bool isArchiveExt(const std::string& ext) {
    static const char* k[] = {"zip","rar","7z","gz","tar","cab","iso","ace","bz2","xz","jar","apk"};
    return std::find(std::begin(k), std::end(k), ext) != std::end(k);
}
bool isOfficeExt(const std::string& ext) {
    static const char* k[] = {"doc","docm","docx","xls","xlsm","xlsx","ppt","pptm","pptx","dotm","xltm"};
    return std::find(std::begin(k), std::end(k), ext) != std::end(k);
}

bool isOoxmlExt(const std::string& ext) {
    static const char* k[] = {"docx","docm","xlsx","xlsm","pptx","pptm","dotm","xltm"};
    return std::find(std::begin(k), std::end(k), ext) != std::end(k);
}

static bool isLegacyOfficeExt(const std::string& ext) {
    return ext == "doc" || ext == "xls" || ext == "ppt" || ext == "dot" || ext == "xlt";
}

static bool hasMagic(const uint8_t* d, size_t n, const char* sig, size_t sigLen, size_t off = 0) {
    return d && sig && off <= n && sigLen <= n - off && std::memcmp(d + off, sig, sigLen) == 0;
}

static bool zipEocdPresent(const uint8_t* d, size_t n) {
    if (!d || n < 22) return false;
    const auto u16at = [&](size_t off, uint16_t& v) {
        if (off > n || n - off < 2) return false;
        v = static_cast<uint16_t>(d[off]) | (static_cast<uint16_t>(d[off + 1]) << 8);
        return true;
    };
    const auto u32at = [&](size_t off, uint32_t& v) {
        if (off > n || n - off < 4) return false;
        v = static_cast<uint32_t>(d[off]) | (static_cast<uint32_t>(d[off + 1]) << 8) |
            (static_cast<uint32_t>(d[off + 2]) << 16) | (static_cast<uint32_t>(d[off + 3]) << 24);
        return true;
    };
    const size_t scan = std::min<size_t>(n, 65557);
    const size_t start = n - scan;
    for (size_t i = n - 22 + 1; i-- > start;) {
        if (d[i] != 'P' || d[i + 1] != 'K' || d[i + 2] != 0x05 || d[i + 3] != 0x06)
            continue;
        uint16_t commentLen = 0, entries = 0;
        uint32_t cdSize = 0, cdOffset = 0;
        if (!u16at(i + 20, commentLen) || !u16at(i + 10, entries) ||
            !u32at(i + 12, cdSize) || !u32at(i + 16, cdOffset) ||
            i + 22 + commentLen != n)
            continue;
        if (cdOffset == 0xFFFFFFFFu || cdSize == 0xFFFFFFFFu || entries == 0xFFFFu) {
            uint32_t locator = 0;
            if (i < 20 || !u32at(i - 20, locator) || locator != 0x07064b50) continue;
        } else {
            if (cdOffset > i || cdSize > i - cdOffset || (entries != 0 && cdSize < 46)) continue;
        }
        return true;
    }
    return false;
}

static bool looksTextual(const uint8_t* d, size_t n) {
    const size_t probe = std::min<size_t>(n, 4096);
    if (probe == 0) return false;
    size_t good = 0;
    for (size_t i = 0; i < probe; ++i) {
        const uint8_t c = d[i];
        if (c == 0) return false;
        if (c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c <= 0x7E) || c >= 0x80) ++good;
    }
    return good * 100 >= probe * 95;
}

static std::string scriptLangFromExt(const std::string& ext) {
    if (ext == "bat" || ext == "cmd") return "batch";
    if (ext == "ps1" || ext == "psm1") return "powershell";
    if (ext == "vbs" || ext == "vbe") return "vbs";
    if (ext == "js" || ext == "jse") return "js";
    if (ext == "py") return "python";
    if (ext == "hta") return "hta";
    if (ext == "wsf" || ext == "wsh") return "wsh";
    if (ext == "sh") return "shell";
    return "";
}

void classifyFile(const uint8_t* d, size_t n, FileFacts& f) {
    const std::string ext = f.extension;
    f.extensionMismatch = false;

    if (n == 0) {
        f.type = "empty";
        f.typeLabel = "Empty file";
        return;
    }

    // --- binary magic first ---
    if (hasMagic(d, n, "MZ", 2)) {
        if (zipEocdPresent(d, n)) {
            f.type = "pe+zip";
            f.typeLabel = "PE executable with appended ZIP (SFX/self-extracting)";
        } else {
            f.type = "pe";
            f.typeLabel = "PE executable (Windows)";
        }
        if (!ext.empty() && !isExecutableExt(ext) && ext != "zip")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "\x7f" "ELF", 4)) {
        f.type = "elf";
        f.typeLabel = "ELF (Linux/Unix) - limited support (strings/IOC only)";
        if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) ||
            isArchiveExt(ext) || ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "\xCA\xFE\xBA\xBE", 4) || hasMagic(d, n, "\xCF\xFA\xED\xFE", 4) ||
        hasMagic(d, n, "\xFE\xED\xFA\xCE", 4) || hasMagic(d, n, "\xFE\xED\xFA\xCF", 4)) {
        f.type = "macho";
        f.typeLabel = "Mach-O (macOS) - limited support (strings/IOC only)";
        if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) ||
            isArchiveExt(ext) || ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "PK\x03\x04", 4) || hasMagic(d, n, "PK\x05\x06", 4) ||
        hasMagic(d, n, "PK\x07\x08", 4)) {
        f.type = "zip";
        f.typeLabel = "ZIP archive";
        if (isOoxmlExt(ext)) {
            f.typeLabel = "ZIP container (Office OOXML)";
        } else if (isLegacyOfficeExt(ext)) {
            f.typeLabel = "ZIP container (legacy Office extension)";
            f.extensionMismatch = true;
        }
        if (isExecutableExt(ext) || isScriptExt(ext) || ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "Rar!\x1A\x07\x01\x00", 8)) {
        f.type = "rar";
        f.typeLabel = "RAR5 archive";
        if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) || ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "Rar!\x1A\x07\x00", 7)) {
        f.type = "rar";
        f.typeLabel = "RAR4 archive";
        if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) || ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "7z\xBC\xAF\x27\x1C", 6)) {
        f.type = "7z";
        f.typeLabel = "7-Zip archive";
        if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) || ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8)) {
        f.type = "ole";
        f.typeLabel = "OLE2 / Compound File Binary (doc/xls/msi/vbaProject)";
        if ((isExecutableExt(ext) && ext != "msi") || isScriptExt(ext) ||
            isOoxmlExt(ext) || isArchiveExt(ext) || ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }
    if (hasMagic(d, n, "MSCF", 4)) {
        f.type = "cab";
        f.typeLabel = "Microsoft CAB archive - limited support";
        return;
    }
    if (hasMagic(d, n, "\x1F\x8B", 2)) {
        f.type = "gzip";
        f.typeLabel = "GZIP stream - limited support";
        return;
    }
    // PDF allows up to 1KB of leading junk per Adobe spec tolerance.
    {
        const size_t probe = std::min<size_t>(n, 1024);
        for (size_t i = 0; i + 5 <= probe; ++i) {
            if (std::memcmp(d + i, "%PDF-", 5) == 0) {
                f.type = "pdf";
                f.typeLabel = "PDF document";
                if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) ||
                    isArchiveExt(ext))
                    f.extensionMismatch = true;
                return;
            }
        }
    }
    if (hasMagic(d, n, "{\\rtf", 5)) {
        f.type = "rtf";
        f.typeLabel = "RTF document";
        if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) || isArchiveExt(ext))
            f.extensionMismatch = true;
        return;
    }

    // --- script / text heuristics ---
    std::string lang = scriptLangFromExt(ext);
    const bool utf16le = hasMagic(d, n, "\xFF\xFE", 2);
    const bool utf16be = hasMagic(d, n, "\xFE\xFF", 2);
    const bool utf8bom = hasMagic(d, n, "\xEF\xBB\xBF", 3);

    if (!lang.empty() && ext != "lnk") {
        f.type = "script";
        f.scriptLang = lang;
        f.typeLabel = "Script (" + lang + ")";
        return;
    }
    if (utf16le || utf16be || utf8bom || looksTextual(d, n)) {
        std::string head;
        const size_t probe = std::min<size_t>(n, 2048);
        for (size_t i = 0; i < probe; ++i) {
            if (d[i] != 0) head.push_back(static_cast<char>(d[i]));
        }
        const std::string low = toLowerAscii(head);
        f.type = "script";
        if (low.find("@echo") != std::string::npos || low.find("rem ") == 0) f.scriptLang = "batch";
        else if (low.find("#!") == 0) f.scriptLang = "shell";
        else if (low.find("powershell") != std::string::npos || low.find("invoke-") != std::string::npos)
            f.scriptLang = "powershell";
        else if (low.find("<hta:") != std::string::npos || low.find("<html") != std::string::npos)
            f.scriptLang = "hta";
        else if (low.find("wscript") != std::string::npos || low.find("createobject") != std::string::npos)
            f.scriptLang = "vbs";
        else if (low.find("def ") != std::string::npos || low.find("import ") != std::string::npos)
            f.scriptLang = "python";
        else if (low.find("function ") != std::string::npos || low.find("var ") != std::string::npos)
            f.scriptLang = "js";
        else f.scriptLang = "text";
        f.typeLabel = "Text/script (" + f.scriptLang + ")";
        if (isExecutableExt(ext) || isOfficeExt(ext) || isArchiveExt(ext) ||
            ext == "pdf" || ext == "rtf")
            f.extensionMismatch = true;
        return;
    }

    f.type = "data";
    f.typeLabel = "Unknown binary data";
    if (isExecutableExt(ext) || isScriptExt(ext) || isOfficeExt(ext) ||
        isArchiveExt(ext) || ext == "pdf" || ext == "rtf")
        f.extensionMismatch = true;
}

} // namespace vs
