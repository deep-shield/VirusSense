#include "parsers/archive_parser.hpp"
#include "cli_api.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <new>
#include <regex>
#include <limits>
#include <stdexcept>
#include <utility>

#include "core/buffer.hpp"
#include "core/entropy.hpp"
#include "core/file_type.hpp"
#include "core/safe_math.hpp"

#ifdef VS_HAVE_ZLIB
#include <zlib.h>
#endif
#ifdef VS_HAVE_LIBARCHIVE
#include <archive.h>
#include <archive_entry.h>
#endif

namespace vs {

namespace {

std::string sanitizeName(const std::string& raw) {
    std::string s;
    s.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c < 0x20 || c == 0x7F) s.push_back('.');
        else s.push_back(static_cast<char>(c));
    }
    return s;
}

std::string extOfName(const std::string& name) {
    const size_t slash = name.find_last_of("/\\");
    const std::string base = slash == std::string::npos ? name : name.substr(slash + 1);
    const size_t dot = base.find_last_of('.');
    if (dot == std::string::npos || dot + 1 >= base.size()) return "";
    return toLowerAscii(base.substr(dot + 1));
}

struct EntryAnalyzer {
    std::map<std::string, int> counts;
    void capEvidence(AnalysisResult& r, const std::string& tag, int cap, const std::string& title,
                     const std::string& detail, int weight, Severity sev) {
        int& c = counts[tag];
        if (c >= cap) return;
        ++c;
        addEvidence(r, "archive", "archive", title, detail, weight, sev, {tag});
    }
};

constexpr size_t kHardMaxArchiveEntries = 20000;
constexpr size_t kMaxEntryNameBytes = 1024;

size_t archiveEntryLimit(const Options& opts) {
    return std::min<size_t>(opts.maxArchiveEntries, kHardMaxArchiveEntries);
}

void addDeclaredUncompressed(ArchiveInfo& info, uint64_t value) {
    uint64_t total = 0;
    if (!checkedAdd64(info.totalUncompressed, value, total)) {
        if (info.totalUncompressed != std::numeric_limits<uint64_t>::max())
            info.notes.push_back("declared uncompressed size overflow");
        info.totalUncompressed = std::numeric_limits<uint64_t>::max();
        info.listingComplete = false;
        return;
    }
    info.totalUncompressed = total;
}

void analyzeEntryName(ArchiveEntry& e, ArchiveInfo& info, EntryAnalyzer& ea, AnalysisResult& r) {
    e.name = sanitizeName(e.name);
    e.nameEntropy = stringEntropy(e.name);
    const std::string low = toLowerAscii(e.name);
    const std::string ext = extOfName(e.name);

    if (low.find("../") != std::string::npos || low.find("..\\") != std::string::npos ||
        (!e.name.empty() && (e.name[0] == '/' || e.name[0] == '\\')) ||
        (e.name.size() >= 2 && e.name[1] == ':')) {
        e.flags.push_back("PATH-TRAVERSAL");
        ea.capEvidence(r, "arch:traversal", 4, "Path traversal / absolute path in archive",
                       e.name, 8, Severity::High);
    }
    const size_t colon = low.find(':');
    if (colon != std::string::npos && colon != 1) {
        e.flags.push_back("ADS");
        ea.capEvidence(r, "arch:ads", 2, "Alternate data stream style name", e.name, 5,
                       Severity::Medium);
    }
    static const std::regex reDoubleExt(
        R"(\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|pptm|dotm|xltm|dot|xlt|jpe?g|png|gif|txt|rtf|mp3|mp4|avi|csv)\.(exe|scr|bat|cmd|ps1|psm1|py|vbs|vbe|js|jse|com|pif|hta|dll|wsf|wsh|sh|lnk)$)",
        std::regex::icase | std::regex::optimize);
    if (std::regex_search(e.name, reDoubleExt)) {
        e.flags.push_back("DOUBLE-EXT");
        ea.capEvidence(r, "arch:double_ext", 4, "Double extension (masquerading)", e.name, 6,
                       Severity::Medium);
    }
    if (e.name.find("\xE2\x80\xAE") != std::string::npos) {
        e.flags.push_back("RTLO");
        ea.capEvidence(r, "arch:rtlo", 2, "Unicode RTL override in filename", e.name, 8,
                       Severity::High);
    }
    if (isExecutableExt(ext)) {
        ++info.execCount;
        e.flags.push_back("EXECUTABLE");
        ea.capEvidence(r, "arch:exec", 6, "Executable inside archive", e.name, 4, Severity::Medium);
    }
    if (isScriptExt(ext)) {
        ++info.scriptCount;
        e.flags.push_back("SCRIPT");
        ea.capEvidence(r, "arch:script", 6, "Script inside archive", e.name, 4, Severity::Medium);
    }
    if (ext == "zip" || ext == "rar" || ext == "7z" || ext == "ace" || ext == "iso" ||
        ext == "jar" || ext == "gz") {
        ++info.nestedCount;
        e.flags.push_back("NESTED-ARCHIVE");
        ea.capEvidence(r, "arch:nested", 4, "Nested archive", e.name, 2, Severity::Low);
    }
    if (e.name.size() > 200) {
        e.flags.push_back("LONG-NAME");
        ea.capEvidence(r, "arch:longname", 2, "Very long entry name",
                       std::to_string(e.name.size()) + " chars", 3, Severity::Low);
    }
    if (e.name.size() >= 20 && e.nameEntropy > 4.3 && low.find(' ') == std::string::npos) {
        e.flags.push_back("RANDOM-NAME");
        ea.capEvidence(r, "arch:randomname", 4, "High-entropy entry name", e.name, 2,
                       Severity::Low);
    }
    if (low.find("password") != std::string::npos || low.find("pass.txt") != std::string::npos) {
        e.flags.push_back("PASSWORD-HINT");
        ea.capEvidence(r, "arch:password_hint", 2, "Password hint file in archive", e.name, 2,
                       Severity::Low);
    }
    if (endsWith(low, "vbaproject.bin") || endsWith(low, "vbaproject.otm")) info.hasVba = true;
    if (e.name == "[Content_Types].xml") info.isOoxml = true;
}

// ------------------------------- ZIP / ZIP64 -------------------------------

size_t findZipEocd(const uint8_t* data, size_t size, uint64_t* baseOut = nullptr) {
    constexpr size_t kNotFound = static_cast<size_t>(-1);
    if (!data || size < 22) return kNotFound;
    ByteReader rd(data, size);
    const auto u16at = [&](size_t off, uint16_t& v) {
        const uint8_t* p = rd.at(off, 2);
        if (!p) return false;
        v = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
        return true;
    };
    const auto u32at = [&](size_t off, uint32_t& v) {
        const uint8_t* p = rd.at(off, 4);
        if (!p) return false;
        v = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        return true;
    };
    const auto u64at = [&](size_t off, uint64_t& v) {
        uint32_t lo = 0, hi = 0;
        if (!u32at(off, lo) || !u32at(off + 4, hi)) return false;
        v = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        return true;
    };

    size_t bestPos = kNotFound;
    uint64_t bestBase = std::numeric_limits<uint64_t>::max();
    uint64_t bestEntries = 0;
    size_t centralWork = 0;
    size_t zip64SearchWork = 0;
    constexpr size_t kMaxCentralRecords = 200000;
    constexpr size_t kMaxZip64Search = 1024 * 1024;
    const auto isCentral = [&](uint64_t off) {
        if (off > static_cast<uint64_t>(size) || size - static_cast<size_t>(off) < 4) return false;
        uint32_t sig = 0;
        return u32at(static_cast<size_t>(off), sig) && sig == 0x02014b50;
    };
    const auto validCentralRecords = [&](uint64_t start, uint64_t end, uint64_t count) {
        if (start > end || end > static_cast<uint64_t>(size) || count == 0 ||
            count > kHardMaxArchiveEntries)
            return false;
        uint64_t p = start;
        for (uint64_t i = 0; i < count; ++i) {
            if (analysisCancellationRequested()) return false;
            if (centralWork >= kMaxCentralRecords) return false;
            ++centralWork;
            if (p > end || end - p < 46) return false;
            uint32_t sig = 0;
            uint16_t nameLen = 0, extraLen = 0, commentLen = 0;
            if (!u32at(static_cast<size_t>(p), sig) || sig != 0x02014b50 ||
                !u16at(static_cast<size_t>(p + 28), nameLen) ||
                !u16at(static_cast<size_t>(p + 30), extraLen) ||
                !u16at(static_cast<size_t>(p + 32), commentLen))
                return false;
            const uint64_t recordSize = 46ull + nameLen + extraLen + commentLen;
            if (recordSize > end - p) return false;
            p += recordSize;
        }
        if (p == end) return true;
        // A central-directory digital signature is the only permitted trailer.
        if (end - p < 6) return false;
        uint32_t sig = 0;
        uint16_t dataSize = 0;
        if (!u32at(static_cast<size_t>(p), sig) || sig != 0x05054b50 ||
            !u16at(static_cast<size_t>(p + 4), dataSize))
            return false;
        return end - p - 6 == dataSize;
    };
    const auto consider = [&](size_t pos, size_t directoryEnd, uint64_t entries,
                              uint64_t cdSize, uint64_t cdOffset) {
        if (directoryEnd > size || cdOffset > directoryEnd) return false;
        uint64_t base = 0;
        if (entries == 0) {
            if (cdSize != 0) return false;
            base = static_cast<uint64_t>(directoryEnd) - cdOffset;
        } else {
            if (cdSize < 46 || cdSize > directoryEnd - cdOffset) return false;
            const uint64_t relativeEnd = cdOffset + cdSize;
            base = static_cast<uint64_t>(directoryEnd) - relativeEnd;
            const uint64_t cdStart = static_cast<uint64_t>(directoryEnd) - cdSize;
            uint64_t centralStart = cdStart;
            uint64_t centralEnd = directoryEnd;
            if (!isCentral(cdStart)) {
                // Also accept a normal ZIP whose central directory is followed
                // by a digital signature: its base is zero.
                if (!isCentral(cdOffset)) return false;
                centralStart = cdOffset;
                centralEnd = cdOffset + cdSize;
                base = 0;
            }
            if (!validCentralRecords(centralStart, centralEnd, entries)) return false;
        }
        if (base > size ||
            (entries == 0 && base == 0 && pos != 0 && directoryEnd == pos))
            return false;
        const bool haveBest = bestPos != kNotFound;
        const bool betterClass = entries > 0 && bestEntries == 0;
        const bool sameClass = (entries > 0) == (bestEntries > 0);
        if (!haveBest || betterClass ||
            (sameClass && (base < bestBase || (base == bestBase && pos > bestPos)))) {
            bestPos = pos;
            bestBase = base;
            bestEntries = entries;
        }
        return true;
    };

    const size_t scan = std::min<size_t>(size, 65557);
    const size_t start = size - scan;
    for (size_t i = size - 22 + 1; i-- > start;) {
        if (data[i] != 'P' || data[i + 1] != 'K' || data[i + 2] != 0x05 || data[i + 3] != 0x06)
            continue;
        uint16_t commentLen = 0, entries = 0;
        uint32_t cdSize = 0, cdOffset = 0;
        if (!u16at(i + 20, commentLen) || !u16at(i + 10, entries) ||
            !u32at(i + 12, cdSize) || !u32at(i + 16, cdOffset) ||
            !rangeInBuffer(i + 22, commentLen, size) || i + 22 + commentLen != size)
            continue;
        if (cdOffset != 0xFFFFFFFFu && cdSize != 0xFFFFFFFFu && entries != 0xFFFFu) {
            consider(i, i, entries, cdSize, cdOffset);
            continue;
        }
        if (i < 20) continue;
        const size_t locator = i - 20;
        uint32_t locatorSig = 0;
        uint64_t zip64Offset = 0;
        const bool haveLocator = u32at(locator, locatorSig) && locatorSig == 0x07064b50 &&
                                 u64at(locator + 8, zip64Offset);
        const auto tryZip64 = [&](size_t p) {
            if (p > size || size - p < 56) return false;
            uint32_t sig = 0;
            uint64_t entries64 = 0, zip64Size = 0, zip64Offset64 = 0;
            if (!u32at(p, sig) || sig != 0x06064b50 || !u64at(p + 32, entries64) ||
                !u64at(p + 40, zip64Size) || !u64at(p + 48, zip64Offset64))
                return false;
            return consider(i, p, entries64, zip64Size, zip64Offset64);
        };
        if (haveLocator && zip64Offset < static_cast<uint64_t>(size) &&
            tryZip64(static_cast<size_t>(zip64Offset)))
            continue;
        for (size_t p = locator; p-- > 0;) {
            if (zip64SearchWork >= kMaxZip64Search) break;
            ++zip64SearchWork;
            if (data[p] == 'P' && data[p + 1] == 'K' && data[p + 2] == 0x06 &&
                data[p + 3] == 0x06 && tryZip64(p))
                break;
        }
    }
    if (bestPos == kNotFound) return kNotFound;
    if (baseOut) *baseOut = bestBase;
    return bestPos;
}

size_t findZipBase(const uint8_t* data, size_t size) {
    uint64_t base = 0;
    if (findZipEocd(data, size, &base) == static_cast<size_t>(-1) || base > size)
        return static_cast<size_t>(-1);
    return static_cast<size_t>(base);
}

bool parseZip(const uint8_t* data, size_t size, const Options& opts, ArchiveInfo& info,
              EntryAnalyzer& ea, AnalysisResult& r) {
    if (analysisCancellationRequested()) return false;
    ByteReader rd(data, size);
    const size_t eocd = findZipEocd(data, size);
    if (eocd == static_cast<size_t>(-1)) return false;

    auto u16at = [&](size_t off, uint16_t& v) {
        const uint8_t* p = rd.at(off, 2);
        if (!p) return false;
        v = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
        return true;
    };
    auto u32at = [&](size_t off, uint32_t& v) {
        const uint8_t* p = rd.at(off, 4);
        if (!p) return false;
        v = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        return true;
    };
    auto u64at = [&](size_t off, uint64_t& v) {
        uint32_t lo = 0, hi = 0;
        if (!u32at(off, lo) || !u32at(off + 4, hi)) return false;
        v = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        return true;
    };

    uint16_t disk = 0, cdDisk = 0, entriesDisk = 0, entriesTotal = 0, commentLen = 0;
    uint32_t cdSize = 0, cdOffset = 0;
    if (!u16at(eocd + 4, disk) || !u16at(eocd + 6, cdDisk) || !u16at(eocd + 8, entriesDisk) ||
        !u16at(eocd + 10, entriesTotal) || !u32at(eocd + 12, cdSize) ||
        !u32at(eocd + 16, cdOffset) || !u16at(eocd + 20, commentLen))
        return false;

    if (disk != 0 || cdDisk != 0)
        info.notes.push_back("multi-disk ZIP: only first disk listed");

    // ZIP64 end-of-central-directory
    uint64_t entries64 = entriesTotal;
    uint64_t cdOffset64 = cdOffset;
    uint64_t cdSize64 = cdSize;
    if (cdOffset == 0xFFFFFFFFu || entriesTotal == 0xFFFFu || cdSize == 0xFFFFFFFFu) {
        bool zip64Ok = false;
        const auto tryZip64 = [&](size_t p) {
            if (p > size || size - p < 56) return false;
            uint32_t sig = 0;
            uint64_t zip64Size = 0;
            if (!u32at(p, sig) || sig != 0x06064b50 ||
                !u64at(p + 32, entries64) || !u64at(p + 40, zip64Size) ||
                !u64at(p + 48, cdOffset64))
                return false;
            cdSize64 = zip64Size;
            return true;
        };
        if (eocd >= 20) {
            const size_t loc = eocd - 20;
            uint32_t lsig = 0;
            uint64_t z64off = 0;
            if (u32at(loc, lsig) && lsig == 0x07064b50 && u64at(loc + 8, z64off) &&
                z64off < static_cast<uint64_t>(size))
                zip64Ok = tryZip64(static_cast<size_t>(z64off));
            if (!zip64Ok) {
                for (size_t p = loc; p-- > 0;) {
                    if (data[p] == 'P' && data[p + 1] == 'K' && data[p + 2] == 0x06 &&
                        data[p + 3] == 0x06 && tryZip64(p)) {
                        zip64Ok = true;
                        break;
                    }
                }
            }
        }
        if (zip64Ok) info.notes.push_back("ZIP64 format");
        else info.listingComplete = false;
    }

    if (commentLen > 0 && !rangeInBuffer(eocd + 22, commentLen, size)) {
        info.listingComplete = false;
    } else if (commentLen > 0) {
        const std::string comment = rd.rawAt(eocd + 22, commentLen);
        if (!comment.empty()) {
            info.notes.push_back("archive comment: " + sanitizeName(comment.substr(0, 200)));
            if (toLowerAscii(comment).find("password") != std::string::npos)
                ea.capEvidence(r, "arch:password_hint", 2, "Password mentioned in ZIP comment",
                               sanitizeName(comment.substr(0, 120)), 3, Severity::Low);
        }
    }

    uint64_t cdEnd64 = 0;
    if (cdOffset64 > static_cast<uint64_t>(size) ||
        !checkedAdd64(cdOffset64, cdSize64, cdEnd64) ||
        cdEnd64 > static_cast<uint64_t>(eocd)) {
        info.listingComplete = false;
        info.notes.push_back("central directory outside archive");
        return false;
    }
    const size_t cdEnd = static_cast<size_t>(cdEnd64);
    size_t pos = static_cast<size_t>(cdOffset64);
    const size_t entryLimit = archiveEntryLimit(opts);
    const uint64_t count = std::min<uint64_t>(entries64, entryLimit);
    for (uint64_t i = 0; i < count; ++i) {
        if (analysisCancellationRequested()) return false;
        uint32_t sig = 0;
        if (pos > cdEnd || cdEnd - pos < 46 || !u32at(pos, sig) || sig != 0x02014b50) {
            info.listingComplete = false;
            break;
        }
        if (!rangeInBuffer(pos, 46, size)) {
            info.listingComplete = false;
            break;
        }
        uint16_t flags = 0, method = 0, nameLen = 0, extraLen = 0, cmtLen = 0;
        uint32_t crc = 0, compSize = 0, uncompSize = 0, localOff = 0, extAttr = 0;
        if (!u16at(pos + 8, flags) || !u16at(pos + 10, method) || !u32at(pos + 16, crc) ||
            !u32at(pos + 20, compSize) || !u32at(pos + 24, uncompSize) ||
            !u16at(pos + 28, nameLen) || !u16at(pos + 30, extraLen) ||
            !u16at(pos + 32, cmtLen) || !u32at(pos + 38, extAttr) || !u32at(pos + 42, localOff)) {
            info.listingComplete = false;
            break;
        }
        size_t nameOff = 0;
        if (!checkedAddSize(pos, 46, nameOff) || !rangeInBuffer(nameOff, nameLen, cdEnd)) {
            info.listingComplete = false;
            break;
        }
        ArchiveEntry e;
        const size_t storedNameLen = std::min<size_t>(nameLen, kMaxEntryNameBytes);
        e.name = rd.rawAt(nameOff, storedNameLen);
        if (storedNameLen < nameLen) {
            e.flags.push_back("NAME-TRUNCATED");
            info.listingComplete = false;
        }
        e.size = uncompSize;
        e.compSize = compSize;
        e.crc = crc;
        e.method = method;
        e.localOffset = localOff;
        e.encrypted = (flags & 0x0001) != 0 || method == 99;
        e.directory = (extAttr & 0x10) != 0 || (!e.name.empty() && e.name.back() == '/');

        // ZIP64 extra field (0x0001): fields present only when 0xFFFFFFFF in base record
        const bool needsZip64Extra = uncompSize == 0xFFFFFFFFu || compSize == 0xFFFFFFFFu ||
                                     localOff == 0xFFFFFFFFu;
        bool zip64ExtraSeen = false;
        if (extraLen > 0 && needsZip64Extra) {
            size_t eo = 0, eend = 0;
            if (!checkedAddSize(pos, 46, eo) || !checkedAddSize(eo, nameLen, eo) ||
                !checkedAddSize(eo, extraLen, eend) || eend > cdEnd) {
                info.listingComplete = false;
            } else {
                while (eo <= eend && eend - eo >= 4) {
                    uint16_t id = 0, sz = 0;
                    if (!u16at(eo, id) || !u16at(eo + 2, sz)) {
                        info.listingComplete = false;
                        break;
                    }
                    if (id == 0x0001) {
                        size_t fieldEnd = 0;
                        if (!checkedAddSize(eo, 4, fieldEnd) ||
                            !checkedAddSize(fieldEnd, sz, fieldEnd) || fieldEnd > eend) {
                            info.listingComplete = false;
                            break;
                        }
                        zip64ExtraSeen = true;
                        size_t fo = eo + 4;
                        bool ok = true;
                        const auto read64 = [&](uint64_t& value) {
                            if (fo > fieldEnd || fieldEnd - fo < 8 || !u64at(fo, value)) return false;
                            fo += 8;
                            return true;
                        };
                        if (uncompSize == 0xFFFFFFFFu && !read64(e.size)) ok = false;
                        if (compSize == 0xFFFFFFFFu && !read64(e.compSize)) ok = false;
                        if (localOff == 0xFFFFFFFFu && !read64(e.localOffset)) ok = false;
                        if (!ok) info.listingComplete = false;
                        break;
                    }
                    size_t next = 0;
                    if (!checkedAddSize(eo, 4, next) || !checkedAddSize(next, sz, next) ||
                        next > eend) {
                        info.listingComplete = false;
                        break;
                    }
                    eo = next;
                }
            }
        }
        if (needsZip64Extra && !zip64ExtraSeen) info.listingComplete = false;
        if (method == 99) e.flags.push_back("AES");
        if (e.encrypted) {
            e.flags.push_back("ENCRYPTED");
            info.encrypted = true;
            ea.capEvidence(r, "arch:encrypted", 3, "Password-protected archive entry", e.name, 5,
                           Severity::Medium);
        }
        addDeclaredUncompressed(info, e.size);
        analyzeEntryName(e, info, ea, r);
        info.entries.push_back(std::move(e));
        size_t nextPos = 0;
        if (!checkedAddSize(pos, 46, nextPos) || !checkedAddSize(nextPos, nameLen, nextPos) ||
            !checkedAddSize(nextPos, extraLen, nextPos) ||
            !checkedAddSize(nextPos, cmtLen, nextPos) || nextPos > cdEnd) {
            info.listingComplete = false;
            break;
        }
        pos = nextPos;
    }
    if (entries64 > entryLimit) {
        info.listingComplete = false;
        info.notes.push_back("entry count capped at " + std::to_string(entryLimit));
    }
    return true;
}

// ---------------------------------- RAR4 ----------------------------------

bool parseRar4(const uint8_t* data, size_t size, const Options& opts, ArchiveInfo& info,
               EntryAnalyzer& ea, AnalysisResult& r) {
    ByteReader rd(data, size);
    size_t pos = 7;
    bool any = false;
    const auto fail = [&info]() {
        info.listingComplete = false;
        return false;
    };
    const size_t headerLimit = archiveEntryLimit(opts) + 16;
    size_t iterations = 0;
    size_t fileEntries = 0;
    for (; iterations < headerLimit; ++iterations) {
        if (analysisCancellationRequested()) return false;
        if (pos == size) break;
        if (!rd.seek(pos) || rd.remaining() < 7) return fail();
        const size_t hstart = pos;
        uint16_t crc = 0, flags = 0, hsize = 0;
        uint8_t type = 0;
        if (!rd.u16(crc) || !rd.u8(type) || !rd.u16(flags) || !rd.u16(hsize)) return fail();
        if (hsize < 7 || hsize > size - hstart) return fail();
        ByteReader h(data + hstart, hsize);
        const size_t headerEnd = hstart + hsize;
        uint64_t dataSize = 0;

        if (type == 0x73) {
            if (flags & 0x0080) {
                info.encrypted = true;
                addEvidence(r, "archive", "archive", "RAR headers encrypted",
                            "file names hidden (-hp) - common AV-evasion trick", 6,
                            Severity::Medium, {"arch:encrypted"});
            }
            if (flags & 0x0008) info.solid = true;
            if (flags & 0x8000) {
                uint32_t addSize = 0;
                if (!h.seek(7) || !h.u32(addSize)) return fail();
                dataSize = addSize;
            }
        } else if (type == 0x74) {
            if (!h.seek(7)) return fail();
            uint32_t packSize = 0, unpSize = 0, fcrc = 0, ftime = 0, attr = 0;
            uint8_t hostOs = 0, unpVer = 0, method = 0;
            uint16_t nameSize = 0;
            if (!h.u32(packSize) || !h.u32(unpSize) || !h.u8(hostOs) || !h.u32(fcrc) ||
                !h.u32(ftime) || !h.u8(unpVer) || !h.u8(method) || !h.u16(nameSize) ||
                !h.u32(attr))
                return fail();
            uint64_t size64 = unpSize;
            uint64_t packed64 = packSize;
            if (flags & 0x0100) {
                uint32_t hiPack = 0, hiUnp = 0;
                if (!h.u32(hiPack) || !h.u32(hiUnp)) return fail();
                size64 |= static_cast<uint64_t>(hiUnp) << 32;
                packed64 |= static_cast<uint64_t>(hiPack) << 32;
            }
            if (nameSize > h.remaining()) return fail();
            if (fileEntries >= archiveEntryLimit(opts)) return fail();
            ++fileEntries;
            ArchiveEntry e;
            const size_t storedNameLen = std::min<size_t>(nameSize, kMaxEntryNameBytes);
            e.name = h.rawAt(h.pos(), storedNameLen);
            if (!h.skip(nameSize)) return fail();
            if (storedNameLen < nameSize) {
                e.flags.push_back("NAME-TRUNCATED");
                info.listingComplete = false;
            }
            if (flags & 0x0200) { // unicode name: ascii part before NUL
                const size_t nul = e.name.find('\0');
                if (nul != std::string::npos) e.name.resize(nul);
            }
            e.size = size64;
            e.compSize = packed64;
            e.crc = fcrc;
            e.method = method;
            e.encrypted = (flags & 0x0004) != 0;
            e.directory = (flags & 0x00E0) == 0x00E0;
            dataSize = packed64;
            if (flags & 0x0010) info.solid = true;
            if (e.encrypted) {
                e.flags.push_back("ENCRYPTED");
                info.encrypted = true;
                ea.capEvidence(r, "arch:encrypted", 3, "Password-protected archive entry", e.name,
                               5, Severity::Medium);
            }
            addDeclaredUncompressed(info, e.size);
            analyzeEntryName(e, info, ea, r);
            info.entries.push_back(std::move(e));
        } else if (flags & 0x8000) {
            uint32_t addSize = 0;
            if (!h.seek(7) || !h.u32(addSize)) return fail();
            dataSize = addSize;
        }

        uint64_t next = 0;
        if (!checkedAdd64(headerEnd, dataSize, next) || next > static_cast<uint64_t>(size) ||
            next <= static_cast<uint64_t>(pos))
            return fail();
        any = true;
        pos = static_cast<size_t>(next);
    }
    if (iterations == headerLimit && pos < size) info.listingComplete = false;
    return any;
}

// ---------------------------------- RAR5 ----------------------------------

bool parseRar5Extra(const uint8_t* data, size_t size, bool typeRelative, bool& encrypted) {
    ByteReader ex(data, size);
    encrypted = false;
    for (int k = 0; k < 32 && ex.remaining() > 0; ++k) {
        const size_t recStart = ex.pos();
        uint64_t recSize = 0, recType = 0;
        if (!ex.vint(recSize)) return false;
        const size_t afterSize = ex.pos();
        if (!ex.vint(recType)) return false;
        const size_t afterType = ex.pos();
        size_t recEnd = 0;
        if (typeRelative) {
            const size_t typeBytes = afterType - afterSize;
            if (recSize < typeBytes || recSize > static_cast<uint64_t>(ex.size() - afterSize))
                return false;
            recEnd = afterSize + static_cast<size_t>(recSize);
        } else {
            if (recSize < afterType - recStart ||
                recSize > static_cast<uint64_t>(ex.size() - recStart))
                return false;
            recEnd = recStart + static_cast<size_t>(recSize);
        }
        if (recEnd < afterType || recEnd > ex.size() || !ex.seek(recEnd)) return false;
        if (recType == 0x01) encrypted = true;
    }
    return ex.remaining() == 0;
}

bool parseRar5(const uint8_t* data, size_t size, const Options& opts, ArchiveInfo& info,
               EntryAnalyzer& ea, AnalysisResult& r) {
    ByteReader rd(data, size);
    size_t pos = 8;
    bool any = false;
    const auto fail = [&info]() {
        info.listingComplete = false;
        return false;
    };
    const size_t headerLimit = archiveEntryLimit(opts) + 16;
    size_t iterations = 0;
    size_t fileEntries = 0;
    for (; iterations < headerLimit; ++iterations) {
        if (analysisCancellationRequested()) return false;
        if (pos == size) break;
        if (!rd.seek(pos) || rd.remaining() < 5) return fail();
        const size_t hstart = pos;
        uint32_t hcrc = 0;
        uint64_t hsize = 0;
        if (!rd.u32(hcrc) || !rd.vint(hsize)) return fail();
        const size_t body = rd.pos();
        uint64_t headerEnd64 = 0;
        if (hsize == 0 || !checkedAdd64(body, hsize, headerEnd64) ||
            headerEnd64 > static_cast<uint64_t>(size))
            return fail();
        const size_t headerSize = static_cast<size_t>(hsize);
        const size_t headerEnd = static_cast<size_t>(headerEnd64);
        ByteReader h(data + body, headerSize);
        uint64_t type = 0, flags = 0;
        if (!h.vint(type) || !h.vint(flags)) return fail();
        uint64_t extraSize = 0, dataSize = 0;
        if ((flags & 0x0001) && !h.vint(extraSize)) return fail();
        if ((flags & 0x0002) && !h.vint(dataSize)) return fail();
        if (extraSize > headerSize) return fail();
        const size_t extraBytes = static_cast<size_t>(extraSize);
        if (h.pos() > headerSize - extraBytes) return fail();
        const size_t fieldsSize = headerSize - extraBytes;
        ByteReader fields(data + body, fieldsSize);
        if (!fields.seek(h.pos())) return fail();
        bool encrypted = false;
        if (extraBytes > 0 &&
            !parseRar5Extra(data + body + fieldsSize, extraBytes, true, encrypted) &&
            !parseRar5Extra(data + body + fieldsSize, extraBytes, false, encrypted)) {
            info.listingComplete = false;
            encrypted = false;
        }
        any = true;

        if (type == 2 || type == 3) { // file / service header
            uint64_t fileFlags = 0, unpSize = 0, attr = 0, compInfo = 0, hostOs = 0, nameLen = 0;
            if (!fields.vint(fileFlags) || !fields.vint(unpSize) || !fields.vint(attr)) return fail();
            if (fileFlags & 0x0002) {
                uint32_t mtime = 0;
                if (!fields.u32(mtime)) return fail();
            }
            if (fileFlags & 0x0004) {
                uint32_t dcrc = 0;
                if (!fields.u32(dcrc)) return fail();
            }
            if (!fields.vint(compInfo) || !fields.vint(hostOs) || !fields.vint(nameLen)) return fail();
            if (nameLen > fields.remaining()) return fail();
            if (fileEntries >= archiveEntryLimit(opts)) return fail();
            ++fileEntries;
            ArchiveEntry e;
            const size_t storedNameLen = static_cast<size_t>(
                std::min<uint64_t>(nameLen, kMaxEntryNameBytes));
            e.name = fields.rawAt(fields.pos(), storedNameLen);
            if (!fields.skip(static_cast<size_t>(nameLen))) return fail();
            if (storedNameLen < nameLen) {
                e.flags.push_back("NAME-TRUNCATED");
                info.listingComplete = false;
            }
            e.size = unpSize;
            e.compSize = dataSize;
            e.method = static_cast<uint16_t>(compInfo & 0x3F);
            e.directory = (fileFlags & 0x0001) != 0;
            e.encrypted = encrypted;
            if (compInfo & 0x0040) info.solid = true;
            if (encrypted) {
                e.flags.push_back("ENCRYPTED");
                info.encrypted = true;
                ea.capEvidence(r, "arch:encrypted", 3, "Password-protected archive entry", e.name,
                               5, Severity::Medium);
            }
            addDeclaredUncompressed(info, e.size);
            analyzeEntryName(e, info, ea, r);
            info.entries.push_back(std::move(e));
        } else if (type == 4) { // main archive header
            uint64_t archFlags = 0;
            if (!fields.vint(archFlags)) return fail();
            if (archFlags & 0x0004) info.solid = true;
            if (encrypted) {
                info.encrypted = true;
                addEvidence(r, "archive", "archive", "RAR5 archive encryption record",
                            "encryption metadata present", 5, Severity::Medium,
                            {"arch:encrypted"});
            }
        }

        uint64_t next = 0;
        if (!checkedAdd64(headerEnd, dataSize, next) ||
            next > static_cast<uint64_t>(size) || next <= static_cast<uint64_t>(hstart))
            return fail();
        pos = static_cast<size_t>(next);
    }
    if (iterations == headerLimit && pos < size) info.listingComplete = false;
    if (!any) {
        addEvidence(r, "archive", "archive", "RAR5 headers unreadable",
                    "headers possibly encrypted (-hp) or corrupted", 5, Severity::Medium,
                    {"arch:encrypted"});
        info.listingComplete = false;
    }
    return any;
}

// ----------------------------------- 7z -----------------------------------

void probe7z(const uint8_t* data, size_t size, ArchiveInfo& info, AnalysisResult& r) {
    ByteReader rd(data, size);
    info.listingComplete = false;
    if (!data || size < 32) {
        info.notes.push_back("truncated 7z header");
        return;
    }
    uint8_t vmaj = 0, vmin = 0;
    rd.seek(6);
    rd.u8(vmaj);
    rd.u8(vmin);
    uint64_t nextOff = 0, nextSize = 0;
    rd.seek(12);
    rd.u64(nextOff);
    rd.u64(nextSize);
    info.notes.push_back("7z format version " + std::to_string(vmaj) + "." + std::to_string(vmin));
    uint64_t nextAbs = 0;
    const bool nextHeaderValid = checkedAdd64(32, nextOff, nextAbs) && nextSize > 0 &&
                                 nextAbs <= static_cast<uint64_t>(size) &&
                                 nextSize <= static_cast<uint64_t>(
                                     size - static_cast<size_t>(nextAbs));
    if (nextHeaderValid) {
        const uint8_t first = data[static_cast<size_t>(nextAbs)];
        if (first == 0x17) {
            info.notes.push_back("next header is encoded (compressed) - native listing unavailable");
            info.listingComplete = false;
        } else if (first == 0x01) {
            info.notes.push_back("plain next header - native listing not implemented");
        } else {
            info.notes.push_back("unsupported 7z next-header marker");
        }
    } else {
        info.listingComplete = false;
        info.notes.push_back("next header out of bounds (truncated archive?)");
    }
    addEvidence(r, "archive", "archive", "7z container detected",
                "listing requires a libarchive-enabled build; header metadata only", 1,
                Severity::Info, {"arch:7z_probe"});
    r.limitations.push_back("Full 7z listing is unavailable (libarchive required or unsupported header).");
}

#ifdef VS_HAVE_LIBARCHIVE
bool listWithLibarchive(const uint8_t* data, size_t size, const Options& opts, ArchiveInfo& info,
                        EntryAnalyzer& ea, AnalysisResult& r) {
    archive* a = archive_read_new();
    if (!a) return false;
    archive_read_support_format_7zip(a);
    archive_read_support_format_rar(a);
    archive_read_support_format_rar5(a);
    archive_read_support_format_zip(a);
    archive_read_support_filter_all(a);
    const auto errorText = [&]() {
        const char* message = archive_error_string(a);
        return message ? std::string("libarchive: ") + message
                       : std::string("libarchive: unknown error");
    };
    bool ok = false;
    if (archive_read_open_memory(a, const_cast<uint8_t*>(data), size) == ARCHIVE_OK) {
        ok = true;
        archive_entry* entry = nullptr;
        size_t listed = 0;
        const size_t entryLimit = archiveEntryLimit(opts);
        for (; listed < entryLimit; ++listed) {
            if (analysisCancellationRequested()) {
                ok = false;
                break;
            }
            const int rc = archive_read_next_header(a, &entry);
            if (rc == ARCHIVE_EOF) break;
            if (rc != ARCHIVE_OK && rc != ARCHIVE_WARN) {
                info.listingComplete = false;
                info.notes.push_back(errorText());
                break;
            }
            ArchiveEntry e;
            const char* n = archive_entry_pathname_utf8(entry);
            if (!n) n = archive_entry_pathname(entry);
            if (n) {
                const size_t nameLen = std::strlen(n);
                e.name.assign(n, std::min(nameLen, kMaxEntryNameBytes));
                if (nameLen > kMaxEntryNameBytes) {
                    e.flags.push_back("NAME-TRUNCATED");
                    info.listingComplete = false;
                }
            }
            const auto rawSize = archive_entry_size(entry);
            if (rawSize < 0) {
                info.listingComplete = false;
                info.notes.push_back("libarchive: negative entry size");
                e.size = 0;
            } else {
                e.size = static_cast<uint64_t>(rawSize);
            }
            e.directory = archive_entry_filetype(entry) == AE_IFDIR;
            e.encrypted = archive_entry_is_encrypted(entry);
            if (e.encrypted) {
                info.encrypted = true;
                ea.capEvidence(r, "arch:encrypted", 3, "Password-protected archive entry", e.name,
                               5, Severity::Medium);
            }
            addDeclaredUncompressed(info, e.size);
            analyzeEntryName(e, info, ea, r);
            info.entries.push_back(std::move(e));
            archive_read_data_skip(a); // never extract
        }
        if (listed == entryLimit) {
            archive_entry* extra = nullptr;
            if (archive_read_next_header(a, &extra) != ARCHIVE_EOF) {
                info.listingComplete = false;
                info.notes.push_back("entry count capped at " + std::to_string(entryLimit));
            }
        }
        if (archive_read_has_encrypted_entries(a) > 0) info.encrypted = true;
    } else {
        info.notes.push_back(errorText());
    }
    archive_read_free(a);
    return ok;
}
#endif

} // namespace

void analyzeArchive(const uint8_t* data, size_t size, const FileFacts& f, const Options& opts,
                    AnalysisResult& r) {
    if (analysisCancellationRequested()) return;
    ArchiveInfo info;
    EntryAnalyzer ea;
    const std::string& t = f.type;
    if (!data && size != 0) {
        info.format = t;
        info.listingComplete = false;
        info.notes.push_back("null archive input");
        addEvidence(r, "archive", "anomaly", "Archive input is null",
                    "no bytes supplied", 3, Severity::Low, {"anomaly:archive"});
        r.archive = std::move(info);
        return;
    }

    bool parsed = false;
    if (t == "zip" || t == "pe+zip") {
        info.format = "zip";
        size_t zipBase = findZipBase(data, size);
        if (zipBase == static_cast<size_t>(-1)) {
            info.listingComplete = false;
            info.notes.push_back(t == "pe+zip"
                                     ? "cannot locate ZIP central directory after PE stub"
                                     : "cannot locate ZIP central directory");
        } else if (t == "pe+zip") {
            info.notes.push_back("ZIP appended to PE (self-extracting archive)");
        } else if (zipBase > 0) {
            info.notes.push_back("ZIP has a prepended stub");
        }
        if (zipBase != static_cast<size_t>(-1)) {
            parsed = parseZip(data + zipBase, size - zipBase, opts, info, ea, r);
            for (auto& e : info.entries) {
                if (analysisCancellationRequested()) return;
                uint64_t absoluteOffset = 0;
                if (!checkedAdd64(e.localOffset, static_cast<uint64_t>(zipBase), absoluteOffset)) {
                    e.localOffset = std::numeric_limits<uint64_t>::max();
                    info.listingComplete = false;
                } else {
                    e.localOffset = absoluteOffset;
                }
            }
        }
    } else if (t == "rar") {
        const bool rar5 = size >= 8 && data[6] == 0x01 && data[7] == 0x00;
        info.format = rar5 ? "rar5" : "rar4";
#ifdef VS_HAVE_LIBARCHIVE
        const size_t evidenceSize = r.evidence.size();
        const size_t iocSize = r.iocs.size();
        const size_t limitationSize = r.limitations.size();
        const size_t behaviorSize = r.behaviors.size();
        const size_t ruleSize = r.rules.size();
#endif
        parsed = rar5 ? parseRar5(data, size, opts, info, ea, r)
                      : parseRar4(data, size, opts, info, ea, r);
#ifdef VS_HAVE_LIBARCHIVE
        if (!parsed || !info.listingComplete) {
            const std::string format = info.format;
            r.evidence.resize(evidenceSize);
            r.iocs.resize(iocSize);
            r.limitations.resize(limitationSize);
            r.behaviors.resize(behaviorSize);
            r.rules.resize(ruleSize);
            info = ArchiveInfo{};
            info.format = format;
            ea = EntryAnalyzer{};
            parsed = listWithLibarchive(data, size, opts, info, ea, r);
        }
#endif
    } else if (t == "7z") {
        info.format = "7z";
#ifdef VS_HAVE_LIBARCHIVE
        parsed = listWithLibarchive(data, size, opts, info, ea, r);
        if (!parsed) probe7z(data, size, info, r);
#else
        probe7z(data, size, info, r);
        parsed = true;
#endif
    } else {
        info.format = t;
        info.notes.push_back("format not supported for listing");
        info.listingComplete = false;
        r.limitations.push_back("Archive format '" + t + "' listing not supported.");
    }

    if (!parsed && t != "7z") {
        addEvidence(r, "archive", "anomaly", "Archive structure unreadable",
                    "truncated or malformed container", 3, Severity::Low, {"anomaly:archive"});
        info.listingComplete = false;
    }

    if (info.totalUncompressed > kArchiveUnpackLimit) {
        addEvidence(r, "archive", "archive", "Unpack limit exceeded (declared)",
                    formatBytes(info.totalUncompressed) +
                        " declared uncompressed (> 200 MB guard; nothing extracted)",
                    6, Severity::Medium, {"arch:bomb_limit"});
    }
    for (const auto& e : info.entries) {
        if (analysisCancellationRequested()) return;
        if (e.method == 8 && e.size > 16ull * 1024 * 1024 && e.compSize > 0 &&
            e.size / e.compSize > 100) {
            addEvidence(r, "archive", "archive", "Zip-bomb compression ratio",
                        e.name + " ratio " + std::to_string(e.size / e.compSize) + ":1", 6,
                        Severity::Medium, {"arch:bomb"});
            break;
        }
    }
    if (info.encrypted && info.entries.empty()) {
        addEvidence(r, "archive", "archive", "Encrypted archive (contents hidden)",
                    "password-protected container - frequent AV-evasion delivery", 5,
                    Severity::Medium, {"arch:encrypted"});
    }
    if (info.solid) info.notes.push_back("solid archive");
    if (!info.listingComplete) info.notes.push_back("listing incomplete");

    r.archive = std::move(info);
}

bool readZipEntry(const uint8_t* data, size_t size, const ArchiveEntry& e,
                  std::vector<uint8_t>& out, size_t cap) {
    out.clear();
    if (e.encrypted || e.directory || e.localOffset > static_cast<uint64_t>(size)) return false;
    ByteReader rd(data, size);
    const size_t off = static_cast<size_t>(e.localOffset);
    uint32_t sig = 0;
    const uint8_t* p = rd.at(off, 4);
    if (!p) return false;
    sig = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
          (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    if (sig != 0x04034b50) return false;
    size_t methodOff = 0;
    if (!checkedAddSize(off, 8, methodOff)) return false;
    const uint8_t* localMethod = rd.at(methodOff, 2);
    if (!localMethod) return false;
    const uint16_t method = static_cast<uint16_t>(localMethod[0]) |
                            (static_cast<uint16_t>(localMethod[1]) << 8);
    if (method != e.method) return false;

    size_t nameLenOff = 0, extraLenOff = 0;
    if (!checkedAddSize(off, 26, nameLenOff) || !checkedAddSize(off, 28, extraLenOff))
        return false;
    const uint8_t* nl = rd.at(nameLenOff, 2);
    const uint8_t* el = rd.at(extraLenOff, 2);
    if (!nl || !el) return false;
    const uint16_t nameLen = static_cast<uint16_t>(nl[0]) |
                             (static_cast<uint16_t>(nl[1]) << 8);
    const uint16_t extraLen = static_cast<uint16_t>(el[0]) |
                              (static_cast<uint16_t>(el[1]) << 8);
    size_t dataStart = 0;
    if (!checkedAddSize(off, 30, dataStart) || !checkedAddSize(dataStart, nameLen, dataStart) ||
        !checkedAddSize(dataStart, extraLen, dataStart) || dataStart > size ||
        e.compSize > static_cast<uint64_t>(size - dataStart))
        return false;

    if (e.method == 0) {
        if (e.compSize != e.size || e.compSize > cap) return false;
        const size_t n = static_cast<size_t>(e.compSize);
        try {
            out.assign(data + dataStart, data + dataStart + n);
        } catch (const std::bad_alloc&) {
            out.clear();
            return false;
        } catch (const std::length_error&) {
            out.clear();
            return false;
        }
        return true;
    }
#ifdef VS_HAVE_ZLIB
    if (e.method == 8) {
        if (e.size > cap || e.compSize > std::numeric_limits<uInt>::max()) return false;
        z_stream zs{};
        if (inflateInit2(&zs, -15) != Z_OK) return false;
        zs.next_in = const_cast<Bytef*>(data + dataStart);
        zs.avail_in = static_cast<uInt>(e.compSize);
        std::vector<uint8_t> buf;
        try {
            buf.resize(65536);
        } catch (const std::bad_alloc&) {
            inflateEnd(&zs);
            out.clear();
            return false;
        } catch (const std::length_error&) {
            inflateEnd(&zs);
            out.clear();
            return false;
        }
        int rc = Z_OK;
        bool ok = false;
        try {
            while (true) {
            const size_t remaining = cap - out.size();
            // One extra output byte is used only to detect overflow or stream end.
            const size_t outCapacity = remaining >= buf.size() ? buf.size() : remaining + 1;
            zs.next_out = buf.data();
            zs.avail_out = static_cast<uInt>(outCapacity);
            rc = inflate(&zs, Z_NO_FLUSH);
            const size_t produced = outCapacity - zs.avail_out;
            if (produced > remaining) break;
            out.insert(out.end(), buf.begin(), buf.begin() + produced);
            if (rc == Z_STREAM_END) {
                ok = out.size() == e.size && zs.avail_in == 0;
                break;
            }
            if (rc != Z_OK) break;
            if (produced == 0 && zs.avail_in == 0) break;
            }
        } catch (const std::bad_alloc&) {
            inflateEnd(&zs);
            out.clear();
            return false;
        } catch (const std::length_error&) {
            inflateEnd(&zs);
            out.clear();
            return false;
        }
        inflateEnd(&zs);
        if (!ok) out.clear();
        return ok;
    }
#endif
    return false;
}

} // namespace vs
