#include "parsers/pe_deep.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>

namespace vs {
namespace {

constexpr size_t kMaxSections = 96;
constexpr size_t kMaxDirectories = 16;
constexpr size_t kMaxDeepNotes = 48;
constexpr size_t kMaxPeNotes = 256;
constexpr size_t kMaxDeepEvidence = 64;
constexpr size_t kMaxEvidenceTotal = 8192;
constexpr size_t kMaxPdbPath = 260;
constexpr size_t kMaxRelocationBlocks = 256;
constexpr size_t kMaxRelocationEntries = 4096;
constexpr size_t kMaxRelocationBytes = 4u * 1024u * 1024u;
constexpr size_t kMaxDebugEntries = 32;
constexpr size_t kMaxTlsPointers = 64;
constexpr size_t kMaxCertificates = 16;
constexpr uint64_t kPeRvaSpace = 0x100000000ull;

constexpr size_t kDirectoryException = 3;
constexpr size_t kDirectorySecurity = 4;
constexpr size_t kDirectoryRelocation = 5;
constexpr size_t kDirectoryDebug = 6;
constexpr size_t kDirectoryTls = 9;
constexpr size_t kDirectoryDelayImport = 13;
constexpr size_t kMaxDelayDescriptors = 64;
constexpr size_t kMaxDelayFunctions = 64;
constexpr size_t kMaxExceptionEntries = 1024;
constexpr size_t kMaxDirectoryBytes = 4u * 1024u * 1024u;

bool range(size_t off, size_t n, size_t size) {
    return off <= size && n <= size - off;
}

bool range64(uint64_t off, uint64_t n, size_t size) {
    const uint64_t s = static_cast<uint64_t>(size);
    return off <= s && n <= s - off;
}

bool read16(const uint8_t* data, size_t size, size_t off, uint16_t& value) {
    if (!range(off, 2, size)) return false;
    value = static_cast<uint16_t>(data[off]) |
            (static_cast<uint16_t>(data[off + 1]) << 8);
    return true;
}

bool read32(const uint8_t* data, size_t size, size_t off, uint32_t& value) {
    if (!range(off, 4, size)) return false;
    value = static_cast<uint32_t>(data[off]) |
            (static_cast<uint32_t>(data[off + 1]) << 8) |
            (static_cast<uint32_t>(data[off + 2]) << 16) |
            (static_cast<uint32_t>(data[off + 3]) << 24);
    return true;
}

bool read64(const uint8_t* data, size_t size, size_t off, uint64_t& value) {
    if (!range(off, 8, size)) return false;
    value = 0;
    for (size_t i = 0; i < 8; ++i)
        value |= static_cast<uint64_t>(data[off + i]) << (8 * i);
    return true;
}

bool readCString(const uint8_t* data, size_t size, size_t off, std::string& out,
                 size_t cap = 256) {
    out.clear();
    if (off >= size || cap == 0) return false;
    for (size_t i = 0; i < cap; ++i) {
        if (!range(off + i, 1, size)) return false;
        const char c = static_cast<char>(data[off + i]);
        if (c == '\0') return true;
        if (static_cast<uint8_t>(c) < 0x20 || static_cast<uint8_t>(c) == 0x7F) return false;
        out.push_back(c);
    }
    return false;
}

bool delayPointerToRva(uint64_t value, bool rvaBased, uint64_t imageBase,
                       uint32_t& rva) {
    if (value == 0) {
        rva = 0;
        return true;
    }
    uint64_t normalized = value;
    if (!rvaBased) {
        if (imageBase == 0 || value <= imageBase) return false;
        normalized = value - imageBase;
    }
    if (normalized > 0xffffffffull) return false;
    rva = static_cast<uint32_t>(normalized);
    return true;
}

std::string hex32(uint32_t value) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "0x%08X", value);
    return buffer;
}

std::string hex64(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX",
                  static_cast<unsigned long long>(value));
    return buffer;
}

char printableByte(uint8_t value) {
    return value >= 0x20 && value <= 0x7e ? static_cast<char>(value) : '.';
}

struct DirectoryView {
    uint32_t rva = 0;
    uint32_t size = 0;
};

struct SectionView {
    uint32_t vsize = 0;
    uint32_t vaddr = 0;
    uint32_t rawsize = 0;
    uint32_t rawptr = 0;
    uint32_t chars = 0;
    char name[9] = {};
};

struct PeLayout {
    bool pe32plus = false;
    uint16_t machine = 0;
    uint16_t characteristics = 0;
    uint16_t dllCharacteristics = 0;
    uint32_t sizeOfImage = 0;
    uint32_t sizeOfHeaders = 0;
    uint64_t imageBase = 0;
    uint32_t declaredDirectories = 0;
    size_t directoryCount = 0;
    bool directoriesCapped = false;
    bool sectionTableCapped = false;
    std::array<SectionView, kMaxSections> sections{};
    size_t sectionCount = 0;
    std::array<DirectoryView, kMaxDirectories> directories{};
};

// Parse only the headers needed to locate directories. All arithmetic involving
// file-controlled values is performed in 64 bits before conversion to size_t.
bool parseLayout(const uint8_t* data, size_t size, PeLayout& out) {
    if (!data || !range(0, 0x40, size)) return false;
    uint16_t mz = 0;
    uint32_t lfanew = 0;
    if (!read16(data, size, 0, mz) || mz != 0x5a4d ||
        !read32(data, size, 0x3c, lfanew) || lfanew < 0x40)
        return false;

    const uint64_t coff64 = static_cast<uint64_t>(lfanew) + 4;
    if (!range64(coff64, 20, size)) return false;
    const size_t coff = static_cast<size_t>(coff64);
    uint16_t numberOfSections = 0;
    uint16_t sizeOptional = 0;
    if (!read16(data, size, coff, out.machine) ||
        !read16(data, size, coff + 2, numberOfSections) ||
        !read16(data, size, coff + 16, sizeOptional) ||
        !read16(data, size, coff + 18, out.characteristics))
        return false;

    const uint64_t optional64 = coff64 + 20;
    if (!range64(optional64, sizeOptional, size)) return false;
    const size_t optional = static_cast<size_t>(optional64);
    uint16_t magic = 0;
    if (!read16(data, size, optional, magic)) return false;
    if (magic != 0x10b && magic != 0x20b) return false;
    out.pe32plus = magic == 0x20b;

    const size_t directoryOffsetInOptional = out.pe32plus ? 112 : 96;
    if (sizeOptional < directoryOffsetInOptional) return false;
    const size_t numberDirectoriesOffset = optional + (out.pe32plus ? 108 : 92);
    if (!range(numberDirectoriesOffset, 4, size) ||
        static_cast<uint64_t>(numberDirectoriesOffset) + 4 >
            static_cast<uint64_t>(optional) + sizeOptional)
        return false;
    if (!read32(data, size, numberDirectoriesOffset, out.declaredDirectories))
        return false;

    const size_t availableDirectories =
        (sizeOptional - directoryOffsetInOptional) / 8;
    out.directoryCount = std::min<size_t>(
        out.declaredDirectories, std::min(availableDirectories, kMaxDirectories));
    out.directoriesCapped = out.declaredDirectories > availableDirectories ||
                            out.declaredDirectories > kMaxDirectories;
    const size_t directoryOffset = optional + directoryOffsetInOptional;
    for (size_t i = 0; i < out.directoryCount; ++i) {
        DirectoryView& directory = out.directories[i];
        const size_t off = directoryOffset + i * 8;
        if (!read32(data, size, off, directory.rva) ||
            !read32(data, size, off + 4, directory.size))
            return false;
    }

    if (!read32(data, size, optional + 56, out.sizeOfImage) ||
        !read32(data, size, optional + 60, out.sizeOfHeaders) ||
        !read16(data, size, optional + 70, out.dllCharacteristics))
        return false;
    if (out.pe32plus) {
        if (!read64(data, size, optional + 24, out.imageBase)) return false;
    } else {
        uint32_t imageBase = 0;
        if (!read32(data, size, optional + 28, imageBase)) return false;
        out.imageBase = imageBase;
    }

    const size_t sectionOffset = optional + sizeOptional;
    const size_t wantedSections =
        std::min<size_t>(numberOfSections, kMaxSections);
    out.sectionTableCapped = numberOfSections > wantedSections;
    for (size_t i = 0; i < wantedSections; ++i) {
        const uint64_t section64 = static_cast<uint64_t>(sectionOffset) +
                                   static_cast<uint64_t>(i) * 40;
        if (!range64(section64, 40, size)) {
            out.sectionTableCapped = true;
            break;
        }
        const size_t off = static_cast<size_t>(section64);
        SectionView& section = out.sections[out.sectionCount];
        if (!read32(data, size, off + 8, section.vsize) ||
            !read32(data, size, off + 12, section.vaddr) ||
            !read32(data, size, off + 16, section.rawsize) ||
            !read32(data, size, off + 20, section.rawptr) ||
            !read32(data, size, off + 36, section.chars))
            return false;
        for (size_t c = 0; c < 8 && data[off + c] != 0; ++c)
            section.name[c] = printableByte(data[off + c]);
        ++out.sectionCount;
    }
    return true;
}

std::string sectionName(const SectionView& section) {
    std::string name;
    for (size_t i = 0; i < 8 && section.name[i] != 0; ++i)
        name.push_back(section.name[i]);
    return name.empty() ? std::string("<unnamed>") : name;
}

std::string sectionList(const PeLayout& layout) {
    std::string result;
    for (size_t i = 0; i < layout.sectionCount && result.size() < 160; ++i) {
        if (!result.empty()) result += ", ";
        result += sectionName(layout.sections[i]);
    }
    return result;
}

const char* directoryName(size_t index) {
    switch (index) {
        case 0: return "export";
        case 1: return "import";
        case 2: return "resource";
        case 3: return "exception";
        case 4: return "security";
        case 5: return "base relocation";
        case 6: return "debug";
        case 7: return "architecture";
        case 8: return "global pointer";
        case 9: return "TLS";
        case 10: return "load configuration";
        case 11: return "bound import";
        case 12: return "IAT";
        case 13: return "delay import";
        case 14: return "CLR runtime";
        case 15: return "reserved";
        default: return "unknown";
    }
}

bool sectionDelta(const SectionView& section, uint32_t rva, uint32_t& delta) {
    const uint64_t span = std::max(section.vsize, section.rawsize);
    if (span == 0 || rva < section.vaddr) return false;
    const uint64_t d = static_cast<uint64_t>(rva) - section.vaddr;
    if (d >= span || d > std::numeric_limits<uint32_t>::max()) return false;
    delta = static_cast<uint32_t>(d);
    return true;
}

const SectionView* findSection(const PeLayout& layout, uint32_t rva) {
    for (size_t i = 0; i < layout.sectionCount; ++i) {
        uint32_t delta = 0;
        if (sectionDelta(layout.sections[i], rva, delta)) return &layout.sections[i];
    }
    return nullptr;
}

bool rvaToOffset(const PeLayout& layout, uint32_t rva, size_t fileSize,
                 size_t& offset) {
    if (rva < layout.sizeOfHeaders) {
        if (static_cast<uint64_t>(rva) >= fileSize) return false;
        offset = static_cast<size_t>(rva);
        return true;
    }
    for (size_t i = 0; i < layout.sectionCount; ++i) {
        const SectionView& section = layout.sections[i];
        uint32_t delta = 0;
        if (!sectionDelta(section, rva, delta)) continue;
        if (delta >= section.rawsize) return false;
        const uint64_t fileOffset = static_cast<uint64_t>(section.rawptr) + delta;
        if (fileOffset >= fileSize) return false;
        offset = static_cast<size_t>(fileOffset);
        return true;
    }
    return false;
}

bool rvaInImage(const PeLayout& layout, uint32_t rva, size_t fileSize) {
    if (layout.sizeOfImage != 0 && rva >= layout.sizeOfImage) return false;
    if (rva < layout.sizeOfHeaders) return rva < fileSize;
    return findSection(layout, rva) != nullptr;
}

struct MappedDirectory {
    bool startMapped = false;
    bool complete = false;
    size_t offset = 0;
    size_t available = 0;
};

MappedDirectory mapDirectory(const PeLayout& layout, const DirectoryView& directory,
                             size_t fileSize) {
    MappedDirectory mapped;
    if (directory.rva == 0 || directory.size == 0) return mapped;
    size_t offset = 0;
    if (!rvaToOffset(layout, directory.rva, fileSize, offset)) return mapped;
    mapped.startMapped = true;
    mapped.offset = offset;

    const uint64_t remaining = static_cast<uint64_t>(fileSize - offset);
    const uint64_t declared = directory.size;
    mapped.available = declared < remaining ? static_cast<size_t>(declared)
                                            : static_cast<size_t>(remaining);
    if (declared > remaining) return mapped;

    const uint64_t lastRva = static_cast<uint64_t>(directory.rva) + declared - 1;
    if (lastRva >= kPeRvaSpace) return mapped;
    size_t lastOffset = 0;
    if (!rvaToOffset(layout, static_cast<uint32_t>(lastRva), fileSize, lastOffset))
        return mapped;
    if (static_cast<uint64_t>(lastOffset) - offset + 1 != declared) return mapped;
    mapped.complete = true;
    return mapped;
}

class DeepReporter {
public:
    explicit DeepReporter(AnalysisResult& result) : result_(result), pe_(*result.pe) {}

    void note(const std::string& text) {
        if (text.empty() || notesSeen_ >= kMaxDeepNotes ||
            pe_.notes.size() >= kMaxPeNotes)
            return;
        // Count attempts as well as additions so a second call traverses the
        // same capped prefix instead of admitting later findings.
        ++notesSeen_;
        if (std::find(pe_.notes.begin(), pe_.notes.end(), text) != pe_.notes.end())
            return;
        pe_.notes.push_back(text);
    }

    void evidence(const std::string& tag, const std::string& title,
                  const std::string& detail, int weight, Severity severity,
                  const char* kind = "anomaly") {
        if (evidenceSeen_ >= kMaxDeepEvidence ||
            result_.evidence.size() >= kMaxEvidenceTotal)
            return;
        ++evidenceSeen_;
        // The source and title form a stable idempotence key for this pass.
        for (const Evidence& existing : result_.evidence) {
            if (existing.source == "pe.deep" && existing.title == title) return;
        }
        addEvidence(result_, "pe.deep", kind, title, detail, weight, severity,
                    {tag});
    }

private:
    AnalysisResult& result_;
    PeInfo& pe_;
    size_t notesSeen_ = 0;
    size_t evidenceSeen_ = 0;
};

void setError(std::string& error, const std::string& text) {
    if (error.empty()) error = text;
}

void inspectDirectoryLayout(const PeLayout& layout, DeepReporter& reporter) {
    reporter.note("deep PE: data directories available: " +
                  std::to_string(layout.directoryCount));
    if (layout.directoriesCapped)
        reporter.note("deep PE: data-directory table capped at 16 entries");
    if (layout.sectionTableCapped)
        reporter.note("deep PE: section table capped at 96 entries or truncated");

    std::string present;
    size_t presentCount = 0;
    for (size_t i = 0; i < layout.directoryCount; ++i) {
        const DirectoryView& directory = layout.directories[i];
        if (directory.rva == 0 && directory.size == 0) continue;
        ++presentCount;
        if (present.size() < 160) {
            if (!present.empty()) present += ", ";
            present += directoryName(i);
        }
    }
    if (presentCount == 0)
        reporter.note("deep PE: no data directories present");
    else
        reporter.note("deep PE: present directories: " + present);

    // Specialized passes below report their own directory errors.
    for (size_t i = 0; i < layout.directoryCount; ++i) {
        if (i == kDirectoryException || i == kDirectorySecurity ||
            i == kDirectoryRelocation || i == kDirectoryDebug || i == kDirectoryTls ||
            i == kDirectoryDelayImport)
            continue;
        const DirectoryView& directory = layout.directories[i];
        if (directory.rva == 0 && directory.size == 0) continue;
        const std::string label = std::to_string(i) + ":" + directoryName(i);
        if ((directory.rva == 0) != (directory.size == 0)) {
            reporter.evidence("pe:deep:directory",
                              "Data directory " + label + " RVA/size mismatch",
                              "one of the RVA and size fields is zero", 3,
                              Severity::Low);
            continue;
        }
        const uint64_t end = static_cast<uint64_t>(directory.rva) + directory.size;
        if (end > kPeRvaSpace) {
            reporter.evidence("pe:deep:directory",
                              "Data directory " + label + " exceeds RVA space",
                              "RVA plus size wraps the 32-bit RVA range", 3,
                              Severity::Low);
            continue;
        }
    }
}

// Check non-specialized directories with the actual input size. Security uses
// a file offset and is handled separately by inspectSecurity.
void inspectOtherDirectories(size_t size, const PeLayout& layout,
                             DeepReporter& reporter) {
    for (size_t i = 0; i < layout.directoryCount; ++i) {
        if (i == kDirectoryException || i == kDirectorySecurity ||
            i == kDirectoryRelocation || i == kDirectoryDebug || i == kDirectoryTls ||
            i == kDirectoryDelayImport)
            continue;
        const DirectoryView& directory = layout.directories[i];
        if (directory.rva == 0 || directory.size == 0) continue;
        const std::string label = std::to_string(i) + ":" + directoryName(i);
        const uint64_t end = static_cast<uint64_t>(directory.rva) + directory.size;
        if (end > kPeRvaSpace) continue; // already reported by the layout pass
        const MappedDirectory mapped = mapDirectory(layout, directory, size);
        if (!mapped.startMapped) {
            reporter.evidence("pe:deep:directory",
                              "Data directory " + label + " is not file-backed",
                              "RVA " + hex32(directory.rva) + ", size " +
                                  std::to_string(directory.size),
                              3, Severity::Low);
        } else if (!mapped.complete) {
            reporter.note("deep PE: directory " + label +
                          " extends beyond contiguous file-backed data");
        }
    }
}

void inspectException(const uint8_t* data, size_t size, const PeLayout& layout,
                      DeepReporter& reporter) {
    const DirectoryView& directory = layout.directories[kDirectoryException];
    if (directory.rva == 0 && directory.size == 0) {
        reporter.note("deep PE: no exception directory");
        return;
    }
    if (layout.machine != 0x8664 && layout.machine != 0xAA64) {
        reporter.note("deep PE: exception directory is not parsed for this machine");
        return;
    }
    if (directory.rva == 0 || directory.size == 0) {
        reporter.evidence("pe:deep:exception", "Exception directory RVA/size mismatch",
                          "one of the RVA and size fields is zero", 3, Severity::Low);
        return;
    }
    if (directory.size < 12) {
        reporter.evidence("pe:deep:exception", "Exception directory is too small",
                          "declared size is " + std::to_string(directory.size),
                          3, Severity::Low);
        return;
    }
    const MappedDirectory mapped = mapDirectory(layout, directory, size);
    if (!mapped.startMapped) {
        reporter.evidence("pe:deep:exception", "Exception directory is not file-backed",
                          "RVA " + hex32(directory.rva), 4, Severity::Medium);
        return;
    }
    if (!mapped.complete) {
        reporter.evidence("pe:deep:exception", "Exception directory is truncated",
                          "declared range is not contiguous file-backed data", 4,
                          Severity::Medium);
        return;
    }

    const size_t byteCap = kMaxExceptionEntries * 12;
    const size_t limit = std::min(mapped.available, byteCap);
    if (mapped.available > byteCap || directory.size > byteCap)
        reporter.note("deep PE: exception inspection capped at 1024 entries");
    if (directory.size % 12 != 0)
        reporter.evidence("pe:deep:exception", "Exception directory is not record-aligned",
                          "declared size is not a multiple of 12", 3, Severity::Low);

    size_t records = 0;
    size_t invalid = 0;
    for (size_t position = 0; position + 12 <= limit; position += 12) {
        uint32_t begin = 0, end = 0, unwind = 0;
        const size_t off = mapped.offset + position;
        if (!read32(data, size, off, begin) || !read32(data, size, off + 4, end) ||
            !read32(data, size, off + 8, unwind)) {
            ++invalid;
            break;
        }
        ++records;
        if (begin == 0 && end == 0 && unwind == 0) continue;
        bool bad = end == 0 || begin >= end || unwind == 0;
        if (!bad)
            bad = !rvaInImage(layout, begin, size) || !rvaInImage(layout, end - 1, size) ||
                  !rvaInImage(layout, unwind, size);
        if (bad) ++invalid;
    }
    reporter.note("deep PE: exception entries inspected: " + std::to_string(records));
    if (invalid != 0)
        reporter.evidence("pe:deep:exception", "Malformed exception directory entries",
                          "invalid or unreadable runtime function entries: " +
                              std::to_string(invalid),
                          4, Severity::Medium);
}

void inspectDelayImports(const uint8_t* data, size_t size, const PeLayout& layout,
                         DeepReporter& reporter) {
    const DirectoryView& directory = layout.directories[kDirectoryDelayImport];
    if (directory.rva == 0 && directory.size == 0) {
        reporter.note("deep PE: no delay import directory");
        return;
    }
    if (directory.rva == 0 || directory.size == 0) {
        reporter.evidence("pe:deep:delay", "Delay import directory RVA/size mismatch",
                          "one of the RVA and size fields is zero", 3, Severity::Low);
        return;
    }
    if (directory.size < 32) {
        reporter.evidence("pe:deep:delay", "Delay import directory is too small",
                          "declared size is " + std::to_string(directory.size),
                          3, Severity::Low);
        return;
    }
    if (directory.size % 32 != 0)
        reporter.evidence("pe:deep:delay", "Delay import directory is not record-aligned",
                          "declared size is not a multiple of 32", 3, Severity::Low);
    const MappedDirectory mapped = mapDirectory(layout, directory, size);
    if (!mapped.startMapped) {
        reporter.evidence("pe:deep:delay", "Delay import directory is not file-backed",
                          "RVA " + hex32(directory.rva), 4, Severity::Medium);
        return;
    }
    if (!mapped.complete) {
        reporter.evidence("pe:deep:delay", "Delay import directory is truncated",
                          "declared range is not contiguous file-backed data", 4,
                          Severity::Medium);
        return;
    }

    const size_t limit = std::min(mapped.available, kMaxDirectoryBytes);
    const size_t descriptorLimit = std::min(kMaxDelayDescriptors, limit / 32);
    if (limit / 32 > descriptorLimit)
        reporter.note("deep PE: delay import descriptor inspection capped at 64");
    size_t descriptors = 0;
    size_t functions = 0;
    constexpr size_t kMaxFunctionsTotal = 256;
    for (size_t i = 0; i < descriptorLimit && functions < kMaxFunctionsTotal; ++i) {
        const size_t off = mapped.offset + i * 32;
        if (!range(off, 32, size)) {
            reporter.note("deep PE: delay import descriptor is unreadable");
            break;
        }
        bool empty = true;
        for (size_t j = 0; j < 32; ++j) {
            if (data[off + j] != 0) {
                empty = false;
                break;
            }
        }
        if (empty) break;
        ++descriptors;

        uint32_t attributes = 0, dllValue = 0, intValue = 0;
        if (!read32(data, size, off, attributes) || !read32(data, size, off + 4, dllValue) ||
            !read32(data, size, off + 16, intValue)) {
            reporter.note("deep PE: delay import descriptor header is unreadable");
            break;
        }
        if ((attributes & ~1u) != 0) {
            reporter.note("deep PE: delay import descriptor has unsupported attributes");
            continue;
        }
        const bool rvaBased = (attributes & 1u) != 0;
        uint32_t dllRva = 0, intRva = 0;
        if (!delayPointerToRva(dllValue, rvaBased, layout.imageBase, dllRva) ||
            !delayPointerToRva(intValue, rvaBased, layout.imageBase, intRva)) {
            reporter.evidence("pe:deep:delay", "Malformed delay import descriptor pointer",
                              "descriptor attributes or pointer is invalid", 4, Severity::Medium);
            continue;
        }
        if (dllRva == 0) {
            reporter.note("deep PE: delay import descriptor has no DLL name");
            continue;
        }
        size_t dllOffset = 0;
        std::string dll;
        if (!rvaToOffset(layout, dllRva, size, dllOffset) ||
            !readCString(data, size, dllOffset, dll)) {
            reporter.evidence("pe:deep:delay", "Malformed delay import DLL name",
                              "DLL name RVA " + hex32(dllRva), 4, Severity::Medium);
            continue;
        }
        if (intRva == 0) {
            reporter.note("deep PE: delay import " + dll + " has no import name table");
            continue;
        }
        size_t intOffset = 0;
        if (!rvaToOffset(layout, intRva, size, intOffset)) {
            reporter.evidence("pe:deep:delay", "Malformed delay import name table",
                              "INT RVA " + hex32(intRva), 4, Severity::Medium);
            continue;
        }

        for (size_t j = 0; j < kMaxDelayFunctions && functions < kMaxFunctionsTotal; ++j) {
            const size_t entryOffset = intOffset + j * (layout.pe32plus ? 8 : 4);
            uint64_t entry = 0;
            if (layout.pe32plus) {
                if (!read64(data, size, entryOffset, entry)) break;
            } else {
                uint32_t value = 0;
                if (!read32(data, size, entryOffset, value)) break;
                entry = value;
            }
            if (entry == 0) break;
            const bool ordinal = layout.pe32plus
                                     ? (entry & 0x8000000000000000ull) != 0
                                     : (entry & 0x80000000ull) != 0;
            std::string function;
            if (ordinal) {
                function = "ord" + std::to_string(entry & 0xffffull);
            } else {
                uint32_t nameRva = 0;
                if (!delayPointerToRva(entry, rvaBased, layout.imageBase, nameRva) ||
                    nameRva == 0) {
                    reporter.note("deep PE: delay import " + dll + " has an invalid name RVA");
                    break;
                }
                size_t nameOffset = 0;
                uint16_t hint = 0;
                if (!rvaToOffset(layout, nameRva, size, nameOffset) ||
                    !read16(data, size, nameOffset, hint) ||
                    !readCString(data, size, nameOffset + 2, function)) {
                    reporter.note("deep PE: delay import " + dll + " has an unreadable function name");
                    break;
                }
            }
            if (function.empty()) break;
            reporter.note("deep PE: delay import " + dll + "!" + function);
            ++functions;
        }
    }
    reporter.note("deep PE: delay descriptors inspected: " + std::to_string(descriptors) +
                  ", functions: " + std::to_string(functions));
}

bool knownRelocationType(uint16_t type) {
    switch (type) {
        case 0:  // ABSOLUTE (padding)
        case 1:  // HIGH
        case 2:  // LOW
        case 3:  // HIGHLOW
        case 4:  // HIGHADJ
        case 5:  // MIPS_JMPADDR
        case 7:  // SECTION
        case 9:  // REL32
        case 10: // REL32_5
            return true;
        default:
            return false;
    }
}

void inspectRelocations(const uint8_t* data, size_t size, const PeLayout& layout,
                        DeepReporter& reporter) {
    const DirectoryView& directory = layout.directories[kDirectoryRelocation];
    if (directory.rva == 0 && directory.size == 0) {
        reporter.note("deep PE: no base relocation directory");
        if ((layout.dllCharacteristics & 0x0040) != 0) {
            reporter.evidence("pe:deep:relocation",
                              "ASLR enabled without base relocations",
                              "DYNAMIC_BASE is set but directory 5 is empty", 2,
                              Severity::Low);
        }
        return;
    }
    if (directory.rva == 0 || directory.size == 0) {
        reporter.evidence("pe:deep:relocation",
                          "Base relocation directory RVA/size mismatch",
                          "one of the RVA and size fields is zero", 3,
                          Severity::Low);
        return;
    }
    if (directory.size < 8) {
        reporter.evidence("pe:deep:relocation",
                          "Base relocation directory is too small",
                          "declared size is " + std::to_string(directory.size),
                          3, Severity::Low);
        return;
    }

    const MappedDirectory mapped = mapDirectory(layout, directory, size);
    if (!mapped.startMapped) {
        reporter.evidence("pe:deep:relocation",
                          "Base relocation directory is not file-backed",
                          "RVA " + hex32(directory.rva), 4, Severity::Medium);
        return;
    }
    if (!mapped.complete) {
        reporter.evidence("pe:deep:relocation",
                          "Base relocation directory is truncated",
                          "declared range is not contiguous file-backed data", 4,
                          Severity::Medium);
        return;
    }

    const size_t limit = std::min(mapped.available, kMaxRelocationBytes);
    if (mapped.available > kMaxRelocationBytes)
        reporter.note("deep PE: relocation inspection capped at 4 MiB");
    size_t position = 0;
    size_t blocks = 0;
    size_t entries = 0;
    size_t nonzeroEntries = 0;
    bool structureBad = false;
    bool targetBad = false;
    bool capped = false;
    std::string structureError;
    std::string targetError;

    while (position < limit) {
        if (blocks >= kMaxRelocationBlocks) {
            capped = true;
            break;
        }
        if (limit - position < 8) {
            structureBad = true;
            setError(structureError, "trailing bytes after the last relocation block");
            break;
        }
        uint32_t pageRva = 0;
        uint32_t blockSize = 0;
        if (!read32(data, size, mapped.offset + position, pageRva) ||
            !read32(data, size, mapped.offset + position + 4, blockSize)) {
            structureBad = true;
            setError(structureError, "unreadable relocation block header");
            break;
        }
        if (blockSize < 8 || (blockSize & 3) != 0 ||
            static_cast<uint64_t>(blockSize) > limit - position) {
            structureBad = true;
            setError(structureError,
                     "invalid block size at block " + std::to_string(blocks) +
                         ": " + std::to_string(blockSize));
            break;
        }
        const size_t blockBytes = static_cast<size_t>(blockSize);
        const size_t blockEntries = (blockBytes - 8) / 2;
        if (blockEntries > kMaxRelocationEntries - entries) {
            capped = true;
            break;
        }

        if ((pageRva & 0xfff) != 0) {
            targetBad = true;
            setError(targetError, "unaligned relocation page RVA " + hex32(pageRva));
        }
        if (!rvaInImage(layout, pageRva, size)) {
            targetBad = true;
            setError(targetError, "relocation page RVA " + hex32(pageRva) +
                                      " is outside the image");
        }

        for (size_t i = 0; i < blockEntries; ++i) {
            uint16_t entry = 0;
            if (!read16(data, size, mapped.offset + position + 8 + i * 2, entry)) {
                structureBad = true;
                setError(structureError, "unreadable relocation entry");
                break;
            }
            ++entries;
            const uint16_t type = static_cast<uint16_t>(entry >> 12);
            if (type == 0) continue;
            ++nonzeroEntries;
            if (!knownRelocationType(type)) {
                targetBad = true;
                setError(targetError, "unknown relocation type " +
                                          std::to_string(type));
            }
            const uint64_t target = static_cast<uint64_t>(pageRva) +
                                    (entry & 0x0fff);
            if (target >= kPeRvaSpace ||
                (layout.sizeOfImage != 0 && target >= layout.sizeOfImage) ||
                !rvaInImage(layout, static_cast<uint32_t>(target), size)) {
                targetBad = true;
                setError(targetError, "relocation target outside image at page " +
                                          hex32(pageRva));
            }
        }
        if (structureBad) break;
        position += blockBytes;
        ++blocks;
    }

    reporter.note("deep PE: relocation blocks=" + std::to_string(blocks) +
                  ", entries=" + std::to_string(entries) +
                  ", non-padding=" + std::to_string(nonzeroEntries));
    if (structureBad) {
        reporter.evidence("pe:deep:relocation", "Malformed base relocation block",
                          structureError, 4, Severity::Medium);
    }
    if (targetBad) {
        reporter.evidence("pe:deep:relocation", "Relocation target anomaly",
                          targetError, 3, Severity::Low);
    }
    if (capped)
        reporter.note("deep PE: relocation inspection reached its block/entry cap");
}

void inspectCodeView(const uint8_t* data, size_t size, uint32_t rawOffset,
                     uint32_t dataSize, DeepReporter& reporter, std::string& error,
                     bool& pathNote, bool& unsupportedNote) {
    if (dataSize < 4) {
        setError(error, "CodeView data is shorter than its signature");
        return;
    }
    if (!range64(rawOffset, dataSize, size)) {
        setError(error, "CodeView data extends past EOF");
        return;
    }
    const size_t raw = static_cast<size_t>(rawOffset);
    uint32_t signature = 0;
    if (!read32(data, size, raw, signature)) {
        setError(error, "unreadable CodeView signature");
        return;
    }

    size_t pathDelta = 0;
    if (signature == 0x53445352u) { // RSDS
        if (dataSize < 24) {
            setError(error, "RSDS record is shorter than its header");
            return;
        }
        pathDelta = 24;
    } else if (signature == 0x3031424eu) { // NB10
        if (dataSize < 16) {
            setError(error, "NB10 record is shorter than its header");
            return;
        }
        pathDelta = 16;
    } else {
        if (!unsupportedNote) {
            reporter.note("deep PE: unsupported CodeView signature " + hex32(signature));
            unsupportedNote = true;
        }
        return;
    }

    const uint64_t pathOffset = static_cast<uint64_t>(rawOffset) + pathDelta;
    const uint64_t available64 = static_cast<uint64_t>(dataSize) - pathDelta;
    if (!range64(pathOffset, available64, size)) {
        setError(error, "PDB path extends past EOF");
        return;
    }
    const size_t pathOff = static_cast<size_t>(pathOffset);
    const size_t available = static_cast<size_t>(available64);
    // Allow the terminator after a maximum-length path, while retaining only
    // 260 printable bytes in any note or diagnostic.
    const size_t readCap = std::min(available, kMaxPdbPath + 1);
    bool terminated = false;
    std::string path;
    for (size_t i = 0; i < readCap; ++i) {
        const uint8_t c = data[pathOff + i];
        if (c == 0) {
            terminated = true;
            break;
        }
        if (path.size() < kMaxPdbPath) path.push_back(printableByte(c));
    }
    if (!terminated) {
        if (available <= kMaxPdbPath) {
            setError(error, "PDB path is not NUL-terminated within CodeView data");
        } else if (!pathNote) {
            reporter.note("deep PE: PDB path exceeds the 260-byte inspection cap");
            pathNote = true;
        }
    } else if (path.empty() && !pathNote) {
        reporter.note("deep PE: CodeView PDB path is empty");
        pathNote = true;
    }
}

void inspectDebug(const uint8_t* data, size_t size, const PeLayout& layout,
                  DeepReporter& reporter) {
    const DirectoryView& directory = layout.directories[kDirectoryDebug];
    if (directory.rva == 0 && directory.size == 0) {
        reporter.note("deep PE: no debug directory");
        return;
    }
    if (directory.rva == 0 || directory.size == 0) {
        reporter.evidence("pe:deep:debug", "Debug directory RVA/size mismatch",
                          "one of the RVA and size fields is zero", 3,
                          Severity::Low);
        return;
    }
    if (directory.size < 28) {
        reporter.evidence("pe:deep:debug", "Debug directory is too small",
                          "declared size is " + std::to_string(directory.size),
                          3, Severity::Low);
        return;
    }
    const MappedDirectory mapped = mapDirectory(layout, directory, size);
    if (!mapped.startMapped) {
        reporter.evidence("pe:deep:debug", "Debug directory is not file-backed",
                          "RVA " + hex32(directory.rva), 4, Severity::Medium);
        return;
    }
    if (!mapped.complete) {
        reporter.evidence("pe:deep:debug", "Debug directory is truncated",
                          "declared range is not contiguous file-backed data", 4,
                          Severity::Medium);
        return;
    }

    const size_t byteCap = kMaxDebugEntries * 28;
    const size_t limit = std::min(mapped.available, byteCap);
    if (mapped.available > byteCap || directory.size > byteCap)
        reporter.note("deep PE: debug directory inspection capped at 32 entries");
    if (directory.size % 28 != 0) {
        reporter.evidence("pe:deep:debug", "Debug directory size is not record-aligned",
                          "declared size is not a multiple of 28", 3, Severity::Low);
    }

    size_t records = 0;
    size_t codeViewRecords = 0;
    std::string error;
    bool pathNote = false;
    bool unsupportedNote = false;
    for (size_t i = 0; i < limit / 28; ++i) {
        const size_t off = mapped.offset + i * 28;
        uint32_t type = 0;
        uint32_t dataSize = 0;
        uint32_t rawOffset = 0;
        if (!read32(data, size, off + 12, type) ||
            !read32(data, size, off + 16, dataSize) ||
            !read32(data, size, off + 24, rawOffset)) {
            setError(error, "unreadable debug directory record");
            break;
        }
        ++records;
        if (type == 2) ++codeViewRecords;
        if (dataSize == 0) {
            if (type == 2) setError(error, "CodeView record has no data");
            continue;
        }
        if (rawOffset == 0) {
            setError(error, "debug record has data size but no file offset");
            continue;
        }
        if (!range64(rawOffset, dataSize, size)) {
            setError(error, "debug record data extends past EOF");
            continue;
        }
        if (type == 2)
            inspectCodeView(data, size, rawOffset, dataSize, reporter, error,
                            pathNote, unsupportedNote);
    }

    reporter.note("deep PE: debug records=" + std::to_string(records) +
                  ", CodeView=" + std::to_string(codeViewRecords));
    if (!error.empty())
        reporter.evidence("pe:deep:debug", "Malformed debug/PDB structure", error,
                          4, Severity::Medium);
}

void inspectTls(const uint8_t* data, size_t size, const PeLayout& layout,
                DeepReporter& reporter) {
    const DirectoryView& directory = layout.directories[kDirectoryTls];
    if (directory.rva == 0 && directory.size == 0) {
        reporter.note("deep PE: no TLS directory");
        return;
    }
    if (directory.rva == 0 || directory.size == 0) {
        reporter.evidence("pe:deep:tls", "TLS directory RVA/size mismatch",
                          "one of the RVA and size fields is zero", 3,
                          Severity::Low);
        return;
    }
    const size_t minimumSize = layout.pe32plus ? 40 : 24;
    if (directory.size < minimumSize) {
        reporter.evidence("pe:deep:tls", "TLS directory is too small",
                          "declared size is " + std::to_string(directory.size),
                          3, Severity::Low);
        return;
    }
    const MappedDirectory mapped = mapDirectory(layout, directory, size);
    if (!mapped.startMapped) {
        reporter.evidence("pe:deep:tls", "TLS directory is not file-backed",
                          "RVA " + hex32(directory.rva), 4, Severity::Medium);
        return;
    }
    if (!mapped.complete) {
        reporter.evidence("pe:deep:tls", "TLS directory is truncated",
                          "declared range is not contiguous file-backed data", 4,
                          Severity::Medium);
        return;
    }
    if (mapped.available < minimumSize) {
        reporter.evidence("pe:deep:tls", "TLS directory is truncated",
                          "declared range does not contain a complete TLS directory", 4,
                          Severity::Medium);
        return;
    }

    const size_t callbackField = mapped.offset + (layout.pe32plus ? 24 : 12);
    uint64_t callbackArrayVa = 0;
    const bool gotArray = layout.pe32plus
                              ? read64(data, size, callbackField, callbackArrayVa)
                              : [&] {
                                    uint32_t value = 0;
                                    if (!read32(data, size, callbackField, value))
                                        return false;
                                    callbackArrayVa = value;
                                    return true;
                                }();
    if (!gotArray) {
        reporter.evidence("pe:deep:tls", "Malformed TLS callback array pointer",
                          "callback array field is unreadable", 4, Severity::Medium);
        return;
    }
    if (callbackArrayVa == 0) {
        reporter.note("deep PE: TLS directory has no callback array");
        return;
    }
    if (callbackArrayVa < layout.imageBase) {
        reporter.evidence("pe:deep:tls", "TLS callback array is outside the image",
                          "callback array VA " + hex64(callbackArrayVa), 4,
                          Severity::Medium);
        return;
    }
    const uint64_t arrayDelta = callbackArrayVa - layout.imageBase;
    if (arrayDelta > std::numeric_limits<uint32_t>::max() ||
        (layout.sizeOfImage != 0 && arrayDelta >= layout.sizeOfImage)) {
        reporter.evidence("pe:deep:tls", "TLS callback array is outside the image",
                          "callback array VA " + hex64(callbackArrayVa), 4,
                          Severity::Medium);
        return;
    }
    const uint32_t arrayRva = static_cast<uint32_t>(arrayDelta);
    size_t arrayOffset = 0;
    if (!rvaInImage(layout, arrayRva, size) ||
        !rvaToOffset(layout, arrayRva, size, arrayOffset)) {
        reporter.evidence("pe:deep:tls", "TLS callback array is not file-backed",
                          "callback array RVA " + hex32(arrayRva), 4,
                          Severity::Medium);
        return;
    }

    const size_t pointerSize = layout.pe32plus ? 8 : 4;
    size_t position = arrayOffset;
    size_t callbacks = 0;
    bool terminated = false;
    bool targetBad = false;
    std::string targetError;
    for (size_t i = 0; i < kMaxTlsPointers; ++i) {
        if (!range(position, pointerSize, size)) {
            targetBad = true;
            setError(targetError, "TLS callback array extends past EOF");
            break;
        }
        uint64_t callback = 0;
        if (layout.pe32plus) {
            if (!read64(data, size, position, callback)) break;
        } else {
            uint32_t callback32 = 0;
            if (!read32(data, size, position, callback32)) break;
            callback = callback32;
        }
        if (callback == 0) {
            terminated = true;
            break;
        }
        ++callbacks;
        if (callback < layout.imageBase) {
            targetBad = true;
            setError(targetError, "TLS callback VA is below the image base");
            position += pointerSize;
            continue;
        }
        const uint64_t callbackDelta = callback - layout.imageBase;
        if (callbackDelta > std::numeric_limits<uint32_t>::max() ||
            (layout.sizeOfImage != 0 && callbackDelta >= layout.sizeOfImage)) {
            targetBad = true;
            setError(targetError, "TLS callback VA is outside the image");
            position += pointerSize;
            continue;
        }
        const uint32_t callbackRva = static_cast<uint32_t>(callbackDelta);
        if (!rvaInImage(layout, callbackRva, size)) {
            targetBad = true;
            setError(targetError, "TLS callback RVA is outside the image");
            position += pointerSize;
            continue;
        }
        size_t callbackOffset = 0;
        if (!rvaToOffset(layout, callbackRva, size, callbackOffset)) {
            targetBad = true;
            setError(targetError, "TLS callback target is not file-backed");
            position += pointerSize;
            continue;
        }
        const SectionView* section = findSection(layout, callbackRva);
        if (section == nullptr && callbackRva < layout.sizeOfHeaders) {
            targetBad = true;
            setError(targetError, "TLS callback points into the headers");
        } else if (section != nullptr && (section->chars & 0x20000000u) == 0) {
            targetBad = true;
            setError(targetError, "TLS callback target is not executable");
        } else if (section != nullptr && (section->chars & 0x80000000u) != 0) {
            targetBad = true;
            setError(targetError, "TLS callback target is writable");
        }
        position += pointerSize;
    }

    reporter.note("deep PE: TLS callback pointers inspected: " +
                  std::to_string(callbacks) + (terminated ? " (terminated)" :
                  " (no terminator within cap)"));
    if (targetBad)
        reporter.evidence("pe:deep:tls", "TLS callback target anomaly", targetError,
                          4, Severity::Medium);
    if (!terminated && callbacks == kMaxTlsPointers)
        reporter.note("deep PE: TLS callback array reached its 64-pointer cap");
}

void inspectSecurity(const uint8_t* data, size_t size, const PeLayout& layout,
                     DeepReporter& reporter) {
    const DirectoryView& directory = layout.directories[kDirectorySecurity];
    if (directory.rva == 0 && directory.size == 0) {
        reporter.note("deep PE: no Authenticode certificate directory");
        return;
    }
    if (directory.rva == 0 || directory.size == 0) {
        reporter.evidence("pe:deep:security",
                          "Security directory RVA/size mismatch",
                          "the security directory uses a file offset, not an RVA",
                          4, Severity::Medium);
        return;
    }
    if (directory.size < 8) {
        reporter.evidence("pe:deep:security",
                          "Authenticode certificate table is too small",
                          "declared size is " + std::to_string(directory.size),
                          3, Severity::Low);
        return;
    }

    // Unlike other data directories, directory 4 is a file offset and size.
    const uint64_t tableOffset = directory.rva;
    const uint64_t tableSize = directory.size;
    if (!range64(tableOffset, tableSize, size)) {
        reporter.evidence("pe:deep:security",
                          "Authenticode certificate table extends past EOF",
                          "file offset " + hex32(directory.rva) + ", size " +
                              std::to_string(directory.size),
                          5, Severity::Medium);
        return;
    }
    if (tableOffset < layout.sizeOfHeaders) {
        reporter.evidence("pe:deep:security",
                          "Authenticode table overlaps PE headers",
                          "certificate file offset is below SizeOfHeaders", 3,
                          Severity::Low);
    }
    if ((tableOffset & 7) != 0)
        reporter.note("deep PE: Authenticode table is not 8-byte aligned");
    reporter.note("deep PE: Authenticode table present at file offset " +
                  hex32(directory.rva) + "; signature not cryptographically verified");

    size_t position = static_cast<size_t>(tableOffset);
    const size_t end = static_cast<size_t>(tableOffset + tableSize);
    size_t certificates = 0;
    bool capped = false;
    bool alignmentNoted = false;
    std::string error;
    while (position < end) {
        const size_t remaining = end - position;
        if (remaining < 8) {
            bool nonzero = false;
            for (size_t i = 0; i < remaining; ++i) {
                if (data[position + i] != 0) {
                    nonzero = true;
                    break;
                }
            }
            if (nonzero) setError(error, "nonzero trailing bytes in certificate table");
            break;
        }
        if (certificates >= kMaxCertificates) {
            capped = true;
            break;
        }

        uint32_t length = 0;
        uint16_t revision = 0;
        uint16_t type = 0;
        if (!read32(data, size, position, length) ||
            !read16(data, size, position + 4, revision) ||
            !read16(data, size, position + 6, type)) {
            setError(error, "unreadable WIN_CERTIFICATE header");
            break;
        }
        if (length < 8 || static_cast<uint64_t>(length) > remaining) {
            setError(error, "invalid WIN_CERTIFICATE length at entry " +
                                std::to_string(certificates));
            break;
        }
        if ((length & 7) != 0 && !alignmentNoted) {
            reporter.note("deep PE: certificate entry length is not 8-byte aligned");
            alignmentNoted = true;
        }
        if (revision != 0x0200 && revision != 0x0100) {
            reporter.evidence("pe:deep:security",
                              "Unexpected Authenticode certificate revision",
                              "revision " + hex32(revision), 3, Severity::Low);
        }
        if (type != 2) {
            reporter.evidence("pe:deep:security",
                              "Non-Authenticode certificate entry type",
                              "certificate type " + std::to_string(type) +
                                  " (expected PKCS_SIGNED_DATA=2)",
                              3, Severity::Low);
        } else if (length == 8) {
            reporter.evidence("pe:deep:security",
                              "Empty Authenticode certificate payload",
                              "WIN_CERTIFICATE contains no certificate bytes", 3,
                              Severity::Low);
        }
        ++certificates;

        const uint64_t aligned = (static_cast<uint64_t>(length) + 7) & ~7ull;
        if (aligned > remaining) {
            const size_t padding = remaining - static_cast<size_t>(length);
            for (size_t i = 0; i < padding; ++i) {
                if (data[position + static_cast<size_t>(length) + i] != 0) {
                    setError(error, "nonzero certificate alignment padding");
                    break;
                }
            }
            break;
        }
        position += static_cast<size_t>(aligned);
    }
    if (capped)
        reporter.note("deep PE: certificate inspection capped at 16 entries");
    reporter.note("deep PE: certificate entries inspected: " +
                  std::to_string(certificates));
    if (!error.empty()) {
        reporter.evidence("pe:deep:security", "Malformed Authenticode certificate table",
                          error, 4, Severity::Medium);
    }
}

} // namespace

void analyzePeDeep(const uint8_t* data, size_t size, const Options& opts,
                   AnalysisResult& r) {
    (void)opts;
    if (!data || size == 0 || !r.pe || !r.pe->valid) return;

    PeLayout layout;
    if (!parseLayout(data, size, layout)) return;
    DeepReporter reporter(r);

    reporter.note(std::string("deep PE: ") + (layout.pe32plus ? "PE32+" : "PE32") +
                  " optional header, sections=" + std::to_string(layout.sectionCount));
    const std::string sections = sectionList(layout);
    if (!sections.empty()) reporter.note("deep PE: section names: " + sections);
    inspectDirectoryLayout(layout, reporter);
    inspectOtherDirectories(size, layout, reporter);
    inspectException(data, size, layout, reporter);
    inspectDelayImports(data, size, layout, reporter);
    inspectRelocations(data, size, layout, reporter);
    inspectDebug(data, size, layout, reporter);
    inspectTls(data, size, layout, reporter);
    inspectSecurity(data, size, layout, reporter);
}

} // namespace vs
