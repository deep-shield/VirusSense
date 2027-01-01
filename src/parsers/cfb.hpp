#pragma once
// Compound File Binary (OLE2/CFB) reader: header, DIFAT/FAT, mini FAT,
// directory red-black tree -> full stream paths. Bounds-checked, cycle-guarded.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace vs {

struct CfbEntry {
    std::string name;
    std::string path;
    uint8_t type = 0; // 1 storage, 2 stream, 5 root
    uint32_t startSid = 0;
    uint64_t size = 0;
};

class CfbFile {
public:
    bool parse(const uint8_t* data, size_t size);
    const std::vector<CfbEntry>& entries() const { return entries_; }
    const std::string& error() const { return error_; }

    // Case-insensitive lookup by leaf name or full path ("Macros/VBA/dir").
    const CfbEntry* find(const std::string& nameOrPath) const;
    bool hasStorage(const std::string& name) const;
    bool readStream(const CfbEntry& e, std::vector<uint8_t>& out, size_t cap) const;

private:
    struct RawDir {
        std::string name;
        uint8_t type = 0;
        uint32_t left = 0xFFFFFFFFu, right = 0xFFFFFFFFu, child = 0xFFFFFFFFu;
        uint32_t start = 0;
        uint64_t size = 0;
    };

    bool sectorOffset(uint32_t sid, size_t secSize, size_t& off) const;
    bool readChainData(uint32_t start, const std::vector<uint32_t>& fat, size_t secSize,
                       std::vector<uint8_t>& out, size_t cap) const;

    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
    size_t sectorSize_ = 512;
    size_t miniSectorSize_ = 64;
    uint32_t miniCutoff_ = 4096;
    std::vector<uint32_t> fat_;
    std::vector<uint32_t> miniFat_;
    std::vector<uint8_t> miniStream_;
    std::vector<RawDir> raw_;
    std::vector<CfbEntry> entries_;
    std::string error_;
};

} // namespace vs
