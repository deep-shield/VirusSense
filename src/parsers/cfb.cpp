#include "parsers/cfb.hpp"
#include "core/buffer.hpp"
#include "core/types.hpp"

#include <algorithm>
#include <cstring>
#include <functional>
#include <limits>
#include <new>
#include <stdexcept>
#include <unordered_set>

#include "core/safe_math.hpp"

namespace vs {

namespace {
constexpr uint32_t kEndOfChain = 0xFFFFFFFEu;
constexpr uint32_t kFreeSect = 0xFFFFFFFFu;

std::string utf16Name(const uint8_t* p, size_t byteLen) {
    std::string s;
    if (byteLen < 2) return s;
    const size_t chars = std::min<size_t>((byteLen - 2) / 2, 32);
    for (size_t i = 0; i < chars; ++i) {
        const uint8_t lo = p[i * 2], hi = p[i * 2 + 1];
        s.push_back(hi == 0 ? static_cast<char>(lo) : '?');
    }
    return s;
}

bool endsWithIgnoreCase(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           iequals(s.substr(s.size() - suffix.size()), suffix);
}
} // namespace

bool CfbFile::sectorOffset(uint32_t sid, size_t secSize, size_t& off) const {
    const uint64_t sector = static_cast<uint64_t>(sid) + 1;
    if (secSize == 0 || sector > std::numeric_limits<size_t>::max() / secSize) return false;
    off = static_cast<size_t>(sector) * secSize;
    return true;
}

bool CfbFile::readChainData(uint32_t start, const std::vector<uint32_t>& fat, size_t secSize,
                            std::vector<uint8_t>& out, size_t cap) const {
    out.clear();
    if (start == kEndOfChain) return true;
    if (secSize == 0 || cap == 0) return false;
    const auto fail = [&out]() {
        out.clear();
        return false;
    };
    try {
        std::vector<bool> visited(fat.size(), false);
        uint32_t sid = start;
        for (size_t iter = 0; iter <= fat.size(); ++iter) {
            if (sid == kEndOfChain) return true;
            if (sid == kFreeSect || sid >= fat.size() || visited[sid]) return fail();
            visited[sid] = true;
            size_t off = 0;
            if (!sectorOffset(sid, secSize, off) || off > size_ || secSize > size_ - off)
                return fail();
            if (out.size() >= cap) return fail();
            const size_t take = std::min(secSize, cap - out.size());
            out.insert(out.end(), data_ + off, data_ + off + take);
            sid = fat[sid];
            if (take < secSize && sid != kEndOfChain) return fail();
        }
    } catch (const std::bad_alloc&) {
        return fail();
    } catch (const std::length_error&) {
        return fail();
    }
    return fail();
}

bool CfbFile::parse(const uint8_t* data, size_t size) {
    try {
    fat_.clear();
    miniFat_.clear();
    miniStream_.clear();
    raw_.clear();
    entries_.clear();
    error_.clear();
    if (!data && size > 0) {
        error_ = "null CFB input";
        return false;
    }
    data_ = data;
    size_ = size;
    ByteReader rd(data, size);
    if (size < 512 || std::memcmp(data, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) != 0) {
        error_ = "not a CFB container";
        return false;
    }
    uint16_t sectorShift = 0, miniShift = 0;
    const uint8_t* ss = rd.at(0x1E, 2);
    const uint8_t* ms = rd.at(0x20, 2);
    if (!ss || !ms) { error_ = "truncated header"; return false; }
    sectorShift = static_cast<uint16_t>(ss[0]) | (static_cast<uint16_t>(ss[1]) << 8);
    miniShift = static_cast<uint16_t>(ms[0]) | (static_cast<uint16_t>(ms[1]) << 8);
    if ((sectorShift != 9 && sectorShift != 12) || miniShift != 6) {
        error_ = "invalid sector shift";
        return false;
    }
    sectorSize_ = static_cast<size_t>(1) << sectorShift;
    miniSectorSize_ = static_cast<size_t>(1) << miniShift;

    auto u32at = [&](size_t off, uint32_t& v) {
        const uint8_t* p = rd.at(off, 4);
        if (!p) return false;
        v = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        return true;
    };

    uint32_t numFat = 0, firstDir = 0, firstMiniFat = 0, numMiniFat = 0, firstDifat = 0,
             numDifat = 0;
    if (!u32at(0x2C, numFat) || !u32at(0x30, firstDir) || !u32at(0x38, miniCutoff_) ||
        !u32at(0x3C, firstMiniFat) || !u32at(0x40, numMiniFat) || !u32at(0x44, firstDifat) ||
        !u32at(0x48, numDifat)) {
        error_ = "truncated header fields";
        return false;
    }
    if (miniCutoff_ == 0) miniCutoff_ = 4096;

    const size_t entriesPerFatSector = sectorSize_ / 4;
    constexpr size_t kMaxFatEntries = 4 * 1024 * 1024;
    const size_t maxFatSectors = std::min<size_t>(
        65536, (kMaxFatEntries + entriesPerFatSector - 1) / entriesPerFatSector);
    if (numFat > maxFatSectors) {
        error_ = "too many FAT sectors";
        return false;
    }

    // DIFAT: 109 inline entries, then chained DIFAT sectors.
    std::vector<uint32_t> fatSids;
    fatSids.reserve(std::min<uint32_t>(numFat, static_cast<uint32_t>(maxFatSectors)));
    for (int i = 0; i < 109 && fatSids.size() < numFat; ++i) {
        uint32_t sid = 0;
        if (!u32at(0x4C + i * 4, sid)) break;
        if (sid == kFreeSect || sid == kEndOfChain) continue;
        fatSids.push_back(sid);
    }
    uint32_t dsid = firstDifat;
    std::unordered_set<uint32_t> difatSeen;
    for (uint32_t i = 0; i < numDifat && i < 65536; ++i) {
        if (dsid == kEndOfChain || dsid == kFreeSect) break;
        if (!difatSeen.insert(dsid).second) {
            error_ = "DIFAT chain contains a cycle";
            return false;
        }
        size_t off = 0;
        if (!sectorOffset(dsid, sectorSize_, off) || off > size_ ||
            sectorSize_ > size_ - off) {
            error_ = "DIFAT sector out of bounds";
            return false;
        }
        const size_t entriesPer = entriesPerFatSector - 1;
        for (size_t k = 0; k < entriesPer && fatSids.size() < numFat; ++k) {
            uint32_t sid = 0;
            if (!u32at(off + k * 4, sid)) break;
            if (sid != kFreeSect && sid != kEndOfChain) fatSids.push_back(sid);
        }
        if (!u32at(off + entriesPer * 4, dsid)) break;
    }

    if (fatSids.size() != numFat) {
        error_ = "DIFAT does not contain the declared FAT sector count";
        return false;
    }

    // FAT: reserve only after checked, hard-capped sizes are known.
    size_t reserveEntries = 0;
    if (!checkedMulSize(fatSids.size(), entriesPerFatSector, reserveEntries) ||
        reserveEntries > kMaxFatEntries) {
        error_ = "FAT allocation limit exceeded";
        return false;
    }
    fat_.reserve(reserveEntries);
    for (uint32_t sid : fatSids) {
        size_t off = 0;
        if (!sectorOffset(sid, sectorSize_, off) || off > size_ ||
            sectorSize_ > size_ - off) {
            error_ = "FAT sector out of bounds";
            return false;
        }
        if (entriesPerFatSector > kMaxFatEntries - fat_.size()) {
            error_ = "FAT entry limit exceeded";
            return false;
        }
        for (size_t k = 0; k < entriesPerFatSector; ++k) {
            uint32_t v = 0;
            if (!u32at(off + k * 4, v)) {
                error_ = "FAT sector read failed";
                return false;
            }
            fat_.push_back(v);
        }
    }
    if (fat_.empty()) { error_ = "empty FAT"; return false; }

    // directory chain
    std::vector<uint8_t> dirData;
    if (!readChainData(firstDir, fat_, sectorSize_, dirData, 16 * 1024 * 1024) ||
        dirData.size() < 128) {
        error_ = "directory chain unreadable";
        return false;
    }
    const size_t numEntries = dirData.size() / 128;
    raw_.resize(numEntries);
    int rootIdx = -1;
    for (size_t i = 0; i < numEntries; ++i) {
        const uint8_t* p = dirData.data() + i * 128;
        uint16_t nameLen = static_cast<uint16_t>(p[0x40]) | (static_cast<uint16_t>(p[0x41]) << 8);
        RawDir& d = raw_[i];
        if (nameLen >= 2 && nameLen <= 64) d.name = utf16Name(p, nameLen);
        d.type = p[0x42];
        auto rd32 = [&](size_t o) {
            return static_cast<uint32_t>(p[o]) | (static_cast<uint32_t>(p[o + 1]) << 8) |
                   (static_cast<uint32_t>(p[o + 2]) << 16) | (static_cast<uint32_t>(p[o + 3]) << 24);
        };
        d.left = rd32(0x44);
        d.right = rd32(0x48);
        d.child = rd32(0x4C);
        d.start = rd32(0x74);
        d.size = static_cast<uint64_t>(rd32(0x78)) | (static_cast<uint64_t>(rd32(0x7C)) << 32);
        if (d.type == 5) rootIdx = static_cast<int>(i);
    }

    if (rootIdx < 0) {
        error_ = "missing root directory entry";
        return false;
    }

    // mini stream + mini FAT
    if (rootIdx >= 0) {
        const RawDir& root = raw_[static_cast<size_t>(rootIdx)];
        if (root.size > 0 && root.start == kEndOfChain) {
            error_ = "mini stream has data but no start sector";
            return false;
        }
        if (root.size > 0 && root.size <= 64 * 1024 * 1024) {
            if (!readChainData(root.start, fat_, sectorSize_, miniStream_,
                               static_cast<size_t>(root.size)) ||
                miniStream_.size() != root.size) {
                error_ = "mini stream chain unreadable";
                return false;
            }
        } else {
            miniStream_.clear();
        }
        if (firstMiniFat != kEndOfChain && firstMiniFat != kFreeSect && numMiniFat > 0) {
            constexpr size_t kMaxMiniFatBytes = 16 * 1024 * 1024;
            if (static_cast<uint64_t>(numMiniFat) > kMaxMiniFatBytes / sectorSize_) {
                error_ = "mini FAT allocation limit exceeded";
                return false;
            }
            size_t miniFatCap = 0;
            if (!checkedMulSize(static_cast<size_t>(numMiniFat), sectorSize_, miniFatCap)) {
                error_ = "mini FAT size overflow";
                return false;
            }
            std::vector<uint8_t> mf;
            if (!readChainData(firstMiniFat, fat_, sectorSize_, mf, miniFatCap) ||
                mf.size() != miniFatCap) {
                error_ = "mini FAT chain unreadable";
                return false;
            }
            miniFat_.resize(mf.size() / 4);
            for (size_t i = 0; i < miniFat_.size(); ++i) {
                const uint8_t* p = mf.data() + i * 4;
                miniFat_[i] = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                              (static_cast<uint32_t>(p[2]) << 16) |
                              (static_cast<uint32_t>(p[3]) << 24);
            }
        }
    }

    // directory tree -> paths
    std::vector<bool> visited(numEntries, false);
    std::function<void(uint32_t, const std::string&, int)> walk =
        [&](uint32_t idx, const std::string& parent, int depth) {
            if (idx >= numEntries || depth > 64 || entries_.size() >= 65536) return;
            if (visited[idx]) return;
            visited[idx] = true;
            const RawDir& d = raw_[idx];
            if (d.type == 1 || d.type == 2) {
                CfbEntry e;
                e.name = d.name;
                e.path = parent + d.name;
                e.type = d.type;
                e.startSid = d.start;
                e.size = d.size;
                entries_.push_back(std::move(e));
                if (d.type == 1 && d.child < numEntries)
                    walk(d.child, parent + d.name + "/", depth + 1);
            }
            if (d.left < numEntries) walk(d.left, parent, depth + 1);
            if (d.right < numEntries) walk(d.right, parent, depth + 1);
        };
    if (rootIdx >= 0 && raw_[static_cast<size_t>(rootIdx)].child < numEntries)
        walk(raw_[static_cast<size_t>(rootIdx)].child, "", 0);

    return true;
    } catch (const std::bad_alloc&) {
        error_ = "not enough memory for CFB analysis";
        return false;
    } catch (const std::length_error&) {
        error_ = "CFB allocation limit exceeded";
        return false;
    }
}

const CfbEntry* CfbFile::find(const std::string& nameOrPath) const {
    const CfbEntry* byName = nullptr;
    for (const auto& e : entries_) {
        if (iequals(e.path, nameOrPath)) return &e;
        if (!byName && iequals(e.name, nameOrPath)) byName = &e;
        if (!byName && endsWithIgnoreCase(e.path, "/" + nameOrPath)) byName = &e;
    }
    return byName;
}

bool CfbFile::hasStorage(const std::string& name) const {
    for (const auto& e : entries_)
        if (e.type == 1 && iequals(e.name, name)) return true;
    return false;
}

bool CfbFile::readStream(const CfbEntry& e, std::vector<uint8_t>& out, size_t cap) const {
    out.clear();
    if (e.type != 2 || e.size > cap) return false;
    const size_t want = static_cast<size_t>(e.size);
    if (want == 0) return true;
    const auto fail = [&out]() {
        out.clear();
        return false;
    };
    if (e.size < miniCutoff_) {
        try {
            std::vector<bool> visited(miniFat_.size(), false);
            uint32_t sid = e.startSid;
            for (size_t iter = 0; out.size() < want; ++iter) {
                if (iter > miniFat_.size() || sid == kEndOfChain || sid == kFreeSect ||
                    sid >= miniFat_.size() || visited[sid])
                    return fail();
                visited[sid] = true;
                size_t off = 0;
                if (!checkedMulSize(static_cast<size_t>(sid), miniSectorSize_, off) ||
                    off > miniStream_.size() || miniSectorSize_ > miniStream_.size() - off)
                    return fail();
                const size_t take = std::min(miniSectorSize_, want - out.size());
                out.insert(out.end(), miniStream_.begin() + static_cast<long>(off),
                           miniStream_.begin() + static_cast<long>(off + take));
                sid = miniFat_[sid];
                if (take < miniSectorSize_ && sid != kEndOfChain) return fail();
            }
            if (out.size() != want || sid != kEndOfChain) return fail();
            return true;
        } catch (const std::bad_alloc&) {
            return fail();
        } catch (const std::length_error&) {
            return fail();
        }
    }
    if (!readChainData(e.startSid, fat_, sectorSize_, out, want) || out.size() != want)
        return fail();
    return true;
}

} // namespace vs
