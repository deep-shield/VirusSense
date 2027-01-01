#include "parsers/ovba.hpp"

#include <algorithm>

namespace vs {

bool ovbaDecompress(const uint8_t* data, size_t size, size_t offset, std::string& out,
                    size_t cap) {
    out.clear();
    if (!data || offset >= size || data[offset] != 0x01 || cap == 0) return false;
    size_t pos = offset + 1;
    bool valid = true;
    size_t chunkCount = 0;

    while (pos <= size && size - pos >= 2 && out.size() < cap && chunkCount < 65536) {
        ++chunkCount;
        const uint16_t header = static_cast<uint16_t>(data[pos]) |
                                (static_cast<uint16_t>(data[pos + 1]) << 8);
        const size_t chunkSize = static_cast<size_t>(header & 0x0FFF) + 3;
        const bool compressed = (header & 0x8000) != 0;
        const size_t chunkStart = pos;
        size_t chunkEnd = chunkStart;
        if (chunkSize > size - chunkStart) {
            chunkEnd = size;
            valid = false;
        } else {
            chunkEnd = chunkStart + chunkSize;
        }
        const size_t decompressedStart = out.size();
        pos += 2;
        if (pos > chunkEnd) {
            valid = false;
            break;
        }

        if (!compressed) {
            const size_t available = chunkEnd - pos;
            const size_t take = std::min<size_t>(4096, std::min(available, cap - out.size()));
            out.append(reinterpret_cast<const char*>(data + pos), take);
            if (take < available) valid = false;
            pos = chunkEnd;
            if (!valid || out.size() == decompressedStart) {
                valid = false;
                break;
            }
            continue;
        }

        while (pos < chunkEnd && out.size() - decompressedStart < 4096 && out.size() < cap) {
            const uint8_t flags = data[pos++];
            for (int bit = 0; bit < 8 && pos < chunkEnd &&
                               out.size() - decompressedStart < 4096 && out.size() < cap;
                 ++bit) {
                if ((flags & (1u << bit)) == 0) {
                    out.push_back(static_cast<char>(data[pos++]));
                    continue;
                }
                if (pos >= chunkEnd || chunkEnd - pos < 2) {
                    valid = false;
                    pos = chunkEnd;
                    break;
                }
                const uint16_t token = static_cast<uint16_t>(data[pos]) |
                                       (static_cast<uint16_t>(data[pos + 1]) << 8);
                pos += 2;
                const size_t diff = out.size() - decompressedStart;
                unsigned bitCount = 4;
                while (bitCount < 12 && (size_t{1} << bitCount) < diff) ++bitCount;
                const uint16_t lengthMask = static_cast<uint16_t>(0xFFFFu >> bitCount);
                const size_t length = static_cast<size_t>(token & lengthMask) + 3;
                const size_t copyOffset =
                    static_cast<size_t>((token & static_cast<uint16_t>(~lengthMask)) >>
                                        (16 - bitCount)) + 1;
                if (copyOffset > diff) {
                    valid = false;
                    pos = chunkEnd;
                    break;
                }
                size_t copied = 0;
                for (; copied < length && out.size() < cap &&
                       out.size() - decompressedStart < 4096;
                     ++copied) {
                    out.push_back(out[out.size() - copyOffset]);
                }
                if (copied < length) valid = false;
            }
        }
        if (pos < chunkEnd && out.size() - decompressedStart >= 4096) valid = false;
        if (out.size() >= cap && pos < chunkEnd) valid = false;
        pos = chunkEnd;
        if (!valid || out.size() == decompressedStart) {
            valid = false;
            break;
        }
    }
    if ((chunkCount >= 65536 && pos < size) || pos != size) valid = false;
    if (!valid || out.empty()) {
        out.clear();
        return false;
    }
    return true;
}

} // namespace vs
