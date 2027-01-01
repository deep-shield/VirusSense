#include "core/buffer.hpp"

#include <cstring>

namespace vs {

std::string ByteReader::cstrAt(size_t off, size_t maxLen) const {
    std::string s;
    if (!data_ || off > size_) return s;
    const size_t available = size_ - off;
    for (size_t i = 0; i < maxLen && i < available; ++i) {
        const uint8_t c = data_[off + i];
        if (c == 0) break;
        s.push_back(static_cast<char>(c));
    }
    return s;
}

std::string ByteReader::rawAt(size_t off, size_t n) const {
    if (!data_ || off > size_ || n > size_ - off) return {};
    return std::string(reinterpret_cast<const char*>(data_ + off), n);
}

bool base64Decode(const std::string& in, std::string& out, size_t maxOut) {
    static const int8_t table[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };

    out.clear();
    const auto fail = [&out]() {
        out.clear();
        return false;
    };

    uint32_t acc = 0;
    int bits = 0;
    size_t valid = 0;
    size_t padding = 0;
    bool paddingStarted = false;

    for (unsigned char c : in) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '\v' || c == '\f')
            continue;
        if (c == '=') {
            paddingStarted = true;
            if (++padding > 2) return fail();
            continue;
        }
        if (paddingStarted) return fail();
        const int8_t v = table[c];
        if (v < 0) return fail();
        ++valid;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out.size() >= maxOut) return fail();
            out.push_back(static_cast<char>((acc >> bits) & 0xFF));
            if (bits == 0) acc = 0;
            else acc &= (1u << bits) - 1u;
        }
    }

    if (valid < 2 || valid % 4 == 1) return fail();
    if (padding != 0) {
        if ((valid + padding) % 4 != 0) return fail();
        const size_t remainder = valid % 4;
        if ((remainder == 2 && padding != 2) ||
            (remainder == 3 && padding != 1) || remainder == 0)
            return fail();
    }
    return true;
}

double printableRatio(const std::string& s) {
    if (s.empty()) return 0.0;
    size_t good = 0;
    for (unsigned char c : s) {
        if (c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c <= 0x7E) || c >= 0x80) ++good;
    }
    return static_cast<double>(good) / static_cast<double>(s.size());
}

bool utf16ToAsciiIfPrintable(const std::string& in, std::string& out) {
    out.clear();
    const auto fail = [&out]() {
        out.clear();
        return false;
    };
    if (in.size() < 4 || in.size() % 2 != 0) return fail();
    out.reserve(in.size() / 2);
    size_t zeroHigh = 0;
    for (size_t i = 0; i + 1 < in.size(); i += 2) {
        const unsigned char lo = static_cast<unsigned char>(in[i]);
        const unsigned char hi = static_cast<unsigned char>(in[i + 1]);
        if (hi == 0) ++zeroHigh;
        if (hi != 0 && hi != 0x04) return fail(); // reject non-ASCII-heavy UTF-16 early
        out.push_back(hi == 0 ? static_cast<char>(lo) : '?');
    }
    if (zeroHigh < (out.size() + 1) / 2) return fail();
    if (printableRatio(out) < 0.85) return fail();
    return true;
}

} // namespace vs
