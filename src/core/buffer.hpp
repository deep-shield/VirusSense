#pragma once
// Bounds-checked little-endian byte reader. Every multi-byte field of every
// parsed format goes through this class: malformed input must never cause UB.
#include <cstddef>
#include <cstdint>
#include <string>

namespace vs {

class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t size) : data_(data), size_(data ? size : 0) {}

    const uint8_t* data() const { return data_; }
    size_t size() const { return size_; }
    size_t pos() const { return pos_; }
    size_t remaining() const { return pos_ <= size_ ? size_ - pos_ : 0; }

    bool seek(size_t pos) {
        if (pos > size_) return false;
        pos_ = pos;
        return true;
    }
    bool skip(size_t n) {
        if (n > remaining()) return false;
        pos_ += n;
        return true;
    }

    bool u8(uint8_t& v) {
        if (remaining() < 1) return false;
        v = data_[pos_++];
        return true;
    }
    bool u16(uint16_t& v) {
        if (remaining() < 2) return false;
        v = static_cast<uint16_t>(data_[pos_]) |
            (static_cast<uint16_t>(data_[pos_ + 1]) << 8);
        pos_ += 2;
        return true;
    }
    bool u32(uint32_t& v) {
        if (remaining() < 4) return false;
        v = static_cast<uint32_t>(data_[pos_]) |
            (static_cast<uint32_t>(data_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(data_[pos_ + 2]) << 16) |
            (static_cast<uint32_t>(data_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (remaining() < 8) return false;
        const uint32_t lo = static_cast<uint32_t>(data_[pos_]) |
            (static_cast<uint32_t>(data_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(data_[pos_ + 2]) << 16) |
            (static_cast<uint32_t>(data_[pos_ + 3]) << 24);
        const uint32_t hi = static_cast<uint32_t>(data_[pos_ + 4]) |
            (static_cast<uint32_t>(data_[pos_ + 5]) << 8) |
            (static_cast<uint32_t>(data_[pos_ + 6]) << 16) |
            (static_cast<uint32_t>(data_[pos_ + 7]) << 24);
        pos_ += 8;
        v = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        return true;
    }
    bool bytes(uint8_t* dst, size_t n) {
        if (n > remaining() || (n != 0 && dst == nullptr)) return false;
        for (size_t i = 0; i < n; ++i) dst[i] = data_[pos_ + i];
        pos_ += n;
        return true;
    }

    // Absolute, bounds-checked window into the buffer (no cursor movement).
    const uint8_t* at(size_t off, size_t n) const {
        if (!data_ || off > size_ || n > size_ - off) return nullptr;
        return data_ + off;
    }

    // NUL-terminated ASCII string at absolute offset, truncated to maxLen.
    std::string cstrAt(size_t off, size_t maxLen) const;
    // Fixed-length raw bytes as string (embedded NULs kept).
    std::string rawAt(size_t off, size_t n) const;

    // RAR5-style variable integer: 7 bits per byte, high bit = continuation.
    bool vint(uint64_t& v) {
        v = 0;
        for (int i = 0; i < 10; ++i) {
            uint8_t b = 0;
            if (!u8(b)) return false;
            if (i == 9 && (b & 0x7F) > 1) return false;
            v |= static_cast<uint64_t>(b & 0x7F) << (7 * i);
            if (!(b & 0x80)) return true;
        }
        return false;
    }

private:
    const uint8_t* data_;
    size_t size_;
    size_t pos_ = 0;
};

// Base64 decode (standard alphabet, tolerant of whitespace). Returns false on
// invalid input; output is capped by maxOut to stay safe on hostile blobs.
bool base64Decode(const std::string& in, std::string& out, size_t maxOut);

// Interpret bytes as UTF-16LE and return true if it looks like readable text.
bool utf16ToAsciiIfPrintable(const std::string& in, std::string& out);
double printableRatio(const std::string& s);

} // namespace vs
