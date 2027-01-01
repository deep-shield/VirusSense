#include "core/hashing.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace vs {

static inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32 - n));
}
static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}
static inline uint32_t ld32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
static inline uint32_t ld32be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
static void store64le(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}
static void store64be(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * (7 - i)));
}
static std::string hexOf(const uint32_t* words, int n, bool le) {
    std::string out;
    char buf[16];
    for (int i = 0; i < n; ++i) {
        uint32_t w = words[i];
        for (int b = 0; b < 4; ++b) {
            const uint8_t byte = le ? static_cast<uint8_t>(w >> (8 * b))
                                    : static_cast<uint8_t>(w >> (8 * (3 - b)));
            std::snprintf(buf, sizeof(buf), "%02x", byte);
            out += buf;
        }
    }
    return out;
}

// ------------------------------- MD5 (RFC 1321) -------------------------------

static const uint32_t kMd5K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};
static const unsigned kMd5S[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
};

void Md5::processBlock(const uint8_t* p) {
    uint32_t m[16];
    for (int i = 0; i < 16; ++i) m[i] = ld32le(p + 4 * i);
    uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
    for (int i = 0; i < 64; ++i) {
        uint32_t f;
        int g;
        if (i < 16)      { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d;          g = (3 * i + 5) % 16; }
        else             { f = c ^ (b | ~d);      g = (7 * i) % 16; }
        f += a + kMd5K[i] + m[g];
        a = d; d = c; c = b;
        b += rotl32(f, kMd5S[i]);
    }
    h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
}

void Md5::update(const uint8_t* data, size_t size) {
    total_ += size;
    while (size > 0) {
        const size_t take = std::min(size, sizeof(buf_) - bufLen_);
        std::memcpy(buf_ + bufLen_, data, take);
        bufLen_ += take;
        data += take;
        size -= take;
        if (bufLen_ == sizeof(buf_)) {
            processBlock(buf_);
            bufLen_ = 0;
        }
    }
}

std::string Md5::finalHex() {
    const uint64_t bits = total_ * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    pad = 0;
    while (bufLen_ != 56) update(&pad, 1);
    uint8_t len[8];
    store64le(len, bits);
    // Length bytes must not count into total_ for padding math above; append raw.
    std::memcpy(buf_ + 56, len, 8);
    processBlock(buf_);
    bufLen_ = 0;
    return hexOf(h_, 4, true);
}

// ----------------------------- SHA-256 (FIPS 180-4) -----------------------------

static const uint32_t kShaK[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void Sha256::processBlock(const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = ld32be(p + 4 * i);
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15] >> 3);
        const uint32_t s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h_[0],b=h_[1],c=h_[2],d=h_[3],e=h_[4],f=h_[5],g=h_[6],h=h_[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t t1 = h + S1 + ch + kShaK[i] + w[i];
        const uint32_t S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h_[0]+=a; h_[1]+=b; h_[2]+=c; h_[3]+=d; h_[4]+=e; h_[5]+=f; h_[6]+=g; h_[7]+=h;
}

void Sha256::update(const uint8_t* data, size_t size) {
    total_ += size;
    while (size > 0) {
        const size_t take = std::min(size, sizeof(buf_) - bufLen_);
        std::memcpy(buf_ + bufLen_, data, take);
        bufLen_ += take;
        data += take;
        size -= take;
        if (bufLen_ == sizeof(buf_)) {
            processBlock(buf_);
            bufLen_ = 0;
        }
    }
}

std::string Sha256::finalHex() {
    const uint64_t bits = total_ * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    pad = 0;
    while (bufLen_ != 56) update(&pad, 1);
    uint8_t len[8];
    store64be(len, bits);
    std::memcpy(buf_ + 56, len, 8);
    processBlock(buf_);
    bufLen_ = 0;
    return hexOf(h_, 8, false);
}

std::string md5Hex(const uint8_t* data, size_t size) {
    Md5 h;
    h.update(data, size);
    return h.finalHex();
}
std::string sha256Hex(const uint8_t* data, size_t size) {
    Sha256 h;
    h.update(data, size);
    return h.finalHex();
}
std::string md5Hex(const std::string& s) {
    return md5Hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}
std::string sha256Hex(const std::string& s) {
    return sha256Hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

} // namespace vs
