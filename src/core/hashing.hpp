#pragma once
// Self-contained MD5 + SHA-256 (no OpenSSL dependency). Used for sample hashes
// and Mandiant-style imphash. Streaming API, safe for large files.
#include <cstddef>
#include <cstdint>
#include <string>

namespace vs {

class Md5 {
public:
    void update(const uint8_t* data, size_t size);
    std::string finalHex();

private:
    void processBlock(const uint8_t* p);
    uint32_t h_[4] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
    uint64_t total_ = 0;
    uint8_t buf_[64]{};
    size_t bufLen_ = 0;
};

class Sha256 {
public:
    void update(const uint8_t* data, size_t size);
    std::string finalHex();

private:
    void processBlock(const uint8_t* p);
    uint32_t h_[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    uint64_t total_ = 0;
    uint8_t buf_[64]{};
    size_t bufLen_ = 0;
};

std::string md5Hex(const uint8_t* data, size_t size);
std::string sha256Hex(const uint8_t* data, size_t size);
std::string md5Hex(const std::string& s);
std::string sha256Hex(const std::string& s);

} // namespace vs
