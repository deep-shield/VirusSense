#pragma once
// Minimal dependency-free JSON writer with correct escaping and UTF-8
// sanitization (binary-derived strings may contain invalid UTF-8).
#include <cstdint>
#include <string>
#include <type_traits>
#include <vector>

namespace vs {

std::string jsonEscape(const std::string& s);
std::string sanitizeUtf8(const std::string& s);

class JsonWriter {
public:
    void beginObject();
    void endObject();
    void beginArray();
    void endArray();
    void key(const std::string& k);
    void valueString(const std::string& v);
    void valueInt(int64_t v);
    void valueUint(uint64_t v);
    void valueDouble(double v);
    void valueBool(bool v);
    void valueNull();

    void field(const std::string& k, const std::string& v) { key(k); valueString(v); }
    void field(const char* k, const char* v) { key(k); valueString(v); }
    void field(const std::string& k, int64_t v) { key(k); valueInt(v); }
    void field(const std::string& k, uint64_t v) { key(k); valueUint(v); }
    void field(const std::string& k, int v) { key(k); valueInt(v); }
    void field(const std::string& k, double v) { key(k); valueDouble(v); }
    void field(const std::string& k, bool v) { key(k); valueBool(v); }
    // Catches size_t on platforms where it differs from uint64_t, plus any
    // other integral width (uint16_t, unsigned int, ...).
    template <typename T, typename = std::enable_if_t<std::is_integral<T>::value>>
    void field(const std::string& k, T v) {
        key(k);
        if constexpr (std::is_unsigned<T>::value) valueUint(static_cast<uint64_t>(v));
        else valueInt(static_cast<int64_t>(v));
    }

    const std::string& str() const { return out_; }

private:
    void commaIfNeeded();
    std::string out_;
    std::vector<bool> first_;
    bool pendingKey_ = false;
};

} // namespace vs
