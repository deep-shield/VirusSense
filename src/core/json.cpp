#include "core/json.hpp"

#include <cmath>
#include <cstdio>
#include <iomanip>
#include <locale>
#include <sstream>

namespace vs {

std::string sanitizeUtf8(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);   
        if (c < 0x80) {
            out.push_back(static_cast<char>(c));
            ++i;
            continue;
        }
        size_t extra = 0;
        uint32_t codePoint = 0;
        uint32_t minimum = 0;
        if (c >= 0xC2 && c <= 0xDF) {
            extra = 1;
            codePoint = c & 0x1F;
            minimum = 0x80;
        } else if (c >= 0xE0 && c <= 0xEF) {
            extra = 2;
            codePoint = c & 0x0F;
            minimum = 0x800;
        } else if (c >= 0xF0 && c <= 0xF4) {
            extra = 3;
            codePoint = c & 0x07;
            minimum = 0x10000;
        } else {
            out += "\xEF\xBF\xBD";
            ++i;
            continue;
        }
        if (extra >= s.size() - i) {
            out += "\xEF\xBF\xBD";
            ++i;
            continue;
        }
        bool ok = true;
        for (size_t k = 1; k <= extra; ++k) {
            const unsigned char next = static_cast<unsigned char>(s[i + k]);
            if ((next & 0xC0) != 0x80) {
                ok = false;
                break;
            }
            codePoint = (codePoint << 6) | (next & 0x3F);
        }
        if (!ok || codePoint < minimum || codePoint > 0x10FFFF ||
            (codePoint >= 0xD800 && codePoint <= 0xDFFF)) {
            out += "\xEF\xBF\xBD";
            ++i;
            continue;
        }
        out.append(s, i, extra + 1);
        i += extra + 1;
    }
    return out;
}

std::string jsonEscape(const std::string& s) {
    const std::string clean = sanitizeUtf8(s);
    std::string out;
    out.reserve(clean.size() + 8);
    for (unsigned char c : clean) {
        switch (c) {
            case '"': out += "\\\""; continue;
            case '\\': out += "\\\\"; continue;
            case '\b': out += "\\b"; continue;
            case '\f': out += "\\f"; continue;
            case '\n': out += "\\n"; continue;
            case '\r': out += "\\r"; continue;
            case '\t': out += "\\t"; continue;
            default: break;
        }
        if (c < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

void JsonWriter::commaIfNeeded() {
    if (pendingKey_) { pendingKey_ = false; return; }
    if (!first_.empty()) {
        if (!first_.back()) out_ += ',';
        first_.back() = false;
    }
}

void JsonWriter::beginObject() { commaIfNeeded(); out_ += '{'; first_.push_back(true); }
void JsonWriter::endObject() { out_ += '}'; if (!first_.empty()) first_.pop_back(); }
void JsonWriter::beginArray() { commaIfNeeded(); out_ += '['; first_.push_back(true); }
void JsonWriter::endArray() { out_ += ']'; if (!first_.empty()) first_.pop_back(); }

void JsonWriter::key(const std::string& k) {
    commaIfNeeded();
    out_ += '"';
    out_ += jsonEscape(k);
    out_ += "\":";
    pendingKey_ = true;
}

void JsonWriter::valueString(const std::string& v) {
    commaIfNeeded();
    out_ += '"';
    out_ += jsonEscape(v);
    out_ += '"';
}
void JsonWriter::valueInt(int64_t v) {
    commaIfNeeded();
    out_ += std::to_string(v);
}
void JsonWriter::valueUint(uint64_t v) {
    commaIfNeeded();
    out_ += std::to_string(v);
}
void JsonWriter::valueDouble(double v) {
    commaIfNeeded();
    if (std::isnan(v) || std::isinf(v)) { out_ += "null"; return; }
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::fixed << std::setprecision(4) << v;
    out_ += out.str();
}
void JsonWriter::valueBool(bool v) {
    commaIfNeeded();
    out_ += v ? "true" : "false";
}
void JsonWriter::valueNull() {
    commaIfNeeded();
    out_ += "null";
}

} // namespace vs
