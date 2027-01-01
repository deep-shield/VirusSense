#include "gui_json.hpp"

#include <cctype>
#include <cstdint>
#include <locale>
#include <sstream>
#include <utility>

namespace vs {

const GuiJsonValue* GuiJsonValue::get(const std::string& key) const {
    if (type != Type::Object) return nullptr;
    const auto it = object.find(key);
    return it == object.end() ? nullptr : &it->second;
}

namespace {

void appendUtf8(std::string& out, uint32_t codePoint) {
    if (codePoint <= 0x7F) {
        out.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else if (codePoint <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else if (codePoint <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else {
        appendUtf8(out, 0xFFFD);
    }
}

bool digit(char c) {
    return c >= '0' && c <= '9';
}

class Parser {
public:
    explicit Parser(const std::string& text) : text_(text) {}

    bool parse(GuiJsonValue& out, std::string& error) {
        skipWhitespace();
        out = parseValue();
        skipWhitespace();
        if (!ok_) {
            error = error_;
            return false;
        }
        if (pos_ != text_.size()) {
            error = "Trailing characters after JSON value";
            return false;
        }
        return true;
    }

private:
    static constexpr size_t kMaxDepth = 64;

    struct DepthGuard {
        size_t& depth;
        explicit DepthGuard(size_t& value) : depth(value) { ++depth; }
        ~DepthGuard() { --depth; }
    };

    const std::string& text_;
    size_t pos_ = 0;
    size_t depth_ = 0;
    bool ok_ = true;
    std::string error_;

    void fail(const std::string& message) {
        if (ok_) {
            ok_ = false;
            error_ = message;
        }
    }

    void skipWhitespace() {
        while (pos_ < text_.size() &&
               std::isspace(static_cast<unsigned char>(text_[pos_]))) {
            ++pos_;
        }
    }

    bool consume(char c) {
        if (pos_ < text_.size() && text_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    GuiJsonValue parseValue() {
        skipWhitespace();
        if (pos_ >= text_.size()) {
            fail("Unexpected end of JSON");
            return {};
        }
        const char c = text_[pos_];
        if (c == '{') return parseObject();
        if (c == '[') return parseArray();
        if (c == '"') {
            GuiJsonValue value;
            value.type = GuiJsonValue::Type::String;
            value.string = parseString();
            return value;
        }
        if (c == 't') return parseLiteral("true", GuiJsonValue::Type::Bool, true);
        if (c == 'f') return parseLiteral("false", GuiJsonValue::Type::Bool, false);
        if (c == 'n') return parseLiteral("null", GuiJsonValue::Type::Null, false);
        return parseNumber();
    }

    GuiJsonValue parseLiteral(const char* literal, GuiJsonValue::Type type, bool boolean) {
        const size_t length = std::char_traits<char>::length(literal);
        if (text_.compare(pos_, length, literal) != 0) {
            fail("Invalid JSON literal");
            return {};
        }
        pos_ += length;
        GuiJsonValue value;
        value.type = type;
        value.boolean = boolean;
        return value;
    }

    uint32_t parseHex4() {
        uint32_t value = 0;
        for (int i = 0; i < 4; ++i) {
            if (pos_ >= text_.size()) {
                fail("Invalid Unicode escape");
                return 0;
            }
            const char c = text_[pos_++];
            value <<= 4;
            if (c >= '0' && c <= '9') value += static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') value += static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') value += static_cast<uint32_t>(c - 'A' + 10);
            else {
                fail("Invalid Unicode escape");
                return 0;
            }
        }
        return value;
    }

    std::string parseString() {
        std::string out;
        if (!consume('"')) {
            fail("Expected string");
            return out;
        }
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') return out;
            if (c == '\\') {
                if (pos_ >= text_.size()) {
                    fail("Unterminated escape sequence");
                    return {};
                }
                const char escaped = text_[pos_++];
                switch (escaped) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t codePoint = parseHex4();
                        if (!ok_) return {};
                        if (codePoint >= 0xD800 && codePoint <= 0xDBFF) {
                            if (pos_ + 6 > text_.size() || text_[pos_] != '\\' ||
                                text_[pos_ + 1] != 'u') {
                                fail("Missing low surrogate");
                                return {};
                            }
                            pos_ += 2;
                            const uint32_t low = parseHex4();
                            if (!ok_) return {};
                            if (low < 0xDC00 || low > 0xDFFF) {
                                fail("Invalid low surrogate");
                                return {};
                            }
                            codePoint = 0x10000 + ((codePoint - 0xD800) << 10) +
                                        (low - 0xDC00);
                        } else if (codePoint >= 0xDC00 && codePoint <= 0xDFFF) {
                            fail("Unexpected low surrogate");
                            return {};
                        }
                        appendUtf8(out, codePoint);
                        break;
                    }
                    default:
                        fail("Invalid escape sequence");
                        return {};
                }
                continue;
            }
            if (static_cast<unsigned char>(c) < 0x20) {
                fail("Unescaped control character in string");
                return {};
            }
            out.push_back(c);
        }
        fail("Unterminated string");
        return {};
    }

    GuiJsonValue parseNumber() {
        const size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size() || !digit(text_[pos_])) {
            fail("Expected JSON value");
            return {};
        }
        if (text_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < text_.size() && digit(text_[pos_])) ++pos_;
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            if (pos_ >= text_.size() || !digit(text_[pos_])) {
                fail("Invalid fractional number");
                return {};
            }
            while (pos_ < text_.size() && digit(text_[pos_])) ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            if (pos_ >= text_.size() || !digit(text_[pos_])) {
                fail("Invalid exponent");
                return {};
            }
            while (pos_ < text_.size() && digit(text_[pos_])) ++pos_;
        }
        const std::string token = text_.substr(start, pos_ - start);
        std::istringstream stream(token);
        stream.imbue(std::locale::classic());
        double value = 0.0;
        char extra = 0;
        if (!(stream >> value) || (stream >> extra)) {
            fail("Invalid number");
            return {};
        }
        GuiJsonValue result;
        result.type = GuiJsonValue::Type::Number;
        result.number = value;
        result.numberText = token;
        return result;
    }

    GuiJsonValue parseArray() {
        if (depth_ >= kMaxDepth) {
            fail("JSON nesting exceeds 64 levels");
            return {};
        }
        DepthGuard guard(depth_);
        GuiJsonValue value;
        value.type = GuiJsonValue::Type::Array;
        consume('[');
        skipWhitespace();
        if (consume(']')) return value;
        for (;;) {
            value.array.push_back(parseValue());
            if (!ok_) return {};
            skipWhitespace();
            if (consume(']')) return value;
            if (!consume(',')) {
                fail("Expected comma in array");
                return {};
            }
            skipWhitespace();
        }
    }

    GuiJsonValue parseObject() {
        if (depth_ >= kMaxDepth) {
            fail("JSON nesting exceeds 64 levels");
            return {};
        }
        DepthGuard guard(depth_);
        GuiJsonValue value;
        value.type = GuiJsonValue::Type::Object;
        consume('{');
        skipWhitespace();
        if (consume('}')) return value;
        for (;;) {
            skipWhitespace();
            if (pos_ >= text_.size() || text_[pos_] != '"') {
                fail("Expected object key");
                return {};
            }
            std::string key = parseString();
            if (!ok_) return {};
            skipWhitespace();
            if (!consume(':')) {
                fail("Expected colon after object key");
                return {};
            }
            GuiJsonValue member = parseValue();
            if (!ok_) return {};
            value.object[std::move(key)] = std::move(member);
            skipWhitespace();
            if (consume('}')) return value;
            if (!consume(',')) {
                fail("Expected comma in object");
                return {};
            }
        }
    }
};

} // namespace

bool parseGuiJson(const std::string& text, GuiJsonValue& result, std::string& error) {
    Parser parser(text);
    return parser.parse(result, error);
}

} // namespace vs
