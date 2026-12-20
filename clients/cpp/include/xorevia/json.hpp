// Minimal JSON for the Xorevia C++ client.
//
// Hand-written because the SDK is **zero third-party dependencies** (no nlohmann/json), matching the
// framework's own stance that the protocol layer is self-built. Scope is deliberately the subset the
// Xorevia wire format needs: JSON values are objects, arrays, strings, numbers, booleans and null.
//
// Design notes:
//  * Numbers keep their **original text** as well as a double, so a 64-bit id survives a round trip
//    that `double` would round. `as_int64()` parses the text rather than casting the double.
//  * Strings are stored as UTF-8 bytes. `\uXXXX` escapes (including surrogate pairs) are re-encoded to
//    UTF-8 on parse; raw UTF-8 in the input is passed through untouched.
//  * Parsing is bounds-checked; malformed input raises `JsonError` rather than reading past the end.
#pragma once

#include <charconv>
#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace xorevia {

/// Thrown when JSON cannot be parsed or a value is used as the wrong type.
class JsonError : public std::runtime_error {
public:
    explicit JsonError(const std::string& what) : std::runtime_error("xorevia::json: " + what) {}
};

/// A JSON value.
class Json {
public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Json() : type_(Type::Null) {}
    Json(std::nullptr_t) : type_(Type::Null) {}
    Json(bool b) : type_(Type::Bool), bool_(b) {}
    Json(double d) : type_(Type::Number), number_(d) {}
    Json(int i) : type_(Type::Number), number_(static_cast<double>(i)),
                  raw_number_(std::to_string(i)) {}
    Json(std::int64_t i) : type_(Type::Number), number_(static_cast<double>(i)),
                           raw_number_(std::to_string(i)) {
        // Keep the exact text: a 64-bit id past 2^53 cannot survive a round trip through `double`,
        // and the server treats ids as integers.
    }
    Json(const char* s) : type_(Type::String), string_(s) {}
    Json(const std::string& s) : type_(Type::String), string_(s) {}

    static Json array() {
        Json j;
        j.type_ = Type::Array;
        return j;
    }
    static Json object() {
        Json j;
        j.type_ = Type::Object;
        return j;
    }

    Type type() const { return type_; }
    bool is_null() const { return type_ == Type::Null; }
    bool is_bool() const { return type_ == Type::Bool; }
    bool is_number() const { return type_ == Type::Number; }
    bool is_string() const { return type_ == Type::String; }
    bool is_array() const { return type_ == Type::Array; }
    bool is_object() const { return type_ == Type::Object; }

    bool as_bool() const {
        require(Type::Bool, "bool");
        return bool_;
    }
    double as_double() const {
        require(Type::Number, "number");
        return number_;
    }
    std::int64_t as_int64() const {
        require(Type::Number, "number");
        if (!raw_number_.empty()) {
            std::int64_t out = 0;
            const char* first = raw_number_.data();
            const char* last = first + raw_number_.size();
            auto [ptr, ec] = std::from_chars(first, last, out);
            if (ec == std::errc() && ptr == last) return out;
            // 超范围字面量必须报错：旧实现 catch 掉 stoll 后把越界 double
            // static_cast 到 int64 是未定义行为。
            if (ec == std::errc::result_out_of_range) {
                throw JsonError("integer out of range for int64");
            }
        }
        // 小数/指数写法走 double，但先做显式范围检查（NaN 也会被这里挡下）。
        if (!(number_ >= -9223372036854775808.0 && number_ < 9223372036854775808.0)) {
            throw JsonError("number out of range for int64");
        }
        return static_cast<std::int64_t>(number_);
    }
    const std::string& as_string() const {
        require(Type::String, "string");
        return string_;
    }

    /// Read as an int64 with a fallback for absent/wrong-typed fields.
    ///
    /// Probe responses legitimately omit some counters (e.g. `ready` carries fewer fields than
    /// `health`), and a strict throw there would turn a valid response into a client error. Use
    /// `as_int64()` where the field is contractually required, and this where it is optional.
    std::int64_t as_int64_or(std::int64_t fallback = 0) const {
        if (type_ != Type::Number) return fallback;
        return as_int64();
    }

    /// Read as a string with a fallback for absent/wrong-typed fields.
    std::string as_string_or(const std::string& fallback = "") const {
        return type_ == Type::String ? string_ : fallback;
    }

    /// Object member access. Returns a null Json when absent (callers check `is_null()`).
    const Json& operator[](const std::string& key) const {
        static const Json null_value;
        if (type_ != Type::Object) return null_value;
        auto it = object_.find(key);
        return it == object_.end() ? null_value : it->second;
    }

    /// Object member presence.
    bool has(const std::string& key) const {
        return type_ == Type::Object && object_.find(key) != object_.end();
    }

    /// Array access; out-of-range returns null.
    const Json& at(std::size_t index) const {
        static const Json null_value;
        if (type_ != Type::Array || index >= array_.size()) return null_value;
        return array_[index];
    }

    const std::vector<Json>& items() const {
        require(Type::Array, "array");
        return array_;
    }
    std::size_t size() const {
        if (type_ == Type::Array) return array_.size();
        if (type_ == Type::Object) return object_.size();
        return 0;
    }

    // ---- builders (used to compose request bodies) ----

    void set(const std::string& key, Json value) {
        if (type_ != Type::Object) {
            type_ = Type::Object;
            object_.clear();
        }
        object_[key] = std::move(value);
    }
    void push(Json value) {
        if (type_ != Type::Array) {
            type_ = Type::Array;
            array_.clear();
        }
        array_.push_back(std::move(value));
    }

    /// Serialize to compact JSON text.
    std::string dump() const {
        std::string out;
        write(out);
        return out;
    }

    /// Parse JSON text. Throws JsonError on malformed input.
    static Json parse(const std::string& text) {
        Parser p(text);
        p.skip_ws();
        Json value = p.parse_value(0);
        p.skip_ws();
        if (!p.at_end()) throw JsonError("trailing data after the JSON value");
        return value;
    }

private:
    Type type_;
    bool bool_ = false;
    double number_ = 0.0;
    std::string raw_number_;  // original text, so 64-bit ids survive
    std::string string_;
    std::vector<Json> array_;
    std::map<std::string, Json> object_;

    void require(Type expected, const char* name) const {
        if (type_ != expected) throw JsonError(std::string("value is not a ") + name);
    }

    void write(std::string& out) const {
        switch (type_) {
            case Type::Null:
                out += "null";
                break;
            case Type::Bool:
                out += bool_ ? "true" : "false";
                break;
            case Type::Number:
                out += raw_number_.empty() ? format_double(number_) : raw_number_;
                break;
            case Type::String:
                write_string(out, string_);
                break;
            case Type::Array: {
                out += '[';
                bool first = true;
                for (const auto& item : array_) {
                    if (!first) out += ',';
                    first = false;
                    item.write(out);
                }
                out += ']';
                break;
            }
            case Type::Object: {
                out += '{';
                bool first = true;
                for (const auto& kv : object_) {
                    if (!first) out += ',';
                    first = false;
                    write_string(out, kv.first);
                    out += ':';
                    kv.second.write(out);
                }
                out += '}';
                break;
            }
        }
    }

    static std::string format_double(double d) {
        // Integers print without a fractional part, which is what the server expects for e.g. ids.
        if (d == static_cast<double>(static_cast<std::int64_t>(d))) {
            return std::to_string(static_cast<std::int64_t>(d));
        }
        return std::to_string(d);
    }

    static void write_string(std::string& out, const std::string& s) {
        out += '"';
        for (unsigned char c : s) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                default:
                    if (c < 0x20) {
                        static const char* hex = "0123456789abcdef";
                        out += "\\u00";
                        out += hex[(c >> 4) & 0xF];
                        out += hex[c & 0xF];
                    } else {
                        out += static_cast<char>(c);  // UTF-8 passes through
                    }
            }
        }
        out += '"';
    }

    // ---- parser ----

    class Parser {
    public:
        explicit Parser(const std::string& text) : text_(text) {}

        bool at_end() const { return pos_ >= text_.size(); }

        void skip_ws() {
            while (pos_ < text_.size()) {
                char c = text_[pos_];
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    ++pos_;
                } else {
                    break;
                }
            }
        }

        Json parse_value(int depth) {
            if (depth > 64) throw JsonError("nesting too deep");
            skip_ws();
            if (at_end()) throw JsonError("unexpected end of input");
            char c = text_[pos_];
            switch (c) {
                case '{': return parse_object(depth);
                case '[': return parse_array(depth);
                case '"': {
                    Json j;
                    j.type_ = Type::String;
                    j.string_ = parse_string();
                    return j;
                }
                case 't': expect_literal("true"); return Json(true);
                case 'f': expect_literal("false"); return Json(false);
                case 'n': expect_literal("null"); return Json();
                default: return parse_number();
            }
        }

    private:
        const std::string& text_;
        std::size_t pos_ = 0;

        void expect_literal(const char* lit) {
            std::size_t len = std::char_traits<char>::length(lit);
            if (text_.compare(pos_, len, lit) != 0) {
                throw JsonError(std::string("expected ") + lit);
            }
            pos_ += len;
        }

        Json parse_object(int depth) {
            ++pos_;  // '{'
            Json j = Json::object();
            skip_ws();
            if (!at_end() && text_[pos_] == '}') {
                ++pos_;
                return j;
            }
            while (true) {
                skip_ws();
                if (at_end() || text_[pos_] != '"') throw JsonError("expected an object key");
                std::string key = parse_string();
                skip_ws();
                if (at_end() || text_[pos_] != ':') throw JsonError("expected ':' after an object key");
                ++pos_;
                j.set(key, parse_value(depth + 1));
                skip_ws();
                if (at_end()) throw JsonError("unterminated object");
                if (text_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (text_[pos_] == '}') {
                    ++pos_;
                    return j;
                }
                throw JsonError("expected ',' or '}' in an object");
            }
        }

        Json parse_array(int depth) {
            ++pos_;  // '['
            Json j = Json::array();
            skip_ws();
            if (!at_end() && text_[pos_] == ']') {
                ++pos_;
                return j;
            }
            while (true) {
                j.push(parse_value(depth + 1));
                skip_ws();
                if (at_end()) throw JsonError("unterminated array");
                if (text_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (text_[pos_] == ']') {
                    ++pos_;
                    return j;
                }
                throw JsonError("expected ',' or ']' in an array");
            }
        }

        std::string parse_string() {
            ++pos_;  // opening quote
            std::string out;
            while (true) {
                if (at_end()) throw JsonError("unterminated string");
                unsigned char c = static_cast<unsigned char>(text_[pos_++]);
                if (c == '"') return out;
                if (c != '\\') {
                    out += static_cast<char>(c);
                    continue;
                }
                if (at_end()) throw JsonError("unterminated escape");
                char esc = text_[pos_++];
                switch (esc) {
                    case '"': out += '"'; break;
                    case '\\': out += '\\'; break;
                    case '/': out += '/'; break;
                    case 'n': out += '\n'; break;
                    case 't': out += '\t'; break;
                    case 'r': out += '\r'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'u': out += parse_unicode_escape(); break;
                    default: throw JsonError("unknown escape sequence");
                }
            }
        }

        unsigned int parse_hex4() {
            if (pos_ + 4 > text_.size()) throw JsonError("truncated \\u escape");
            unsigned int value = 0;
            for (int i = 0; i < 4; ++i) {
                char c = text_[pos_++];
                value <<= 4;
                if (c >= '0' && c <= '9') value |= static_cast<unsigned int>(c - '0');
                else if (c >= 'a' && c <= 'f') value |= static_cast<unsigned int>(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') value |= static_cast<unsigned int>(c - 'A' + 10);
                else throw JsonError("bad hex digit in \\u escape");
            }
            return value;
        }

        std::string parse_unicode_escape() {
            unsigned int cp = parse_hex4();
            // Surrogate pair: \uD83D\uDE00 style, as produced by JSON encoders for non-BMP characters.
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (pos_ + 6 <= text_.size() && text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                    pos_ += 2;
                    unsigned int low = parse_hex4();
                    if (low >= 0xDC00 && low <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    } else {
                        throw JsonError("invalid low surrogate");
                    }
                } else {
                    throw JsonError("unpaired high surrogate");
                }
            }
            return utf8_encode(cp);
        }

        static std::string utf8_encode(unsigned int cp) {
            std::string out;
            if (cp <= 0x7F) {
                out += static_cast<char>(cp);
            } else if (cp <= 0x7FF) {
                out += static_cast<char>(0xC0 | (cp >> 6));
                out += static_cast<char>(0x80 | (cp & 0x3F));
            } else if (cp <= 0xFFFF) {
                out += static_cast<char>(0xE0 | (cp >> 12));
                out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                out += static_cast<char>(0x80 | (cp & 0x3F));
            } else {
                out += static_cast<char>(0xF0 | (cp >> 18));
                out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
                out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                out += static_cast<char>(0x80 | (cp & 0x3F));
            }
            return out;
        }

        Json parse_number() {
            std::size_t start = pos_;
            if (!at_end() && (text_[pos_] == '-' || text_[pos_] == '+')) ++pos_;
            bool any_digit = false;
            while (!at_end()) {
                char c = text_[pos_];
                if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    if (c >= '0' && c <= '9') any_digit = true;
                    ++pos_;
                } else {
                    break;
                }
            }
            if (!any_digit) throw JsonError("expected a value");
            Json j;
            j.type_ = Type::Number;
            j.raw_number_ = text_.substr(start, pos_ - start);
            try {
                j.number_ = std::stod(j.raw_number_);
            } catch (...) {
                throw JsonError("malformed number");
            }
            return j;
        }
    };
};

}  // namespace xorevia
