// Minimal JSON reader for the Tahsin core: objects, arrays, strings, numbers, bools, null.
// Deliberately small and dependency-free so the core builds anywhere a C++17 compiler exists.
#pragma once
#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace tahsin {

struct Value;
using ValuePtr = std::shared_ptr<Value>;

struct Value {
  enum Type { Null, Bool, Number, String, Array, Object } type = Null;
  bool b = false;
  double num = 0;
  std::string str;
  std::vector<ValuePtr> arr;
  std::map<std::string, ValuePtr> obj;

  bool isObject() const { return type == Object; }
  bool isArray() const { return type == Array; }
  bool isString() const { return type == String; }
  const ValuePtr get(const std::string& k) const {
    auto it = obj.find(k);
    return it == obj.end() ? nullptr : it->second;
  }
  std::string getString(const std::string& k, const std::string& d = "") const {
    auto v = get(k);
    return (v && v->type == String) ? v->str : d;
  }
};

class Parser {
 public:
  explicit Parser(const std::string& s) : s_(s) {}
  ValuePtr parse() {
    skip();
    ValuePtr v = value();
    skip();
    if (i_ != s_.size()) throw std::runtime_error("trailing data in JSON");
    return v;
  }

 private:
  const std::string& s_;
  size_t i_ = 0;
  void skip() {
    while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\n' || s_[i_] == '\r' || s_[i_] == '\t')) i_++;
  }
  char peek() {
    if (i_ >= s_.size()) throw std::runtime_error("unexpected end of JSON");
    return s_[i_];
  }
  void expect(char c) {
    if (peek() != c) throw std::runtime_error(std::string("expected '") + c + "' in JSON");
    i_++;
  }
  ValuePtr value() {
    skip();
    char c = peek();
    auto v = std::make_shared<Value>();
    if (c == '{') {
      v->type = Value::Object;
      i_++;
      skip();
      if (peek() == '}') { i_++; return v; }
      while (true) {
        skip();
        std::string k = string();
        skip();
        expect(':');
        v->obj[k] = value();
        skip();
        if (peek() == ',') { i_++; continue; }
        expect('}');
        break;
      }
      return v;
    }
    if (c == '[') {
      v->type = Value::Array;
      i_++;
      skip();
      if (peek() == ']') { i_++; return v; }
      while (true) {
        v->arr.push_back(value());
        skip();
        if (peek() == ',') { i_++; continue; }
        expect(']');
        break;
      }
      return v;
    }
    if (c == '"') { v->type = Value::String; v->str = string(); return v; }
    if (c == 't') { lit("true"); v->type = Value::Bool; v->b = true; return v; }
    if (c == 'f') { lit("false"); v->type = Value::Bool; v->b = false; return v; }
    if (c == 'n') { lit("null"); return v; }
    v->type = Value::Number;
    v->num = number();
    return v;
  }
  void lit(const char* w) {
    size_t n = std::string(w).size();
    if (s_.compare(i_, n, w) != 0) throw std::runtime_error("bad literal in JSON");
    i_ += n;
  }
  double number() {
    size_t start = i_;
    if (peek() == '-') i_++;
    while (i_ < s_.size() && (isdigit(static_cast<unsigned char>(s_[i_])) || s_[i_] == '.' || s_[i_] == 'e' ||
                              s_[i_] == 'E' || s_[i_] == '+' || s_[i_] == '-'))
      i_++;
    return std::stod(s_.substr(start, i_ - start));
  }
  std::string string() {
    expect('"');
    std::string out;
    while (true) {
      if (i_ >= s_.size()) throw std::runtime_error("unterminated string in JSON");
      char c = s_[i_++];
      if (c == '"') break;
      if (c != '\\') { out += c; continue; }
      if (i_ >= s_.size()) throw std::runtime_error("bad escape in JSON");
      char e = s_[i_++];
      switch (e) {
        case 'n': out += '\n'; break;
        case 't': out += '\t'; break;
        case 'r': out += '\r'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'u': {
          if (i_ + 4 > s_.size()) throw std::runtime_error("bad \\u escape");
          unsigned cp = std::stoul(s_.substr(i_, 4), nullptr, 16);
          i_ += 4;
          // Encode as UTF-8; surrogate pairs are joined when both halves arrive.
          if (cp >= 0xD800 && cp <= 0xDBFF && i_ + 6 <= s_.size() && s_[i_] == '\\' && s_[i_ + 1] == 'u') {
            unsigned lo = std::stoul(s_.substr(i_ + 2, 4), nullptr, 16);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
              i_ += 6;
              cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            }
          }
          if (cp < 0x80) out += static_cast<char>(cp);
          else if (cp < 0x800) { out += static_cast<char>(0xC0 | (cp >> 6)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
          else if (cp < 0x10000) { out += static_cast<char>(0xE0 | (cp >> 12)); out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
          else { out += static_cast<char>(0xF0 | (cp >> 18)); out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F)); out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
          break;
        }
        default: out += e;
      }
    }
    return out;
  }
};

inline ValuePtr parseJson(const std::string& text) { return Parser(text).parse(); }

}  // namespace tahsin
