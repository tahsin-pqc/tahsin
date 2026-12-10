#include "tahsin/expand.hpp"

#include <algorithm>
#include <cctype>

namespace tahsin {
namespace {

std::string upper(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}
std::string flatOf(const std::string& s) {
  std::string o;
  for (char c : s)
    if (c != '-' && c != '_') o += c;
  return o;
}
bool startsWith(const std::string& s, const std::string& p) { return s.rfind(p, 0) == 0; }

std::vector<std::string> splitTokens(const std::string& s) {
  std::vector<std::string> out;
  std::string cur;
  for (char c : s) {
    if (c == '-' || c == '_') {
      if (!cur.empty()) out.push_back(cur);
      cur.clear();
    } else {
      cur += c;
    }
  }
  if (!cur.empty()) out.push_back(cur);
  return out;
}

bool isDigits(const std::string& s, size_t from) {
  if (from >= s.size()) return false;
  for (size_t i = from; i < s.size(); i++)
    if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
  return true;
}

// SHA / MD5 token to its canonical hash name, or "" when the token names no hash.
std::string hashOf(const std::string& tok) {
  if (tok == "SHA") return "SHA-1";
  if (tok == "AEAD" || tok.empty()) return "";
  if (tok == "MD5") return "MD5";
  if (startsWith(tok, "SHA") && isDigits(tok, 3)) return "SHA-" + tok.substr(3);
  // Anything else in the last position (CCM, GCM, POLY1305) is kept as written rather than dropped.
  // src/suites.js drops it instead, so this is the one place the two splitters disagree today: the
  // parity test names that case (KNOWN_SPLITTER_DIVERGENCES) instead of hiding it.
  return tok;
}

bool isKex(const std::string& t) {
  return t == "ECDHE" || t == "DHE" || t == "EDH" || t == "ECDH" || t == "DH" || t == "ADH" || t == "AECDH";
}
bool isAuth(const std::string& t) { return t == "RSA" || t == "ECDSA" || t == "DSS" || t == "DSA"; }

bool bulkStart(const std::string& t) {
  static const char* k[] = {"AES", "3DES", "DES", "RC4", "CAMELLIA", "CHACHA20", "SEED", "IDEA", "ARIA", "NULL"};
  for (auto w : k)
    if (startsWith(t, w)) return true;
  return false;
}
bool suiteStart(const std::string& t) {
  static const char* k[] = {"ECDHE-", "DHE-", "EDH-", "ECDH-", "DH-", "ADH-", "AECDH-", "DES-CBC3-", "RC4-", "SEED-", "IDEA-"};
  for (auto w : k)
    if (startsWith(t, w)) return true;
  if (startsWith(t, "AES") && t.size() > 3 && std::isdigit(static_cast<unsigned char>(t[3]))) return true;
  if (startsWith(t, "CAMELLIA")) return true;
  return false;
}

// AES-128 / AES128 -> AES-128, 3DES / DES-CBC3 -> as written; "" when nothing matches.
std::string bulkOf(const std::string& joined) {
  std::vector<std::string> toks = splitTokens(joined);
  for (size_t i = 0; i < toks.size(); i++) {
    const std::string& t = toks[i];
    if (t == "AES" && i + 1 < toks.size() && isDigits(toks[i + 1], 0)) return "AES-" + toks[i + 1];
    if (startsWith(t, "AES") && isDigits(t, 3)) return "AES-" + t.substr(3);
    if (t == "3DES" || t == "DES" || t == "RC4" || t == "CHACHA20" || t == "SEED" || t == "IDEA" || t == "ARIA") return t;
    if (t == "DES" && i + 1 < toks.size() && toks[i + 1] == "CBC3") return "DES-CBC3";
    if (startsWith(t, "CAMELLIA")) return t;
    if (t == "NULL") return "NULL";
  }
  return "";
}

}  // namespace

std::vector<std::pair<std::string, std::string>> expand(const std::string& name) {
  const std::string n = upper(name);
  const std::string flat = flatOf(n);

  // <hash>WITH<signature>[ENCRYPTION]
  {
    size_t withAt = flat.find("WITH");
    if (withAt != std::string::npos) {
      std::string head = flat.substr(0, withAt), tail = flat.substr(withAt + 4);
      bool enc = tail.size() > 10 && tail.compare(tail.size() - 10, 10, "ENCRYPTION") == 0;
      if (enc) tail = tail.substr(0, tail.size() - 10);
      std::string h = hashOf(head);
      if (!h.empty() && (tail == "RSA" || tail == "ECDSA" || tail == "DSA") && head != "ECDSA") {
        return {{tail, "signature"}, {h, "hash"}};
      }
      if (head == "ECDSA" && tail.rfind("SHA", 0) == 0) {
        std::string h2 = hashOf(tail);
        if (!h2.empty()) return {{"ECDSA", "signature"}, {h2, "hash"}};
      }
    }
  }

  const bool iana = startsWith(n, "TLS_") || startsWith(n, "SSL_");
  if (!iana && !suiteStart(n)) return {{name, ""}};

  std::vector<std::string> toks = splitTokens(iana ? n.substr(4) : n);
  std::vector<std::string> head, tail;
  if (iana) {
    auto it = std::find(toks.begin(), toks.end(), "WITH");
    if (it != toks.end()) {
      head.assign(toks.begin(), it);
      tail.assign(it + 1, toks.end());
    } else {
      tail = toks;  // TLS 1.3 style: the key exchange is the group, not the suite name
    }
  } else {
    size_t i = toks.size();
    for (size_t k = 0; k < toks.size(); k++)
      if (bulkStart(toks[k])) { i = k; break; }
    head.assign(toks.begin(), toks.begin() + i);
    tail.assign(toks.begin() + i, toks.end());
  }

  std::vector<std::pair<std::string, std::string>> out;
  bool kexFound = false;
  for (const auto& t : head)
    if (isKex(t)) { out.push_back({t == "EDH" ? "DHE" : t, "kex"}); kexFound = true; }
  for (const auto& t : head)
    if (isAuth(t)) out.push_back({t == "DSS" ? "DSA" : t, kexFound ? "signature" : "kex"});
  if (!iana && !kexFound) out.push_back({"RSA", "kex"});  // OpenSSL naming: no kex token means static RSA

  std::string joined;
  for (size_t i = 0; i < tail.size(); i++) joined += (i ? "-" : "") + tail[i];
  std::string bulk = bulkOf(joined);
  if (!bulk.empty()) out.push_back({bulk, "encryption"});
  if (!tail.empty()) {
    std::string h = hashOf(tail.back());
    if (!h.empty()) out.push_back({h, "hash"});
  }
  std::vector<std::pair<std::string, std::string>> kept;
  for (auto& p : out)
    if (!p.first.empty()) kept.push_back(p);
  if (kept.empty()) return {{name, ""}};
  return kept;
}

}  // namespace tahsin
