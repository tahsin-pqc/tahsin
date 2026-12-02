// Tahsin classification core in freestanding C++ (no libc, no STL). Built to WebAssembly.
// Mirrors classify0 / weakRsaSize / HYBRID in src/core.js; tests/wasm.test.js checks parity on real corpora.
// A tiny backtracking matcher runs the SAME pattern strings as the JS rules, so the two stay comparable.
typedef unsigned char u8;
enum { N_CHAR, N_CLASS, N_BOL, N_EOL, N_ANY, N_GROUP };
struct Node { u8 type; u8 c; short cls; short next; short alt[32]; u8 nalt; int mn, mx; };
static Node nodes[1600]; static int nn = 0;
static bool classes[200][256]; static int ncls = 0;
struct Pat { short root; };

static int newNode(u8 t) { Node& n = nodes[nn]; n.type = t; n.c = 0; n.cls = -1; n.next = -1; n.nalt = 0; n.mn = 1; n.mx = 1; return nn++; }
static const char* P; static int pp;
static int parseSeq();
static int parseGroup() { // after '('
  int g = newNode(N_GROUP);
  while (true) {
    nodes[g].alt[nodes[g].nalt++] = (short)parseSeq();
    if (P[pp] == '|') { pp++; continue; }
    break;
  }
  if (P[pp] == ')') pp++;
  if (P[pp] == '?') { pp++; nodes[g].alt[nodes[g].nalt++] = -1; }
  return g;
}
static int parseSeq() {
  int first = -1, last = -1;
  while (P[pp] && P[pp] != '|' && P[pp] != ')') {
    int n;
    char ch = P[pp];
    if (ch == '(') { pp++; n = parseGroup(); }
    else if (ch == '[') {
      pp++; n = newNode(N_CLASS); int ci = ncls++; nodes[n].cls = (short)ci; bool neg = false;
      if (P[pp] == '^') { neg = true; pp++; }
      bool set[256]; for (int i = 0; i < 256; i++) set[i] = false;
      bool firstItem = true;
      while (P[pp] && (P[pp] != ']' || false)) {
        u8 a = (u8)P[pp++];
        if (P[pp] == '-' && P[pp + 1] && P[pp + 1] != ']') { u8 b = (u8)P[pp + 1]; pp += 2; for (int x = a; x <= b; x++) set[x] = true; }
        else set[a] = true;
        firstItem = false;
      }
      (void)firstItem; pp++;
      for (int i = 0; i < 256; i++) classes[ci][i] = neg ? !set[i] : set[i];
    }
    else if (ch == '^') { pp++; n = newNode(N_BOL); }
    else if (ch == '$') { pp++; n = newNode(N_EOL); }
    else if (ch == '.') { pp++; n = newNode(N_ANY); }
    else if (ch == '\\') {
      pp++; char e = P[pp++];
      if (e == 'd') { n = newNode(N_CLASS); int ci = ncls++; nodes[n].cls = (short)ci; for (int i = 0; i < 256; i++) classes[ci][i] = (i >= '0' && i <= '9'); }
      else { n = newNode(N_CHAR); nodes[n].c = (u8)e; }
    }
    else { pp++; n = newNode(N_CHAR); nodes[n].c = (u8)ch; }
    if (nodes[n].type != N_GROUP) {
      if (P[pp] == '?') { pp++; nodes[n].mn = 0; nodes[n].mx = 1; }
      else if (P[pp] == '*') { pp++; nodes[n].mn = 0; nodes[n].mx = 1 << 20; }
      else if (P[pp] == '+') { pp++; nodes[n].mn = 1; nodes[n].mx = 1 << 20; }
    }
    if (first < 0) first = n; else nodes[last].next = (short)n;
    last = n;
  }
  return first;
}
static Pat compile(const char* p) { P = p; pp = 0; int g = newNode(N_GROUP); nodes[g].alt[0] = (short)parseSeq(); nodes[g].nalt = 1; Pat r; r.root = (short)g; return r; }

static const u8* S; static int SL;
struct Cont { short node; Cont* up; };
static bool m(int node, int pos, Cont* k);
static bool done(int pos, Cont* k) { if (!k) return true; return m(k->node, pos, k->up); }
static bool one(const Node& n, int pos) {
  if (pos >= SL) return false;
  switch (n.type) { case N_CHAR: return S[pos] == n.c; case N_CLASS: return classes[n.cls][S[pos]]; case N_ANY: return true; }
  return false;
}
static bool m(int node, int pos, Cont* k) {
  if (node < 0) return done(pos, k);
  const Node& n = nodes[node];
  switch (n.type) {
    case N_BOL: return pos == 0 && m(n.next, pos, k);
    case N_EOL: return pos == SL && m(n.next, pos, k);
    case N_GROUP: { Cont c = { n.next, k }; for (int i = 0; i < n.nalt; i++) if (m(n.alt[i], pos, &c)) return true; return false; }
    default: {
      int cnt = 0; while (cnt < n.mx && one(n, pos + cnt)) cnt++;
      for (int i = cnt; i >= n.mn; i--) if (m(n.next, pos + i, k)) return true;
      return false;
    }
  }
}
static bool search(Pat p, const u8* s, int len) { S = s; SL = len; for (int st = 0; st <= len; st++) if (m(p.root, st, 0)) return true; return false; }

static Pat R_RSA, R_ECC, R_DH, R_DSA, R_MD5, R_SHA1, R_DES, R_TLSOLD, R_PQC, R_HYB, R_STATIC, R_JWTNONE, R_SSHOLD;
static Pat R_OK[4];
static bool inited = false;
static void init() {
  if (inited) return; inited = true;
  R_RSA = compile("((^|[^a-z])rsa|withrsa)");
  R_ECC = compile("(ecdsa|ecdh|ecdhe|eddsa|ed25519|ed448|x25519|x448|curve25519|curve448|sm2|elgamal|ecies|secp\\d|prime256|nist-?p|(^|[^a-z])p-?(256|384|521)|brainpool|ecpublickey|(^|[^a-z])ec(-|$| ))");
  R_DH = compile("(^|[^a-z])(dhe?|ffdhe\\d*|diffie)([^a-z]|$)");
  R_DSA = compile("(^|[^a-z-])dsa([^a-z]|$)");
  R_MD5 = compile("(^|[^a-z])md-?[245]([^0-9]|$)");
  R_SHA1 = compile("(^|[^a-z])sha-?1([^0-9]|$)");
  R_DES = compile("(^|[^a-z])(3des|des|tdea|triple-?des|rc4|rc2|arcfour|blowfish)([^a-z]|$)");
  R_JWTNONE = compile("jwt[^a-z]none|(^|[^a-z])none[^a-z]jwt");
  R_SSHOLD = compile("(^|[^a-z])ssh-(rsa|dss)([^a-z]|$)");
  R_TLSOLD = compile("(ssl[- ]?v?[23]([^0-9]|$)|tls[- ]?v?1([^0-9.]|$|\\.[01]([^0-9.]|$)))");
  R_OK[0] = compile("aes[- ]?128");
  R_OK[1] = compile("(aes[- ]?(192|256)|chacha20|mgf1|[a-z0-9]kdf|kdf[0-9-]|sha-?(256|384|512)|sha-?3|sha3|hmac|hkdf|argon2|pbkdf2|shake)");
  R_OK[2] = compile("tls[- ]?v?1\\.[23]");
  R_PQC = compile("(ml-?kem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|xmss|hss[\\/_ -]?lms|lms[\\/_ -]?(sha|m32)|hss[\\/_ -]?(sha|lms)|falcon|fn-?dsa|hqc|sntrup)");
  R_HYB = compile("((x25519|x448|secp\\d+r1|p-?256|p-?384|p-?521|curve25519|sntrup\\d*|ed25519|ecdsa|rsa)[-_ ]?(ml-?kem|mlkem|kyber|ml-?dsa|mldsa|dilithium)|(ml-?kem|mlkem|kyber)\\d*[-_ ]?(x25519|x448|secp\\d+r1|p-?256|p-?384|ecdh)|mlkem\\d+x25519|sntrup\\d+x25519)");
  R_STATIC = compile("^[ \t\r\n\f\v]*(aes|camellia|aria|seed)[0-9]*(-gcm)?-sha[0-9]*[ \t\r\n\f\v]*$");
}
static bool isd(u8 c) { return c >= '0' && c <= '9'; }
static bool lit(const u8* t, int len, int i, const char* w) { int j = 0; while (w[j]) { if (i + j >= len || t[i + j] != (u8)w[j]) return false; j++; } return true; }
static int runExact(const u8* t, int len, int j) { int L = 0; while (j + L < len && isd(t[j + L])) L++; return (L >= 3 && L <= 5) ? L : 0; }
static int num(const u8* t, int j, int L) { int v = 0; for (int i = 0; i < L; i++) v = v * 10 + (t[j + i] - '0'); return v; }
// Mirrors rsaSize(): first regex that matches decides; size must be 384..16384 else 0.
static int rsaSize(const u8* t, int len) {
  for (int i = 0; i < len; i++) if (lit(t, len, i, "rsa")) {
    int j = i + 3; if (j < len && (t[j] == '-' || t[j] == ' ')) { int L = runExact(t, len, j + 1); if (L) { int n = num(t, j + 1, L); return (n >= 384 && n <= 16384) ? n : 0; } }
    int L = runExact(t, len, j); if (L) { int n = num(t, j, L); return (n >= 384 && n <= 16384) ? n : 0; }
  }
  for (int s = 0; s < len; s++) if (isd(t[s])) {
    int run = 0; while (s + run < len && isd(t[s + run])) run++;
    for (int L = (run < 5 ? run : 5); L >= 3; L--) {
      int a = s + L;
      if (a < len && (t[a] == '-' || t[a] == ' ') && lit(t, len, a + 1, "bit")) { int n = num(t, s, L); return (n >= 384 && n <= 16384) ? n : 0; }
      if (lit(t, len, a, "bit")) { int n = num(t, s, L); return (n >= 384 && n <= 16384) ? n : 0; }
    }
  }
  for (int s = 0; s < len; s++) {
    int e = -1; if (lit(t, len, s, "pke")) e = s + 3; else if (lit(t, len, s, "rsaencryption")) e = s + 13; else if (lit(t, len, s, "key")) e = s + 3;
    if (e < 0) continue;
    int c = 0; while (e + c < len && (t[e + c] == ' ' || t[e + c] == '-')) c++;
    if (c < 1 || c > 3) continue;
    int L = runExact(t, len, e + c); if (L) { int n = num(t, e + c, L); return (n >= 384 && n <= 16384) ? n : 0; }
  }
  return 0;
}
static u8 buf[4096], buf2[4096];
extern "C" {
  u8* input() { return buf; }
  // 0 review, 1 ok, 2 pqc, 3 hybrid, 4 vulnerable, 5 weak
  int classify(int len) {
    init(); if (len < 0 || len > 4000) return 6; // 6 = input too long for the fixed buffer (JS has no such limit)
    // lowercase copy and '_' -> '-' copy (JS norm)
    static u8 low[4096], t[4096];
    for (int i = 0; i < len; i++) { u8 c = buf[i]; if (c >= 'A' && c <= 'Z') c += 32; low[i] = c; t[i] = (c == '_') ? '-' : c; }
    int tl = len; const u8* text = t;
    // static-RSA OpenSSL suite names are prefixed before classification
    if (search(R_STATIC, low, len)) { const char* pre = "rsa key exchange "; int pl = 17; for (int i = 0; i < len && i + pl < 4000; i++) buf2[pl + i] = t[i]; for (int i = 0; i < pl; i++) buf2[i] = (u8)pre[i]; tl = len + pl; text = buf2; }
    bool rsa = search(R_RSA, text, tl), ecc = search(R_ECC, text, tl), dh = search(R_DH, text, tl), dsa = search(R_DSA, text, tl);
    bool md5 = search(R_MD5, text, tl), sha1 = search(R_SHA1, text, tl), des = search(R_DES, text, tl), old = search(R_TLSOLD, text, tl), jwtnone = search(R_JWTNONE, text, tl), sshold = search(R_SSHOLD, text, tl);
    bool ok = search(R_OK[0], text, tl) || search(R_OK[1], text, tl) || search(R_OK[2], text, tl);
    bool pqc = search(R_PQC, text, tl);
    bool vuln = rsa || ecc || dh || dsa, weak = md5 || sha1 || des || old || jwtnone || sshold;
    if (!(vuln || weak || ok || pqc)) return jwtnone ? 5 : 0;
    if (pqc && vuln) return search(R_HYB, text, tl) ? 3 : 0;
    if (weak) return 5;
    if (vuln) { int n = rsaSize(text, tl); return (n && n < 2048) ? 5 : 4; }
    if (pqc) return 2;
    return 1;
  }
}
