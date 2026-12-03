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

static Pat R_RSA, R_ECC, R_DH, R_DSA, R_MD5, R_SHA1, R_HMACMD5, R_HMACSHA1, R_3DES, R_DES, R_TLSOLD, R_PQC, R_PRE, R_HYB, R_STATIC, R_JWTNONE, R_SSHOLD;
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
  R_HMACMD5 = compile("hmac[- ]?md-?5");
  R_HMACSHA1 = compile("hmac[- ]?sha-?1([^0-9]|$)");
  // Two rules, as in JS: the 3DES rule has no boundaries (so "3deshmac" is still 3DES), the bare
  // DES/RC4 rule does, so it cannot fire inside a longer name.
  R_3DES = compile("(3des|tdea|triple-?des|des-?ede|cbc3)");
  R_DES = compile("(^|[^a-z])(des|rc4|rc2|arcfour|blowfish)([^a-z]|$)");
  R_JWTNONE = compile("jwt[^a-z]none|(^|[^a-z])none[^a-z]jwt");
  R_SSHOLD = compile("(^|[^a-z])ssh-(rsa|dss)([^a-z]|$)");
  R_TLSOLD = compile("(ssl[- ]?v?[23]([^0-9]|$)|tls[- ]?v?1([^0-9.]|$|\\.[01]([^0-9.]|$)))");
  R_OK[0] = compile("aes[- ]?128");
  R_OK[1] = compile("(aes[- ]?(192|256)|chacha20|mgf1|[a-z0-9]kdf|kdf[0-9-]|sha-?(256|384|512)|sha-?3|sha3|hmac|hkdf|argon2|pbkdf2|shake)");
  R_OK[2] = compile("tls[- ]?v?1\\.[23]");
  // Final-standard names only: Kyber, Dilithium and SPHINCS+ are pre-standard (R_PRE), matching the JS rule
  // set, where the pqc rule does not contain them. Counting them as pqc is what made the wasm disagree.
  R_PQC = compile("(ml-?kem|ml-?dsa|slh-?dsa|xmss|hss[\\/_ -]?lms|lms[\\/_ -]?(sha|m32)|hss[\\/_ -]?(sha|lms)|falcon|fn-?dsa|hqc|sntrup)");
  R_PRE = compile("(kyber|dilithium|sphincs)");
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
// maskLonger(), mirroring src/core.js: a longer name that contains a short weak token is folded to one
// token first, so the short rule cannot fire inside it. "HMAC-MD5" is not a bare MD5, "3DES" is not DES.
static int optsep(const u8* t, int len, int i) { return (i < len && (t[i] == '-' || t[i] == ' ')) ? 1 : 0; }
static int mHmacMd5(const u8* t, int len, int i) {
  if (!lit(t, len, i, "hmac")) return 0;
  int j = i + 4; j += optsep(t, len, j);
  if (!lit(t, len, j, "md")) return 0; j += 2; j += optsep(t, len, j);
  return (j < len && t[j] == '5') ? j + 1 - i : 0;
}
static int mHmacSha1(const u8* t, int len, int i) {
  if (!lit(t, len, i, "hmac")) return 0;
  int j = i + 4; j += optsep(t, len, j);
  if (!lit(t, len, j, "sha")) return 0; j += 3; j += optsep(t, len, j);
  if (j < len && t[j] == '1' && !(j + 1 < len && isd(t[j + 1]))) return j + 1 - i;
  return 0;
}
static int mSoft3(const u8* t, int len, int i) {
  if (i < len && t[i] == '2') {
    int k = i + 1; k += optsep(t, len, k);
    if (lit(t, len, k, "key")) { k += 3; k += optsep(t, len, k); if (lit(t, len, k, "3des")) return k + 4 - i; }
  }
  if (lit(t, len, i, "3des")) return 4;
  if (lit(t, len, i, "tdea")) return 4;
  if (lit(t, len, i, "triple")) { int k = i + 6; k += optsep(t, len, k); if (lit(t, len, k, "des")) return k + 3 - i; }
  if (lit(t, len, i, "des")) {
    int k = i + 3; k += optsep(t, len, k);
    if (lit(t, len, k, "ede")) { k += 3; if (k < len && t[k] == '3') k++; return k - i; }
    if (lit(t, len, k, "cbc3")) return k + 4 - i;
  }
  return 0;
}
typedef int (*Matcher)(const u8*, int, int);
static int applyMask(const u8* in, int len, u8* out, int cap, Matcher fn, const char* rep) {
  int n = 0, i = 0;
  while (i < len) {
    int m = fn(in, len, i);
    if (m > 0) { for (int k = 0; rep[k] && n < cap; k++) out[n++] = (u8)rep[k]; i += m; }
    else { if (n < cap) out[n++] = in[i]; i++; }
  }
  return n;
}
static u8 mask1[4096], mask2[4096], mask3[4096];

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
    // Rule matching runs on the masked copy; rsaSize() below reads the unmasked text, as in JS.
    int n1 = applyMask(text, tl, mask1, 4000, mHmacMd5, "hmacmd5");
    int n2 = applyMask(mask1, n1, mask2, 4000, mHmacSha1, "hmacsha1");
    int mtl = applyMask(mask2, n2, mask3, 4000, mSoft3, "tripledes");
    const u8* mtext = mask3;
    bool rsa = search(R_RSA, mtext, mtl), ecc = search(R_ECC, mtext, mtl), dh = search(R_DH, mtext, mtl), dsa = search(R_DSA, mtext, mtl);
    bool md5 = search(R_MD5, mtext, mtl), sha1 = search(R_SHA1, mtext, mtl), des = search(R_DES, mtext, mtl) || search(R_3DES, mtext, mtl), old = search(R_TLSOLD, mtext, mtl), jwtnone = search(R_JWTNONE, mtext, mtl), sshold = search(R_SSHOLD, mtext, mtl);
    bool hmacmd5 = search(R_HMACMD5, mtext, mtl), hmacsha1 = search(R_HMACSHA1, mtext, mtl);
    bool ok = search(R_OK[0], mtext, mtl) || search(R_OK[1], mtext, mtl) || search(R_OK[2], mtext, mtl);
    bool pqc = search(R_PQC, mtext, mtl);
    // A pre-standard name (Kyber/Dilithium/SPHINCS+) is never counted as pqc: it is review, so it cannot
    // report an asset as done or raise the readiness percentage. Mirrors classify0() in src/core.js.
    bool pre = search(R_PRE, mtext, mtl);
    bool vuln = rsa || ecc || dh || dsa, weak = md5 || sha1 || des || old || jwtnone || sshold || hmacmd5 || hmacsha1;
    if (!(vuln || weak || ok || pqc || pre)) return jwtnone ? 5 : 0;
    if ((pqc || pre) && vuln) return search(R_HYB, mtext, mtl) ? 3 : 0;
    if (weak) return 5;
    if (vuln) { int n = rsaSize(text, tl); return (n && n < 2048) ? 5 : 4; }
    if (pre && !pqc) return 0;
    if (pqc) return 2;
    return 1;
  }
}
