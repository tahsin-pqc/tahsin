# tahsin-core-wasm

The reader half of Tahsin in Rust: `src/parsers.js` and `src/core.js` compiled to WebAssembly.

- `src/engine.rs` — a small backtracking matcher for the JavaScript regex dialect the readers already
  use, so every pattern is compiled from its original source text. Two alternative backends
  (`backend-regex`, `backend-regex-lite`) exist for the size and parity comparison.
- `src/json.rs` — the JSON reader for the document boundary.
- `src/parsers.rs` — CycloneDX CBOM (both dialects), nmap XML, testssl JSON and text, openssl/sslscan
  text, JWKS, the JWT audit, plain lists, input hygiene.
- `src/core.rs` — the rule table, `classify`, and the CBOM walk.
- `src/lib.rs` — the C ABI: `alloc`, `parse_source`, `classify`, `core_parse`, `plain_list`, `result_ptr`.

X.509 PEM and the TLS/SSH config readers are not here; `parse_source` returns `mode: "delegate"` for a
PEM and the JavaScript side keeps reading it.

Build and check:

    cargo build --release --target wasm32-unknown-unknown
    cargo run --release --bin check          # compiles every pattern on the host, one input per entry point

Measurements, parity numbers and the open decisions: `../../RUST-CORE-NOTES.md`.
