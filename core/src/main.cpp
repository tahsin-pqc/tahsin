// tahsin-core: the command-line face of the engine. Reads a CycloneDX CBOM and prints JSON.
// The JSON contract is the one the browser export uses for the same fields, so the JS and
// C++ paths can be compared field by field instead of drifting apart.
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "tahsin/cbom.hpp"

namespace {

std::string esc(const std::string& s) {
  std::string o;
  for (char c : s) {
    switch (c) {
      case '"': o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n"; break;
      case '\r': o += "\\r"; break;
      case '\t': o += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          o += buf;
        } else {
          o += c;
        }
    }
  }
  return o;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "usage: tahsin-core <cbom.json>\n";
    return 2;
  }
  tahsin::Limits limits;
  std::ifstream in(argv[1], std::ios::binary);
  if (!in) {
    std::cerr << "cannot read " << argv[1] << "\n";
    return 2;
  }
  // Read at most limit+1 bytes so an oversized (or endless) input is never held in memory.
  std::string text(limits.maxInputBytes + 1, '\0');
  in.read(&text[0], static_cast<std::streamsize>(text.size()));
  text.resize(static_cast<size_t>(in.gcount()));
  std::string error;
  auto assets = tahsin::readCbom(text, &error, limits);
  if (!error.empty()) std::cerr << "tahsin-core: " << error << "\n";

  std::cout << "{\n  \"tool\": \"tahsin-core\",\n  \"schema\": \"cbom-assets/1\",\n";
  std::cout << "  \"input\": \"" << esc(argv[1]) << "\",\n";
  std::cout << "  \"error\": " << (error.empty() ? "null" : "\"" + esc(error) + "\"") << ",\n";
  std::cout << "  \"counts\": { \"total\": " << assets.size() << " },\n";
  std::cout << "  \"assets\": [";
  for (size_t i = 0; i < assets.size(); i++) {
    const auto& a = assets[i];
    std::cout << (i ? "," : "") << "\n    {\"asset\": \"" << esc(a.name) << "\", \"ref\": \"" << esc(a.ref)
              << "\", \"asset_type\": \"" << esc(a.assetType) << "\", \"primitive\": \"" << esc(a.primitive)
              << "\", \"function\": \"" << esc(a.function) << "\", \"parameter_set\": \"" << esc(a.parameterSet)
              << "\", \"role\": \"" << esc(a.role) << "\", \"location\": \"" << esc(a.location) << "\"}";
  }
  std::cout << (assets.empty() ? "" : "\n  ") << "]\n}\n";
  return error.empty() ? 0 : 1;
}
