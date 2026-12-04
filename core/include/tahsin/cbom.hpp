// One asset as the CBOM document states it.
#pragma once
#include <string>
#include <vector>

#include "tahsin/json.hpp"

namespace tahsin {

struct CbomAsset {
  std::string name;
  std::string ref;
  std::string type;          // CycloneDX component type
  std::string assetType;     // algorithm | certificate | related-crypto-material | protocol
  std::string primitive;     // pke | signature | key-agree | hash | block-cipher | ...
  std::string function;      // cryptoFunction when the document names one
  std::string parameterSet;  // key size or parameter set, as written
  std::string mode;
  std::string classicalSecurity;
  std::string role;          // kex | signature | encryption | hash when the name was composite
  std::string location;      // first evidence occurrence, when present
};

std::vector<CbomAsset> readCbom(const std::string& text, std::string* error, const Limits& limits = Limits());

}  // namespace tahsin
