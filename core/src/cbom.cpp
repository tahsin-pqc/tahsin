// CycloneDX CBOM reader for the Tahsin core.
// Reads what the document actually says and nothing more: name, primitive, function,
// parameter set and the first evidence location. No guessing, no invented coverage.
#include <cctype>
#include <map>
#include <string>
#include <vector>

#include "tahsin/cbom.hpp"
#include "tahsin/expand.hpp"
#include "tahsin/json.hpp"

namespace tahsin {

namespace {
void emitExpanded(const std::string& name, const CbomAsset& base, std::vector<CbomAsset>* out) {
  for (const auto& part : expand(name)) {
    CbomAsset a = base;
    a.name = part.first;
    a.role = part.second;
    out->push_back(a);
  }
}
}  // namespace

std::vector<CbomAsset> readCbom(const std::string& text, std::string* error, const Limits& limits) {
  std::vector<CbomAsset> out;
  ValuePtr root;
  try {
    root = parseJson(text, limits);
  } catch (const LimitError& e) {
    if (error) *error = std::string("limit-exceeded: ") + e.what();
    return out;
  } catch (const std::exception& e) {
    if (error) *error = std::string("not-json: ") + e.what();
    return out;
  }
  if (!root || !root->isObject()) {
    if (error) *error = "not-json-object";
    return out;
  }
  ValuePtr comps = root->get("components");
  if (!comps || !comps->isArray()) {
    if (error) *error = "no-components";
    return out;
  }
  // bom-ref -> component, so certificate assets can name the algorithm they point at.
  std::map<std::string, ValuePtr> byRef;
  for (const auto& c : comps->arr)
    if (c && c->isObject()) {
      std::string ref = c->getString("bom-ref");
      if (!ref.empty()) byRef[ref] = c;
    }
  auto nameOfRef = [&](const std::string& ref) -> std::string {
    auto it = byRef.find(ref);
    return it == byRef.end() ? std::string() : it->second->getString("name");
  };

  for (const auto& c : comps->arr) {
    if (!c || !c->isObject()) continue;
    // Same rule as the Python and JS parsers: a component without cryptoProperties is not
    // a cryptographic asset in this document and is skipped, not guessed at.
    ValuePtr cp0 = c->get("cryptoProperties");
    if (!cp0 || !cp0->isObject()) continue;
    CbomAsset a;
    a.name = c->getString("name");
    if (a.name.empty()) continue;
    a.assetType = cp0->getString("assetType");
    // Only the three asset types the analysis understands. Key material, implementation and the
    // rest are not assets here, and the Python parser skips them too.
    if (!a.assetType.empty() && a.assetType != "algorithm" && a.assetType != "certificate" && a.assetType != "protocol")
      continue;
    a.ref = c->getString("bom-ref");
    a.type = c->getString("type");
    ValuePtr cp = c->get("cryptoProperties");
    if (cp && cp->isObject()) {
      ValuePtr ap = cp->get("algorithmProperties");
      if (ap && ap->isObject()) {
        a.primitive = ap->getString("primitive");
        a.function = ap->getString("cryptoFunction");
        a.parameterSet = ap->getString("parameterSetIdentifier");
        a.mode = ap->getString("mode");
        a.classicalSecurity = ap->getString("classicalSecurityLevel");
      }
    }
    // A certificate names the algorithm that signed it and the key it carries, through bom-refs.
    // Same rule as the Python parser: follow the reference, fall back to the name written inline.
    if (a.assetType == "certificate") {
      ValuePtr ccp = cp->get("certificateProperties");
      if (ccp && ccp->isObject()) {
        std::string sig = nameOfRef(ccp->getString("signatureAlgorithmRef"));
        if (sig.empty()) sig = ccp->getString("signatureAlgorithm");
        if (sig.empty()) sig = a.name;
        emitExpanded(sig, a, &out);
        std::string pk = nameOfRef(ccp->getString("subjectPublicKeyRef"));
        if (!pk.empty()) emitExpanded(pk, a, &out);
        continue;
      }
    }
    // A protocol asset carries its own name plus the algorithms of its cipher suites,
    // expanded the same way the Python parser does, so the two paths count the same assets.
    if (a.assetType == "protocol") {
      ValuePtr pp = cp->get("protocolProperties");
      if (pp && pp->isObject()) {
        std::string ver = pp->getString("version");
        std::string kind = pp->getString("type");
        for (auto& ch : kind) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        CbomAsset base = a;
        base.name = (kind.empty() ? std::string("TLS") : kind) + " " + ver;
        ValuePtr suites = pp->get("cipherSuites");
        // A protocol with no version line names nothing the analysis can use; its suites are
        // still read, exactly as the Python parser does.
        if (!ver.empty()) out.push_back(base);
        if (suites && suites->isArray())
          for (const auto& cs : suites->arr)
            if (cs && cs->isObject()) emitExpanded(cs->getString("name"), a, &out);
        continue;
      }
    }
    ValuePtr ev = c->get("evidence");
    if (ev && ev->isObject()) {
      ValuePtr occ = ev->get("occurrences");
      if (occ && occ->isArray() && !occ->arr.empty() && occ->arr[0] && occ->arr[0]->isObject())
        a.location = occ->arr[0]->getString("location");
    }
    // An algorithm component keeps the name the document gives it, exactly as the Python parser
    // does; only protocol cipher suites are split into their parts.
    out.push_back(a);
  }
  return out;
}

}  // namespace tahsin
