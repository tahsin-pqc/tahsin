// Splitting composite algorithm names (cipher suites, signature algorithms) into their parts.
// The port of the splitter the site and the CLI run, src/suites.js; core/tests/test_parity_cbom.py
// compares the two name by name, so a name that splits differently here is caught, not assumed away.
#pragma once
#include <string>
#include <utility>
#include <vector>

namespace tahsin {

// Returns [(component, role)] where role is "kex", "signature", "encryption", "hash" or "".
// A name that is not composite comes back as itself with an empty role.
std::vector<std::pair<std::string, std::string>> expand(const std::string& name);

}  // namespace tahsin
