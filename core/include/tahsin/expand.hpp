// Splitting composite algorithm names (cipher suites, signature algorithms) into their parts.
// Mirrors expand() in python/tahsin/algorithms.py so the two paths agree on what a name means.
#pragma once
#include <string>
#include <utility>
#include <vector>

namespace tahsin {

// Returns [(component, role)] where role is "kex", "signature", "encryption", "hash" or "".
// A name that is not composite comes back as itself with an empty role.
std::vector<std::pair<std::string, std::string>> expand(const std::string& name);

}  // namespace tahsin
