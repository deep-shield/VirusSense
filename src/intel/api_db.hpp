#pragma once
// WinAPI intelligence: weighted suspicious imports with capability tags.
// Tags feed the behavioral rule engine (intel/rule_db).
#include <string>
#include <vector>

namespace vs {

struct ApiInfo {
    const char* name;
    int weight;
    const char* tag;
    const char* why;
};

const std::vector<ApiInfo>& apiTable();

// Case-insensitive lookup; tolerates A/W suffixes (CreateFileW -> CreateFile).
const ApiInfo* lookupApi(const std::string& name);

} // namespace vs
