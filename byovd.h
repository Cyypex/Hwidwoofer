#pragma once
#include "utils.h"
#include <string>
#include <vector>

struct VulnDriver {
    std::wstring name;
    std::wstring filename;
    std::wstring vendor;
    std::wstring primitive;   // "arbitrary r/w", "map phys mem", "io port"
    std::wstring sysPath;
    bool installed;
    bool inBlocklist;
};

struct ByovdProbe {
    std::vector<VulnDriver> drivers;
    int availableCount;
    bool anyUsable;
    bool microsoftBlocklistActive;
    std::wstring windowsBuild;
    std::wstring verdict;
    std::wstring verdictColor;
};

ByovdProbe ProbeByovd();
void ByovdExplain(LogFn log);
