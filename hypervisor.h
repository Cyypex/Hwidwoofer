#pragma once
#include "utils.h"
#include <string>

struct HypervisorProbe {
    bool cpuVtx;
    bool cpuAmdV;
    bool eptSupport;
    bool nptSupport;
    bool vmxInBios;
    bool hyperVOn;
    bool virtualizationBased;   // Microsoft VBS/HVCI live
    bool unrestrictedGuest;
    std::wstring cpuVendor;
    std::wstring cpuBrand;
    std::wstring verdict;
    std::wstring verdictColor;
    std::wstring recommendation;
};

HypervisorProbe ProbeHypervisor();
void HypervisorExplain(LogFn log);
