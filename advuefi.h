#pragma once
#include "utils.h"
#include <string>
#include <vector>

enum class BiosStack {
    Unknown,
    InsydeH2O,
    AmiAptio,
    PhoenixSct,
    Other
};

struct AdvUefiProbe {
    BiosStack stack = BiosStack::Unknown;
    std::wstring vendorString;
    std::wstring biosVersion;
    std::wstring secureBoot;
    bool secureBootEnabled = false;
    bool uefiMode = true;
    std::wstring modelHint;
    std::wstring workflow;     // short name of the path to take
    std::wstring instructions; // multi-line instructions for user
};

struct UsbCandidate {
    wchar_t letter;
    std::wstring label;
    std::wstring fs;
    unsigned long long bytes;
    bool fat32;
    bool removable;
};

AdvUefiProbe ProbeAdvUefi();
std::vector<UsbCandidate> EnumerateUsbTargets();
bool PrepareUefiBootUsb(wchar_t driveLetter, const AdvUefiProbe& p, LogFn log);
