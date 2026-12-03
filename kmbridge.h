#pragma once
#include <windows.h>
#include <string>

struct KmStatus {
    bool present;
    bool storageFilterAttached;
    bool smbiosPatched;
    unsigned long diskIntercepts;
    std::string currentDiskSerial;
    std::string currentSystemSerial;
};

KmStatus KmProbe();
// Return Win32 error (0 = ok). Non-zero exposes WHY the kernel refused, instead
// of a silent bool false.
DWORD KmPushDiskSerial(const std::string& serial);
DWORD KmPushSmbios(const std::string& sysSerial, const std::string& boardSerial, const std::string& uuid);
