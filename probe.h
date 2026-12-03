#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct SurfaceStatus {
    std::wstring name;
    std::wstring current;
    bool present;
    bool supported;
    std::wstring note;
};

struct VanguardCheck {
    std::wstring name;
    bool good;
    std::wstring detail;
};

struct DiskSpec {
    std::wstring model;
    std::wstring serial;
    std::wstring interfaceType;
    std::wstring sizeGB;
    std::wstring firmware;
};

struct NetAdapter {
    std::wstring name;
    std::wstring mac;
    std::wstring type;
    std::wstring speed;
};

struct VolumeSpec {
    std::wstring letter;
    std::wstring label;
    std::wstring fs;
    std::wstring serialHex;
    std::wstring sizeGB;
};

struct MonitorSpec {
    std::wstring instance;
    std::wstring manufacturer;
    std::wstring product;
    std::wstring serial;
};

struct MemoryStick {
    std::wstring slot;
    std::wstring manufacturer;
    std::wstring partNo;
    std::wstring serial;
    std::wstring sizeMB;
    std::wstring speed;
};

struct ProbeResult {
    std::wstring manufacturer;
    std::wstring product;
    std::wstring baseboard;
    std::wstring baseboardManufacturer;
    std::wstring baseboardSerial;
    std::wstring systemSerial;
    std::wstring systemUuid;
    std::wstring systemSku;
    std::wstring assetTag;
    std::wstring bios;
    std::wstring biosVendor;
    std::wstring biosVersion;
    std::wstring biosRelease;
    std::wstring cpu;
    std::wstring cpuCores;
    std::wstring cpuLogical;
    std::wstring cpuId;
    std::wstring chassis;
    std::wstring chassisSerial;
    std::wstring arch;
    std::wstring os;
    std::wstring osBuild;
    std::wstring productId;
    std::wstring machineGuid;
    std::wstring installDate;
    std::wstring tpm;
    std::wstring tpmManufacturer;
    std::wstring tpmVersion;
    std::wstring secureBoot;
    std::wstring hostname;
    std::wstring username;
    std::wstring totalMemGB;
    bool isLaptop = false;

    std::vector<DiskSpec> disks;
    std::vector<NetAdapter> adapters;
    std::vector<VolumeSpec> volumes;
    std::vector<MonitorSpec> monitors;
    std::vector<std::wstring> gpus;
    std::vector<MemoryStick> memory;

    std::vector<SurfaceStatus> surfaces;
    std::vector<VanguardCheck> vanguard;
    int supportedCount = 0;
    int totalCount = 0;
    std::wstring verdict;
    std::wstring verdictColor;
    std::wstring vanguardVerdict;
    std::wstring vanguardColor;
};

ProbeResult ProbeMachine();
