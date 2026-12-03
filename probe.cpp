#include "probe.h"
#include "kmbridge.h"
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <comdef.h>
#include <Wbemidl.h>
#include <intrin.h>
#include <string>
#include <vector>
#include <ctime>
#include <cstdint>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

static std::wstring ReadSz(HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY h; std::wstring v;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return v;
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(h, name, nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz) {
        v.resize(sz / sizeof(wchar_t));
        RegQueryValueExW(h, name, nullptr, &type, (BYTE*)v.data(), &sz);
        while (!v.empty() && v.back() == L'\0') v.pop_back();
    }
    RegCloseKey(h);
    return v;
}

static bool KeyExists(HKEY root, const wchar_t* sub) {
    HKEY h;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    RegCloseKey(h);
    return true;
}

static bool HasAnySub(HKEY root, const wchar_t* sub) {
    HKEY h;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    wchar_t buf[128]; DWORD sz = 128;
    bool has = (RegEnumKeyExW(h, 0, buf, &sz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS);
    RegCloseKey(h);
    return has;
}

static std::wstring CpuBrand() {
    int regs[4]; char brand[49]{};
    __cpuid(regs, 0x80000000);
    if ((unsigned)regs[0] < 0x80000004) return L"(unknown)";
    for (unsigned i = 0; i < 3; ++i) {
        __cpuid(regs, 0x80000002 + i);
        memcpy(brand + i * 16, regs, 16);
    }
    std::string s(brand);
    while (!s.empty() && s.back() == ' ') s.pop_back();
    std::wstring w(s.begin(), s.end());
    return w;
}

static std::wstring OsBuild() {
    auto name  = ReadSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName");
    auto build = ReadSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuild");
    auto dub   = ReadSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion");
    if (name.empty()) name = L"Windows";
    std::wstring s = name;
    if (!dub.empty()) s += L" " + dub;
    if (!build.empty()) s += L" (build " + build + L")";
    return s;
}

static std::wstring ArchStr() {
    SYSTEM_INFO si{}; GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64: return L"x64";
    case PROCESSOR_ARCHITECTURE_INTEL: return L"x86";
    case PROCESSOR_ARCHITECTURE_ARM64: return L"ARM64";
    case PROCESSOR_ARCHITECTURE_ARM:   return L"ARM";
    }
    return L"unknown";
}

static int CountClass(const GUID* cls) {
    HDEVINFO h = SetupDiGetClassDevsW(cls, nullptr, nullptr, DIGCF_PRESENT);
    if (h == INVALID_HANDLE_VALUE) return 0;
    SP_DEVINFO_DATA d{ sizeof(d) };
    int n = 0;
    while (SetupDiEnumDeviceInfo(h, n, &d)) ++n;
    SetupDiDestroyDeviceInfoList(h);
    return n;
}

struct Wmi {
    IWbemLocator* loc = nullptr;
    IWbemServices* svc = nullptr;
    bool initCom = false;
    bool ok = false;

    Wmi() {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        initCom = SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE;
        CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
            RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
            nullptr, EOAC_NONE, nullptr);
        if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
            IID_IWbemLocator, (void**)&loc))) return;
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
        SysFreeString(ns);
        if (FAILED(hr)) return;
        CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
            RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        ok = true;
    }
    ~Wmi() {
        if (svc) svc->Release();
        if (loc) loc->Release();
        if (initCom) CoUninitialize();
    }

    std::wstring Query1(const wchar_t* wql, const wchar_t* prop) {
        if (!ok) return L"";
        IEnumWbemClassObject* en = nullptr;
        BSTR lang = SysAllocString(L"WQL");
        BSTR q = SysAllocString(wql);
        HRESULT hr = svc->ExecQuery(lang, q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
        SysFreeString(lang); SysFreeString(q);
        if (FAILED(hr) || !en) return L"";
        IWbemClassObject* obj = nullptr; ULONG got = 0;
        std::wstring out;
        if (en->Next(WBEM_INFINITE, 1, &obj, &got) == S_OK && got) {
            VARIANT v; VariantInit(&v);
            if (SUCCEEDED(obj->Get(prop, 0, &v, nullptr, nullptr))) {
                if (v.vt == VT_BSTR && v.bstrVal) out = v.bstrVal;
                else if (v.vt == VT_I4) out = std::to_wstring(v.lVal);
                else if (v.vt == VT_UI4) out = std::to_wstring(v.ulVal);
                else if (v.vt == VT_UI8) out = std::to_wstring(v.ullVal);
                else if (v.vt == VT_BOOL) out = v.boolVal ? L"True" : L"False";
            }
            VariantClear(&v);
            obj->Release();
        }
        en->Release();
        return out;
    }

    template<typename F>
    void QueryEach(const wchar_t* wql, F cb) {
        if (!ok) return;
        IEnumWbemClassObject* en = nullptr;
        BSTR lang = SysAllocString(L"WQL");
        BSTR q = SysAllocString(wql);
        HRESULT hr = svc->ExecQuery(lang, q,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
        SysFreeString(lang); SysFreeString(q);
        if (FAILED(hr) || !en) return;
        IWbemClassObject* obj = nullptr; ULONG got = 0;
        while (en->Next(WBEM_INFINITE, 1, &obj, &got) == S_OK && got) {
            cb(obj);
            obj->Release();
        }
        en->Release();
    }

    static std::wstring Prop(IWbemClassObject* obj, const wchar_t* name) {
        VARIANT v; VariantInit(&v);
        std::wstring out;
        if (SUCCEEDED(obj->Get(name, 0, &v, nullptr, nullptr))) {
            if (v.vt == VT_BSTR && v.bstrVal) out = v.bstrVal;
            else if (v.vt == VT_I4) out = std::to_wstring(v.lVal);
            else if (v.vt == VT_UI4) out = std::to_wstring(v.ulVal);
            else if (v.vt == VT_UI8) out = std::to_wstring(v.ullVal);
            else if (v.vt == VT_BOOL) out = v.boolVal ? L"True" : L"False";
        }
        VariantClear(&v);
        return out;
    }
};

static std::wstring ChassisName(const std::wstring& code) {
    if (code.empty()) return L"(unknown)";
    int c = _wtoi(code.c_str());
    switch (c) {
    case 3:  return L"Desktop";
    case 4:  return L"Low Profile Desktop";
    case 5:  return L"Pizza Box";
    case 6:  return L"Mini Tower";
    case 7:  return L"Tower";
    case 8:  return L"Portable";
    case 9:  return L"Laptop";
    case 10: return L"Notebook";
    case 11: return L"Handheld";
    case 13: return L"All-in-One";
    case 14: return L"Sub Notebook";
    case 15: return L"Space-saving";
    case 16: return L"Lunch Box";
    case 17: return L"Main Server Chassis";
    case 21: return L"Peripheral Chassis";
    case 23: return L"Rack Mount";
    case 30: return L"Tablet";
    case 31: return L"Convertible";
    case 32: return L"Detachable";
    }
    return L"Unknown (" + code + L")";
}

ProbeResult ProbeMachine() {
    ProbeResult r;
    Wmi w;

    r.manufacturer          = w.Query1(L"SELECT Manufacturer FROM Win32_ComputerSystem", L"Manufacturer");
    r.product               = w.Query1(L"SELECT Model FROM Win32_ComputerSystem", L"Model");
    r.systemSku             = w.Query1(L"SELECT SystemSKUNumber FROM Win32_ComputerSystem", L"SystemSKUNumber");
    r.hostname              = w.Query1(L"SELECT DNSHostName FROM Win32_ComputerSystem", L"DNSHostName");
    r.username              = w.Query1(L"SELECT UserName FROM Win32_ComputerSystem", L"UserName");
    r.baseboard             = w.Query1(L"SELECT Product FROM Win32_BaseBoard", L"Product");
    r.baseboardManufacturer = w.Query1(L"SELECT Manufacturer FROM Win32_BaseBoard", L"Manufacturer");
    r.baseboardSerial       = w.Query1(L"SELECT SerialNumber FROM Win32_BaseBoard", L"SerialNumber");

    r.biosVendor   = w.Query1(L"SELECT Manufacturer FROM Win32_BIOS", L"Manufacturer");
    r.biosVersion  = w.Query1(L"SELECT SMBIOSBIOSVersion FROM Win32_BIOS", L"SMBIOSBIOSVersion");
    r.biosRelease  = w.Query1(L"SELECT ReleaseDate FROM Win32_BIOS", L"ReleaseDate");
    r.systemSerial = w.Query1(L"SELECT SerialNumber FROM Win32_BIOS", L"SerialNumber");
    r.bios = r.biosVendor + (r.biosVendor.empty() || r.biosVersion.empty() ? L"" : L" ") + r.biosVersion;

    r.systemUuid = w.Query1(L"SELECT UUID FROM Win32_ComputerSystemProduct", L"UUID");

    r.cpu        = CpuBrand();
    r.cpuCores   = w.Query1(L"SELECT NumberOfCores FROM Win32_Processor", L"NumberOfCores");
    r.cpuLogical = w.Query1(L"SELECT NumberOfLogicalProcessors FROM Win32_Processor", L"NumberOfLogicalProcessors");
    r.cpuId      = w.Query1(L"SELECT ProcessorId FROM Win32_Processor", L"ProcessorId");

    auto ch = w.Query1(L"SELECT ChassisTypes FROM Win32_SystemEnclosure", L"ChassisTypes");
    r.chassis = ChassisName(ch);
    r.chassisSerial = w.Query1(L"SELECT SerialNumber FROM Win32_SystemEnclosure", L"SerialNumber");
    r.assetTag      = w.Query1(L"SELECT SMBIOSAssetTag FROM Win32_SystemEnclosure", L"SMBIOSAssetTag");
    r.isLaptop = (ch == L"8" || ch == L"9" || ch == L"10" || ch == L"11" ||
                  ch == L"14" || ch == L"30" || ch == L"31" || ch == L"32");
    r.arch    = ArchStr();
    r.os      = OsBuild();
    r.osBuild = ReadSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuild");
    r.productId  = ReadSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId");
    r.machineGuid = ReadSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");

    // Total memory
    auto memStr = w.Query1(L"SELECT TotalPhysicalMemory FROM Win32_ComputerSystem", L"TotalPhysicalMemory");
    if (!memStr.empty()) {
        try {
            uint64_t bytes = std::stoull(memStr);
            uint64_t gb = (bytes + (1ULL << 29)) >> 30;
            // Memory uses binary units (SPD reports MiB-aligned capacity); storage
            // columns use decimal GB. Labeling them distinctly avoids operator confusion.
            r.totalMemGB = std::to_wstring(gb) + L" GiB";
        } catch (...) {}
    }

    // Disks
    w.QueryEach(L"SELECT Model,SerialNumber,InterfaceType,Size,FirmwareRevision FROM Win32_DiskDrive",
        [&](IWbemClassObject* obj){
            DiskSpec d;
            d.model         = Wmi::Prop(obj, L"Model");
            d.serial        = Wmi::Prop(obj, L"SerialNumber");
            d.interfaceType = Wmi::Prop(obj, L"InterfaceType");
            d.firmware      = Wmi::Prop(obj, L"FirmwareRevision");
            auto sz = Wmi::Prop(obj, L"Size");
            if (!sz.empty()) {
                try {
                    uint64_t b = std::stoull(sz);
                    d.sizeGB = std::to_wstring(b / 1000000000ULL) + L" GB";
                } catch (...) {}
            }
            // Trim serial whitespace
            while (!d.serial.empty() && (d.serial.back() == L' ' || d.serial.back() == L'\t')) d.serial.pop_back();
            while (!d.serial.empty() && (d.serial.front() == L' ' || d.serial.front() == L'\t')) d.serial.erase(0,1);
            r.disks.push_back(d);
        });

    // Network adapters
    w.QueryEach(L"SELECT Name,MACAddress,AdapterType,Speed,PhysicalAdapter FROM Win32_NetworkAdapter WHERE MACAddress IS NOT NULL",
        [&](IWbemClassObject* obj){
            if (Wmi::Prop(obj, L"PhysicalAdapter") != L"True") return;
            NetAdapter a;
            a.name  = Wmi::Prop(obj, L"Name");
            a.mac   = Wmi::Prop(obj, L"MACAddress");
            a.type  = Wmi::Prop(obj, L"AdapterType");
            a.speed = Wmi::Prop(obj, L"Speed");
            r.adapters.push_back(a);
        });

    // Volumes
    {
        wchar_t drives[256]; DWORD n = GetLogicalDriveStringsW(256, drives);
        for (wchar_t* d = drives; *d; d += wcslen(d) + 1) {
            if (GetDriveTypeW(d) != DRIVE_FIXED) continue;
            VolumeSpec v;
            v.letter = std::wstring(1, d[0]) + L":";
            wchar_t name[MAX_PATH]{}, fs[32]{};
            DWORD sn = 0, flags = 0;
            if (GetVolumeInformationW(d, name, MAX_PATH, &sn, nullptr, &flags, fs, 32)) {
                v.label = name;
                v.fs = fs;
                wchar_t hex[16];
                swprintf_s(hex, L"%04X-%04X", HIWORD(sn), LOWORD(sn));
                v.serialHex = hex;
            }
            ULARGE_INTEGER tot{};
            if (GetDiskFreeSpaceExW(d, nullptr, &tot, nullptr)) {
                v.sizeGB = std::to_wstring(tot.QuadPart / 1000000000ULL) + L" GB";
            }
            r.volumes.push_back(v);
        }
    }

    // GPUs
    w.QueryEach(L"SELECT Name FROM Win32_VideoController",
        [&](IWbemClassObject* obj){
            auto n = Wmi::Prop(obj, L"Name");
            if (!n.empty()) r.gpus.push_back(n);
        });

    // Memory sticks
    w.QueryEach(L"SELECT DeviceLocator,Manufacturer,PartNumber,SerialNumber,Capacity,Speed FROM Win32_PhysicalMemory",
        [&](IWbemClassObject* obj){
            MemoryStick m;
            m.slot         = Wmi::Prop(obj, L"DeviceLocator");
            m.manufacturer = Wmi::Prop(obj, L"Manufacturer");
            m.partNo       = Wmi::Prop(obj, L"PartNumber");
            m.serial       = Wmi::Prop(obj, L"SerialNumber");
            auto cap       = Wmi::Prop(obj, L"Capacity");
            if (!cap.empty()) {
                try {
                    uint64_t b = std::stoull(cap);
                    m.sizeMB = std::to_wstring(b / (1024ULL * 1024ULL)) + L" MiB";
                } catch (...) {}
            }
            auto spd = Wmi::Prop(obj, L"Speed");
            if (!spd.empty()) m.speed = spd + L" MHz";
            r.memory.push_back(m);
        });

    // Monitors (via registry EDID + WMI name)
    {
        HKEY rootK;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY",
            0, KEY_READ | KEY_WOW64_64KEY, &rootK) == ERROR_SUCCESS) {
            wchar_t sub[128]; DWORD sz = 128; DWORD i = 0;
            while (RegEnumKeyExW(rootK, i++, sub, &sz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                std::wstring p = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\" + std::wstring(sub);
                HKEY mk;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &mk) == ERROR_SUCCESS) {
                    wchar_t ch[128]; DWORD csz = 128; DWORD j = 0;
                    while (RegEnumKeyExW(mk, j++, ch, &csz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                        std::wstring dp = p + L"\\" + ch + L"\\Device Parameters";
                        HKEY dpk;
                        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dp.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &dpk) == ERROR_SUCCESS) {
                            BYTE edid[256]{}; DWORD elen = sizeof(edid); DWORD type;
                            if (RegQueryValueExW(dpk, L"EDID", nullptr, &type, edid, &elen) == ERROR_SUCCESS && elen >= 128) {
                                MonitorSpec m;
                                m.instance = sub;
                                m.manufacturer = std::wstring(sub);
                                wchar_t serHex[32];
                                swprintf_s(serHex, L"%02X%02X%02X%02X",
                                    edid[12], edid[13], edid[14], edid[15]);
                                m.serial = serHex;
                                r.monitors.push_back(m);
                            }
                            RegCloseKey(dpk);
                        }
                        csz = 128;
                    }
                    RegCloseKey(mk);
                }
                sz = 128;
            }
            RegCloseKey(rootK);
        }
    }

    // InstallDate
    HKEY hv;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                     0, KEY_READ | KEY_WOW64_64KEY, &hv) == ERROR_SUCCESS) {
        DWORD iv = 0, isz = sizeof(iv), itype;
        if (RegQueryValueExW(hv, L"InstallDate", nullptr, &itype, (BYTE*)&iv, &isz) == ERROR_SUCCESS) {
            time_t t = (time_t)iv;
            tm lt; localtime_s(&lt, &t);
            wchar_t buf[64];
            swprintf_s(buf, L"%04d-%02d-%02d %02d:%02d",
                       lt.tm_year+1900, lt.tm_mon+1, lt.tm_mday, lt.tm_hour, lt.tm_min);
            r.installDate = buf;
        }
        RegCloseKey(hv);
    }

    auto tpmPresent = w.Query1(
        L"SELECT IsEnabled_InitialValue FROM Win32_Tpm", L"IsEnabled_InitialValue");
    if (!tpmPresent.empty())
        r.tpm = tpmPresent == L"True" ? L"Present / Enabled" : L"Present / Disabled";
    else
        r.tpm = L"Not detected";

    DWORD sb = 0;
    HKEY sbk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        0, KEY_READ | KEY_WOW64_64KEY, &sbk) == ERROR_SUCCESS) {
        DWORD sz = sizeof(sb), type;
        RegQueryValueExW(sbk, L"UEFISecureBootEnabled", nullptr, &type, (BYTE*)&sb, &sz);
        RegCloseKey(sbk);
    }
    r.secureBoot = sb ? L"Enabled" : L"Disabled";

    auto add = [&](const std::wstring& n, const std::wstring& cur, bool present,
                   bool sup, const std::wstring& note) {
        r.surfaces.push_back({ n, cur, present, sup, note });
    };

    auto mg = ReadSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid");
    add(L"MachineGuid",            mg, !mg.empty(), true, L"registry rotate");

    auto sqm = ReadSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId");
    add(L"SQMClient MachineId",    sqm, !sqm.empty(), true, L"registry rotate");

    bool hwp = KeyExists(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001");
    add(L"HwProfileGuid",          hwp ? L"(binary)" : L"(missing)", hwp, hwp, L"registry rotate");

    auto cn = ReadSz(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
        L"ComputerName");
    add(L"ComputerName/Hostname",  cn, !cn.empty(), true, L"registry + SetComputerNameEx");

    auto bioss = ReadSz(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemSerialNumber");
    add(L"BIOS SystemSerial",      bioss, !bioss.empty(), true, L"registry mirror; raw SMBIOS needs KM");
    auto bbs = ReadSz(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardSerialNumber");
    add(L"Baseboard Serial",       bbs, !bbs.empty(), true, L"registry mirror; raw SMBIOS needs KM");
    auto uu = ReadSz(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemUUID");
    add(L"System UUID",            uu, !uu.empty(), true, L"registry mirror; raw SMBIOS needs KM");

    int scsi  = HasAnySub(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\SCSI") ? 1 : 0;
    int ide   = HasAnySub(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\IDE")  ? 1 : 0;
    int nvme  = HasAnySub(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\NVME") ? 1 : 0;
    int stor  = HasAnySub(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\STORAGE") ? 1 : 0;
    std::wstring disks;
    if (scsi) disks += L"SCSI ";
    if (ide)  disks += L"IDE ";
    if (nvme) disks += L"NVMe ";
    if (stor) disks += L"STORAGE";
    add(L"Disk enumerations",      disks, scsi||ide||nvme||stor, true,
        L"friendly names; raw IOCTL serial needs KM");

    int nics = CountClass(&GUID_DEVCLASS_NET);
    add(L"Network adapters (NICs)", std::to_wstring(nics) + L" present",
        nics > 0, nics > 0, L"NetworkAddress override + adapter cycle");

    int bt = CountClass(&GUID_DEVCLASS_BLUETOOTH);
    add(L"Bluetooth radios",       std::to_wstring(bt) + L" present", bt > 0, bt > 0,
        L"driver param rotate; BD_ADDR in EEPROM = firmware-level");

    bool wifiRand = KeyExists(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces");
    add(L"Wi-Fi RandomMacState",   wifiRand ? L"interfaces enumerated" : L"(no interfaces)",
        wifiRand, wifiRand, L"per-interface disable");

    bool disp = HasAnySub(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY");
    add(L"Monitor EDID",           disp ? L"present" : L"(no displays)", disp, disp,
        L"bytes 12-15 rotated");

    bool usb = HasAnySub(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\USB");
    add(L"USB ContainerIDs",       usb ? L"present" : L"(no USB)", usb, usb, L"ContainerID rotate");

    bool gpu = HasAnySub(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}");
    add(L"GPU DriverDesc",         gpu ? L"present" : L"(no GPU class)", gpu, gpu, L"desc rotate");

    auto pid = ReadSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId");
    add(L"Windows ProductId",      pid, !pid.empty(), true, L"registry rotate");

    HKEY idkey;
    DWORD idate = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        0, KEY_READ | KEY_WOW64_64KEY, &idkey) == ERROR_SUCCESS) {
        DWORD sz = sizeof(idate), type;
        RegQueryValueExW(idkey, L"InstallDate", nullptr, &type, (BYTE*)&idate, &sz);
        RegCloseKey(idkey);
    }
    add(L"InstallDate",            std::to_wstring(idate), idate != 0, true, L"registry rotate");

    KmStatus km = KmProbe();
    add(L"Raw SMBIOS ('RSMB')",
        km.smbiosPatched ? L"patched via KM" : L"firmware-sourced",
        true, km.smbiosPatched,
        km.smbiosPatched ? L"appstorflt.sys SMBIOS patch applied"
                         : L"load appstorflt.sys to cover this surface");
    add(L"Disk IOCTL_STORAGE_QUERY_PROPERTY",
        km.storageFilterAttached
            ? (L"filtered (" + std::to_wstring(km.diskIntercepts) + L" intercepts)")
            : L"port-driver sourced",
        true, km.storageFilterAttached,
        km.storageFilterAttached ? L"appstorflt.sys storage filter attached"
                                 : L"load appstorflt.sys to cover this surface");
    add(L"TPM EK / attestation",
        r.tpm,
        r.tpm != L"Not detected", false,
        L"EK is immutable; disable fTPM/PTT in UEFI for cheats that read it");
    add(L"Battery pack serial",
        r.isLaptop ? L"present (laptop)" : L"n/a",
        r.isLaptop, false,
        L"IOCTL_BATTERY_QUERY_INFORMATION; battc filter needed");
    add(L"KM driver (appstorflt.sys)",
        km.present ? L"loaded" : L"not loaded",
        true, km.present,
        km.present ? L"online" : L"click LOAD KM DRIVER");

    // --- Vanguard readiness ---
    auto vadd = [&](const std::wstring& n, bool good, const std::wstring& det) {
        r.vanguard.push_back({ n, good, det });
    };

    bool tpmOff = (r.tpm.find(L"Not detected") != std::wstring::npos ||
                   r.tpm.find(L"Disabled") != std::wstring::npos);
    vadd(L"fTPM / PTT disabled in UEFI",
        tpmOff,
        tpmOff ? L"OK - TPM EK unreadable"
               : L"REQUIRED - enter UEFI, disable Intel PTT / AMD fTPM");

    DWORD sbOn = (r.secureBoot == L"Enabled");
    vadd(L"Secure Boot state",
        true,
        sbOn ? L"Enabled (Vanguard wants this ON; test-signing will conflict)"
             : L"Disabled (good for test-signing KM driver)");

    DWORD hvci = 0;
    HKEY hvk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        0, KEY_READ | KEY_WOW64_64KEY, &hvk) == ERROR_SUCCESS) {
        DWORD sz = sizeof(hvci), type;
        RegQueryValueExW(hvk, L"Enabled", nullptr, &type, (BYTE*)&hvci, &sz);
        RegCloseKey(hvk);
    }
    vadd(L"HVCI / Memory Integrity",
        hvci == 0,
        hvci ? L"ON - disable in Windows Security > Device Security > Core Isolation"
             : L"OFF - OK");

    vadd(L"KM driver loaded",
        km.present,
        km.present ? L"appstorflt.sys online"
                   : L"Load appstorflt.sys first (click LOAD KM DRIVER)");

    vadd(L"SMBIOS firmware patched",
        km.smbiosPatched,
        km.smbiosPatched ? L"KM patch applied"
                         : L"KM patch not applied (may require EFI table walk)");

    vadd(L"Disk IOCTL filtered",
        km.storageFilterAttached,
        km.storageFilterAttached ? L"storage filter attached"
                                 : L"Not attached");

    bool riotResidue = false;
    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(L"C:\\ProgramData\\Riot Vanguard\\*", &fd);
    if (fh != INVALID_HANDLE_VALUE) { riotResidue = true; FindClose(fh); }
    vadd(L"Vanguard install residue",
        !riotResidue,
        riotResidue ? L"Present - CLEAN TRACES will wipe it"
                    : L"Clean");

    int vgood = 0;
    for (auto& v : r.vanguard) if (v.good) ++vgood;
    int vtot = (int)r.vanguard.size();
    if (vgood == vtot) {
        r.vanguardVerdict = L"VANGUARD READY";
        r.vanguardColor = L"green";
    } else if (vgood >= vtot - 2) {
        r.vanguardVerdict = L"PARTIAL (" + std::to_wstring(vgood) + L"/" + std::to_wstring(vtot) + L")";
        r.vanguardColor = L"amber";
    } else {
        r.vanguardVerdict = L"NOT READY (" + std::to_wstring(vgood) + L"/" + std::to_wstring(vtot) + L")";
        r.vanguardColor = L"red";
    }

    r.totalCount = (int)r.surfaces.size();
    for (auto& s : r.surfaces) if (s.present && s.supported) ++r.supportedCount;

    int umPresent = 0, umSupported = 0;
    for (auto& s : r.surfaces) {
        if (s.note.find(L"needs KM") != std::wstring::npos) continue;
        if (s.note.find(L"filter needed") != std::wstring::npos) continue;
        if (s.note.find(L"fTPM/PTT") != std::wstring::npos) continue;
        if (s.present) ++umPresent;
        if (s.present && s.supported) ++umSupported;
    }
    if (r.arch != L"x64" && r.arch != L"x86") {
        r.verdict = L"UNSUPPORTED"; r.verdictColor = L"red";
    } else if (umPresent > 0 && umSupported == umPresent) {
        r.verdict = L"FULL (usermode surface)"; r.verdictColor = L"green";
    } else if (umSupported > 0) {
        r.verdict = L"PARTIAL"; r.verdictColor = L"amber";
    } else {
        r.verdict = L"UNSUPPORTED"; r.verdictColor = L"red";
    }
    return r;
}
