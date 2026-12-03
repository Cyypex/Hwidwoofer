#include "spoof.h"
#include "kmbridge.h"
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <winioctl.h>
#include <iphlpapi.h>
#include <string>
#include <vector>
#include <random>

// WtoA is kept as a thin alias so callers below read the same, but now routes
// through WideToUtf8 and no longer mangles anything above U+007F.
static inline std::string WtoA(const std::wstring& w) { return WideToUtf8(w); }

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "iphlpapi.lib")

extern const wchar_t* const kSupportedOems[] = {
    L"ASUSTeK COMPUTER INC.",
    L"ASUS",
    L"ROG / Republic of Gamers",
    L"Micro-Star International Co., Ltd.",
    L"MSI",
    L"Gigabyte Technology Co., Ltd.",
    L"AORUS",
    L"ASRock",
    L"ASRock Rack",
    L"BIOSTAR Group",
    L"EVGA",
    L"Supermicro",
    L"Tyan",
    L"NZXT",
    L"Colorful",
    L"Maxsun",
    L"Onda",
    L"ECS (Elitegroup)",
    L"Foxconn",
    L"Pegatron",
    L"Intel Corporation (NUC / Desktop Boards)",
    L"Dell Inc.",
    L"Alienware",
    L"HP",
    L"HP Omen",
    L"HPE / ProLiant",
    L"LENOVO",
    L"Lenovo Legion",
    L"ThinkPad / ThinkCentre / ThinkStation",
    L"IdeaPad / IdeaCentre",
    L"Acer",
    L"Predator",
    L"Nitro",
    L"Razer",
    L"Samsung Electronics Co., Ltd.",
    L"LG Electronics",
    L"MSI Notebook",
    L"CLEVO",
    L"TongFang",
    L"Framework",
    L"Microsoft Corporation (Surface)",
    L"Toshiba / Dynabook",
    L"Fujitsu",
    L"Panasonic (Let's Note / Toughbook)",
    L"Sony VAIO",
    L"Medion",
    L"Gateway",
    L"Zotac",
    L"Shuttle",
    L"Sapphire (NUC / mini-PC)",
    L"Gigabyte BRIX",
    L"Minisforum",
    L"Beelink",
    L"Chuwi",
    L"Teclast",
    L"Xiaomi (Mi NoteBook / RedmiBook)",
    L"Huawei (MateBook)",
    L"Honor MagicBook",
    L"Dynabook",
    L"VAIO Corporation",
    L"Origin PC",
    L"CyberPowerPC",
    L"iBUYPOWER",
    L"MAINGEAR",
    L"NZXT BLD",
    L"Puget Systems",
    L"Falcon Northwest",
    L"Digital Storm",
    L"Hyrican",
    L"Captiva",
    L"Mifcom",
    L"XMG / Schenker",
    L"Eluktronics",
    L"Monster Notebook",
    L"Casper",
    L"Positivo",
    L"Vaio Brazil",
    L"Multilaser",
    L"Daten",
    L"Qbex",
    L"Avell",
    L"Chuwi MiniBook",
    L"GPD",
    L"OneNetbook / OneXPlayer",
    L"AYANEO",
    L"Ayn Loki",
    L"ASUS ROG Ally",
    L"Lenovo Legion Go",
    L"MSI Claw",
    L"Steam Deck (Valve / Jupiter)",
    L"Generic SMBIOS (whitebox / custom BIOS)"
};
extern const size_t kSupportedOemsCount = _countof(kSupportedOems);

static void SpoofCrypto(LogFn log) {
    auto g = WRandGuidBare();
    WriteRegSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", g);
    // 32-bit anti-cheat processes read the WOW6432Node mirror; keep both in sync.
    WriteRegSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Cryptography", L"MachineGuid", g);
    log(L"[+] MachineGuid -> " + g);
}

static void SpoofSqm(LogFn log) {
    auto g = WRandGuidBraced();
    WriteRegSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId", g);
    log(L"[+] SQMClient MachineId -> " + g);
}

static void SpoofHwProfile(LogFn log) {
    auto blob = RandGuidBlob();
    WriteRegBin(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001",
        L"HwProfileGuid", blob);
    log(L"[+] HwProfileGuid rotated");
}

static void SpoofComputerName(LogFn log) {
    std::wstring n = L"DESKTOP-" + WRandSerial(7);
    WriteRegSz(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
        L"ComputerName", n);
    WriteRegSz(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName",
        L"ComputerName", n);
    WriteRegSz(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"Hostname", n);
    WriteRegSz(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"NV Hostname", n);
    SetComputerNameExW(ComputerNamePhysicalDnsHostname, n.c_str());
    log(L"[+] ComputerName -> " + n);
}

static void SpoofBios(LogFn log) {
    const wchar_t* k = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    auto sysSerial   = WRandSerial(12);
    auto boardSerial = WRandSerial(10);
    auto sysUuid     = WRandGuidBare();
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"SystemSerialNumber", sysSerial);
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"BaseBoardSerialNumber", boardSerial);
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"SystemUUID", sysUuid);
    {
        DWORD smbRc = KmPushSmbios(WtoA(sysSerial), WtoA(boardSerial), WtoA(sysUuid));
        if (smbRc == 0) log(L"[+] KM driver: SMBIOS serials pushed to firmware");
        else if (smbRc == ERROR_FILE_NOT_FOUND)
            log(L"[-] KM driver not loaded (open \\\\.\\appstorflt failed) - SMBIOS patch skipped");
        else if (smbRc == ERROR_NOT_FOUND)
            log(L"[-] KM SMBIOS: EPS anchor not in 0xE0000-0xFFFFF window (UEFI table lives elsewhere); registry mirror still rotated");
        else
            log(L"[-] KM SMBIOS push failed: win32 err " + std::to_wstring(smbRc));
    }

    // Pick OEM first, then derive a plausible BIOSVersion / BIOSVendor /
    // BIOSReleaseDate for that OEM. Correlating vendor+version+date is one
    // of the cheapest anti-cheat tells; keep them consistent.
    struct OemProfile {
        const wchar_t* oem;
        const wchar_t* biosVendor;
        int   versionStyle;  // 0=F##, 1=####, 2=A.##, 3=P#.##, 4=#.##.#, 5=F.##, 6=V#.##
        int   yearMin;
        int   yearMax;
        // Real model strings per OEM. A randomly-sampled one replaces the
        // old "System Product XXXX" tell. One entry per OEM is enough to
        // ditch the obvious pattern; rotating across a few per OEM is a
        // cheap further step but only buys so much.
        const wchar_t* product;
        const wchar_t* board;
    };
    static const OemProfile kProfiles[] = {
        { L"ASUSTeK COMPUTER INC.",             L"American Megatrends Inc.",    1, 2021, 2025, L"ROG STRIX B650E-F GAMING WIFI",  L"ROG STRIX B650E-F GAMING WIFI" },
        { L"Micro-Star International Co., Ltd.",L"American Megatrends Inc.",    2, 2021, 2025, L"MAG B650 TOMAHAWK WIFI",         L"MAG B650 TOMAHAWK WIFI (MS-7D75)" },
        { L"Gigabyte Technology Co., Ltd.",     L"American Megatrends Inc.",    0, 2020, 2025, L"B650M AORUS ELITE AX",           L"B650M AORUS ELITE AX" },
        { L"ASRock",                            L"American Megatrends Inc.",    3, 2020, 2025, L"B650M PG Riptide",               L"B650M PG Riptide" },
        { L"BIOSTAR Group",                     L"American Megatrends Inc.",    0, 2021, 2024, L"B650MP-E PRO",                   L"B650MP-E PRO" },
        { L"Dell Inc.",                         L"Dell Inc.",                   4, 2021, 2025, L"OptiPlex 7010",                  L"0GY9TH" },
        { L"HP",                                L"AMI",                         5, 2021, 2025, L"HP Pavilion Gaming TG01-2xxx",   L"8767" },
        { L"LENOVO",                            L"LENOVO",                      1, 2020, 2025, L"ThinkCentre M90q Gen 3",         L"11U5003AUS" },
        { L"Acer",                              L"Insyde Corp.",                6, 2021, 2025, L"Predator PO3-640",               L"Predator PO3-640" },
        { L"Razer",                             L"American Megatrends Inc.",    6, 2022, 2025, L"Blade 15 (2023)",                L"RZ09-0485" },
    };
    std::uniform_int_distribution<size_t> pprof(0, _countof(kProfiles) - 1);
    const auto& prof = kProfiles[pprof(Rng())];
    auto oem = prof.oem;

    std::wstring biosVer;
    std::uniform_int_distribution<int> d99(10, 99);
    switch (prof.versionStyle) {
        case 0: biosVer = L"F"  + std::to_wstring(d99(Rng())); break;
        case 1: biosVer = std::to_wstring(1000 + d99(Rng()) * 10 + (d99(Rng()) % 10)); break;
        case 2: biosVer = L"A." + std::to_wstring(d99(Rng())); break;
        case 3: biosVer = L"P"  + std::to_wstring(d99(Rng()) % 9 + 1) + L"." + std::to_wstring(d99(Rng())); break;
        case 4: biosVer = std::to_wstring(d99(Rng()) % 9 + 1) + L"." + std::to_wstring(d99(Rng())) + L".0"; break;
        case 5: biosVer = L"F." + std::to_wstring(d99(Rng())); break;
        case 6: biosVer = L"V"  + std::to_wstring(d99(Rng()) % 9 + 1) + L"." + std::to_wstring(d99(Rng())); break;
    }
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"BIOSVersion", biosVer);

    {
        std::uniform_int_distribution<int> yr(prof.yearMin, prof.yearMax);
        std::uniform_int_distribution<int> mo(1, 12);
        std::uniform_int_distribution<int> dy(1, 28);
        wchar_t buf[16];
        swprintf_s(buf, L"%02d/%02d/%04d", mo(Rng()), dy(Rng()), yr(Rng()));
        WriteRegSz(HKEY_LOCAL_MACHINE, k, L"BIOSReleaseDate", buf);
    }

    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"SystemManufacturer", oem);
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"BaseBoardManufacturer", oem);
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"BIOSVendor", prof.biosVendor);
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"SystemProductName", prof.product);
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"BaseBoardProduct",  prof.board);
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"SystemFamily", L"Family " + WRandSerial(3));
    WriteRegSz(HKEY_LOCAL_MACHINE, k, L"SystemSKU", WRandSerial(8));
    log(L"[+] BIOS/Baseboard rotated -> " + std::wstring(oem));
}

static void SpoofDiskRegistry(LogFn log) {
    const wchar_t* roots[] = {
        L"SYSTEM\\CurrentControlSet\\Enum\\SCSI",
        L"SYSTEM\\CurrentControlSet\\Enum\\IDE",
        L"SYSTEM\\CurrentControlSet\\Enum\\NVME",
        L"SYSTEM\\CurrentControlSet\\Enum\\STORAGE"
    };
    auto diskSerial = WRandSerial(16);
    for (auto r : roots) {
        HKEY root;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, r, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) continue;
        wchar_t sub[256]; DWORD sz = 256; DWORD i = 0;
        while (RegEnumKeyExW(root, i++, sub, &sz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            std::wstring p = std::wstring(r) + L"\\" + sub;
            HKEY inst;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &inst) == ERROR_SUCCESS) {
                wchar_t ch[256]; DWORD csz = 256; DWORD j = 0;
                while (RegEnumKeyExW(inst, j++, ch, &csz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                    std::wstring pp = p + L"\\" + ch;
                    WriteRegSz(HKEY_LOCAL_MACHINE, pp.c_str(), L"FriendlyName",
                               L"Disk " + WRandSerial(8));
                    csz = 256;
                }
                RegCloseKey(inst);
            }
            sz = 256;
        }
        RegCloseKey(root);
        log(std::wstring(L"[+] Rotated enumerations under ") + r);
    }
    {
        DWORD dRc = KmPushDiskSerial(WtoA(diskSerial));
        if (dRc == 0) log(L"[+] KM driver: disk IOCTL serial pushed -> " + diskSerial);
        else if (dRc == ERROR_FILE_NOT_FOUND) log(L"[-] KM driver not loaded - disk IOCTL spoof skipped");
        else log(L"[-] KM disk IOCTL push failed: win32 err " + std::to_wstring(dRc));
    }
}

static void SpoofNics(LogFn log) {
    log(L"[~] NIC cycle will drop live TCP sessions (RDP/SSH disconnect expected)");
    const GUID* classes[] = { &GUID_DEVCLASS_NET, &GUID_DEVCLASS_BLUETOOTH };
    for (auto cls : classes) {
        HDEVINFO h = SetupDiGetClassDevsW(cls, nullptr, nullptr, DIGCF_PRESENT);
        if (h == INVALID_HANDLE_VALUE) continue;
        SP_DEVINFO_DATA d{ sizeof(d) };
        for (DWORD i = 0; SetupDiEnumDeviceInfo(h, i, &d); ++i) {
            wchar_t id[256]{};
            if (!SetupDiGetDeviceInstanceIdW(h, &d, id, 256, nullptr)) continue;
            HKEY k = SetupDiOpenDevRegKey(h, &d, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_SET_VALUE);
            if (k == INVALID_HANDLE_VALUE) continue;
            auto mac = WRandMac();
            RegSetValueExW(k, L"NetworkAddress", 0, REG_SZ,
                (const BYTE*)mac.c_str(), (DWORD)((mac.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(k);
            DEVINST dn; wchar_t buf[256]{};
            wcsncpy_s(buf, id, _TRUNCATE);
            if (CM_Locate_DevNodeW(&dn, buf, CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS) {
                CM_Disable_DevNode(dn, 0);
                CM_Enable_DevNode(dn, 0);
            }
            log(std::wstring(L"[+] NIC/BT ") + id + L" -> " + mac);
        }
        SetupDiDestroyDeviceInfoList(h);
    }
}

static void KillWifiRandomMac(LogFn log) {
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
        0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) return;
    wchar_t sub[128]; DWORD sz = 128; DWORD i = 0;
    while (RegEnumKeyExW(root, i++, sub, &sz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        std::wstring p = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
        p += sub;
        WriteRegDw(HKEY_LOCAL_MACHINE, p.c_str(), L"RandomMacState", 0);
        sz = 128;
    }
    RegCloseKey(root);
    log(L"[+] Wi-Fi RandomMacState disabled");
}

static void SpoofMonitorEdid(LogFn log) {
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY",
        0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) return;
    wchar_t sub[256]; DWORD sz = 256; DWORD i = 0;
    while (RegEnumKeyExW(root, i++, sub, &sz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        std::wstring p = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\";
        p += sub;
        HKEY m;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &m) == ERROR_SUCCESS) {
            wchar_t ch[256]; DWORD csz = 256; DWORD j = 0;
            while (RegEnumKeyExW(m, j++, ch, &csz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                std::wstring dp = p + L"\\" + ch + L"\\Device Parameters";
                HKEY dpk;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, dp.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &dpk) == ERROR_SUCCESS) {
                    BYTE edid[256]; DWORD elen = sizeof(edid); DWORD type;
                    if (RegQueryValueExW(dpk, L"EDID", nullptr, &type, edid, &elen) == ERROR_SUCCESS && elen >= 128) {
                        std::uniform_int_distribution<int> d(0, 255);
                        edid[12] = (BYTE)d(Rng()); edid[13] = (BYTE)d(Rng());
                        edid[14] = (BYTE)d(Rng()); edid[15] = (BYTE)d(Rng());
                        // EDID block 0 checksum: bytes 0..127 must sum to 0 mod 256.
                        // Without this fix every parser rejects the blob and Windows
                        // falls back to the factory EDID, defeating the spoof.
                        unsigned sum = 0;
                        for (int k = 0; k < 127; ++k) sum += edid[k];
                        edid[127] = (BYTE)((0 - sum) & 0xFF);
                        RegCloseKey(dpk);
                        WriteRegBin(HKEY_LOCAL_MACHINE, dp.c_str(), L"EDID",
                                    std::vector<BYTE>(edid, edid + elen));
                    } else RegCloseKey(dpk);
                }
                csz = 256;
            }
            RegCloseKey(m);
        }
        sz = 256;
    }
    RegCloseKey(root);
    log(L"[+] Monitor EDID serial bytes rotated");
}

static void SpoofUsbSerials(LogFn log) {
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Enum\\USB",
        0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) return;
    wchar_t sub[256]; DWORD sz = 256; DWORD i = 0; int n = 0;
    while (RegEnumKeyExW(root, i++, sub, &sz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        std::wstring p = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\USB\\") + sub;
        HKEY v;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &v) == ERROR_SUCCESS) {
            wchar_t ch[256]; DWORD csz = 256; DWORD j = 0;
            while (RegEnumKeyExW(v, j++, ch, &csz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                std::wstring pp = p + L"\\" + ch;
                WriteRegSz(HKEY_LOCAL_MACHINE, pp.c_str(), L"ContainerID", WRandGuidBraced());
                ++n;
                csz = 256;
            }
            RegCloseKey(v);
        }
        sz = 256;
    }
    RegCloseKey(root);
    log(L"[+] USB ContainerIDs rotated: " + std::to_wstring(n));
}

static void SpoofGpu(LogFn log) {
    const wchar_t* cls = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls, 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) return;
    wchar_t sub[8]; DWORD sz = 8; DWORD i = 0;
    while (RegEnumKeyExW(root, i++, sub, &sz, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        if (wcslen(sub) != 4) { sz = 8; continue; }
        std::wstring p = std::wstring(cls) + L"\\" + sub;
        WriteRegSz(HKEY_LOCAL_MACHINE, p.c_str(), L"DriverDesc", L"Display Adapter " + WRandSerial(4));
        sz = 8;
    }
    RegCloseKey(root);
    log(L"[+] GPU descriptors rotated");
}

static void SpoofVolumeSerials(LogFn log) {
    wchar_t sysDrive[MAX_PATH]{};
    GetSystemDirectoryW(sysDrive, MAX_PATH);
    wchar_t sysLetter = sysDrive[0];

    wchar_t drives[256]; DWORD n = GetLogicalDriveStringsW(256, drives);
    if (!n) return;
    for (wchar_t* d = drives; *d; d += wcslen(d) + 1) {
        if (towupper(d[0]) == towupper(sysLetter)) continue;
        if (GetDriveTypeW(d) != DRIVE_FIXED) continue;

        std::wstring path = L"\\\\.\\";
        path += d[0]; path += L":";
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;

        // Lock the volume first. Writing bytes 0x48-0x4F of sector 0 on a mounted
        // NTFS volume otherwise leaves NTFS's cached volume serial out of sync with
        // disk; on remount this can block the mount and demand chkdsk. If the lock
        // fails, the volume is in active use and we must not write.
        DWORD junk = 0;
        if (!DeviceIoControl(h, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &junk, nullptr)) {
            log(std::wstring(L"[~] Volume ") + d[0] + L": in use, skipped (FSCTL_LOCK_VOLUME denied)");
            CloseHandle(h);
            continue;
        }

        // FILE_FLAG_NO_BUFFERING needs the buffer address and transfer size
        // to be multiples of the sector size. Stack BYTE[512] has arbitrary
        // alignment, so ReadFile failed with ERROR_INVALID_PARAMETER and the
        // volume serial silently never changed. 4096 covers 512e and 4Kn.
        alignas(4096) BYTE boot[4096]; DWORD got = 0;
        bool wroteOk = false;
        bool isNtfs = false;
        if (ReadFile(h, boot, sizeof(boot), &got, nullptr) && got >= 512) {
            if (boot[3] == 'N' && boot[4] == 'T' && boot[5] == 'F' && boot[6] == 'S') {
                isNtfs = true;
                std::uniform_int_distribution<int> dist(0, 255);
                boot[0x48] = (BYTE)dist(Rng()); boot[0x49] = (BYTE)dist(Rng());
                boot[0x4A] = (BYTE)dist(Rng()); boot[0x4B] = (BYTE)dist(Rng());
                boot[0x4C] = (BYTE)dist(Rng()); boot[0x4D] = (BYTE)dist(Rng());
                boot[0x4E] = (BYTE)dist(Rng()); boot[0x4F] = (BYTE)dist(Rng());
                SetFilePointer(h, 0, nullptr, FILE_BEGIN);
                DWORD wrote = 0;
                wroteOk = WriteFile(h, boot, sizeof(boot), &wrote, nullptr) && wrote == sizeof(boot);
            }
        }

        if (isNtfs && wroteOk) {
            // Force a remount so NTFS reloads the BPB and in-memory state matches disk.
            DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &junk, nullptr);
            log(std::wstring(L"[+] Volume ") + d[0] + L": NTFS serial rewritten");
        } else if (isNtfs) {
            log(std::wstring(L"[~] Volume ") + d[0] + L": write failed (locked by Windows)");
        } else {
            log(std::wstring(L"[~] Volume ") + d[0] + L": not NTFS, skipped");
        }

        DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &junk, nullptr);
        CloseHandle(h);
    }
    log(std::wstring(L"[~] System volume ") + sysLetter + L": rewrite requires WinPE (offline)");
}

static void SpoofProductId(LogFn log) {
    std::wstring pid;
    std::uniform_int_distribution<int> d(0, 9);
    for (int i = 0; i < 5; ++i) pid += (wchar_t)(L'0' + d(Rng()));
    pid += L"-";
    for (int i = 0; i < 3; ++i) pid += (wchar_t)(L'0' + d(Rng()));
    pid += L"-";
    for (int i = 0; i < 7; ++i) pid += (wchar_t)(L'0' + d(Rng()));
    pid += L"-";
    for (int i = 0; i < 5; ++i) pid += (wchar_t)(L'0' + d(Rng()));
    WriteRegSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", pid);
    WriteRegSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", pid);
    log(L"[+] Windows ProductId -> " + pid);
}

static void SpoofInstallDate(LogFn log) {
    std::uniform_int_distribution<DWORD> d(1500000000u, 1700000000u);
    DWORD v = d(Rng());
    WriteRegDw(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", v);
    WriteRegDw(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallTime", v);
    log(L"[+] InstallDate reseeded");
}

static void FlushNet(LogFn log) {
    // Resolved by absolute System32 path (see utils.h Sys32Exec). The two
    // `netsh *reset` lines are intentionally dropped - they schedule a reboot
    // and kill live sockets, which disrupts RDP/SSH on every spoof pass.
    const wchar_t* cmds[] = {
        L"ipconfig.exe", L"/release",
        L"ipconfig.exe", L"/flushdns",
        L"ipconfig.exe", L"/renew",
        L"arp.exe",      L"-d *",
        L"nbtstat.exe",  L"-R",
        L"nbtstat.exe",  L"-RR",
    };
    for (size_t i = 0; i < sizeof(cmds)/sizeof(cmds[0]); i += 2) {
        Sys32Exec(cmds[i], cmds[i+1], 5000);
    }
    log(L"[+] Network stack flushed");
}

void RunSpoof(LogFn log) {
    EnablePriv(SE_TAKE_OWNERSHIP_NAME);
    EnablePriv(SE_RESTORE_NAME);
    EnablePriv(SE_BACKUP_NAME);
    EnablePriv(SE_SECURITY_NAME);
    EnablePriv(SE_LOAD_DRIVER_NAME);

    log(L"=== HWID SPOOF PASS ===");
    SpoofCrypto(log);
    SpoofSqm(log);
    SpoofHwProfile(log);
    SpoofComputerName(log);
    SpoofBios(log);
    SpoofDiskRegistry(log);
    SpoofNics(log);
    KillWifiRandomMac(log);
    SpoofMonitorEdid(log);
    SpoofUsbSerials(log);
    SpoofGpu(log);
    SpoofVolumeSerials(log);
    SpoofProductId(log);
    SpoofInstallDate(log);
    FlushNet(log);
    log(L"=== SPOOF COMPLETE - REBOOT RECOMMENDED ===");
}
