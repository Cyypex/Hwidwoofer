#include "byovd.h"
#include <windows.h>
#include <string>

static std::wstring GetSystem32() {
    wchar_t buf[MAX_PATH]; GetSystemDirectoryW(buf, MAX_PATH);
    return buf;
}

static bool FileExists(const std::wstring& p) {
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static std::wstring ReadSz(HKEY r, const wchar_t* sub, const wchar_t* name) {
    HKEY h; std::wstring v;
    if (RegOpenKeyExW(r, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return v;
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(h, name, nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz) {
        v.resize(sz / sizeof(wchar_t));
        RegQueryValueExW(h, name, nullptr, &type, (BYTE*)v.data(), &sz);
        while (!v.empty() && v.back() == L'\0') v.pop_back();
    }
    RegCloseKey(h);
    return v;
}

ByovdProbe ProbeByovd() {
    ByovdProbe r{};
    r.windowsBuild = ReadSz(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuild");

    std::wstring sys = GetSystem32();
    std::wstring drv = sys + L"\\drivers\\";

    struct Spec { const wchar_t* name; const wchar_t* file; const wchar_t* vendor; const wchar_t* prim; };
    static const Spec specs[] = {
        { L"RTCore64 (MSI Afterburner)",     L"RTCore64.sys",   L"Micro-Star Intl.", L"arbitrary MSR + phys mem r/w" },
        { L"iqvw64e (Intel Network)",         L"iqvw64e.sys",    L"Intel",            L"phys mem map" },
        { L"gdrv (GIGABYTE)",                 L"gdrv.sys",       L"GIGABYTE",         L"arbitrary MSR + virt mem r/w" },
        { L"asrdrv (ASRock OC)",              L"AsrDrv101.sys",  L"ASRock",           L"arbitrary MSR + phys mem" },
        { L"EneTechIo (RGB SDK)",             L"EneTechIo64.sys",L"ENE Technology",   L"IO port + phys mem" },
        { L"MsIo (MSI Dragon Center)",        L"MsIo64.sys",     L"MSI",              L"IO port + MSR" },
        { L"NvFlash",                         L"nvflash64.sys",  L"NVIDIA",           L"flash region access" },
        { L"WinRing0x64",                     L"WinRing0x64.sys",L"OpenLibSys",       L"MSR + IO + phys" },
        { L"ASUS GPU Tweak",                  L"GPU-Z.sys",      L"TechPowerUp",      L"phys mem map" },
        { L"DBUtil (Dell)",                   L"DBUtil_2_3.sys", L"Dell",             L"phys r/w (CVE-2021-21551)" },
        { L"Capcom.sys",                      L"Capcom.sys",     L"Capcom",           L"ring-0 exec primitive" },
    };

    for (auto& s : specs) {
        VulnDriver v{};
        v.name = s.name;
        v.filename = s.file;
        v.vendor = s.vendor;
        v.primitive = s.prim;
        v.sysPath = drv + s.file;
        v.installed = FileExists(v.sysPath);
        // Windows 11 22H2+ ships a blocklist that kills the common ones.
        int build = _wtoi(r.windowsBuild.c_str());
        r.microsoftBlocklistActive = (build >= 22621);
        v.inBlocklist = r.microsoftBlocklistActive && (
            v.filename == L"RTCore64.sys" ||
            v.filename == L"gdrv.sys" ||
            v.filename == L"DBUtil_2_3.sys" ||
            v.filename == L"Capcom.sys" ||
            v.filename == L"WinRing0x64.sys");
        if (v.installed && !v.inBlocklist) ++r.availableCount;
        r.drivers.push_back(v);
    }

    r.anyUsable = r.availableCount > 0;
    if (r.anyUsable) {
        r.verdict = L"BYOVD READY (" + std::to_wstring(r.availableCount) + L" usable)";
        r.verdictColor = L"green";
    } else {
        r.verdict = r.microsoftBlocklistActive
            ? L"BLOCKED (Microsoft driver blocklist active, 22H2+)"
            : L"NO VULNERABLE DRIVERS FOUND";
        r.verdictColor = r.microsoftBlocklistActive ? L"amber" : L"red";
    }
    return r;
}

void ByovdExplain(LogFn log) {
    log(L"=== BYOVD STATUS ===");
    auto p = ProbeByovd();
    log(L"Windows Build: " + p.windowsBuild);
    log(L"Microsoft driver blocklist: " + std::wstring(p.microsoftBlocklistActive ? L"ACTIVE" : L"inactive"));
    log(L"");
    log(L"Vulnerable drivers detected:");
    for (auto& d : p.drivers) {
        std::wstring state = d.installed
            ? (d.inBlocklist ? L"installed (BLOCKLISTED)" : L"installed (usable)")
            : L"not installed";
        std::wstring mark = d.installed && !d.inBlocklist ? L"[+] " :
                            d.inBlocklist ? L"[!] " : L"[-] ";
        log(mark + d.name + L"  -  " + state);
        log(L"    " + d.filename + L"  (" + d.primitive + L")");
    }
    log(L"");
    log(L"Verdict: " + p.verdict);
    log(L"");
    log(L"BYOVD = Bring Your Own Vulnerable Driver.");
    log(L"If a Microsoft-signed vulnerable driver is on disk, we can load it to get");
    log(L"arbitrary kernel memory write WITHOUT needing test-signing. That lets our");
    log(L"spoof pass work on HVCI-ON boxes and against Vanguard, which both refuse");
    log(L"test-signed kernel code.");
    log(L"");
    log(L"If nothing is listed as usable, options are:");
    log(L"  - Install MSI Afterburner / AsRock A-Tuning / GIGABYTE EasyTune");
    log(L"    (each ships one of these drivers, which Windows then lets load)");
    log(L"  - Use the test-signed appstorflt.sys path (click LOAD KM DRIVER on Hardware ID)");
    log(L"  - Switch to hypervisor-level spoof (see Hypervisor tab)");
}
