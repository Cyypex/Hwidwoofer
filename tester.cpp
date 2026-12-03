// Console tester: drives every subsystem, prints to stdout.
// Build: cl /nologo /std:c++17 /EHsc /O2 /W3 /permissive- /utf-8 /DUNICODE /D_UNICODE
//        /Fe:tester.exe /Fo:obj\ tester.cpp spoof.cpp clean.cpp probe.cpp kmbridge.cpp
//        backup.cpp autoload.cpp hpunlock.cpp advuefi.cpp byovd.cpp hypervisor.cpp panic.cpp
//        advapi32.lib setupapi.lib cfgmgr32.lib iphlpapi.lib wbemuuid.lib ole32.lib oleaut32.lib
//        user32.lib shell32.lib
//        /link /SUBSYSTEM:CONSOLE /MANIFEST:NO

#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <chrono>
#include <thread>

#include "utils.h"
#include "probe.h"
#include "spoof.h"
#include "clean.h"
#include "backup.h"
#include "autoload.h"
#include "hpunlock.h"
#include "advuefi.h"
#include "byovd.h"
#include "hypervisor.h"
#include "panic.h"
#include "kmbridge.h"

static void Puts(const std::wstring& s) {
    std::wcout << s << L"\n";
    std::wcout.flush();
}
static void Hdr(const wchar_t* title) {
    std::wcout << L"\n================================================================\n"
               << L"  " << title << L"\n"
               << L"================================================================\n";
    std::wcout.flush();
}

int wmain(int argc, wchar_t** argv) {
    _setmode(_fileno(stdout), _O_U8TEXT);
    _setmode(_fileno(stderr), _O_U8TEXT);

    bool runProbesOnly = false;
    bool skipSpoof = false;
    bool skipClean = false;
    bool skipAutoload = false;
    bool restoreOnly = false;
    bool smbiosOnly = false;
    bool reloadDriverOnly = false;
    bool readbackOnly = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--probes-only") runProbesOnly = true;
        else if (a == L"--skip-spoof") skipSpoof = true;
        else if (a == L"--skip-clean") skipClean = true;
        else if (a == L"--skip-autoload") skipAutoload = true;
        else if (a == L"--restore") restoreOnly = true;
        else if (a == L"--smbios-test") smbiosOnly = true;
        else if (a == L"--reload-driver") reloadDriverOnly = true;
        else if (a == L"--readback") readbackOnly = true;
    }

    if (readbackOnly) {
        Hdr(L"GetSystemFirmwareTable('RSMB') readback");
        // Does the Windows API return physical SMBIOS (sees our patch) or a
        // boot-time cache (ignores it)?
        DWORD sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
        Puts(L"Blob size        : " + std::to_wstring(sz));
        if (!sz) { Puts(L"[-] API returned 0"); return 1; }
        std::vector<BYTE> buf(sz);
        DWORD got = GetSystemFirmwareTable('RSMB', 0, buf.data(), sz);
        Puts(L"Bytes read       : " + std::to_wstring(got));
        auto hunt = [&](const char* needle) {
            size_t nl = strlen(needle);
            for (size_t i = 0; i + nl <= buf.size(); ++i)
                if (memcmp(buf.data() + i, needle, nl) == 0) return true;
            return false;
        };
        bool fakeFound  = hunt("TEST-SYS-00001");
        bool realFound  = hunt("MP30ZEZ6");
        Puts(std::wstring(L"Contains fake TEST-SYS-00001 : ") + (fakeFound ? L"YES (patch is visible to the API)" : L"no"));
        Puts(std::wstring(L"Contains real MP30ZEZ6       : ") + (realFound ? L"YES (cache still serves real)" : L"no"));
        return 0;
    }

    if (reloadDriverOnly) {
        Hdr(L"Reload appstorflt.sys");
        auto res = RunAutoload(Puts);
        const wchar_t* resN[] = { L"OkRunning", L"StartedNeedReboot", L"DriverMissing", L"Failed" };
        Puts(std::wstring(L"Result: ") + resN[(int)res]);
        return (res == LoadResult::OkRunning) ? 0 : 1;
    }

    if (smbiosOnly) {
        Hdr(L"SMBIOS KM push test (does not touch registry)");
        auto km = KmProbe();
        Puts(L"KM present       : " + std::wstring(km.present ? L"yes" : L"no"));
        Puts(L"StorageFilter    : " + std::wstring(km.storageFilterAttached ? L"yes" : L"no"));
        Puts(L"Already patched? : " + std::wstring(km.smbiosPatched ? L"yes" : L"no"));
        if (!km.present) { Puts(L"[-] Load driver first (run tester without --smbios-test)"); return 1; }

        DWORD rc = KmPushSmbios("TEST-SYS-00001", "TEST-BRD-00001",
                                "11111111-2222-3333-4444-555555555555");
        Puts(L"KmPushSmbios rc  : " + std::to_wstring(rc));
        if (rc == 0) Puts(L"[+] Driver accepted the push + applied the physical patch");
        else if (rc == 1168) Puts(L"[-] EPS still not found (ERROR_NOT_FOUND); UEFI table lives outside 0xE0000-0xFFFFF");
        else if (rc == 2)    Puts(L"[-] Driver not loaded (ERROR_FILE_NOT_FOUND)");
        else                 Puts(L"[-] Push failed with win32 error " + std::to_wstring(rc));

        auto km2 = KmProbe();
        Puts(L"Patched now?     : " + std::wstring(km2.smbiosPatched ? L"yes" : L"no"));
        Puts(L"CurrentSysSerial : " + std::wstring(km2.currentSystemSerial.begin(), km2.currentSystemSerial.end()));
        return (int)rc;
    }

    if (restoreOnly) {
        Hdr(L"RESTORE from latest backup");
        RunRestore(Puts);
        Hdr(L"Re-Probe after restore");
        auto p = ProbeMachine();
        Puts(L"Hostname    : " + p.hostname);
        Puts(L"MachineGuid : " + p.machineGuid);
        Puts(L"ProductId   : " + p.productId);
        Puts(L"=== RESTORE DONE ===");
        return 0;
    }

    Hdr(L"1. ProbeMachine (HWID inventory)");
    auto pr = ProbeMachine();
    Puts(L"Manufacturer      : " + pr.manufacturer);
    Puts(L"Product           : " + pr.product);
    Puts(L"Baseboard         : " + pr.baseboard + L" / " + pr.baseboardManufacturer);
    Puts(L"BaseboardSerial   : " + pr.baseboardSerial);
    Puts(L"SystemSerial      : " + pr.systemSerial);
    Puts(L"SystemUUID        : " + pr.systemUuid);
    Puts(L"SystemSKU         : " + pr.systemSku);
    Puts(L"BIOS              : " + pr.bios + L" (" + pr.biosVendor + L" " + pr.biosVersion + L" " + pr.biosRelease + L")");
    Puts(L"CPU               : " + pr.cpu + L" (" + pr.cpuCores + L"c/" + pr.cpuLogical + L"t)");
    Puts(L"Chassis           : " + pr.chassis + L" serial=" + pr.chassisSerial);
    Puts(L"Arch              : " + pr.arch);
    Puts(L"OS                : " + pr.os + L" build " + pr.osBuild);
    Puts(L"ProductId         : " + pr.productId);
    Puts(L"MachineGuid       : " + pr.machineGuid);
    Puts(L"InstallDate       : " + pr.installDate);
    Puts(L"TPM               : " + pr.tpm + L" " + pr.tpmManufacturer + L" " + pr.tpmVersion);
    Puts(L"SecureBoot        : " + pr.secureBoot);
    Puts(L"Hostname          : " + pr.hostname);
    Puts(L"Username          : " + pr.username);
    Puts(L"TotalMemory       : " + pr.totalMemGB);
    Puts(L"Form factor       : " + std::wstring(pr.isLaptop ? L"laptop" : L"desktop"));

    Puts(L"\nDisks (" + std::to_wstring(pr.disks.size()) + L"):");
    for (auto& d : pr.disks) Puts(L"  - " + d.model + L" | serial=" + d.serial + L" | " + d.interfaceType + L" | " + d.sizeGB);
    Puts(L"Adapters (" + std::to_wstring(pr.adapters.size()) + L"):");
    for (auto& a : pr.adapters) Puts(L"  - " + a.name + L" | mac=" + a.mac + L" | " + a.type + L" | " + a.speed);
    Puts(L"Volumes (" + std::to_wstring(pr.volumes.size()) + L"):");
    for (auto& v : pr.volumes) Puts(L"  - " + v.letter + L" label='" + v.label + L"' fs=" + v.fs + L" serial=" + v.serialHex + L" " + v.sizeGB);
    Puts(L"Monitors (" + std::to_wstring(pr.monitors.size()) + L"):");
    for (auto& m : pr.monitors) Puts(L"  - " + m.manufacturer + L" " + m.product + L" serial=" + m.serial);
    Puts(L"GPUs (" + std::to_wstring(pr.gpus.size()) + L"):");
    for (auto& g : pr.gpus) Puts(L"  - " + g);
    Puts(L"Memory sticks (" + std::to_wstring(pr.memory.size()) + L"):");
    for (auto& m : pr.memory) Puts(L"  - [" + m.slot + L"] " + m.manufacturer + L" " + m.partNo + L" " + m.sizeMB + L" " + m.speed);

    Puts(L"\nSurfaces checked: " + std::to_wstring(pr.supportedCount) + L"/" + std::to_wstring(pr.totalCount));
    Puts(L"Verdict          : " + pr.verdict);
    Puts(L"Vanguard verdict : " + pr.vanguardVerdict);
    Puts(L"Vanguard checks  : " + std::to_wstring(pr.vanguard.size()));
    for (auto& c : pr.vanguard) Puts(L"  - [" + std::wstring(c.good ? L"OK" : L"!!") + L"] " + c.name + L": " + c.detail);

    Hdr(L"2. HpProbe (HP firmware / BIOS WMI)");
    auto hp = HpProbe();
    Puts(L"hpWmiPresent     : " + std::wstring(hp.hpWmiPresent ? L"yes" : L"no"));
    Puts(L"managementCore   : " + std::wstring(hp.managementCore ? L"yes" : L"no"));
    Puts(L"systemFamily     : " + hp.systemFamily);
    Puts(L"systemSku        : " + hp.systemSku);
    Puts(L"bios             : " + hp.bios);
    Puts(L"diagnostic       : " + hp.diagnostic);
    if (hp.hpWmiPresent) {
        std::wstring err;
        auto s = HpReadSettings(&err);
        Puts(L"HP settings read : " + std::to_wstring(s.size()));
        if (!err.empty()) Puts(L"  err: " + err);
        for (size_t i = 0; i < s.size() && i < 20; ++i)
            Puts(L"  - " + s[i].name + L" = " + s[i].current);
    }

    Hdr(L"3. ProbeAdvUefi");
    auto au = ProbeAdvUefi();
    const wchar_t* stackN[] = { L"Unknown", L"InsydeH2O", L"AmiAptio", L"PhoenixSct", L"Other" };
    Puts(L"stack            : " + std::wstring(stackN[(int)au.stack]));
    Puts(L"vendorString     : " + au.vendorString);
    Puts(L"biosVersion      : " + au.biosVersion);
    Puts(L"secureBoot       : " + au.secureBoot + L" (enabled=" + (au.secureBootEnabled ? L"yes" : L"no") + L")");
    Puts(L"uefiMode         : " + std::wstring(au.uefiMode ? L"yes" : L"no (legacy/CSM)"));
    Puts(L"modelHint        : " + au.modelHint);
    Puts(L"workflow         : " + au.workflow);
    Puts(L"instructions (first 300 chars):");
    Puts(au.instructions.substr(0, 300));

    Puts(L"\nUSB targets:");
    auto usbs = EnumerateUsbTargets();
    for (auto& u : usbs) Puts(std::wstring(L"  - ") + u.letter + L": label='" + u.label + L"' fs=" + u.fs + L" fat32=" + (u.fat32 ? L"y" : L"n") + L" removable=" + (u.removable ? L"y" : L"n"));

    Hdr(L"4. ProbeByovd (vulnerable-driver catalog)");
    auto bv = ProbeByovd();
    Puts(L"windowsBuild     : " + bv.windowsBuild);
    Puts(L"blocklist active : " + std::wstring(bv.microsoftBlocklistActive ? L"yes" : L"no"));
    Puts(L"any usable       : " + std::wstring(bv.anyUsable ? L"yes" : L"no"));
    Puts(L"available        : " + std::to_wstring(bv.availableCount));
    Puts(L"verdict          : " + bv.verdict);
    for (auto& d : bv.drivers)
        Puts(L"  - " + d.name + L" (" + d.vendor + L") [" + d.primitive + L"] installed=" + (d.installed ? L"y" : L"n") + L" blocked=" + (d.inBlocklist ? L"y" : L"n"));
    Puts(L"ByovdExplain():");
    ByovdExplain(Puts);

    Hdr(L"5. ProbeHypervisor");
    auto hv = ProbeHypervisor();
    Puts(L"cpuVendor        : " + hv.cpuVendor);
    Puts(L"cpuBrand         : " + hv.cpuBrand);
    Puts(L"VT-x             : " + std::wstring(hv.cpuVtx ? L"yes" : L"no"));
    Puts(L"AMD-V            : " + std::wstring(hv.cpuAmdV ? L"yes" : L"no"));
    Puts(L"EPT              : " + std::wstring(hv.eptSupport ? L"yes" : L"no"));
    Puts(L"NPT              : " + std::wstring(hv.nptSupport ? L"yes" : L"no"));
    Puts(L"VMX in BIOS      : " + std::wstring(hv.vmxInBios ? L"yes" : L"no"));
    Puts(L"Hyper-V on       : " + std::wstring(hv.hyperVOn ? L"yes" : L"no"));
    Puts(L"VBS/HVCI live    : " + std::wstring(hv.virtualizationBased ? L"yes" : L"no"));
    Puts(L"Unrestricted gst : " + std::wstring(hv.unrestrictedGuest ? L"yes" : L"no"));
    Puts(L"Verdict          : " + hv.verdict);
    Puts(L"Recommendation   : " + hv.recommendation);
    Puts(L"HypervisorExplain():");
    HypervisorExplain(Puts);

    if (runProbesOnly) {
        Hdr(L"PROBES ONLY MODE — skipping backup/autoload/spoof/clean");
        return 0;
    }

    Hdr(L"6. RunBackup (snapshot current registry HWID values)");
    RunBackup(Puts);

    if (!skipAutoload) {
        Hdr(L"7. RunAutoload (install + start appstorflt.sys)");
        auto res = RunAutoload(Puts);
        const wchar_t* resN[] = { L"OkRunning", L"StartedNeedReboot", L"DriverMissing", L"Failed" };
        Puts(std::wstring(L"Result           : ") + resN[(int)res]);
    }

    if (!skipSpoof) {
        Hdr(L"8. RunSpoof (rewrite every HWID surface)");
        RunSpoof(Puts);
    }

    if (!skipClean) {
        Hdr(L"9. RunClean (trace wipe)");
        RunClean(Puts);
    }

    Hdr(L"10. Re-Probe (show post-spoof state)");
    auto pr2 = ProbeMachine();
    Puts(L"Hostname          : " + pr2.hostname + L"   (was " + pr.hostname + L")");
    Puts(L"MachineGuid       : " + pr2.machineGuid + L"   (was " + pr.machineGuid + L")");
    Puts(L"ProductId         : " + pr2.productId + L"   (was " + pr.productId + L")");
    Puts(L"SystemSerial      : " + pr2.systemSerial + L"   (was " + pr.systemSerial + L")");
    Puts(L"BaseboardSerial   : " + pr2.baseboardSerial + L"   (was " + pr.baseboardSerial + L")");
    Puts(L"SystemUUID        : " + pr2.systemUuid + L"   (was " + pr.systemUuid + L")");
    Puts(L"BIOS vendor       : " + pr2.biosVendor + L" " + pr2.biosVersion + L" " + pr2.biosRelease);
    Puts(L"                    (was " + pr.biosVendor + L" " + pr.biosVersion + L" " + pr.biosRelease + L")");

    Puts(L"\n=== TESTER DONE ===");
    return 0;
}
