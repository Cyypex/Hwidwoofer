#include "hypervisor.h"
#include <windows.h>
#include <intrin.h>

static std::wstring CpuVendor() {
    int regs[4];
    __cpuid(regs, 0);
    char v[13]{};
    memcpy(v + 0, &regs[1], 4);
    memcpy(v + 4, &regs[3], 4);
    memcpy(v + 8, &regs[2], 4);
    std::string s(v);
    return std::wstring(s.begin(), s.end());
}

static std::wstring CpuBrand() {
    int r[4]; char b[49]{};
    __cpuid(r, 0x80000000);
    if ((unsigned)r[0] < 0x80000004) return L"";
    for (unsigned i = 0; i < 3; ++i) {
        __cpuid(r, 0x80000002 + i);
        memcpy(b + i * 16, r, 16);
    }
    std::string s(b);
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return std::wstring(s.begin(), s.end());
}

HypervisorProbe ProbeHypervisor() {
    HypervisorProbe r{};
    r.cpuVendor = CpuVendor();
    r.cpuBrand  = CpuBrand();

    int regs[4];
    __cpuid(regs, 1);
    bool hvPresent = (regs[2] & (1 << 31)) != 0;      // Hypervisor-present bit
    bool vmxBit    = (regs[2] & (1 << 5)) != 0;

    if (r.cpuVendor.find(L"Intel") != std::wstring::npos ||
        r.cpuVendor.find(L"Genu") != std::wstring::npos) {
        r.cpuVtx = vmxBit;
    } else {
        // AMD: SVM support bit is CPUID.80000001h:ECX[2]
        __cpuid(regs, 0x80000001);
        r.cpuAmdV = (regs[2] & (1 << 2)) != 0;
    }

    // EPT / NPT via extended VMX / SVM feature leaves
    if (r.cpuVtx) {
        // EPT and unrestricted guest live in IA32_VMX_PROCBASED_CTLS2 MSR,
        // which requires VMX-mode (ring 0 + driver). CPUID has no reliable
        // user-mode query, so flag as approximate from CPU vintage rather
        // than claim true unconditionally. Most Nehalem+ Intel parts have
        // both; some SKUs disable them in microcode.
        int cpuInfo[4]; __cpuidex(cpuInfo, 1, 0);
        int family = ((cpuInfo[0] >> 8) & 0xF) + ((cpuInfo[0] >> 20) & 0xFF);
        int model  = ((cpuInfo[0] >> 4) & 0xF) | (((cpuInfo[0] >> 16) & 0xF) << 4);
        bool nehalemOrLater = (family > 6) || (family == 6 && model >= 0x1A);
        r.eptSupport        = nehalemOrLater;
        r.unrestrictedGuest = nehalemOrLater;
    }
    if (r.cpuAmdV) {
        __cpuid(regs, 0x8000000A);
        r.nptSupport = (regs[3] & 1) != 0;
    }

    // VMX in BIOS: try IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED)
    r.vmxInBios = IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) != 0;

    r.hyperVOn = hvPresent;

    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        DWORD v = 0, sz = sizeof(v), type;
        RegQueryValueExW(k, L"EnableVirtualizationBasedSecurity", nullptr, &type, (BYTE*)&v, &sz);
        r.virtualizationBased = v != 0;
        RegCloseKey(k);
    }

    bool vmxReady = (r.cpuVtx || r.cpuAmdV) && r.vmxInBios;
    if (vmxReady && !r.virtualizationBased) {
        r.verdict = L"HYPERVISOR READY";
        r.verdictColor = L"green";
        r.recommendation =
            L"VT-x/AMD-V is enabled in UEFI and no competing hypervisor is running.\r\n"
            L"A thin hypervisor can boot before Windows, install EPT hooks on the SMBIOS\r\n"
            L"physical pages and the TPM 2.0 driver surface, and rewrite reads in flight.\r\n"
            L"This closes the HVCI-on-Vanguard gap that the KM filter cannot reach.";
    } else if (vmxReady && r.virtualizationBased) {
        r.verdict = L"CONFLICT (VBS/HVCI active)";
        r.verdictColor = L"amber";
        r.recommendation =
            L"VBS/HVCI is already using VT-x. A second hypervisor cannot install EPT hooks\r\n"
            L"while Microsoft's hypervisor owns the root operation.\r\n\r\n"
            L"To proceed: disable Memory Integrity under Windows Security > Device Security\r\n"
            L"> Core Isolation, then reboot and retry.";
    } else if (!r.vmxInBios) {
        r.verdict = L"DISABLED IN FIRMWARE";
        r.verdictColor = L"amber";
        r.recommendation =
            L"The CPU supports virtualization but it's turned off in UEFI.\r\n"
            L"Enter UEFI setup, enable Intel VT-x / AMD SVM, save, reboot, and retry.";
    } else {
        r.verdict = L"CPU NOT SUPPORTED";
        r.verdictColor = L"red";
        r.recommendation =
            L"The CPU does not expose VT-x or AMD-V. Hypervisor mode is not possible\r\n"
            L"on this hardware. Use the KM driver + registry path instead.";
    }
    return r;
}

void HypervisorExplain(LogFn log) {
    auto p = ProbeHypervisor();
    log(L"=== HYPERVISOR READINESS ===");
    log(L"CPU        : " + p.cpuBrand);
    log(L"Vendor     : " + p.cpuVendor);
    log(std::wstring(L"VT-x       : ") + (p.cpuVtx ? L"supported" : L"n/a"));
    log(std::wstring(L"AMD-V (SVM): ") + (p.cpuAmdV ? L"supported" : L"n/a"));
    log(std::wstring(L"EPT        : ") + (p.eptSupport ? L"supported" : L"n/a"));
    log(std::wstring(L"NPT        : ") + (p.nptSupport ? L"supported" : L"n/a"));
    log(std::wstring(L"UEFI VMX   : ") + (p.vmxInBios ? L"enabled" : L"DISABLED"));
    log(std::wstring(L"Hyper-V/VBS: ") + (p.virtualizationBased ? L"ACTIVE (blocks second hypervisor)" : L"inactive"));
    log(L"");
    log(L"Verdict: " + p.verdict);
    log(L"");
    log(p.recommendation);
    log(L"");
    log(L"Thin hypervisor project structure is under Hypervisor/ (SimpleVisor-base).");
    log(L"Install EPT violation handlers on:");
    log(L"  - SMBIOS entry-point structure physical page (0xF0000-0xFFFFF window)");
    log(L"  - TPM 2.0 MMIO (0xFED40000-0xFED4FFFF)");
    log(L"  - Storage port driver dispatch for IOCTL_STORAGE_QUERY_PROPERTY");
    log(L"Load via efi_main as a UEFI runtime driver, or via a stealth boot driver that");
    log(L"self-elevates to root operation before Windows's hypervisor claims VMX.");
}
