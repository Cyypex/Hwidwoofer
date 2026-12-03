#include "advuefi.h"
#include <windows.h>
#include <fstream>
#include <string>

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

static bool IContains(const std::wstring& hay, const wchar_t* needle) {
    std::wstring a = hay, b = needle;
    for (auto& c : a) c = (wchar_t)towlower(c);
    for (auto& c : b) c = (wchar_t)towlower(c);
    return a.find(b) != std::wstring::npos;
}

AdvUefiProbe ProbeAdvUefi() {
    AdvUefiProbe r;
    auto bios = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    r.vendorString = ReadSz(HKEY_LOCAL_MACHINE, bios, L"BIOSVendor");
    r.biosVersion  = ReadSz(HKEY_LOCAL_MACHINE, bios, L"BIOSVersion");
    r.modelHint    = ReadSz(HKEY_LOCAL_MACHINE, bios, L"SystemProductName");

    auto sysMan = ReadSz(HKEY_LOCAL_MACHINE, bios, L"SystemManufacturer");
    bool isHP = IContains(sysMan, L"HP") || IContains(sysMan, L"Hewlett");

    if (IContains(r.vendorString, L"Insyde"))      r.stack = BiosStack::InsydeH2O;
    else if (IContains(r.vendorString, L"American Megatrends") ||
             IContains(r.vendorString, L"AMI"))    r.stack = BiosStack::AmiAptio;
    else if (IContains(r.vendorString, L"Phoenix")) r.stack = BiosStack::PhoenixSct;
    else if (!r.vendorString.empty())               r.stack = BiosStack::Other;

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
    r.secureBootEnabled = sb != 0;

    FIRMWARE_TYPE ft = FirmwareTypeUnknown;
    GetFirmwareType(&ft);
    r.uefiMode = (ft == FirmwareTypeUefi);

    switch (r.stack) {
    case BiosStack::InsydeH2O:
        r.workflow = L"setup_var.efi via UEFI shell";
        r.instructions =
            L"Insyde H2O BIOS detected. The hidden Setup NVRAM variable holds every advanced option\r\n"
            L"(fTPM, Secure Boot, Serial, UUID, PTT). Reach it by booting a UEFI shell:\r\n\r\n"
            L"1. In Windows: disable Secure Boot in Windows Security > Device Security OR via UEFI menu.\r\n"
            L"2. Plug in a FAT32 USB drive.\r\n"
            L"3. Click 'Prep USB for UEFI shell' below. The tool lays down:\r\n"
            L"     EFI\\BOOT\\BOOTX64.EFI   <- you drop the UEFI shell here (shellx64.efi, renamed)\r\n"
            L"     EFI\\BOOT\\setup_var.efi <- you drop the grub-mod-setup_var binary here\r\n"
            L"     startup.nsh            <- auto-generated template\r\n"
            L"4. Reboot, F9/ESC to boot menu, pick the USB. The shell runs startup.nsh.\r\n"
            L"5. Edit startup.nsh with the offset for your model:\r\n"
            L"     setup_var 0x5E 0x00    # Secure Boot off\r\n"
            L"     setup_var 0xB1 0x00    # fTPM off\r\n"
            L"   Find offsets per model in the grub-mod-setup_var wiki or IFR extractor output.\r\n\r\n"
            L"CAUTION: wrong offset = brick. CMOS reset jumper on consumer HP is unpopulated, so\r\n"
            L"recovery = CH341A SPI flash. Do a dry run on a backup machine first.";
        break;
    case BiosStack::AmiAptio:
        r.workflow = L"AMI BCP / AFUEFI / SPI reflash";
        r.instructions = isHP
            ? L"AMI Aptio on HP consumer firmware. HP locks AMIBCP so the easy path is closed.\r\n\r\n"
              L"Options:\r\n"
              L"  (a) AFUEFI flash with modified image: extract BIOS with AMIBCP/UEFITool, flip\r\n"
              L"      Setup IFR fields, repack, flash with AFUEFI /B /P /N.\r\n"
              L"  (b) CH341A SPI reflash: dump the W25Q* chip, modify in UEFITool, write back.\r\n"
              L"      Required reading: UEFITool, IFR Extractor, OEM-matched BIOS region.\r\n\r\n"
              L"The 'Prep USB for UEFI shell' button below still works: lays down the folder\r\n"
              L"structure for shellx64.efi + AFU + BIOS image. You supply the pieces."
            : L"AMI Aptio detected. Typical path:\r\n\r\n"
              L"  1. Dump current BIOS from vendor site.\r\n"
              L"  2. Open with UEFITool, locate the Setup form.\r\n"
              L"  3. Edit via AMIBCP (vendor OEM tool) or raw hex if AMIBCP refuses.\r\n"
              L"  4. Flash with AFUEFI /B /P /N from UEFI shell.\r\n\r\n"
              L"Prep USB below lays down the EFI shell + AFU scaffold.";
        break;
    case BiosStack::PhoenixSct:
        r.workflow = L"Phoenix SCT / modGRUBShell";
        r.instructions =
            L"Phoenix SCT BIOS detected. Setup NVRAM variable offsets vary per model.\r\n\r\n"
            L"1. Boot modGRUBShell (modded grub with setup_var support) from USB.\r\n"
            L"2. Enumerate variables: `lsefivar`\r\n"
            L"3. Read Setup var: `dmpstore Setup`\r\n"
            L"4. Flip the target byte with setup_var's write command.\r\n\r\n"
            L"Prep USB below creates the folder scaffold; drop modGRUBShell binary into EFI\\BOOT\\.";
        break;
    default:
        r.workflow = L"SPI reflash via CH341A";
        r.instructions =
            L"Firmware vendor: " + (r.vendorString.empty() ? std::wstring(L"unknown") : r.vendorString) + L"\r\n"
            L"No software route identified. Firmware edits require a SPI programmer:\r\n\r\n"
            L"  Hardware:  CH341A USB programmer + SOIC-8 clip (~15 USD)\r\n"
            L"  Target:    8-pin chip near the CMOS battery (look for W25Q, GD25, MX25 markings)\r\n"
            L"  Tools:     ch341prog / flashrom (dump + write), UEFITool (edit)\r\n"
            L"  Steps:     1. Dump original (back up TWICE)\r\n"
            L"             2. Open in UEFITool, extract Setup IFR\r\n"
            L"             3. Modify target fields (Serial, UUID, TPM state)\r\n"
            L"             4. Rebuild image, write back with ch341prog\r\n\r\n"
            L"This is the universal fallback. Works on any board, voids warranty, bricks on\r\n"
            L"power loss during write. Use with tape over the SPI pins while probing.";
        break;
    }
    return r;
}

std::vector<UsbCandidate> EnumerateUsbTargets() {
    std::vector<UsbCandidate> out;
    wchar_t drives[256]; DWORD n = GetLogicalDriveStringsW(256, drives);
    if (!n) return out;
    for (wchar_t* d = drives; *d; d += wcslen(d) + 1) {
        UINT t = GetDriveTypeW(d);
        if (t != DRIVE_REMOVABLE && t != DRIVE_FIXED) continue;
        // skip system drive
        wchar_t sysDir[MAX_PATH]; GetSystemDirectoryW(sysDir, MAX_PATH);
        if (towupper(d[0]) == towupper(sysDir[0])) continue;

        UsbCandidate c{};
        c.letter = d[0];
        c.removable = (t == DRIVE_REMOVABLE);
        ULARGE_INTEGER total{}, free{};
        if (GetDiskFreeSpaceExW(d, &free, &total, nullptr)) c.bytes = total.QuadPart;
        wchar_t volName[MAX_PATH]{}; wchar_t fs[32]{};
        DWORD sn = 0, flags = 0;
        if (GetVolumeInformationW(d, volName, MAX_PATH, &sn, nullptr, &flags, fs, 32)) {
            c.label = volName;
            c.fs = fs;
            c.fat32 = (_wcsicmp(fs, L"FAT32") == 0);
        }
        if (c.removable || c.bytes < (64ULL * 1024 * 1024 * 1024)) // show removables + small disks
            out.push_back(c);
    }
    return out;
}

static std::wstring StartupNshTemplate(const AdvUefiProbe& p) {
    std::wstring s;
    s += L"@echo -off\r\n";
    s += L"# Generated by MT HWID Spoofer - Advanced UEFI prep\r\n";
    s += L"# BIOS: " + p.vendorString + L" " + p.biosVersion + L"\r\n";
    s += L"# Model hint: " + p.modelHint + L"\r\n\r\n";
    s += L"# Replace OFFSET and VALUE with your model's values.\r\n";
    s += L"# Find them via IFR extractor on the dumped BIOS region.\r\n";
    s += L"# Comment out the setup_var line while you poke around.\r\n\r\n";
    if (p.stack == BiosStack::InsydeH2O) {
        s += L"# Example - these are PLACEHOLDERS, do not run as-is:\r\n";
        s += L"#   setup_var.efi 0x5E 0x00    # Secure Boot off\r\n";
        s += L"#   setup_var.efi 0xB1 0x00    # fTPM off\r\n";
        s += L"#   setup_var.efi 0x1D4 0x00   # PTT off\r\n\r\n";
        s += L"# Dump the current Setup variable to inspect:\r\n";
        s += L"setup_var.efi -i\r\n";
    } else if (p.stack == BiosStack::AmiAptio) {
        s += L"# AMI path: run AMIBCP-prepared image flash.\r\n";
        s += L"# Example (do NOT run blindly):\r\n";
        s += L"#   AFUEFIx64.efi bios.rom /B /P /N\r\n\r\n";
        s += L"# Default: open a shell prompt.\r\n";
        s += L"Shell>\r\n";
    } else {
        s += L"# Phoenix / generic shell. Enumerate:\r\n";
        s += L"dmpstore Setup\r\n";
    }
    return s;
}

static std::wstring ReadmeTemplate(const AdvUefiProbe& p) {
    std::wstring s;
    s += L"MT HWID Spoofer - UEFI Shell Boot USB\r\n";
    s += L"=====================================\r\n\r\n";
    s += L"The following folder structure is in place on this USB:\r\n\r\n";
    s += L"  EFI\\BOOT\\BOOTX64.EFI    <- YOU provide. Rename shellx64.efi here.\r\n";
    s += L"                              shellx64.efi comes from the EDK2 UefiShell bundle:\r\n";
    s += L"                              https://github.com/tianocore/edk2/tree/master/EdkShellBinPkg\r\n\r\n";
    if (p.stack == BiosStack::InsydeH2O) {
        s += L"  EFI\\BOOT\\setup_var.efi  <- YOU provide. From grub-mod-setup_var project:\r\n";
        s += L"                              https://github.com/datasone/setup_var.efi\r\n\r\n";
    } else if (p.stack == BiosStack::AmiAptio) {
        s += L"  AFUEFIx64.efi           <- OEM AMI flash tool (from your BIOS .zip)\r\n";
        s += L"  bios.rom                <- Modified BIOS image (edit with UEFITool)\r\n\r\n";
    }
    s += L"  startup.nsh                <- auto-run script on shell launch. Edit before booting.\r\n\r\n";
    s += L"Boot: disable Secure Boot in UEFI setup, insert USB, press F9 / F12 / Esc at POST\r\n";
    s += L"to pick the USB, select the UEFI entry (not Legacy).\r\n\r\n";
    s += L"Wrong offsets or wrong BIOS image will BRICK the laptop. Have CH341A recovery\r\n";
    s += L"ready before you commit a write.\r\n";
    return s;
}

static bool WriteTextFile(const std::wstring& path, const std::wstring& content) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                          FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    // BOM + UTF-16
    WORD bom = 0xFEFF;
    WriteFile(h, &bom, 2, &wrote, nullptr);
    WriteFile(h, content.data(), (DWORD)(content.size() * 2), &wrote, nullptr);
    CloseHandle(h);
    return true;
}

// EDK2 UEFI Shell parses .nsh as ASCII. A UTF-16 BOM makes it fail on the
// first line, so startup.nsh needs plain UTF-8 (no BOM). README.txt still
// goes through WriteTextFile - that is UTF-16 and renders fine in editors.
static bool WriteTextFileAnsi(const std::wstring& path, const std::wstring& content) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                          FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::string u = WideToUtf8(content);
    DWORD wrote = 0;
    WriteFile(h, u.data(), (DWORD)u.size(), &wrote, nullptr);
    CloseHandle(h);
    return true;
}

bool PrepareUefiBootUsb(wchar_t driveLetter, const AdvUefiProbe& p, LogFn log) {
    std::wstring root; root += driveLetter; root += L":\\";
    if (GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) {
        log(L"[-] Drive " + std::wstring(1, driveLetter) + L": not available");
        return false;
    }
    wchar_t volName[MAX_PATH]{}; wchar_t fs[32]{};
    if (!GetVolumeInformationW(root.c_str(), volName, MAX_PATH, nullptr, nullptr, nullptr, fs, 32)) {
        log(L"[-] Could not read volume info on " + root);
        return false;
    }
    if (_wcsicmp(fs, L"FAT32") != 0) {
        log(L"[-] " + root + L" is " + fs + L", not FAT32. UEFI boot requires FAT32.");
        log(L"    Reformat with: format " + std::wstring(1, driveLetter) + L": /FS:FAT32 /Q /Y");
        return false;
    }

    std::wstring efi = root + L"EFI";
    std::wstring eb  = efi + L"\\BOOT";
    CreateDirectoryW(efi.c_str(), nullptr);
    CreateDirectoryW(eb.c_str(),  nullptr);
    log(L"[+] Created " + efi);
    log(L"[+] Created " + eb);

    if (!WriteTextFileAnsi(root + L"startup.nsh", StartupNshTemplate(p))) {
        log(L"[-] Failed to write startup.nsh");
        return false;
    }
    log(L"[+] Wrote " + root + L"startup.nsh");

    if (!WriteTextFile(root + L"README.txt", ReadmeTemplate(p))) {
        log(L"[-] Failed to write README.txt");
        return false;
    }
    log(L"[+] Wrote " + root + L"README.txt");

    log(L"[~] Now drop the UEFI shell binary into EFI\\BOOT\\BOOTX64.EFI");
    if (p.stack == BiosStack::InsydeH2O)
        log(L"[~] Also drop setup_var.efi into EFI\\BOOT\\");
    log(L"[+] USB prep complete.");
    return true;
}
