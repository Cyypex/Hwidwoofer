#include "autoload.h"
#include "resource.h"
#include <windows.h>
#include <winsvc.h>
#include <wincrypt.h>
#include <string>
#include <vector>
#pragma comment(lib, "crypt32.lib")

static std::wstring ExeDir() {
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring p = exe;
    auto slash = p.find_last_of(L'\\');
    return (slash == std::wstring::npos) ? L"" : p.substr(0, slash);
}

static bool ExtractResource(int id, const std::wstring& dstPath, LogFn log) {
    HRSRC hr = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!hr) { log(L"[-] Embedded resource missing. Build the driver + rebuild the spoofer."); return false; }
    DWORD sz = SizeofResource(nullptr, hr);
    HGLOBAL hg = LoadResource(nullptr, hr);
    if (!hg || sz < 100) {
        log(L"[-] Embedded resource is a stub (" + std::to_wstring(sz) + L" bytes). "
            L"Driver wasn't built before the spoofer was linked.");
        return false;
    }
    const void* p = LockResource(hg);
    if (!p) { log(L"[-] LockResource failed."); return false; }
    // Require PE magic. A .sys built from a stub placeholder in Spoofer.rc
    // could pass the size check but still be garbage; MZ catches that cleanly.
    if (id == IDR_DRIVER_SYS && sz >= 2) {
        const BYTE* bp = (const BYTE*)p;
        if (bp[0] != 'M' || bp[1] != 'Z') {
            log(L"[-] Embedded driver does not have an MZ header. Rebuild the driver first.");
            return false;
        }
    }
    HANDLE f = CreateFileW(dstPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        log(L"[-] Cannot write " + dstPath + L": " + std::to_wstring(GetLastError()));
        return false;
    }
    DWORD wrote = 0;
    BOOL ok = WriteFile(f, p, sz, &wrote, nullptr);
    CloseHandle(f);
    return ok && wrote == sz;
}

static void ImportCert(const std::wstring& cerPath, LogFn log) {
    // Resolve powershell.exe via its absolute System32 path to avoid PATH hijack.
    // Double any single quotes in the path - PowerShell single-quoted strings
    // escape ' as '' - otherwise a path containing ' breaks the -Command.
    std::wstring esc;
    for (wchar_t c : cerPath) { if (c == L'\'') esc += L"''"; else esc += c; }
    Sys32Exec(L"WindowsPowerShell\\v1.0\\powershell.exe",
        L"-NoProfile -Command \"try { "
        L"Import-Certificate -FilePath '" + esc + L"' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null; "
        L"Import-Certificate -FilePath '" + esc + L"' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPublisher' | Out-Null; "
        L"Write-Host OK } catch { Write-Host $_.Exception.Message }\"");
    log(L"[+] Cert imported to LocalMachine trust stores");
}

LoadResult RunAutoload(LogFn log) {
    EnablePriv(SE_LOAD_DRIVER_NAME);
    EnablePriv(SE_SYSTEM_ENVIRONMENT_NAME);

    HANDLE check = CreateFileW(L"\\\\.\\appstorflt", GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (check != INVALID_HANDLE_VALUE) {
        CloseHandle(check);
        log(L"[+] appstorflt.sys already loaded");
        return LoadResult::OkRunning;
    }

    log(L"=== KM DRIVER INSTALL ===");

    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    std::wstring sysDst = std::wstring(win) + L"\\System32\\drivers\\appstorflt.sys";
    wchar_t tmp[MAX_PATH]; GetTempPathW(MAX_PATH, tmp);
    std::wstring cerDst = std::wstring(tmp) + L"appstorflt.cer";

    // 1. Extract embedded driver + cert
    log(L"[*] Extracting embedded driver...");
    if (!ExtractResource(IDR_DRIVER_SYS, sysDst, log)) {
        // Fallback: look for driver on disk next to the exe
        std::wstring diskSrc = ExeDir() + L"\\Driver\\appstorflt\\appstorflt.sys";
        if (GetFileAttributesW(diskSrc.c_str()) != INVALID_FILE_ATTRIBUTES) {
            log(L"[~] Falling back to on-disk driver at " + diskSrc);
            if (!CopyFileW(diskSrc.c_str(), sysDst.c_str(), FALSE)) {
                log(L"[-] Copy failed: " + std::to_wstring(GetLastError()));
                return LoadResult::DriverMissing;
            }
        } else {
            return LoadResult::DriverMissing;
        }
    }
    log(L"[+] Driver placed at " + sysDst);

    log(L"[*] Extracting embedded cert...");
    bool haveCert = ExtractResource(IDR_DRIVER_CER, cerDst, log);
    if (!haveCert) {
        std::wstring diskCer = ExeDir() + L"\\Driver\\appstorflt\\appstorflt.cer";
        if (GetFileAttributesW(diskCer.c_str()) != INVALID_FILE_ATTRIBUTES) {
            CopyFileW(diskCer.c_str(), cerDst.c_str(), FALSE);
            haveCert = true;
        }
    }
    if (haveCert) ImportCert(cerDst, log);

    // 2. Enable test-signing via absolute path (avoids PATH-hijack where a rogue
    //    bcdedit.exe in CWD would run as admin).
    Sys32Exec(L"bcdedit.exe", L"/set testsigning on");
    Sys32Exec(L"bcdedit.exe", L"/set nointegritychecks on");
    log(L"[+] testsigning + nointegritychecks enabled");

    // 3. Service install
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { log(L"[-] OpenSCManager failed"); return LoadResult::Failed; }

    SC_HANDLE svc = OpenServiceW(scm, L"appstorflt", SERVICE_ALL_ACCESS);
    if (svc) {
        SERVICE_STATUS st;
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }

    svc = CreateServiceW(scm, L"appstorflt", L"Storage Filter",
        SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, sysDst.c_str(),
        nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        CloseServiceHandle(scm);
        log(L"[-] CreateService failed: " + std::to_wstring(GetLastError()));
        return LoadResult::Failed;
    }

    bool started = StartServiceW(svc, 0, nullptr) != 0;
    DWORD err = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (started || err == ERROR_SERVICE_ALREADY_RUNNING) {
        log(L"[+] appstorflt service started");
        return LoadResult::OkRunning;
    }

    log(L"[!] Service created but start failed: " + std::to_wstring(err));
    log(L"    This usually means test-signing hasn't taken effect yet.");
    if (ScheduleAutoResume(log)) {
        log(L"    REBOOT. Second stage runs automatically on next boot.");
    } else {
        log(L"    REBOOT, then relaunch this spoofer manually.");
    }
    return LoadResult::StartedNeedReboot;
}

// ---- /auto RunOnce handling ----

static const wchar_t* kRunOncePath = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
static const wchar_t* kRunOnceName = L"AppStorFltResume";

bool ScheduleAutoResume(LogFn log) {
    // Copy the exe to %ProgramData%\appstorflt\Spoofer.exe so RunOnce still fires
    // even if the user runs it once from Downloads and deletes the download.
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    wchar_t pd[MAX_PATH]; DWORD n = ExpandEnvironmentStringsW(L"%ProgramData%", pd, MAX_PATH);
    if (!n || n > MAX_PATH) return false;
    std::wstring root = std::wstring(pd) + L"\\appstorflt";
    CreateDirectoryW(root.c_str(), nullptr);
    std::wstring dst = root + L"\\Spoofer.exe";
    if (!CopyFileW(exe, dst.c_str(), FALSE)) {
        log(L"[!] Could not stage exe for RunOnce: " + std::to_wstring(GetLastError()));
        return false;
    }
    std::wstring cmd = L"\"" + dst + L"\" /auto";
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRunOncePath, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != 0)
        return false;
    LONG r = RegSetValueExW(k, kRunOnceName, 0, REG_SZ,
                            (BYTE*)cmd.c_str(), (DWORD)((cmd.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    if (r == 0) { log(L"[+] RunOnce scheduled: " + cmd); return true; }
    return false;
}

bool ClearAutoResume() {
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRunOncePath, 0, KEY_SET_VALUE, &k) != 0) return false;
    RegDeleteValueW(k, kRunOnceName);
    RegCloseKey(k);
    return true;
}

// ---- Uninstall path: strip every trace we installed ----

static void DeleteCertFromStore(const wchar_t* storeName, const wchar_t* subject, LogFn log) {
    HCERTSTORE s = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG, storeName);
    if (!s) return;
    PCCERT_CONTEXT c = nullptr;
    int removed = 0;
    while ((c = CertEnumCertificatesInStore(s, c)) != nullptr) {
        wchar_t nm[256];
        if (CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nm, 256)
            && wcsstr(nm, subject))
        {
            PCCERT_CONTEXT dup = CertDuplicateCertificateContext(c);
            if (CertDeleteCertificateFromStore(dup)) ++removed;
            c = nullptr;
        }
    }
    CertCloseStore(s, 0);
    if (removed) log(L"[+] Stripped " + std::to_wstring(removed) + L" cert(s) from LocalMachine\\" + storeName);
}

void UninstallHwidflt(LogFn log) {
    // 1. Service stop + delete (may be non-stoppable if attached as storage filter;
    //    delete flags it for removal on next reboot either way).
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, L"appstorflt", SERVICE_ALL_ACCESS);
        if (svc) {
            SERVICE_STATUS st;
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            DeleteService(svc);
            CloseServiceHandle(svc);
            log(L"[+] appstorflt service marked for deletion");
        }
        CloseServiceHandle(scm);
    }

    // 2. Driver file (will linger if locked; MoveFileEx queues it for reboot).
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    std::wstring sys = std::wstring(win) + L"\\System32\\drivers\\appstorflt.sys";
    if (!DeleteFileW(sys.c_str())) {
        MoveFileExW(sys.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        log(L"[~] Driver file queued for delete-on-reboot");
    } else {
        log(L"[+] Driver file deleted");
    }

    // 3. Strip the self-signed cert from both trust stores.
    DeleteCertFromStore(L"Root",             L"App Storage Filter", log);
    DeleteCertFromStore(L"TrustedPublisher", L"App Storage Filter", log);

    // 4. Remove the staged exe (if any) and clear the RunOnce entry.
    wchar_t pd[MAX_PATH]; DWORD n = ExpandEnvironmentStringsW(L"%ProgramData%", pd, MAX_PATH);
    if (n && n <= MAX_PATH) {
        std::wstring staged = std::wstring(pd) + L"\\appstorflt\\Spoofer.exe";
        DeleteFileW(staged.c_str());
    }
    ClearAutoResume();
    log(L"[+] Autoload trace stripped");
}
