#include "clean.h"
#include <windows.h>
#include <shlobj.h>
#include <string>
#include <vector>

// Resolve cmd.exe by absolute System32 path to avoid picking up a rogue cmd.exe
// from the current directory.
static bool RunHiddenCmd(const std::wstring& args) {
    wchar_t sys32[MAX_PATH];
    if (!GetSystemDirectoryW(sys32, MAX_PATH)) return false;
    std::wstring exe = std::wstring(sys32) + L"\\cmd.exe";
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(L'\0');
    STARTUPINFOW si{ sizeof(si) }; PROCESS_INFORMATION pi{};
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    if (!CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    WaitForSingleObject(pi.hProcess, 30000);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return true;
}

static void DeleteKey(HKEY root, const wchar_t* sub) {
    RegDeleteTreeW(root, sub);
}

static void DelFile(const std::wstring& p) {
    SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(p.c_str());
}

static void DelDir(const std::wstring& p) {
    WIN32_FIND_DATAW fd;
    std::wstring pat = p + L"\\*";
    HANDLE h = FindFirstFileW(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring n = fd.cFileName;
        if (n == L"." || n == L"..") continue;
        std::wstring full = p + L"\\" + n;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DelDir(full);
            RemoveDirectoryW(full.c_str());
        } else DelFile(full);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static std::wstring Env(const wchar_t* v) {
    wchar_t b[MAX_PATH]; DWORD n = ExpandEnvironmentStringsW(v, b, MAX_PATH);
    return (n && n <= MAX_PATH) ? std::wstring(b) : std::wstring();
}

void RunClean(LogFn log) {
    EnablePriv(SE_TAKE_OWNERSHIP_NAME);
    EnablePriv(SE_RESTORE_NAME);
    EnablePriv(SE_BACKUP_NAME);
    EnablePriv(SE_SECURITY_NAME);

    log(L"=== TRACE WIPE ===");

    RunHiddenCmd(L"/c for /f \"tokens=*\" %a in ('wevtutil el') do @wevtutil cl \"%a\" 2>nul");
    log(L"[+] All Windows event logs cleared");

    auto win = Env(L"%SystemRoot%");
    DelFile(win + L"\\INF\\setupapi.dev.log");
    DelFile(win + L"\\INF\\setupapi.app.log");
    DelFile(win + L"\\INF\\setupapi.setup.log");
    DelFile(win + L"\\INF\\setupapi.offline.log");
    DelFile(win + L"\\setupact.log");
    DelFile(win + L"\\setuperr.log");
    DelFile(win + L"\\Panther\\setupact.log");
    DelFile(win + L"\\Panther\\setuperr.log");
    log(L"[+] SetupAPI logs purged");

    DelDir(win + L"\\Prefetch");
    log(L"[+] Prefetch wiped");

    DelFile(win + L"\\AppCompat\\Programs\\Amcache.hve");
    DelFile(win + L"\\AppCompat\\Programs\\Amcache.hve.LOG1");
    DelFile(win + L"\\AppCompat\\Programs\\Amcache.hve.LOG2");
    DelFile(win + L"\\AppCompat\\Programs\\RecentFileCache.bcf");
    log(L"[+] AmCache / RecentFileCache deleted");

    DeleteKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings");
    DeleteKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings");
    DeleteKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings");
    DeleteKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\dam\\UserSettings");
    log(L"[+] BAM/DAM cleared");

    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery");
    log(L"[+] Explorer MRU wiped");

    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Store");
    DeleteKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store");
    DeleteKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted");
    log(L"[+] AppCompatFlags cleared");

    MoveFileExW(
        L"C:\\Windows\\AppCompat\\Programs\\Amcache.hve",
        nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);

    DeleteKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\DeviceCensus");
    log(L"[+] DeviceCensus key removed");

    DeleteKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack");
    DelDir(win + L"\\System32\\LogFiles\\WMI\\Autologger");

    DelFile(win + L"\\Logs\\CBS\\CBS.log");
    DelDir(win + L"\\Logs\\DISM");
    DelDir(win + L"\\Logs\\WindowsUpdate");
    log(L"[+] CBS / DISM / WU logs deleted");

    DelDir(L"C:\\Windows.old");

    auto tmp = Env(L"%TEMP%");
    if (!tmp.empty()) { DelDir(tmp); log(L"[+] %TEMP% cleared"); }
    auto stmp = Env(L"%SystemRoot%\\Temp");
    DelDir(stmp);
    log(L"[+] System temp cleared");

    auto local = Env(L"%LOCALAPPDATA%");
    auto roam  = Env(L"%APPDATA%");
    if (!local.empty()) {
        DelFile(local + L"\\Google\\Chrome\\User Data\\Local State");
        DelFile(local + L"\\Microsoft\\Edge\\User Data\\Local State");
        DelFile(local + L"\\BraveSoftware\\Brave-Browser\\User Data\\Local State");
    }
    if (!roam.empty()) {
        DelDir(roam + L"\\Mozilla\\Firefox\\Profiles");
    }
    log(L"[+] Browser Local State blobs removed");

    auto pd = Env(L"%ProgramData%");
    if (!pd.empty()) {
        DelDir(pd + L"\\BattlEye");
        DelDir(pd + L"\\EasyAntiCheat");
        DelDir(pd + L"\\EasyAntiCheat_EOS");
        DelDir(pd + L"\\Riot Vanguard");
        DelDir(pd + L"\\FACEIT AC");
        DelDir(pd + L"\\ESEA");
        DelDir(pd + L"\\Battleye");
    }
    DelDir(win + L"\\BattlEye");
    log(L"[+] Anti-cheat residue folders removed");

    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\Shell\\BagMRU");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\Shell\\Bags");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU");
    DeleteKey(HKEY_CURRENT_USER, L"SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\Bags");
    log(L"[+] Shellbags removed");

    DeleteKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\MountedDevices");
    log(L"[+] MountedDevices purged (rebuilds on boot)");
    log(L"[i] MountedDevices wiped - drive letters may reorder until reboot.");

    DeleteKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR");
    DeleteKey(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices");
    log(L"[+] USBSTOR / portable device history cleared");

    SHEmptyRecycleBinW(nullptr, nullptr, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
    log(L"[+] Recycle Bin emptied");

    log(L"=== CLEAN COMPLETE ===");
}
