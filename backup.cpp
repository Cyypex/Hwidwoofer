#include "backup.h"
#include <windows.h>
#include <shlobj.h>
#include <fstream>
#include <sstream>
#include <vector>
#include <ctime>
#include <codecvt>
#include <locale>

struct RegSpec { HKEY root; std::wstring sub; std::wstring name; };

static const std::vector<RegSpec>& Specs() {
    static const std::vector<RegSpec> s = {
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\SQMClient", L"MachineId" },
        { HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", L"ComputerName" },
        { HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"Hostname" },
        { HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"NV Hostname" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemSerialNumber" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardSerialNumber" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemUUID" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSReleaseDate" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardManufacturer" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVendor" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardProduct" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemFamily" },
        { HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemSKU" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate" },
    };
    return s;
}

static std::wstring ReadSz(HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY h; std::wstring v;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return v;
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(h, name, nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && sz) {
        if (type == REG_SZ) {
            v.resize(sz / sizeof(wchar_t));
            RegQueryValueExW(h, name, nullptr, &type, (BYTE*)v.data(), &sz);
            while (!v.empty() && v.back() == L'\0') v.pop_back();
        } else if (type == REG_DWORD) {
            DWORD d = 0; sz = sizeof(d);
            RegQueryValueExW(h, name, nullptr, &type, (BYTE*)&d, &sz);
            v = L"DWORD:" + std::to_wstring(d);
        }
    }
    RegCloseKey(h);
    return v;
}

// Also escapes { and } so RunRestore's brace-delimited entry splitter is not
// confused by a backed-up value containing them (e.g. a hostname with '}').
static std::wstring Escape(const std::wstring& s) {
    std::wstring o;
    for (auto c : s) {
        if (c == L'\\' || c == L'"') { o += L'\\'; o += c; }
        else if (c == L'{') o += L"\\u007B";
        else if (c == L'}') o += L"\\u007D";
        else if (c == L'\n') o += L"\\n";
        else if (c == L'\r') o += L"\\r";
        else o += c;
    }
    return o;
}

static std::wstring Unescape(const std::wstring& s) {
    std::wstring o;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\\' && i + 1 < s.size()) {
            auto c = s[i+1];
            if (c == L'u' && i + 5 < s.size()) {
                wchar_t hex[5] = { s[i+2], s[i+3], s[i+4], s[i+5], 0 };
                o += (wchar_t)wcstoul(hex, nullptr, 16);
                i += 5;
            } else {
                ++i;
                if (c == L'n') o += L'\n';
                else if (c == L'r') o += L'\r';
                else o += c;
            }
        } else o += s[i];
    }
    return o;
}

static std::wstring BackupDir() {
    // %ProgramData%\appstorflt\backups. Needed for the "drop-and-run on a target
    // box" flow: the exe may run from Downloads and get removed after use, but
    // ProgramData survives, so RunRestore can still find the backup.
    wchar_t pd[MAX_PATH]; DWORD n = ExpandEnvironmentStringsW(L"%ProgramData%", pd, MAX_PATH);
    if (!n || n > MAX_PATH) {
        wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring p = exe;
        auto slash = p.find_last_of(L'\\');
        return (slash == std::wstring::npos) ? L"" : p.substr(0, slash) + L"\\backups";
    }
    std::wstring root = std::wstring(pd) + L"\\appstorflt";
    CreateDirectoryW(root.c_str(), nullptr);
    return root + L"\\backups";
}

static std::wstring StampPath() {
    std::wstring dir = BackupDir();
    CreateDirectoryW(dir.c_str(), nullptr);
    time_t t = time(nullptr); tm lt; localtime_s(&lt, &t);
    wchar_t buf[64];
    swprintf_s(buf, L"\\backup-%04d%02d%02d-%02d%02d%02d.json",
        lt.tm_year + 1900, lt.tm_mon + 1, lt.tm_mday,
        lt.tm_hour, lt.tm_min, lt.tm_sec);
    return dir + buf;
}

static std::wstring LatestBackup() {
    std::wstring dir = BackupDir();
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\backup-*.json").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return L"";
    std::wstring best;
    do {
        std::wstring n = fd.cFileName;
        if (n > best) best = n;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return best.empty() ? L"" : dir + L"\\" + best;
}

void RunBackup(LogFn log) {
    std::wstring path = StampPath();
    std::wofstream f(path);
    // Imbue UTF-8 codecvt so non-ASCII vendor strings in serials/hostnames
    // round-trip cleanly. Default C locale otherwise mangles them on write.
    f.imbue(std::locale(f.getloc(), new std::codecvt_utf8_utf16<wchar_t>));
    if (!f) { log(L"[-] Could not create backup file: " + path); return; }
    f << L"{\n  \"version\": 1,\n  \"entries\": [\n";
    bool first = true;
    int saved = 0;
    for (auto& s : Specs()) {
        auto v = ReadSz(s.root, s.sub.c_str(), s.name.c_str());
        if (v.empty()) continue;
        if (!first) f << L",\n";
        first = false;
        f << L"    { \"root\": \"HKLM\", \"sub\": \"" << Escape(s.sub)
          << L"\", \"name\": \"" << Escape(s.name)
          << L"\", \"value\": \"" << Escape(v) << L"\" }";
        ++saved;
    }
    f << L"\n  ]\n}\n";
    log(L"[+] Backup written: " + path + L" (" + std::to_wstring(saved) + L" entries)");
}

void RunRestore(LogFn log) {
    std::wstring path = LatestBackup();
    if (path.empty()) { log(L"[-] No backups found."); return; }
    std::wifstream f(path);
    f.imbue(std::locale(f.getloc(), new std::codecvt_utf8_utf16<wchar_t>));
    if (!f) { log(L"[-] Could not open backup: " + path); return; }
    std::wstringstream ss; ss << f.rdbuf();
    std::wstring data = ss.str();

    log(L"[*] Restoring from: " + path);
    size_t p = 0; int restored = 0;
    while ((p = data.find(L"{ \"root\":", p)) != std::wstring::npos) {
        auto end = data.find(L"}", p);
        if (end == std::wstring::npos) break;
        std::wstring entry = data.substr(p, end - p);
        auto extract = [&](const std::wstring& key) -> std::wstring {
            auto k = entry.find(L"\"" + key + L"\":");
            if (k == std::wstring::npos) return L"";
            auto q1 = entry.find(L'"', k + key.size() + 2);
            if (q1 == std::wstring::npos) return L"";
            auto q2 = entry.find(L'"', q1 + 1);
            while (q2 != std::wstring::npos && entry[q2 - 1] == L'\\')
                q2 = entry.find(L'"', q2 + 1);
            if (q2 == std::wstring::npos) return L"";
            return Unescape(entry.substr(q1 + 1, q2 - q1 - 1));
        };
        auto sub = extract(L"sub");
        auto name = extract(L"name");
        auto val = extract(L"value");
        if (!sub.empty() && !name.empty()) {
            HKEY h;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, nullptr, 0,
                KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &h, nullptr) == ERROR_SUCCESS) {
                if (val.rfind(L"DWORD:", 0) == 0) {
                    DWORD d = (DWORD)_wtoi(val.substr(6).c_str());
                    RegSetValueExW(h, name.c_str(), 0, REG_DWORD, (BYTE*)&d, sizeof(d));
                } else {
                    RegSetValueExW(h, name.c_str(), 0, REG_SZ,
                        (BYTE*)val.c_str(), (DWORD)((val.size() + 1) * sizeof(wchar_t)));
                }
                RegCloseKey(h);
                ++restored;
            }
        }
        p = end + 1;
    }
    log(L"[+] Restored " + std::to_wstring(restored) + L" values from backup");
}
