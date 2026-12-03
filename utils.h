#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <random>
#include <sstream>
#include <iomanip>
#include <functional>

using LogFn = std::function<void(const std::wstring&)>;

inline std::mt19937_64& Rng() {
    static std::mt19937_64 g{ std::random_device{}() ^
        (uint64_t)GetTickCount64() ^ (uint64_t)GetCurrentProcessId() };
    return g;
}

inline std::wstring WRandHex(size_t bytes) {
    std::uniform_int_distribution<int> d(0, 255);
    std::wostringstream ss; ss << std::hex << std::uppercase << std::setfill(L'0');
    for (size_t i = 0; i < bytes; ++i) ss << std::setw(2) << d(Rng());
    return ss.str();
}

inline std::wstring WRandSerial(size_t len) {
    static const wchar_t* a = L"ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    std::uniform_int_distribution<int> d(0, 33);
    std::wstring s(len, L'0');
    for (auto& c : s) c = a[d(Rng())];
    return s;
}

inline std::wstring WRandGuidBraced() {
    std::uniform_int_distribution<uint32_t> d;
    std::wostringstream ss;
    ss << std::hex << std::uppercase << std::setfill(L'0');
    ss << L"{" << std::setw(8) << d(Rng()) << L"-"
       << std::setw(4) << (d(Rng()) & 0xFFFF) << L"-"
       << std::setw(4) << ((d(Rng()) & 0x0FFF) | 0x4000) << L"-"
       << std::setw(4) << ((d(Rng()) & 0x3FFF) | 0x8000) << L"-"
       << std::setw(8) << d(Rng())
       << std::setw(4) << (d(Rng()) & 0xFFFF) << L"}";
    return ss.str();
}

inline std::wstring WRandGuidBare() {
    auto g = WRandGuidBraced();
    return g.substr(1, g.size() - 2);
}

inline std::wstring WRandMac() {
    std::uniform_int_distribution<int> d(0, 255);
    int b0 = (d(Rng()) & 0xFC) | 0x02;
    std::wostringstream ss; ss << std::hex << std::uppercase << std::setfill(L'0');
    ss << std::setw(2) << b0;
    for (int i = 0; i < 5; ++i) ss << std::setw(2) << d(Rng());
    return ss.str();
}

inline std::vector<BYTE> RandGuidBlob() {
    std::vector<BYTE> b(16);
    std::uniform_int_distribution<int> d(0, 255);
    for (auto& x : b) x = (BYTE)d(Rng());
    b[7] = (b[7] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    return b;
}

// Open existing key first; fall back to create. RegCreateKeyExW with dwOptions=0
// against an existing volatile key (HKLM\HARDWARE\DESCRIPTION) returns
// ERROR_INVALID_PARAMETER - this path keeps volatile hives writable.
inline bool OpenOrCreateRegKey(HKEY root, const wchar_t* sub, REGSAM access, HKEY* out) {
    if (RegOpenKeyExW(root, sub, 0, access, out) == ERROR_SUCCESS) return true;
    return RegCreateKeyExW(root, sub, 0, nullptr, 0, access, nullptr, out, nullptr) == ERROR_SUCCESS;
}

inline bool WriteRegSz(HKEY root, const wchar_t* sub, const wchar_t* name, const std::wstring& val, REGSAM wow = KEY_WOW64_64KEY) {
    HKEY h;
    if (!OpenOrCreateRegKey(root, sub, KEY_SET_VALUE | wow, &h)) return false;
    LONG r = RegSetValueExW(h, name, 0, REG_SZ,
        (const BYTE*)val.c_str(), (DWORD)((val.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(h);
    return r == ERROR_SUCCESS;
}

inline bool WriteRegBin(HKEY root, const wchar_t* sub, const wchar_t* name, const std::vector<BYTE>& val, REGSAM wow = KEY_WOW64_64KEY) {
    HKEY h;
    if (!OpenOrCreateRegKey(root, sub, KEY_SET_VALUE | wow, &h)) return false;
    LONG r = RegSetValueExW(h, name, 0, REG_BINARY, val.data(), (DWORD)val.size());
    RegCloseKey(h);
    return r == ERROR_SUCCESS;
}

inline bool WriteRegDw(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD val, REGSAM wow = KEY_WOW64_64KEY) {
    HKEY h;
    if (!OpenOrCreateRegKey(root, sub, KEY_SET_VALUE | wow, &h)) return false;
    LONG r = RegSetValueExW(h, name, 0, REG_DWORD, (const BYTE*)&val, sizeof(val));
    RegCloseKey(h);
    return r == ERROR_SUCCESS;
}

inline bool EnablePriv(const wchar_t* name) {
    HANDLE t;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return false;
    LUID l;
    if (!LookupPrivilegeValueW(nullptr, name, &l)) { CloseHandle(t); return false; }
    TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1; tp.Privileges[0].Luid = l;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(t, FALSE, &tp, 0, nullptr, nullptr);
    CloseHandle(t);
    return ok && GetLastError() == ERROR_SUCCESS;
}

// UTF-8 narrow conversion. The old `std::string(w.begin(), w.end())` truncated
// every char above 0x7F, mangling any non-ASCII vendor string before it reached
// the kernel driver's SMBIOS string pool.
inline std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

// Run an executable from %SystemRoot%\System32 by absolute path. Avoids the
// PATH-hijack risk of system()/"cmd.exe /c ..." where a rogue bcdedit.exe in
// the current directory runs as admin.
inline bool Sys32Exec(const std::wstring& relExe, const std::wstring& args, DWORD waitMs = 30000) {
    wchar_t sys32[MAX_PATH];
    if (!GetSystemDirectoryW(sys32, MAX_PATH)) return false;
    std::wstring exe = std::wstring(sys32) + L"\\" + relExe;
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(L'\0');
    STARTUPINFOW si{ sizeof(si) }; PROCESS_INFORMATION pi{};
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    if (!CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    WaitForSingleObject(pi.hProcess, waitMs);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return true;
}
