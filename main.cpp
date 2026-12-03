#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <richedit.h>
#include <atomic>
#include <string>
#include <thread>
#include <sstream>
#include <vector>
#include "ui.h"
#include "spoof.h"
#include "clean.h"
#include "probe.h"
#include "backup.h"
#include "autoload.h"
#include "kmbridge.h"
#include "hpunlock.h"
#include "advuefi.h"
#include "byovd.h"
#include "hypervisor.h"
#include "panic.h"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "dwmapi.lib")

extern const wchar_t* const kSupportedOems[];
extern const size_t kSupportedOemsCount;

enum PageId {
    PAGE_DEVICE = 0, PAGE_PANIC, PAGE_HWID, PAGE_SMBIOS, PAGE_DISK, PAGE_VANGUARD,
    PAGE_BACKUP, PAGE_HPUNLOCK, PAGE_ADVUEFI, PAGE_BYOVD, PAGE_HYPER,
    PAGE_COUNT
};

enum {
    IDC_TITLE_MIN = 100, IDC_TITLE_CLOSE,
    IDC_NAV_BASE = 200,
    IDC_LOAD = 300,
    IDC_RENEW_HWID, IDC_REVERT_HWID, IDC_RENEW_MAC, IDC_RENEW_TPM, IDC_RENEW_MONITOR,
    IDC_BACKUP, IDC_RESTORE, IDC_DL_JSON,
    IDC_SMBIOS_APPLY, IDC_DISK_RENEW, IDC_DISK_REFRESH,
    IDC_HP_DETECT, IDC_HP_DISABLE_TPM, IDC_HP_REWRITE, IDC_HP_CLEAR_PW,
    IDC_ADV_DETECT, IDC_ADV_PREP_USB, IDC_ADV_USB_SEL,
    IDC_PANIC_GO, IDC_BYOVD_SCAN, IDC_HYPER_PROBE,
    IDC_LOG = 500, IDC_SEARCH, IDC_HP_PASSWORD, IDC_HP_SERIAL, IDC_HP_UUID, IDC_HP_SKU, IDC_HP_ASSET
};

struct NavItem { const wchar_t* icon; const wchar_t* label; PageId page; bool divider; };
static const NavItem kNav[] = {
    { L"▣", L"WORKSPACE",      (PageId)-1, true  },
    { L"⌘", L"Device Info",    PAGE_DEVICE, false },
    { L"⚡", L"Panic Mode",     PAGE_PANIC, false },
    { L"⊚", L"Hardware ID",    PAGE_HWID, false },
    { L"▧", L"SMBIOS",         PAGE_SMBIOS, false },
    { L"▣", L"EXTRAS",         (PageId)-1, true  },
    { L"◇", L"Disk Changer",   PAGE_DISK, false },
    { L"⚓", L"Vanguard",       PAGE_VANGUARD, false },
    { L"◼", L"Backup / Restore", PAGE_BACKUP, false },
    { L"▣", L"BYPASS",         (PageId)-1, true  },
    { L"□", L"HP Unlock",      PAGE_HPUNLOCK, false },
    { L"⚙", L"Advanced UEFI",  PAGE_ADVUEFI, false },
    { L"⬢", L"BYOVD",          PAGE_BYOVD, false },
    { L"◈", L"Hypervisor",     PAGE_HYPER, false },
};
static const int kNavCount = sizeof(kNav) / sizeof(kNav[0]);

static HWND g_main = nullptr;
static HWND g_navBtns[kNavCount] = {};
static HWND g_pages[PAGE_COUNT] = {};
static PageId g_currentPage = PAGE_DEVICE;

// Common log on Hardware ID page
static HWND g_outputLog = nullptr;
static HWND g_vanguardLog = nullptr;
static HWND g_diskLog = nullptr;
static HWND g_hpLog = nullptr;
static HWND g_hpPassword = nullptr;
static HWND g_hpSerial = nullptr;
static HWND g_hpUuid = nullptr;
static HWND g_hpSku = nullptr;
static HWND g_hpAsset = nullptr;
static HpProbeResult g_hpProbe{};

static HWND g_advLog = nullptr;
static HWND g_advUsbCombo = nullptr;
static AdvUefiProbe g_advProbe{};
static std::vector<UsbCandidate> g_advUsb;

static HWND g_panicLog = nullptr;
static std::atomic<int> g_panicPercent{0};
static std::wstring g_panicLabel = L"Idle";   // guarded by g_probeLock
static std::atomic<bool> g_panicRunning{false};

static HWND g_byovdLog = nullptr;
static ByovdProbe g_byovdProbe{};

static HWND g_hyperLog = nullptr;
static HypervisorProbe g_hyperProbe{};

// Status
static ProbeResult g_last;
static std::atomic<bool> g_kmLoaded{false};
static std::atomic<bool> g_shutdown{false};
static CRITICAL_SECTION g_probeLock;
static bool g_probeLockInit = false;

struct ProbeLock { ProbeLock(){ EnterCriticalSection(&g_probeLock); } ~ProbeLock(){ LeaveCriticalSection(&g_probeLock); } };

static void UiOut(HWND where, const std::wstring& s) {
    if (!where) return;
    COLORREF c = g_c.text;
    if (s.find(L"[+]") != std::wstring::npos) c = g_c.ok;
    else if (s.find(L"[-]") != std::wstring::npos) c = g_c.err;
    else if (s.find(L"[!]") != std::wstring::npos || s.find(L"[~]") != std::wstring::npos) c = g_c.warn;
    else if (s.find(L"===") != std::wstring::npos) c = g_c.cyan;
    AppendLogColored(where, s, c);
}

static void PostLog(HWND target, const std::wstring& s) {
    if (!target || g_shutdown.load(std::memory_order_acquire)) return;
    auto* p = new std::wstring(s);
    if (!PostMessageW(target, WM_USER + 1, 0, (LPARAM)p)) delete p;
}

static void LogToActive(const std::wstring& s) {
    HWND target = g_outputLog;
    if (g_currentPage == PAGE_VANGUARD) target = g_vanguardLog;
    else if (g_currentPage == PAGE_DISK) target = g_diskLog;
    else if (g_currentPage == PAGE_HPUNLOCK) target = g_hpLog;
    else if (g_currentPage == PAGE_ADVUEFI)  target = g_advLog;
    else if (g_currentPage == PAGE_PANIC)    target = g_panicLog;
    else if (g_currentPage == PAGE_BYOVD)    target = g_byovdLog;
    else if (g_currentPage == PAGE_HYPER)    target = g_hyperLog;
    PostLog(target, s);
}

static void HpLog(const std::wstring& s) { PostLog(g_hpLog, s); }

// -------- Page creation helpers --------
static HWND CreatePage(HWND parent, int x, int y, int w, int h) {
    static ATOM cls = 0;
    if (!cls) {
        WNDCLASSW wc{};
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.lpszClassName = L"HWIDPageCls";
        wc.hbrBackground = nullptr;
        cls = RegisterClassW(&wc);
    }
    return CreateWindowExW(0, L"HWIDPageCls", L"",
        WS_CHILD | WS_CLIPCHILDREN,
        x, y, w, h, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
}

static HFONT MakeFont(int size, bool bold, const wchar_t* face = L"Segoe UI Variable Display") {
    return CreateFontW(-size, 0, 0, 0, bold ? FW_BOLD : FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, VARIABLE_PITCH, face);
}

static const wchar_t* PickMonoFace() {
    HDC dc = GetDC(nullptr);
    const wchar_t* candidates[] = { L"Cascadia Code", L"Cascadia Mono", L"Consolas", L"Courier New" };
    for (auto* n : candidates) {
        LOGFONTW lf{}; lf.lfCharSet = DEFAULT_CHARSET;
        wcscpy_s(lf.lfFaceName, n);
        HFONT f = CreateFontIndirectW(&lf);
        if (f) {
            HGDIOBJ old = SelectObject(dc, f);
            wchar_t face[LF_FACESIZE]{};
            GetTextFaceW(dc, LF_FACESIZE, face);
            SelectObject(dc, old);
            DeleteObject(f);
            if (_wcsicmp(face, n) == 0) {
                ReleaseDC(nullptr, dc);
                return n;
            }
        }
    }
    ReleaseDC(nullptr, dc);
    return L"Consolas";
}

static LRESULT CALLBACK RichLogProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    if (m == WM_USER + 1) {
        auto* s = reinterpret_cast<std::wstring*>(l);
        if (s) { UiOut(h, *s); delete s; }
        return 0;
    }
    if (m == WM_USER + 2) { ClearLog(h); return 0; }
    if (m == WM_USER + 3) {
        auto* s = reinterpret_cast<std::wstring*>(l);
        if (s) { AppendLogColored(h, *s, (COLORREF)w); delete s; }
        return 0;
    }
    return DefSubclassProc(h, m, w, l);
}

static HWND CreateRichLog(HWND parent, int x, int y, int w, int h) {
    HWND re = CreateWindowExW(0, MSFTEDIT_CLASS, L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        x, y, w, h, parent, (HMENU)IDC_LOG, GetModuleHandleW(nullptr), nullptr);
    CHARFORMAT2W cf{}; cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_FACE | CFM_SIZE | CFM_COLOR | CFM_BACKCOLOR;
    wcscpy_s(cf.szFaceName, PickMonoFace());
    cf.yHeight = 12 * 15;
    cf.crTextColor = g_c.text;
    cf.crBackColor = g_c.panel2;
    SendMessageW(re, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf);
    SendMessageW(re, EM_SETBKGNDCOLOR, 0, (LPARAM)g_c.panel2);
    SetWindowSubclass(re, RichLogProc, 0, 0);
    return re;
}

// -------- Page builders --------
static void BuildPage_Device(HWND p);
static void BuildPage_Hwid(HWND p);
static void BuildPage_Smbios(HWND p);
static void BuildPage_Disk(HWND p);
static void BuildPage_Vanguard(HWND p);
static void BuildPage_Backup(HWND p);

// -------- Probe / refresh --------
static void DoProbe();
static void RefreshCurrentPage();

// -------- Sidebar --------
static void SelectPage(PageId id) {
    g_currentPage = id;
    for (int i = 0; i < PAGE_COUNT; ++i) {
        if (g_pages[i]) ShowWindow(g_pages[i], (i == id) ? SW_SHOW : SW_HIDE);
    }
    for (int i = 0; i < kNavCount; ++i) {
        if (g_navBtns[i]) {
            SetNavActive(g_navBtns[i], !kNav[i].divider && kNav[i].page == id);
        }
    }
    RefreshCurrentPage();
    if (id == PAGE_HPUNLOCK && !g_hpProbe.hpWmiPresent && g_hpProbe.diagnostic.empty()) {
        extern void HpRunDetect();
        std::thread([]{ HpRunDetect(); }).detach();
    }
    if (id == PAGE_ADVUEFI && g_advProbe.vendorString.empty()) {
        extern void AdvRunDetect();
        std::thread([]{ AdvRunDetect(); }).detach();
    }
    if (id == PAGE_BYOVD && g_byovdProbe.drivers.empty()) {
        extern void ByovdRunScan();
        std::thread([]{ ByovdRunScan(); }).detach();
    }
    if (id == PAGE_HYPER && g_hyperProbe.verdict.empty()) {
        extern void HyperRunProbe();
        std::thread([]{ HyperRunProbe(); }).detach();
    }
    InvalidateRect(g_main, nullptr, TRUE);
    if (g_pages[id]) InvalidateRect(g_pages[id], nullptr, TRUE);
    UpdateWindow(g_main);
    if (g_pages[id]) UpdateWindow(g_pages[id]);
}

// ======== Custom titlebar hit-test ========
static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l);

// Silent-run path for /auto (invoked by RunOnce after reboot). Does the whole
// panic sequence to a log file in %ProgramData%\appstorflt, then strips every
// trace of itself and exits.
static int RunAutoSilent() {
    wchar_t pd[MAX_PATH]; ExpandEnvironmentStringsW(L"%ProgramData%", pd, MAX_PATH);
    std::wstring logPath = std::wstring(pd) + L"\\appstorflt\\auto.log";
    FILE* f = nullptr;
    _wfopen_s(&f, logPath.c_str(), L"a, ccs=UTF-8");
    auto L = [f](const std::wstring& s) {
        if (f) { fwprintf(f, L"%s\n", s.c_str()); fflush(f); }
    };
    L(L"=== /auto second stage ===");
    ClearAutoResume();
    RunBackup(L);
    auto r = RunAutoload(L);
    if (r == LoadResult::OkRunning) {
        RunSpoof(L);
        RunClean(L);
    } else {
        L(L"[-] Driver still not running; skipping spoof+clean.");
    }
    UninstallHwidflt(L);
    L(L"=== DONE ===");
    if (f) fclose(f);
    return 0;
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, PWSTR, int) {
    if (wcsstr(GetCommandLineW(), L"/auto")) return RunAutoSilent();

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX ic{ sizeof(ic), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&ic);
    UiInit();

    WNDCLASSW wc{};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hi;
    wc.hCursor       = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = L"HWIDSpooferWnd";
    wc.hbrBackground = nullptr;
    wc.style         = CS_HREDRAW | CS_VREDRAW;
    RegisterClassW(&wc);

    g_main = CreateWindowExW(WS_EX_APPWINDOW, L"HWIDSpooferWnd", L"HWID Spoofer",
        WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 1360, 850,
        nullptr, nullptr, hi, nullptr);

    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_main, 20, &dark, sizeof(dark));

    ShowWindow(g_main, SW_SHOW);
    UpdateWindow(g_main);
    SelectPage(g_currentPage);
    // Hyper-V enhanced session DWM does not accept the window's first paint
    // into the composited backbuffer until the window has been through a
    // composition refresh. A 1px size nudge triggers that refresh without
    // visible flash - same effect as the user doing a minimize/restore,
    // which is otherwise the only way to clear the bug on first launch.
    RECT wr; GetWindowRect(g_main, &wr);
    int ww = wr.right - wr.left, wh = wr.bottom - wr.top;
    SetWindowPos(g_main, nullptr, 0, 0, ww + 1, wh,
        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    SetWindowPos(g_main, nullptr, 0, 0, ww, wh,
        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    RedrawWindow(g_main, nullptr, nullptr,
        RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg); DispatchMessageW(&msg);
    }
    return 0;
}

// -------- Layout constants --------
static const int TITLEBAR_H = 44;
static const int SIDEBAR_W = 280;
static const int MARGIN = 24;

static void Layout() {
    RECT r; GetClientRect(g_main, &r);
    int pageX = SIDEBAR_W;
    int pageY = TITLEBAR_H;
    int pageW = r.right - pageX;
    int pageH = r.bottom - pageY;
    for (int i = 0; i < PAGE_COUNT; ++i) {
        if (g_pages[i]) SetWindowPos(g_pages[i], nullptr, pageX, pageY, pageW, pageH, SWP_NOZORDER);
    }
}

// -------- Painting the main window chrome --------
static void PaintChrome(HDC dc, const RECT& cl) {
    // Full bg baseline. CLIPCHILDREN removed from g_main because it left the
    // page area as a hole that the page's own paint was not reliably filling
    // on first show. Pages paint over this baseline in their own WM_PAINT.
    HBRUSH bg = CreateSolidBrush(g_c.bg);
    FillRect(dc, &cl, bg); DeleteObject(bg);

    // Title bar
    RECT tb = { 0, 0, cl.right, TITLEBAR_H };
    HBRUSH tbb = CreateSolidBrush(g_c.panel);
    FillRect(dc, &tb, tbb); DeleteObject(tbb);
    RECT tline = { 0, TITLEBAR_H, cl.right, TITLEBAR_H + 1 };
    HBRUSH ln = CreateSolidBrush(g_c.line);
    FillRect(dc, &tline, ln); DeleteObject(ln);

    // Logo chip "OX"
    RECT logo = { 16, 10, 48, 34 };
    PaintCard(dc, logo, g_c.panelHi, g_c.cyan, 7);
    RECT lg = { 16, 10, 48, 34 };
    PaintText(dc, L"MT", lg, g_c.cyan, 12, true, DT_CENTER | DT_VCENTER);

    // Wordmark
    RECT wm = { 56, 10, 220, 34 };
    PaintText(dc, L"HWID SPOOFER", wm, g_c.text, 13, true, DT_LEFT | DT_VCENTER);

    // Sidebar
    RECT sb = { 0, TITLEBAR_H, SIDEBAR_W, cl.bottom };
    HBRUSH sbb = CreateSolidBrush(g_c.panel);
    FillRect(dc, &sb, sbb); DeleteObject(sbb);
    RECT sbr = { SIDEBAR_W, TITLEBAR_H, SIDEBAR_W + 1, cl.bottom };
    HBRUSH sbrb = CreateSolidBrush(g_c.line);
    FillRect(dc, &sbr, sbrb); DeleteObject(sbrb);

    // Sidebar section labels painted onto the panel bg (nav rows handle themselves)
    int y = TITLEBAR_H + 20;
    for (int i = 0; i < kNavCount; ++i) {
        if (kNav[i].divider) {
            RECT lr = { 24, y + 8, SIDEBAR_W - 20, y + 28 };
            PaintText(dc, kNav[i].label, lr, g_c.textMute, 11, true, DT_LEFT | DT_VCENTER);
            y += 36;
        } else {
            y += 44;
        }
    }

    // KM status pill bottom of sidebar
    RECT pill = { 20, cl.bottom - 56, SIDEBAR_W - 20, cl.bottom - 20 };
    PaintPill(dc, pill, g_kmLoaded ? L"KM driver online" : L"KM driver offline",
              g_kmLoaded ? g_c.ok : g_c.err, g_c.text, g_c.panel2);
}

// -------- Build nav --------
static void BuildNav(HWND h) {
    int y = TITLEBAR_H + 20;
    for (int i = 0; i < kNavCount; ++i) {
        if (kNav[i].divider) {
            y += 36;
            continue;
        }
        HWND b = CreateUiButton(h, kNav[i].label, 16, y, SIDEBAR_W - 32, 40, IDC_NAV_BASE + i, BK_NAV);
        SetButtonIcon(b, kNav[i].icon);
        g_navBtns[i] = b;
        y += 44;
    }
}

// -------- Build titlebar buttons --------
static void BuildTitlebar(HWND h) {
    RECT r; GetClientRect(h, &r);
    int bw = 46, bh = 32, right = r.right - 10, top = 6;
    CreateUiButton(h, L"", right - bw, top, bw, bh, IDC_TITLE_CLOSE, BK_CHROME_CLOSE);
    CreateUiButton(h, L"", right - bw*2 - 4, top, bw, bh, IDC_TITLE_MIN, BK_CHROME_MIN);
}

// -------- Build all pages --------
static void BuildAllPages(HWND h) {
    int pageX = SIDEBAR_W;
    int pageY = TITLEBAR_H;
    RECT r; GetClientRect(h, &r);
    int pageW = r.right - pageX;
    int pageH = r.bottom - pageY;
    for (int i = 0; i < PAGE_COUNT; ++i) {
        g_pages[i] = CreatePage(h, pageX, pageY, pageW, pageH);
    }
    BuildPage_Device(g_pages[PAGE_DEVICE]);
    BuildPage_Hwid(g_pages[PAGE_HWID]);
    BuildPage_Smbios(g_pages[PAGE_SMBIOS]);
    BuildPage_Disk(g_pages[PAGE_DISK]);
    BuildPage_Vanguard(g_pages[PAGE_VANGUARD]);
    BuildPage_Backup(g_pages[PAGE_BACKUP]);
    extern void BuildPage_HpUnlock(HWND);
    BuildPage_HpUnlock(g_pages[PAGE_HPUNLOCK]);
    extern void BuildPage_AdvUefi(HWND);
    BuildPage_AdvUefi(g_pages[PAGE_ADVUEFI]);
    extern void BuildPage_Panic(HWND);
    BuildPage_Panic(g_pages[PAGE_PANIC]);
    extern void BuildPage_Byovd(HWND);
    BuildPage_Byovd(g_pages[PAGE_BYOVD]);
    extern void BuildPage_Hyper(HWND);
    BuildPage_Hyper(g_pages[PAGE_HYPER]);
}

// -------- Page: Device Info --------
static HWND g_deviceLog = nullptr;

static void DeviceDump() {
    if (!g_deviceLog) return;
    ClearLog(g_deviceLog);
    // Snapshot under lock: DoProbe() runs on a detached worker and mutates
    // g_last's wstring/vector members. A ref read here raced with that write
    // and produced torn strings or crashes in ~basic_string.
    ProbeResult r; { ProbeLock lk; r = g_last; }

    auto header = [&](const std::wstring& s) {
        AppendLogColored(g_deviceLog, s, g_c.cyan);
    };
    auto kv = [&](const std::wstring& k, const std::wstring& v, COLORREF valColor = 0) {
        wchar_t pad[48]{};
        int n = (int)k.size();
        for (int i = 0; i < 20 - n && i < 47; ++i) pad[i] = L' ';
        std::wstring line = L"  " + k + pad + L" " + (v.empty() ? std::wstring(L"(unknown)") : v);
        AppendLogColored(g_deviceLog, line, valColor ? valColor : g_c.text);
    };

    header(L"=== SYSTEM IDENTITY ===");
    kv(L"Manufacturer",     r.manufacturer);
    kv(L"Product",          r.product);
    kv(L"SKU",              r.systemSku);
    kv(L"System Serial",    r.systemSerial,    g_c.ok);
    kv(L"System UUID",      r.systemUuid,      g_c.ok);
    kv(L"Asset Tag",        r.assetTag);
    kv(L"Hostname",         r.hostname);
    kv(L"Logged-in user",   r.username);
    kv(L"MachineGuid",      r.machineGuid,     g_c.ok);
    kv(L"Windows ProductId",r.productId);
    kv(L"Install date",     r.installDate);
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== CHASSIS ===");
    kv(L"Type",             r.chassis + (r.isLaptop ? L"  (laptop)" : L""));
    kv(L"Chassis Serial",   r.chassisSerial,   g_c.ok);
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== BASEBOARD ===");
    kv(L"Manufacturer",     r.baseboardManufacturer);
    kv(L"Product",          r.baseboard);
    kv(L"Baseboard Serial", r.baseboardSerial, g_c.ok);
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== BIOS / FIRMWARE ===");
    kv(L"Vendor",           r.biosVendor);
    kv(L"Version",          r.biosVersion);
    kv(L"Release date",     r.biosRelease);
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== CPU ===");
    kv(L"Brand",            r.cpu);
    kv(L"ProcessorID",      r.cpuId,           g_c.ok);
    kv(L"Cores / Threads",  r.cpuCores + L" / " + r.cpuLogical);
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== MEMORY (" + r.totalMemGB + L" total) ===");
    if (r.memory.empty()) {
        AppendLogColored(g_deviceLog, L"  (no WMI data)", g_c.textDim);
    } else {
        for (auto& m : r.memory) {
            AppendLogColored(g_deviceLog, L"  Slot " + m.slot, g_c.text);
            AppendLogColored(g_deviceLog, L"    Manufacturer : " + m.manufacturer, g_c.textDim);
            AppendLogColored(g_deviceLog, L"    Part number  : " + m.partNo, g_c.textDim);
            AppendLogColored(g_deviceLog, L"    Serial       : " + m.serial, g_c.ok);
            AppendLogColored(g_deviceLog, L"    Size / Speed : " + m.sizeMB + L"  /  " + m.speed, g_c.textDim);
        }
    }
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== DISKS ===");
    if (r.disks.empty()) {
        AppendLogColored(g_deviceLog, L"  (none)", g_c.textDim);
    } else {
        int idx = 0;
        for (auto& d : r.disks) {
            AppendLogColored(g_deviceLog, L"  Drive " + std::to_wstring(idx++) + L": " + d.model, g_c.text);
            AppendLogColored(g_deviceLog, L"    Serial     : " + d.serial, g_c.ok);
            AppendLogColored(g_deviceLog, L"    Interface  : " + d.interfaceType, g_c.textDim);
            AppendLogColored(g_deviceLog, L"    Firmware   : " + d.firmware, g_c.textDim);
            AppendLogColored(g_deviceLog, L"    Capacity   : " + d.sizeGB, g_c.textDim);
        }
    }
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== VOLUMES ===");
    if (r.volumes.empty()) {
        AppendLogColored(g_deviceLog, L"  (none)", g_c.textDim);
    } else {
        for (auto& v : r.volumes) {
            std::wstring line = L"  " + v.letter + L"  " + v.fs +
                                L"  Serial=" + v.serialHex +
                                (v.label.empty() ? L"" : L"  [" + v.label + L"]") +
                                L"  " + v.sizeGB;
            AppendLogColored(g_deviceLog, line, g_c.text);
        }
    }
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== NETWORK ADAPTERS ===");
    if (r.adapters.empty()) {
        AppendLogColored(g_deviceLog, L"  (none)", g_c.textDim);
    } else {
        for (auto& a : r.adapters) {
            AppendLogColored(g_deviceLog, L"  " + a.name, g_c.text);
            AppendLogColored(g_deviceLog, L"    MAC   : " + a.mac, g_c.ok);
            if (!a.type.empty())  AppendLogColored(g_deviceLog, L"    Type  : " + a.type, g_c.textDim);
            if (!a.speed.empty()) AppendLogColored(g_deviceLog, L"    Speed : " + a.speed + L" bps", g_c.textDim);
        }
    }
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== DISPLAYS ===");
    if (r.monitors.empty()) {
        AppendLogColored(g_deviceLog, L"  (none)", g_c.textDim);
    } else {
        for (auto& m : r.monitors) {
            AppendLogColored(g_deviceLog, L"  " + m.instance, g_c.text);
            AppendLogColored(g_deviceLog, L"    EDID serial bytes 12-15: " + m.serial, g_c.ok);
        }
    }
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== GPU ===");
    if (r.gpus.empty()) {
        AppendLogColored(g_deviceLog, L"  (none)", g_c.textDim);
    } else {
        for (auto& g : r.gpus) AppendLogColored(g_deviceLog, L"  " + g, g_c.text);
    }
    AppendLogColored(g_deviceLog, L"", g_c.text);

    header(L"=== SECURITY STATE ===");
    kv(L"TPM",              r.tpm,
       r.tpm.find(L"Enabled") != std::wstring::npos ? g_c.warn : g_c.ok);
    kv(L"Secure Boot",      r.secureBoot,
       r.secureBoot == L"Enabled" ? g_c.warn : g_c.ok);
    kv(L"OS",               r.os);
    kv(L"Architecture",     r.arch);

    SendMessageW(g_deviceLog, EM_SETSEL, 0, 0);
    SendMessageW(g_deviceLog, WM_VSCROLL, SB_TOP, 0);
}

static void BuildPage_Device(HWND p) {
    g_deviceLog = CreateRichLog(p, MARGIN + 20, MARGIN + 92, 1024 - 40, 660);
}

static void PaintPage_Device(HDC dc, const RECT& cl) {
    (void)cl;
    int cardW = 1024;
    RECT banner = { MARGIN, MARGIN, MARGIN + cardW, MARGIN + 60 };
    PaintCardGlow(dc, banner, g_c.panel, g_c.cyan, g_c.cyan, 10);
    PaintStatusDot(dc, banner.left + 24, (banner.top + banner.bottom) / 2, g_c.cyan);
    RECT bt = { banner.left + 44, banner.top, banner.right - 20, banner.bottom };
    PaintText(dc, L"DEVICE REPORT  ·  every serial / spec this machine exposes",
              bt, g_c.text, 14, true, DT_LEFT | DT_VCENTER);
    RECT card = { MARGIN, MARGIN + 72, MARGIN + cardW, MARGIN + 772 };
    PaintCard(dc, card, g_c.panel, g_c.line, 12);
}

// -------- Page: Hardware ID --------
// Layout: output card top (y=24-404), action card below (y=424-644)
static const int HWID_OUT_TOP    = MARGIN;
static const int HWID_OUT_H      = 380;
static const int HWID_ACT_TOP    = HWID_OUT_TOP + HWID_OUT_H + 20;
static const int HWID_ACT_H      = 210;
static const int HWID_CARD_W     = 1024;

static void BuildPage_Hwid(HWND p) {
    // Output log inside the output card
    g_outputLog = CreateRichLog(p, MARGIN + 20, HWID_OUT_TOP + 44,
                                HWID_CARD_W - 40, HWID_OUT_H - 64);

    int bw = 212, bh = 48;
    int rowY1 = HWID_ACT_TOP + 44;
    int rowY2 = rowY1 + bh + 14;
    int gap = 16;
    int bx = MARGIN + 20;

    HWND h1 = CreateUiButton(p, L"Renew HWID",  bx,                 rowY1, bw, bh, IDC_RENEW_HWID,  BK_PRIMARY);
    CreateUiButton(p, L"Revert HWID", bx + bw + gap,       rowY1, bw, bh, IDC_REVERT_HWID, BK_DANGER);
    SetButtonPulse(h1, true);

    CreateUiButton(p, L"Renew MAC",     bx,                 rowY2, bw, bh, IDC_RENEW_MAC,     BK_GHOST);
    CreateUiButton(p, L"Renew TPM",     bx + bw + gap,       rowY2, bw, bh, IDC_RENEW_TPM,     BK_GHOST);
    CreateUiButton(p, L"Renew Monitor", bx + (bw+gap)*2,     rowY2, bw, bh, IDC_RENEW_MONITOR, BK_GHOST);
    CreateUiButton(p, L"Load KM Driver",bx + (bw+gap)*3,     rowY2, bw, bh, IDC_LOAD,          BK_GHOST);
}

static void PaintPage_Hwid(HDC dc, const RECT& cl) {
    (void)cl;
    RECT outCard = { MARGIN, HWID_OUT_TOP, MARGIN + HWID_CARD_W, HWID_OUT_TOP + HWID_OUT_H };
    PaintCard(dc, outCard, g_c.panel, g_c.line, 12);
    RECT h = { outCard.left + 24, outCard.top + 14, outCard.right - 20, outCard.top + 36 };
    PaintText(dc, L"OUTPUT", h, g_c.textMute, 11, true, DT_LEFT);

    RECT actCard = { MARGIN, HWID_ACT_TOP, MARGIN + HWID_CARD_W, HWID_ACT_TOP + HWID_ACT_H };
    PaintCard(dc, actCard, g_c.panel, g_c.line, 12);
    RECT ah = { actCard.left + 24, actCard.top + 14, actCard.right - 20, actCard.top + 36 };
    PaintText(dc, L"IDENTITY ACTIONS", ah, g_c.textMute, 11, true, DT_LEFT);
}

// -------- Page: SMBIOS --------
static HWND g_smbiosVendor = nullptr;
static HWND g_smbiosModel = nullptr;

static const int SMB_CARD_W = 1024;
static const int SMB_CARD_H = 320;

static void BuildPage_Smbios(HWND p) {
    HFONT f = MakeFont(13, false);
    int vendorY = MARGIN + 100;
    g_smbiosVendor = CreateWindowExW(0, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
        MARGIN + 24, vendorY, 260, 400, p, nullptr, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(g_smbiosVendor, WM_SETFONT, (WPARAM)f, TRUE);
    for (size_t i = 0; i < kSupportedOemsCount; ++i)
        SendMessageW(g_smbiosVendor, CB_ADDSTRING, 0, (LPARAM)kSupportedOems[i]);
    SendMessageW(g_smbiosVendor, CB_SETCURSEL, 0, 0);

    g_smbiosModel = CreateWindowExW(0, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
        MARGIN + 24 + 276, vendorY, 500, 30, p, nullptr, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(g_smbiosModel, WM_SETFONT, (WPARAM)f, TRUE);
    SendMessageW(g_smbiosModel, EM_SETCUEBANNER, TRUE, (LPARAM)L" e.g. B650 TOMAHAWK WIFI");

    CreateUiButton(p, L"Use motherboard",
                   MARGIN + SMB_CARD_W - 220 - 24, MARGIN + SMB_CARD_H - 70,
                   220, 46, IDC_SMBIOS_APPLY, BK_PRIMARY);
}

static void PaintPage_Smbios(HDC dc, const RECT& cl) {
    (void)cl;
    RECT outer = { MARGIN, MARGIN, MARGIN + SMB_CARD_W, MARGIN + SMB_CARD_H };
    PaintCard(dc, outer, g_c.panel, g_c.line, 12);
    RECT h = { outer.left + 24, outer.top + 20, outer.right - 20, outer.top + 46 };
    PaintText(dc, L"Motherboard Model", h, g_c.text, 16, true, DT_LEFT);
    RECT lk = { outer.left + 24, outer.top + 72, outer.left + 240, outer.top + 92 };
    PaintText(dc, L"Manufacturer", lk, g_c.textDim, 11, true, DT_LEFT);
    RECT mk = { outer.left + 24 + 276, outer.top + 72, outer.left + 500, outer.top + 92 };
    PaintText(dc, L"Model name", mk, g_c.textDim, 11, true, DT_LEFT);
    RECT hint = { outer.left + 24, outer.top + 160, outer.right - 24, outer.top + 200 };
    PaintCard(dc, hint, g_c.panel2, g_c.line, 8);
    RECT ht = { hint.left + 16, hint.top, hint.right - 16, hint.bottom };
    PaintText(dc, L"Type the board model as accurately as possible. Applied to BIOS registry + KM driver.",
              ht, g_c.textDim, 12, false, DT_LEFT | DT_VCENTER);
}

// -------- Page: Disk Changer --------
static const int DISK_BTN_TOP  = MARGIN;
static const int DISK_INFO_TOP = DISK_BTN_TOP + 44 + 16;
static const int DISK_INFO_H   = 80;
static const int DISK_LOG_TOP  = DISK_INFO_TOP + DISK_INFO_H + 16;
static const int DISK_W        = 1024;

static void BuildPage_Disk(HWND p) {
    CreateUiButton(p, L"Renew disk", MARGIN,       DISK_BTN_TOP, 180, 44, IDC_DISK_RENEW,   BK_GHOST);
    CreateUiButton(p, L"Refresh",    MARGIN + 196, DISK_BTN_TOP, 180, 44, IDC_DISK_REFRESH, BK_PRIMARY);
    g_diskLog = CreateRichLog(p, MARGIN + 20, DISK_LOG_TOP + 40, DISK_W - 40, 360);
}

static void PaintPage_Disk(HDC dc, const RECT& cl) {
    (void)cl;
    int right = MARGIN + DISK_W;

    // Info card
    RECT top = { MARGIN, DISK_INFO_TOP, right, DISK_INFO_TOP + DISK_INFO_H };
    PaintCard(dc, top, g_c.panel, g_c.line, 10);
    RECT ic = { top.left + 20, top.top + 16, top.left + 56, top.bottom - 16 };
    PaintCard(dc, ic, g_c.panel2, g_c.line, 8);
    PaintText(dc, L"◇", ic, g_c.cyan, 18, true, DT_CENTER | DT_VCENTER);
    RECT tt = { top.left + 72, top.top + 14, top.right - 20, top.top + 40 };
    PaintText(dc, L"System drive enumerations", tt, g_c.text, 14, true, DT_LEFT);
    RECT ts = { top.left + 72, top.top + 40, top.right - 20, top.bottom - 12 };
    PaintText(dc, L"SCSI / IDE / NVMe / STORAGE  ·  renew rotates FriendlyName + pushes to KM filter",
              ts, g_c.textDim, 12, false, DT_LEFT | DT_VCENTER);

    // Output card
    RECT logCard = { MARGIN, DISK_LOG_TOP, right, DISK_LOG_TOP + 420 };
    PaintCard(dc, logCard, g_c.panel, g_c.line, 10);
    RECT lh = { logCard.left + 24, logCard.top + 12, logCard.right - 20, logCard.top + 34 };
    PaintText(dc, L"OUTPUT", lh, g_c.textMute, 11, true, DT_LEFT);
}

// -------- Page: Vanguard --------
static void BuildPage_Vanguard(HWND p) {
    g_vanguardLog = CreateRichLog(p, MARGIN + 20, MARGIN + 50, 1024 - 40, 660);
}

static void PaintPage_Vanguard(HDC dc, const RECT& cl) {
    (void)cl;
    RECT card = { MARGIN, MARGIN, MARGIN + 1024, MARGIN + 720 };
    PaintCard(dc, card, g_c.panel, g_c.line, 12);
    RECT h = { card.left + 24, card.top + 16, card.right - 20, card.top + 40 };
    PaintText(dc, L"VANGUARD READINESS", h, g_c.textMute, 11, true, DT_LEFT);
}

// -------- Page: Backup / Restore --------
static void BuildPage_Backup(HWND p) {
    CreateUiButton(p, L"Backup identity",             MARGIN + 24,       MARGIN + 110, 240, 48, IDC_BACKUP,  BK_PRIMARY);
    CreateUiButton(p, L"Restore latest",              MARGIN + 24 + 258, MARGIN + 110, 240, 48, IDC_RESTORE, BK_GHOST);
    CreateUiButton(p, L"Download old serials (JSON)", MARGIN + 24,       MARGIN + 180, 320, 44, IDC_DL_JSON, BK_GHOST);
}

static void PaintPage_Backup(HDC dc, const RECT& cl) {
    (void)cl;
    RECT card = { MARGIN, MARGIN, MARGIN + 1024, MARGIN + 320 };
    PaintCard(dc, card, g_c.panel, g_c.line, 12);
    RECT h = { card.left + 24, card.top + 22, card.right - 20, card.top + 50 };
    PaintText(dc, L"Backup & Restore", h, g_c.text, 16, true, DT_LEFT);
    RECT s = { card.left + 24, card.top + 54, card.right - 20, card.top + 82 };
    PaintText(dc, L"Snapshot every spoofer-touched identity value. Restore reverts them all.",
              s, g_c.textDim, 12, false, DT_LEFT);
}

// -------- Page WndProc hook via subclassing --------
static LRESULT CALLBACK PageProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR) {
    PageId pg = (PageId)id;
    switch (m) {
    case WM_ERASEBKGND: {
        HDC dc = (HDC)w;
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush(g_c.bg);
        FillRect(dc, &r, b); DeleteObject(b);
        return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT cl; GetClientRect(h, &cl);
        if (cl.right < 2 || cl.bottom < 2) { EndPaint(h, &ps); return 0; }
        // Double-buffered: GDI+ draws to a memory bitmap, then one BitBlt
        // copies the finished image to the window DC.
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, cl.right, cl.bottom);
        HGDIOBJ oldBmp = SelectObject(mem, bmp);
        HBRUSH bg = CreateSolidBrush(g_c.bg);
        FillRect(mem, &cl, bg); DeleteObject(bg);
        switch (pg) {
        case PAGE_DEVICE:    PaintPage_Device(mem, cl); break;
        case PAGE_HWID:      PaintPage_Hwid(mem, cl); break;
        case PAGE_SMBIOS:    PaintPage_Smbios(mem, cl); break;
        case PAGE_DISK:      PaintPage_Disk(mem, cl); break;
        case PAGE_VANGUARD:  PaintPage_Vanguard(mem, cl); break;
        case PAGE_BACKUP:    PaintPage_Backup(mem, cl); break;
        case PAGE_HPUNLOCK:  { extern void PaintPage_HpUnlock(HDC, const RECT&); PaintPage_HpUnlock(mem, cl); } break;
        case PAGE_ADVUEFI:   { extern void PaintPage_AdvUefi(HDC, const RECT&); PaintPage_AdvUefi(mem, cl); } break;
        case PAGE_PANIC:     { extern void PaintPage_Panic(HDC, const RECT&); PaintPage_Panic(mem, cl); } break;
        case PAGE_BYOVD:     { extern void PaintPage_Byovd(HDC, const RECT&); PaintPage_Byovd(mem, cl); } break;
        case PAGE_HYPER:     { extern void PaintPage_Hyper(HDC, const RECT&); PaintPage_Hyper(mem, cl); } break;
        default: break;
        }
        BitBlt(dc, 0, 0, cl.right, cl.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, oldBmp);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        SetTextColor(dc, g_c.text);
        SetBkColor(dc, g_c.panel2);
        static HBRUSH b = CreateSolidBrush(g_c.panel2);
        return (LRESULT)b;
    }
    case WM_COMMAND:
    case WM_NOTIFY:
        // Buttons and other controls on the page send their WM_COMMAND to
        // their parent (the page), not to g_main. DefWindowProc drops them,
        // so every button on every page was dead until this forward.
        return SendMessageW(g_main, m, w, l);
    }
    return DefSubclassProc(h, m, w, l);
}

// -------- Probe --------
static void DoProbe() {
    ProbeResult fresh = ProbeMachine();
    { ProbeLock lk; g_last = fresh; }
    bool km = false;
    for (auto& s : fresh.surfaces) {
        if (s.name == L"KM driver (appstorflt.sys)") { km = s.supported; break; }
    }
    g_kmLoaded.store(km, std::memory_order_release);
    // Repaint sidebar + current page
    if (g_main) InvalidateRect(g_main, nullptr, FALSE);
    if (g_pages[g_currentPage]) InvalidateRect(g_pages[g_currentPage], nullptr, FALSE);

    if (g_currentPage == PAGE_DEVICE) DeviceDump();
    // If on Vanguard, re-dump list
    if (g_currentPage == PAGE_VANGUARD && g_vanguardLog) {
        ClearLog(g_vanguardLog);
        AppendLogColored(g_vanguardLog,
            L"=== VANGUARD READINESS CHECKS ===", g_c.cyan);
        for (auto& v : fresh.vanguard) {
            COLORREF c = v.good ? g_c.ok : g_c.err;
            AppendLogColored(g_vanguardLog, std::wstring(v.good ? L"[OK] " : L"[!!] ") + v.name, c);
            AppendLogColored(g_vanguardLog, L"     " + v.detail, g_c.textDim);
            AppendLogColored(g_vanguardLog, L"", g_c.text);
        }
        AppendLogColored(g_vanguardLog, L"Verdict: " + fresh.vanguardVerdict,
            fresh.vanguardColor == L"green" ? g_c.ok :
            fresh.vanguardColor == L"amber" ? g_c.warn : g_c.err);
    }
    // If on Disk, dump the surfaces list
    if (g_currentPage == PAGE_DISK && g_diskLog) {
        ClearLog(g_diskLog);
        AppendLogColored(g_diskLog, L"=== DISK ENUMERATIONS ===", g_c.cyan);
        for (auto& s : fresh.surfaces) {
            if (s.name == L"Disk enumerations" ||
                s.name == L"Disk IOCTL_STORAGE_QUERY_PROPERTY") {
                COLORREF c = (s.present && s.supported) ? g_c.ok :
                             (!s.present ? g_c.textDim : g_c.warn);
                AppendLogColored(g_diskLog, s.name + L": " + s.current, c);
                AppendLogColored(g_diskLog, L"   " + s.note, g_c.textDim);
            }
        }
    }
}

static void RefreshCurrentPage() {
    DoProbe();
}

// ======== HP Unlock page ========
// -------- HP Unlock layout constants --------
static const int HP_W         = 1024;
static const int HP_DET_TOP   = MARGIN;
static const int HP_DET_H     = 88;
static const int HP_AUTH_TOP  = HP_DET_TOP + HP_DET_H + 16;
static const int HP_AUTH_H    = 90;
static const int HP_OUT_TOP   = HP_AUTH_TOP + HP_AUTH_H + 16;
static const int HP_OUT_H     = 220;
static const int HP_FW_TOP    = HP_OUT_TOP + HP_OUT_H + 16;
static const int HP_FW_H      = 110;
static const int HP_BTN_TOP   = HP_FW_TOP + HP_FW_H + 16;

void BuildPage_HpUnlock(HWND p) {
    HFONT ef = MakeFont(13, false, L"Segoe UI Variable Text");

    auto mk = [&](int id, int x, int y, int w, const wchar_t* cue, bool pw) -> HWND {
        HWND e = CreateWindowExW(0, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | (pw ? ES_PASSWORD : 0),
            x, y, w, 30, p, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(e, WM_SETFONT, (WPARAM)ef, TRUE);
        SendMessageW(e, EM_SETCUEBANNER, TRUE, (LPARAM)cue);
        if (pw) SendMessageW(e, EM_SETPASSWORDCHAR, 0x2022, 0);
        return e;
    };

    // Auth card: password field inside
    g_hpPassword = mk(IDC_HP_PASSWORD, MARGIN + 160, HP_AUTH_TOP + 42, 400,
                     L" blank = try unprotected", true);

    // Output log inside output card
    g_hpLog = CreateRichLog(p, MARGIN + 20, HP_OUT_TOP + 40, HP_W - 40, HP_OUT_H - 56);

    // Firmware fields inside firmware card
    int fy = HP_FW_TOP + 56;
    int fw1 = 220, fw2 = 260, fw3 = 160, fw4 = 220;
    int fx = MARGIN + 24;
    g_hpSerial = mk(IDC_HP_SERIAL, fx,                               fy, fw1, L" new Serial Number", false);
    g_hpUuid   = mk(IDC_HP_UUID,   fx + fw1 + 12,                    fy, fw2, L" new System UUID",  false);
    g_hpSku    = mk(IDC_HP_SKU,    fx + fw1 + fw2 + 24,              fy, fw3, L" new SKU",          false);
    g_hpAsset  = mk(IDC_HP_ASSET,  fx + fw1 + fw2 + fw3 + 36,        fy, fw4, L" new Asset Tag",    false);

    // Action buttons
    int bw = 236, bh = 46, bx = MARGIN + 20, gap = 12;
    CreateUiButton(p, L"Disable fTPM / PTT",       bx,                 HP_BTN_TOP, bw, bh, IDC_HP_DISABLE_TPM, BK_PRIMARY);
    CreateUiButton(p, L"Rewrite firmware HWID",    bx + bw + gap,       HP_BTN_TOP, bw, bh, IDC_HP_REWRITE,     BK_PRIMARY);
    CreateUiButton(p, L"Clear BIOS admin password",bx + (bw+gap)*2,     HP_BTN_TOP, bw+20, bh, IDC_HP_CLEAR_PW,  BK_DANGER);
    CreateUiButton(p, L"Re-detect",                bx + (bw+gap)*2 + bw+32, HP_BTN_TOP, 140, bh, IDC_HP_DETECT, BK_GHOST);
}

void PaintPage_HpUnlock(HDC dc, const RECT& cl) {
    (void)cl;
    HpProbeResult hp;
    { ProbeLock lk; hp = g_hpProbe; }
    int right = MARGIN + HP_W;

    // Detection banner
    RECT det = { MARGIN, HP_DET_TOP, right, HP_DET_TOP + HP_DET_H };
    COLORREF edgeColor = hp.hpWmiPresent ? g_c.ok : g_c.warn;
    PaintCardGlow(dc, det, g_c.panel, edgeColor, edgeColor, 10);
    PaintStatusDot(dc, det.left + 28, (det.top + det.bottom) / 2, edgeColor);
    RECT dh = { det.left + 52, det.top + 14, det.right - 20, det.top + 42 };
    PaintText(dc, hp.hpWmiPresent ? L"HP InstrumentedBIOS detected"
                                  : L"HP InstrumentedBIOS not available",
              dh, g_c.text, 14, true, DT_LEFT);
    RECT ds = { det.left + 52, det.top + 42, det.right - 20, det.bottom - 8 };
    std::wstring sub = hp.diagnostic;
    if (!hp.systemFamily.empty())
        sub = L"System Family: " + hp.systemFamily + L"   ·   " + sub;
    PaintText(dc, sub.c_str(), ds, g_c.textDim, 12, false, DT_LEFT);

    // Auth card
    RECT auth = { MARGIN, HP_AUTH_TOP, right, HP_AUTH_TOP + HP_AUTH_H };
    PaintCard(dc, auth, g_c.panel, g_c.line, 12);
    RECT ah = { auth.left + 24, auth.top + 12, auth.right - 20, auth.top + 34 };
    PaintText(dc, L"AUTHENTICATION", ah, g_c.textMute, 11, true, DT_LEFT);
    RECT al = { auth.left + 24, auth.top + 46, auth.left + 150, auth.top + 72 };
    PaintText(dc, L"Setup password", al, g_c.textDim, 12, false, DT_LEFT);

    // Output card
    RECT o = { MARGIN, HP_OUT_TOP, right, HP_OUT_TOP + HP_OUT_H };
    PaintCard(dc, o, g_c.panel, g_c.line, 12);
    RECT oh = { o.left + 24, o.top + 12, o.right - 20, o.top + 34 };
    PaintText(dc, L"OUTPUT", oh, g_c.textMute, 11, true, DT_LEFT);

    // Firmware card
    RECT fw = { MARGIN, HP_FW_TOP, right, HP_FW_TOP + HP_FW_H };
    PaintCard(dc, fw, g_c.panel, g_c.line, 12);
    RECT fh = { fw.left + 24, fw.top + 12, fw.right - 20, fw.top + 34 };
    PaintText(dc, L"FIRMWARE HWID REWRITE", fh, g_c.textMute, 11, true, DT_LEFT);
    int ly = HP_FW_TOP + 40;
    PaintText(dc, L"Serial", { MARGIN + 24, ly, MARGIN + 244, ly + 18 }, g_c.textDim, 10, true, DT_LEFT);
    PaintText(dc, L"UUID",   { MARGIN + 256, ly, MARGIN + 528, ly + 18 }, g_c.textDim, 10, true, DT_LEFT);
    PaintText(dc, L"SKU",    { MARGIN + 540, ly, MARGIN + 712, ly + 18 }, g_c.textDim, 10, true, DT_LEFT);
    PaintText(dc, L"Asset",  { MARGIN + 736, ly, MARGIN + 980, ly + 18 }, g_c.textDim, 10, true, DT_LEFT);
}

void HpRunDetect() {
    HpProbeResult fresh = HpProbe();
    { ProbeLock lk; g_hpProbe = fresh; }
    if (g_hpLog) {
        AppendLogColored(g_hpLog, L"=== HP INSTRUMENTEDBIOS PROBE ===", g_c.cyan);
        AppendLogColored(g_hpLog, fresh.hpWmiPresent ? L"[+] Provider present" : L"[-] Provider missing",
                         fresh.hpWmiPresent ? g_c.ok : g_c.err);
        AppendLogColored(g_hpLog, L"    " + fresh.diagnostic, g_c.textDim);
        if (!fresh.systemFamily.empty())
            AppendLogColored(g_hpLog, L"    System Family: " + fresh.systemFamily, g_c.text);
    }
    if (g_pages[PAGE_HPUNLOCK]) InvalidateRect(g_pages[PAGE_HPUNLOCK], nullptr, TRUE);
}

static std::wstring GetEditText(HWND e) {
    wchar_t buf[512]{};
    if (e) GetWindowTextW(e, buf, 512);
    return buf;
}

static bool ConfirmDanger(const std::wstring& title, const std::wstring& body) {
    return MessageBoxW(g_main, body.c_str(), title.c_str(),
        MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2) == IDOK;
}

// ======== Advanced UEFI page ========
static void AdvLog(const std::wstring& s) {
    PostLog(g_advLog, s);
}

static void AdvRefreshUsb() {
    g_advUsb = EnumerateUsbTargets();
    if (!g_advUsbCombo) return;
    SendMessageW(g_advUsbCombo, CB_RESETCONTENT, 0, 0);
    for (auto& u : g_advUsb) {
        wchar_t buf[256];
        swprintf_s(buf, L"%c:  %ls  %ls  (%.1f GB)",
            u.letter,
            u.label.empty() ? L"(no label)" : u.label.c_str(),
            u.fs.c_str(),
            u.bytes / 1073741824.0);
        SendMessageW(g_advUsbCombo, CB_ADDSTRING, 0, (LPARAM)buf);
    }
    if (!g_advUsb.empty()) SendMessageW(g_advUsbCombo, CB_SETCURSEL, 0, 0);
}

void AdvRunDetect() {
    AdvUefiProbe fresh = ProbeAdvUefi();
    { ProbeLock lk; g_advProbe = fresh; }
    AdvRefreshUsb();
    if (g_advLog) {
        AppendLogColored(g_advLog, L"=== ADVANCED UEFI PROBE ===", g_c.cyan);
        AppendLogColored(g_advLog, L"BIOS Vendor : " + fresh.vendorString, g_c.text);
        AppendLogColored(g_advLog, L"BIOS Version: " + fresh.biosVersion, g_c.text);
        AppendLogColored(g_advLog, L"Model Hint  : " + fresh.modelHint, g_c.text);
        AppendLogColored(g_advLog, L"Secure Boot : " + fresh.secureBoot,
                         fresh.secureBootEnabled ? g_c.warn : g_c.ok);
        AppendLogColored(g_advLog, L"Firmware    : " + std::wstring(fresh.uefiMode ? L"UEFI" : L"Legacy BIOS"),
                         fresh.uefiMode ? g_c.ok : g_c.err);
        AppendLogColored(g_advLog, L"Workflow    : " + fresh.workflow, g_c.cyan);
    }
    if (g_pages[PAGE_ADVUEFI]) InvalidateRect(g_pages[PAGE_ADVUEFI], nullptr, TRUE);
}

void BuildPage_AdvUefi(HWND p) {
    HFONT f = MakeFont(13, false, L"Segoe UI");
    g_advUsbCombo = CreateWindowExW(0, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
        MARGIN + 20, 600, 420, 300, p, (HMENU)(INT_PTR)IDC_ADV_USB_SEL,
        GetModuleHandleW(nullptr), nullptr);
    SendMessageW(g_advUsbCombo, WM_SETFONT, (WPARAM)f, TRUE);

    CreateUiButton(p, L"Re-detect", MARGIN + 460, 596, 150, 40, IDC_ADV_DETECT, BK_GHOST);
    CreateUiButton(p, L"Prep USB for UEFI shell", MARGIN + 620, 596, 300, 40, IDC_ADV_PREP_USB, BK_PRIMARY);

    g_advLog = CreateRichLog(p, MARGIN, 656, 1020, 140);
}

void PaintPage_AdvUefi(HDC dc, const RECT& cl) {
    AdvUefiProbe av;
    { ProbeLock lk; av = g_advProbe; }
    // Vendor banner
    RECT det = { MARGIN, MARGIN, cl.right - MARGIN, MARGIN + 88 };
    COLORREF edge = g_c.cyan;
    switch (av.stack) {
    case BiosStack::InsydeH2O:  edge = g_c.ok; break;
    case BiosStack::AmiAptio:   edge = g_c.warn; break;
    case BiosStack::PhoenixSct: edge = g_c.warn; break;
    default:                    edge = g_c.err; break;
    }
    PaintCardGlow(dc, det, g_c.panel, edge, edge, 10);
    PaintStatusDot(dc, det.left + 28, det.top + 28, edge);
    RECT dh = { det.left + 52, det.top + 12, det.right - 20, det.top + 38 };
    const wchar_t* label = L"Unknown firmware";
    switch (av.stack) {
    case BiosStack::InsydeH2O:  label = L"Insyde H2O firmware"; break;
    case BiosStack::AmiAptio:   label = L"AMI Aptio firmware"; break;
    case BiosStack::PhoenixSct: label = L"Phoenix SCT firmware"; break;
    case BiosStack::Other:      label = L"Other / OEM firmware"; break;
    default: break;
    }
    PaintText(dc, label, dh, g_c.text, 15, true, DT_LEFT);
    RECT ds = { det.left + 52, det.top + 38, det.right - 20, det.bottom - 8 };
    std::wstring sub = av.vendorString + L"  " + av.biosVersion +
                      L"   ·   Workflow: " + av.workflow;
    PaintText(dc, sub.c_str(), ds, g_c.textDim, 12, false, DT_LEFT);

    // Instructions card
    RECT inst = { MARGIN, MARGIN + 108, cl.right - MARGIN, MARGIN + 108 + 400 };
    PaintCard(dc, inst, g_c.panel, g_c.line, 12);
    RECT ih = { inst.left + 24, inst.top + 12, inst.right - 20, inst.top + 36 };
    PaintText(dc, L"RECOMMENDED WORKFLOW", ih, g_c.textMute, 11, true, DT_LEFT);
    RECT ib = { inst.left + 24, inst.top + 44, inst.right - 24, inst.bottom - 16 };
    PaintText(dc, av.instructions.c_str(), ib, g_c.textDim, 12, false, DT_LEFT);

    // USB target card
    RECT usb = { MARGIN, 556, cl.right - MARGIN, 648 };
    PaintCard(dc, usb, g_c.panel, g_c.line, 12);
    RECT uh = { usb.left + 24, usb.top + 10, usb.right - 20, usb.top + 34 };
    PaintText(dc, L"USB TARGET", uh, g_c.textMute, 11, true, DT_LEFT);

    // Output card wraps g_advLog
    RECT o = { MARGIN, 656 - 20, cl.right - MARGIN, 656 + 140 + 12 };
    PaintCard(dc, o, g_c.panel, g_c.line, 12);
    RECT oh = { o.left + 24, o.top + 4, o.right - 20, o.top + 20 };
    PaintText(dc, L"OUTPUT", oh, g_c.textMute, 11, true, DT_LEFT);
}

// ======== Panic Mode page ========
static void PanicLog(const std::wstring& s) {
    PostLog(g_panicLog, s);
    // Label follows the last log line so sub-ops stay visible between coarse
    // step markers; bar nudges +1% per line (capped at 99) to feel alive.
    { ProbeLock lk; g_panicLabel = s; }
    int cur = g_panicPercent.load(std::memory_order_relaxed);
    while (cur < 99 && !g_panicPercent.compare_exchange_weak(cur, cur + 1)) {}
    if (g_pages[PAGE_PANIC]) InvalidateRect(g_pages[PAGE_PANIC], nullptr, FALSE);
}
static void PanicProgressCb(const PanicProgress& p) {
    if (p.step == 0) {
        g_panicPercent.store(p.percent, std::memory_order_release);
    } else {
        // Coarse step markers set a floor; log nudges may have moved past it.
        int cur = g_panicPercent.load(std::memory_order_acquire);
        while (p.percent > cur && !g_panicPercent.compare_exchange_weak(cur, p.percent)) {}
    }
    { ProbeLock lk; g_panicLabel = p.label ? p.label : L""; }
    if (g_pages[PAGE_PANIC]) InvalidateRect(g_pages[PAGE_PANIC], nullptr, FALSE);
}
void BuildPage_Panic(HWND p) {
    // Button inside hero card at bottom of hero area
    CreateUiButton(p, L"FULL SPOOF", MARGIN + 32, MARGIN + 240, 320, 56, IDC_PANIC_GO, BK_PRIMARY);
    // Activity log inside the activity card (card starts at y=MARGIN+320)
    g_panicLog = CreateRichLog(p, MARGIN + 20, MARGIN + 360, 1020 - 40, 280);
}
void PaintPage_Panic(HDC dc, const RECT& cl) {
    int cardW = cl.right - MARGIN * 2;

    // Hero card (contains headline + progress + button)
    RECT hero = { MARGIN, MARGIN, MARGIN + cardW, MARGIN + 310 };
    PaintCardGlow(dc, hero, g_c.panel, g_c.accent, g_c.accent, 14);
    RECT ht = { hero.left + 32, hero.top + 28, hero.right - 32, hero.top + 72 };
    PaintText(dc, L"PANIC MODE", ht, g_c.text, 26, true, DT_LEFT);
    RECT hs = { hero.left + 32, hero.top + 72, hero.right - 32, hero.top + 100 };
    PaintText(dc, L"One click: backup → load driver → spoof every surface → wipe traces.",
              hs, g_c.textDim, 13, false, DT_LEFT);

    // Progress bar
    RECT pg = { hero.left + 32, hero.top + 128, hero.right - 32, hero.top + 156 };
    PaintCard(dc, pg, g_c.panel2, g_c.line, 8);
    int pct = g_panicPercent.load(std::memory_order_acquire);
    std::wstring panicLabelCopy; { ProbeLock lk; panicLabelCopy = g_panicLabel; }
    int pw = (pg.right - pg.left - 4) * pct / 100;
    if (pw > 0) {
        RECT fill = { pg.left + 2, pg.top + 2, pg.left + 2 + pw, pg.bottom - 2 };
        PaintCardGlow(dc, fill, g_c.accent, g_c.accentHi, g_c.accent, 6);
    }
    RECT pt = { hero.left + 32, hero.top + 164, hero.right - 32, hero.top + 192 };
    std::wstring lab = std::to_wstring(pct) + L"%  ·  " + panicLabelCopy;
    PaintText(dc, lab.c_str(), pt, g_c.text, 13, true, DT_LEFT);

    // Activity card below hero
    RECT o = { MARGIN, hero.bottom + 20, hero.right, hero.bottom + 20 + 320 };
    PaintCard(dc, o, g_c.panel, g_c.line, 12);
    RECT oh = { o.left + 24, o.top + 10, o.right - 20, o.top + 32 };
    PaintText(dc, L"ACTIVITY", oh, g_c.textMute, 11, true, DT_LEFT);
}

// ======== BYOVD page ========
static void ByovdLog(const std::wstring& s) {
    PostLog(g_byovdLog, s);
}
void ByovdRunScan() {
    ByovdProbe fresh = ProbeByovd();
    { ProbeLock lk; g_byovdProbe = fresh; }
    if (g_byovdLog) {
        ClearLog(g_byovdLog);
        AppendLogColored(g_byovdLog, L"=== BYOVD SCAN ===", g_c.cyan);
        AppendLogColored(g_byovdLog, L"Windows Build: " + fresh.windowsBuild, g_c.text);
        AppendLogColored(g_byovdLog,
            L"MS driver blocklist: " + std::wstring(fresh.microsoftBlocklistActive ? L"ACTIVE" : L"inactive"),
            fresh.microsoftBlocklistActive ? g_c.warn : g_c.ok);
        AppendLogColored(g_byovdLog, L"", g_c.text);
        for (auto& d : fresh.drivers) {
            COLORREF c = g_c.textDim;
            std::wstring mark = L"[-] ";
            if (d.installed && !d.inBlocklist) { c = g_c.ok; mark = L"[+] "; }
            else if (d.inBlocklist) { c = g_c.err; mark = L"[!] "; }
            AppendLogColored(g_byovdLog, mark + d.name, c);
            AppendLogColored(g_byovdLog, L"    " + d.filename + L"  (" + d.primitive + L")", g_c.textDim);
        }
        AppendLogColored(g_byovdLog, L"", g_c.text);
        AppendLogColored(g_byovdLog, L"Verdict: " + fresh.verdict,
            fresh.verdictColor == L"green" ? g_c.ok :
            fresh.verdictColor == L"amber" ? g_c.warn : g_c.err);
    }
    if (g_pages[PAGE_BYOVD]) InvalidateRect(g_pages[PAGE_BYOVD], nullptr, TRUE);
}
static const int BYO_TOP_H   = 108;
static const int BYO_BTN_TOP = MARGIN + BYO_TOP_H + 16;
static const int BYO_OUT_TOP = BYO_BTN_TOP + 44 + 16;
static const int BYO_W       = 1024;

void BuildPage_Byovd(HWND p) {
    CreateUiButton(p, L"Scan for vulnerable drivers", MARGIN, BYO_BTN_TOP, 280, 44, IDC_BYOVD_SCAN, BK_PRIMARY);
    g_byovdLog = CreateRichLog(p, MARGIN + 20, BYO_OUT_TOP + 40, BYO_W - 40, 500);
}
void PaintPage_Byovd(HDC dc, const RECT& cl) {
    (void)cl;
    ByovdProbe bv;
    { ProbeLock lk; bv = g_byovdProbe; }
    int right = MARGIN + BYO_W;

    RECT top = { MARGIN, MARGIN, right, MARGIN + BYO_TOP_H };
    COLORREF edge = g_c.cyan;
    if (!bv.verdict.empty()) {
        edge = bv.verdictColor == L"green" ? g_c.ok :
               bv.verdictColor == L"amber" ? g_c.warn : g_c.err;
    }
    PaintCardGlow(dc, top, g_c.panel, edge, edge, 10);
    RECT th = { top.left + 24, top.top + 18, top.right - 20, top.top + 44 };
    PaintText(dc, L"BYOVD  ·  Bring Your Own Vulnerable Driver", th, g_c.text, 15, true, DT_LEFT);
    RECT ts = { top.left + 24, top.top + 46, top.right - 20, top.bottom - 10 };
    PaintText(dc, L"Load a Microsoft-signed vulnerable driver to get arbitrary kernel memory write WITHOUT test-signing. "
                  L"Bypasses HVCI + Vanguard, which both refuse test-signed code.",
              ts, g_c.textDim, 12, false, DT_LEFT);

    RECT o = { MARGIN, BYO_OUT_TOP, right, BYO_OUT_TOP + 560 };
    PaintCard(dc, o, g_c.panel, g_c.line, 12);
    RECT oh = { o.left + 24, o.top + 12, o.right - 20, o.top + 34 };
    PaintText(dc, L"SCAN RESULTS", oh, g_c.textMute, 11, true, DT_LEFT);
}

// ======== Hypervisor page ========
static void HyperLog(const std::wstring& s) {
    PostLog(g_hyperLog, s);
}
void HyperRunProbe() {
    HypervisorProbe fresh = ProbeHypervisor();
    { ProbeLock lk; g_hyperProbe = fresh; }
    if (g_hyperLog) {
        ClearLog(g_hyperLog);
        HypervisorExplain(HyperLog);
    }
    if (g_pages[PAGE_HYPER]) InvalidateRect(g_pages[PAGE_HYPER], nullptr, TRUE);
}
void BuildPage_Hyper(HWND p) {
    CreateUiButton(p, L"Re-probe hypervisor", MARGIN, BYO_BTN_TOP, 240, 44, IDC_HYPER_PROBE, BK_GHOST);
    g_hyperLog = CreateRichLog(p, MARGIN + 20, BYO_OUT_TOP + 40, BYO_W - 40, 500);
}
void PaintPage_Hyper(HDC dc, const RECT& cl) {
    (void)cl;
    HypervisorProbe hv;
    { ProbeLock lk; hv = g_hyperProbe; }
    int right = MARGIN + BYO_W;

    RECT top = { MARGIN, MARGIN, right, MARGIN + BYO_TOP_H };
    COLORREF edge = g_c.cyan;
    if (!hv.verdict.empty()) {
        edge = hv.verdictColor == L"green" ? g_c.ok :
               hv.verdictColor == L"amber" ? g_c.warn : g_c.err;
    }
    PaintCardGlow(dc, top, g_c.panel, edge, edge, 10);
    RECT th = { top.left + 24, top.top + 18, top.right - 20, top.top + 44 };
    std::wstring hdr = L"Hypervisor readiness";
    if (!hv.verdict.empty()) hdr += L"  ·  " + hv.verdict;
    PaintText(dc, hdr.c_str(), th, g_c.text, 15, true, DT_LEFT);
    RECT ts = { top.left + 24, top.top + 46, top.right - 20, top.bottom - 10 };
    PaintText(dc,
        L"Thin hypervisor (VT-x/AMD-V, EPT hooks) intercepts SMBIOS/TPM/storage reads below Windows. "
        L"Works with HVCI ON and defeats Vanguard's test-signing gate.",
        ts, g_c.textDim, 12, false, DT_LEFT);

    RECT o = { MARGIN, BYO_OUT_TOP, right, BYO_OUT_TOP + 560 };
    PaintCard(dc, o, g_c.panel, g_c.line, 12);
    RECT oh = { o.left + 24, o.top + 12, o.right - 20, o.top + 34 };
    PaintText(dc, L"PROBE RESULTS", oh, g_c.textMute, 11, true, DT_LEFT);
}

// -------- WndProc --------
static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        if (!g_probeLockInit) { InitializeCriticalSectionAndSpinCount(&g_probeLock, 4000); g_probeLockInit = true; }
        BuildTitlebar(h);
        BuildNav(h);
        BuildAllPages(h);
        for (int i = 0; i < PAGE_COUNT; ++i) {
            SetWindowSubclass(g_pages[i], PageProc, (UINT_PTR)i, 0);
        }
        Layout();
        // SelectPage deferred to wWinMain: calling it before g_main is shown
        // leaves the first WM_PAINT for the page body undelivered, so the
        // right pane stays blank until a minimize/restore cycle.
        std::thread([]{
            DoProbe();
        }).detach();
        // Defer the first-run install prompt by 1.5s so the GUI paints first.
        SetTimer(h, 9999, 1500, nullptr);
        return 0;
    }
    case WM_SIZE:
        Layout();
        return 0;
    case WM_TIMER:
        if (w == 9999) {
            KillTimer(h, 9999);
            HANDLE drv = CreateFileW(L"\\\\.\\appstorflt", GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (drv == INVALID_HANDLE_VALUE) {
                int r = MessageBoxW(g_main,
                    L"The kernel driver isn't loaded. Without it the spoofer only reaches "
                    L"the registry surface — raw SMBIOS and disk IOCTL stay visible to "
                    L"anti-cheats.\n\n"
                    L"Install the driver now?\n\n"
                    L"(First install enables test-signing and needs a reboot. Everything "
                    L"is embedded in this .exe — no other files needed.)",
                    L"HWID Spoofer - Install Driver?",
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2);
                if (r == IDYES) {
                    std::thread([]{ RunAutoload(LogToActive); DoProbe(); }).detach();
                }
            } else {
                CloseHandle(drv);
            }
        }
        return 0;
    case WM_ERASEBKGND: {
        HDC dc = (HDC)w;
        RECT cl; GetClientRect(h, &cl);
        PaintChrome(dc, cl);
        return 1;
    }
    case WM_COMMAND: {
        int id = LOWORD(w);
        int code = HIWORD(w);

        if (id >= IDC_NAV_BASE && id < IDC_NAV_BASE + kNavCount) {
            int i = id - IDC_NAV_BASE;
            if (!kNav[i].divider) SelectPage(kNav[i].page);
            return 0;
        }
        switch (id) {
        case IDC_TITLE_CLOSE: PostMessageW(h, WM_CLOSE, 0, 0); break;
        case IDC_TITLE_MIN:   ShowWindow(h, SW_MINIMIZE); break;
        case IDC_RENEW_HWID:
            if (g_outputLog) ClearLog(g_outputLog);
            std::thread([]{ RunSpoof(LogToActive); DoProbe(); }).detach();
            break;
        case IDC_REVERT_HWID:
        case IDC_RESTORE:
            std::thread([]{ RunRestore(LogToActive); DoProbe(); }).detach();
            break;
        case IDC_LOAD:
            std::thread([]{ RunAutoload(LogToActive); DoProbe(); }).detach();
            break;
        case IDC_RENEW_MAC:
            std::thread([]{
                LogToActive(L"=== MAC ROTATION ===");
                LogToActive(L"[~] Rotating all NIC + BT MACs via SPOOF HWID subset");
                RunSpoof(LogToActive);
                DoProbe();
            }).detach();
            break;
        case IDC_RENEW_TPM:
            LogToActive(L"[!] TPM EK lives in hardware silicon.");
            LogToActive(L"    Software cannot rotate it. Disable fTPM/PTT in UEFI if needed.");
            break;
        case IDC_RENEW_MONITOR:
            std::thread([]{
                LogToActive(L"=== MONITOR EDID ROTATION ===");
                RunSpoof(LogToActive);
                DoProbe();
            }).detach();
            break;
        case IDC_BACKUP:
            std::thread([]{ RunBackup(LogToActive); }).detach();
            break;
        case IDC_DL_JSON:
            LogToActive(L"[~] Backups saved under .\\backups\\backup-*.json");
            break;
        case IDC_SMBIOS_APPLY: {
            wchar_t vendor[128]{}; wchar_t model[256]{};
            if (g_smbiosVendor) {
                int sel = (int)SendMessageW(g_smbiosVendor, CB_GETCURSEL, 0, 0);
                if (sel >= 0) SendMessageW(g_smbiosVendor, CB_GETLBTEXT, sel, (LPARAM)vendor);
            }
            if (g_smbiosModel) GetWindowTextW(g_smbiosModel, model, 256);
            std::wstring v = vendor, mdl = model;
            std::thread([v, mdl]{
                LogToActive(L"=== SMBIOS APPLY ===");
                LogToActive(L"[+] Vendor: " + v);
                LogToActive(L"[+] Model:  " + (mdl.empty() ? std::wstring(L"(random)") : mdl));
                RunSpoof(LogToActive);
                DoProbe();
            }).detach();
            break;
        }
        case IDC_DISK_RENEW:
            std::thread([]{
                LogToActive(L"=== DISK RENEW ===");
                RunSpoof(LogToActive);
                DoProbe();
            }).detach();
            break;
        case IDC_DISK_REFRESH:
            std::thread([]{ DoProbe(); }).detach();
            break;
        case IDC_HP_DETECT:
            std::thread([]{ HpRunDetect(); }).detach();
            break;
        case IDC_HP_DISABLE_TPM: {
            // ConfirmDanger removed: MessageBoxW is invisible under Hyper-V
            // enhanced session, which silently ate the click. Button label is
            // the confirmation.
            std::wstring pw = GetEditText(g_hpPassword);
            std::thread([pw]{ HpDisableTpm(pw, HpLog); }).detach();
            break;
        }
        case IDC_HP_REWRITE: {
            std::wstring pw = GetEditText(g_hpPassword);
            std::wstring s  = GetEditText(g_hpSerial);
            std::wstring u  = GetEditText(g_hpUuid);
            std::wstring k  = GetEditText(g_hpSku);
            std::wstring a  = GetEditText(g_hpAsset);
            std::thread([pw, s, u, k, a]{ HpRewriteFirmwareHwid(s, u, k, a, pw, HpLog); }).detach();
            break;
        }
        case IDC_HP_CLEAR_PW: {
            std::wstring pw = GetEditText(g_hpPassword);
            std::thread([pw]{ HpClearAdminPassword(pw, HpLog); }).detach();
            break;
        }
        case IDC_ADV_DETECT:
            std::thread([]{ AdvRunDetect(); }).detach();
            break;
        case IDC_PANIC_GO: {
            if (g_panicRunning.exchange(true)) break;
            ClearLog(g_panicLog);
            // Reset progress state so a second run starts from 0, not from
            // the 100% / Done terminal state of the previous run.
            g_panicPercent.store(0, std::memory_order_release);
            { ProbeLock lk; g_panicLabel = L"Starting"; }
            std::thread([]{
                RunPanic(PanicLog, PanicProgressCb);
                // Leave the bar at 100% / Done so completion is visible; only
                // clear g_panicRunning so the button can fire again.
                g_panicRunning.store(false, std::memory_order_release);
            }).detach();
            break;
        }
        case IDC_BYOVD_SCAN:
            std::thread([]{ ByovdRunScan(); }).detach();
            break;
        case IDC_HYPER_PROBE:
            std::thread([]{ HyperRunProbe(); }).detach();
            break;
        case IDC_ADV_PREP_USB: {
            if (!g_advUsbCombo) break;
            int sel = (int)SendMessageW(g_advUsbCombo, CB_GETCURSEL, 0, 0);
            if (sel < 0 || sel >= (int)g_advUsb.size()) {
                AdvLog(L"[-] Pick a USB target first.");
                break;
            }
            wchar_t letter = g_advUsb[sel].letter;
            AdvUefiProbe p = g_advProbe;
            std::thread([letter, p]{ PrepareUefiBootUsb(letter, p, AdvLog); }).detach();
            break;
        }
        }
        return 0;
    }
    case WM_NCHITTEST: {
        POINT p{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        ScreenToClient(h, &p);
        RECT cl; GetClientRect(h, &cl);
        if (p.y < TITLEBAR_H && p.x < cl.right - 160) return HTCAPTION;
        break;
    }
    case WM_CLOSE:
        g_shutdown.store(true, std::memory_order_release);
        DestroyWindow(h);
        return 0;
    case WM_DESTROY: UiShutdown(); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
