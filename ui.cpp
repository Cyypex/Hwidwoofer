#include "ui.h"
#include <windowsx.h>
#include <commctrl.h>
#include <richedit.h>
#include <gdiplus.h>
#include <cmath>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "comctl32.lib")

static const wchar_t* PickFontFace() {
    static int cached = -1;
    if (cached == -1) {
        Gdiplus::FontFamily probe(L"Segoe UI Variable Text");
        cached = probe.IsAvailable() ? 1 : 0;
    }
    return cached ? L"Segoe UI Variable Text" : L"Segoe UI";
}

static const wchar_t* PickDisplayFace() {
    static int cached = -1;
    if (cached == -1) {
        Gdiplus::FontFamily probe(L"Segoe UI Variable Display");
        cached = probe.IsAvailable() ? 1 : 0;
    }
    return cached ? L"Segoe UI Variable Display" : L"Segoe UI";
}

using namespace Gdiplus;
UiColors g_c;
static ULONG_PTR g_gdiToken = 0;
DWORD g_uiThreadId = 0;

void UiInit() {
    g_uiThreadId = GetCurrentThreadId();
    GdiplusStartupInput in;
    GdiplusStartup(&g_gdiToken, &in, nullptr);
    LoadLibraryW(L"Msftedit.dll");
}
void UiShutdown() {
    if (g_gdiToken) GdiplusShutdown(g_gdiToken);
}

static Color C(COLORREF c, BYTE a = 255) {
    return Color(a, GetRValue(c), GetGValue(c), GetBValue(c));
}

static GraphicsPath* MakeRoundRect(const Rect& r, int rad) {
    auto p = new GraphicsPath();
    if (rad < 1) rad = 1;
    int d = rad * 2;
    if (d > r.Width) d = r.Width;
    if (d > r.Height) d = r.Height;
    p->AddArc(r.X, r.Y, d, d, 180, 90);
    p->AddArc(r.X + r.Width - d, r.Y, d, d, 270, 90);
    p->AddArc(r.X + r.Width - d, r.Y + r.Height - d, d, d, 0, 90);
    p->AddArc(r.X, r.Y + r.Height - d, d, d, 90, 90);
    p->CloseFigure();
    return p;
}

static void FillRR(Graphics& g, const Rect& r, int rad, const Color& fill) {
    auto p = MakeRoundRect(r, rad);
    SolidBrush b(fill);
    g.FillPath(&b, p);
    delete p;
}

static void StrokeRR(Graphics& g, const Rect& r, int rad, const Color& line, int w = 1) {
    auto p = MakeRoundRect(r, rad);
    Pen pen(line, (REAL)w);
    g.DrawPath(&pen, p);
    delete p;
}

void PaintCard(HDC dc, const RECT& r, COLORREF fill, COLORREF border, int radius) {
    Graphics g(dc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    Rect rr(r.left, r.top, r.right - r.left, r.bottom - r.top);
    FillRR(g, rr, radius, C(fill));
    if (border != CLR_INVALID) StrokeRR(g, rr, radius, C(border), 1);
}

void PaintCardGlow(HDC dc, const RECT& r, COLORREF fill, COLORREF border, COLORREF glow, int radius) {
    Graphics g(dc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    Rect rr(r.left, r.top, r.right - r.left, r.bottom - r.top);
    // top highlight gradient
    LinearGradientBrush lg(
        RectF((REAL)rr.X, (REAL)rr.Y, (REAL)rr.Width, (REAL)rr.Height / 2),
        C(glow, 36), C(fill, 0), LinearGradientModeVertical);
    auto path = MakeRoundRect(rr, radius);
    SolidBrush bg(C(fill));
    g.FillPath(&bg, path);
    g.FillPath(&lg, path);
    delete path;
    StrokeRR(g, rr, radius, C(border), 1);
}

void PaintText(HDC dc, const wchar_t* s, const RECT& r, COLORREF col, int size, bool bold, UINT align) {
    Graphics g(dc);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    FontFamily ff(PickFontFace());
    Font font(&ff, (REAL)size, bold ? FontStyleBold : FontStyleRegular, UnitPixel);
    SolidBrush br(C(col));
    StringFormat sf;
    if (align & DT_CENTER) sf.SetAlignment(StringAlignmentCenter);
    else if (align & DT_RIGHT) sf.SetAlignment(StringAlignmentFar);
    else sf.SetAlignment(StringAlignmentNear);
    if (align & DT_VCENTER) sf.SetLineAlignment(StringAlignmentCenter);
    RectF rf((REAL)r.left, (REAL)r.top, (REAL)(r.right - r.left), (REAL)(r.bottom - r.top));
    g.DrawString(s, -1, &font, rf, &sf, &br);
}

void PaintStatusDot(HDC dc, int cx, int cy, COLORREF c) {
    Graphics g(dc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    SolidBrush glow(Color(55, GetRValue(c), GetGValue(c), GetBValue(c)));
    g.FillEllipse(&glow, cx - 9, cy - 9, 18, 18);
    SolidBrush dot(C(c));
    g.FillEllipse(&dot, cx - 4, cy - 4, 8, 8);
}

void PaintPill(HDC dc, const RECT& r, const wchar_t* text, COLORREF dot, COLORREF fg, COLORREF bg) {
    Graphics g(dc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    Rect rr(r.left, r.top, r.right - r.left, r.bottom - r.top);
    int rad = (rr.Height - 2) / 2;
    FillRR(g, rr, rad, C(bg));
    StrokeRR(g, rr, rad, C(g_c.line), 1);
    if (dot != CLR_INVALID) {
        // Flush before delegating: PaintStatusDot opens a second Graphics on
        // the same HDC, and GDI+ ordering across two live Graphics is
        // undefined (clipped or double-blended dot).
        g.Flush();
        PaintStatusDot(dc, r.left + 16, (r.top + r.bottom) / 2, dot);
    }
    int textX = (dot != CLR_INVALID) ? r.left + 30 : r.left + 14;
    RECT tr = { textX, r.top, r.right - 14, r.bottom };
    PaintText(dc, text, tr, fg, 12, false, DT_LEFT | DT_VCENTER);
}

void PaintToggle(HDC dc, const RECT& r, bool on) {
    Graphics g(dc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    Rect rr(r.left, r.top, r.right - r.left, r.bottom - r.top);
    int rad = rr.Height / 2;
    FillRR(g, rr, rad, on ? C(g_c.accent) : C(g_c.panel2));
    StrokeRR(g, rr, rad, on ? C(g_c.accentHi) : C(g_c.line), 1);
    int km = rr.Height - 6;
    SolidBrush knob(Color(255, 255, 255, 255));
    int kx = on ? (rr.X + rr.Width - km - 3) : (rr.X + 3);
    g.FillEllipse(&knob, kx, rr.Y + 3, km, km);
}

void PaintIconGlyph(HDC dc, int cx, int cy, int size, const wchar_t* glyph, COLORREF c) {
    RECT r = { cx - size, cy - size, cx + size, cy + size };
    PaintText(dc, glyph, r, c, size * 2 - 2, true, DT_CENTER | DT_VCENTER);
}

// ======== Buttons ========
struct BtnState {
    bool hover = false, down = false, active = false, pulse = false;
    ButtonKind kind = BK_PRIMARY;
    std::wstring icon;
    DWORD pulseStart = 0;
};

static LRESULT CALLBACK BtnProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR);

HWND CreateUiButton(HWND parent, const wchar_t* text, int x, int y, int ww, int hh, int id, ButtonKind kind) {
    HWND b = CreateWindowExW(0, L"BUTTON", text,
        WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
        x, y, ww, hh, parent, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    auto* s = new BtnState();
    s->kind = kind;
    SetWindowLongPtrW(b, GWLP_USERDATA, (LONG_PTR)s);
    SetWindowSubclass(b, BtnProc, 1, 0);
    return b;
}

void SetNavActive(HWND btn, bool active) {
    auto* s = (BtnState*)GetWindowLongPtrW(btn, GWLP_USERDATA);
    if (!s) return;
    s->active = active;
    InvalidateRect(btn, nullptr, FALSE);
}

void SetButtonIcon(HWND btn, const wchar_t* icon) {
    auto* s = (BtnState*)GetWindowLongPtrW(btn, GWLP_USERDATA);
    if (!s) return;
    s->icon = icon ? icon : L"";
    InvalidateRect(btn, nullptr, FALSE);
}

void SetButtonPulse(HWND btn, bool pulse) {
    auto* s = (BtnState*)GetWindowLongPtrW(btn, GWLP_USERDATA);
    if (!s) return;
    s->pulse = pulse;
    s->pulseStart = GetTickCount();
    if (pulse) SetTimer(btn, 1, 33, nullptr); else KillTimer(btn, 1);
    InvalidateRect(btn, nullptr, FALSE);
}

static void PaintBtn(HWND h, HDC dc) {
    auto* s = (BtnState*)GetWindowLongPtrW(h, GWLP_USERDATA);
    RECT r; GetClientRect(h, &r);

    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, r.right, r.bottom);
    HGDIOBJ old = SelectObject(mem, bmp);

    // Parent bg
    COLORREF parentBg = g_c.bg;
    if (s->kind == BK_NAV) parentBg = g_c.panel;
    if (s->kind == BK_CHROME_MIN || s->kind == BK_CHROME_CLOSE) parentBg = g_c.panel;

    HBRUSH bg = CreateSolidBrush(parentBg);
    FillRect(mem, &r, bg); DeleteObject(bg);

    Graphics g(mem);
    g.SetSmoothingMode(SmoothingModeAntiAlias);

    wchar_t t[256]; GetWindowTextW(h, t, 256);
    Rect rr(0, 0, r.right, r.bottom);
    int rad = 10;

    auto drawLabel = [&](Color col, int off = 0) {
        FontFamily ff(PickFontFace());
        Font font(&ff, 13.0f, FontStyleBold, UnitPixel);
        SolidBrush br(col);
        StringFormat sf; sf.SetAlignment(StringAlignmentCenter); sf.SetLineAlignment(StringAlignmentCenter);
        RectF rf(0, (REAL)off, (REAL)rr.Width, (REAL)rr.Height);
        g.DrawString(t, -1, &font, rf, &sf, &br);
    };

    if (s->kind == BK_PRIMARY) {
        Color top = s->down ? C(g_c.accentLo) : (s->hover ? C(g_c.accentHi) : C(g_c.accent));
        Color bot = s->down ? C(g_c.accentLo) : C(g_c.accent);
        auto path = MakeRoundRect(rr, rad);
        LinearGradientBrush lg(RectF(0, 0, (REAL)rr.Width, (REAL)rr.Height), top, bot, LinearGradientModeVertical);
        g.FillPath(&lg, path);
        if (s->pulse) {
            DWORD t = GetTickCount() - s->pulseStart;
            float pulse = 0.5f + 0.5f * sinf(t * 0.004f);
            BYTE a = (BYTE)(60 + 60 * pulse);
            Pen pen(Color(a, 255, 255, 255), 1.5f);
            g.DrawPath(&pen, path);
        } else if (s->hover) {
            Pen pen(Color(90, 255, 255, 255), 1);
            g.DrawPath(&pen, path);
        }
        delete path;
        drawLabel(Color(255, 255, 255, 255));
    } else if (s->kind == BK_DANGER) {
        Color top = s->down ? C(g_c.danger) : (s->hover ? C(g_c.dangerHi) : C(g_c.danger));
        Color bot = C(RGB(130, 30, 30));
        auto path = MakeRoundRect(rr, rad);
        LinearGradientBrush lg(RectF(0, 0, (REAL)rr.Width, (REAL)rr.Height), top, bot, LinearGradientModeVertical);
        g.FillPath(&lg, path);
        delete path;
        drawLabel(Color(255, 255, 255, 255));
    } else if (s->kind == BK_GHOST) {
        Color fill = s->down ? C(g_c.panelHi) : (s->hover ? C(g_c.panelHi, 180) : C(g_c.panel2));
        FillRR(g, rr, rad, fill);
        StrokeRR(g, rr, rad, C(s->hover ? g_c.accent : g_c.line), 1);
        drawLabel(C(s->hover ? g_c.text : g_c.textDim));
    } else if (s->kind == BK_NAV) {
        // sidebar nav row
        if (s->active) {
            FillRR(g, rr, 10, C(g_c.panelHi));
            StrokeRR(g, rr, 10, C(g_c.accent, 120), 1);
            // Left accent bar
            SolidBrush abar(C(g_c.accent));
            g.FillRectangle(&abar, 0, (rr.Height - 20) / 2, 3, 20);
        } else if (s->hover) {
            FillRR(g, rr, 10, C(g_c.panelHi, 140));
        }

        FontFamily ff(PickFontFace());
        Font fi(&ff, 14.0f, FontStyleRegular, UnitPixel);
        Font ft(&ff, 13.0f, FontStyleRegular, UnitPixel);
        SolidBrush brIcon(C(s->active ? g_c.accent : (s->hover ? g_c.text : g_c.textDim)));
        SolidBrush brText(C(s->active ? g_c.text : (s->hover ? g_c.text : g_c.textDim)));
        StringFormat sf; sf.SetLineAlignment(StringAlignmentCenter);
        if (!s->icon.empty()) {
            RectF iconR(16, 0, 20, (REAL)rr.Height);
            g.DrawString(s->icon.c_str(), -1, &fi, iconR, &sf, &brIcon);
        }
        RectF textR(44, 0, (REAL)rr.Width - 44, (REAL)rr.Height);
        g.DrawString(t, -1, &ft, textR, &sf, &brText);
    } else if (s->kind == BK_CHROME_MIN || s->kind == BK_CHROME_CLOSE) {
        Color fill = s->down ? C(g_c.panelHi) :
                     (s->hover ? (s->kind == BK_CHROME_CLOSE ? C(g_c.danger) : C(g_c.panelHi)) : C(g_c.panel, 0));
        if (fill.GetA() > 0) FillRR(g, rr, 8, fill);
        Pen pen(C(s->hover ? g_c.text : g_c.textDim), 1.4f);
        int cx = rr.Width / 2, cy = rr.Height / 2;
        if (s->kind == BK_CHROME_MIN) {
            g.DrawLine(&pen, cx - 6, cy, cx + 6, cy);
        } else {
            Pen pw(s->hover ? Color(255,255,255,255) : C(g_c.textDim), 1.4f);
            g.DrawLine(&pw, cx - 6, cy - 6, cx + 6, cy + 6);
            g.DrawLine(&pw, cx + 6, cy - 6, cx - 6, cy + 6);
        }
    }

    BitBlt(dc, 0, 0, r.right, r.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
}

static LRESULT CALLBACK BtnProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    auto* s = (BtnState*)GetWindowLongPtrW(h, GWLP_USERDATA);
    switch (m) {
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 };
        TrackMouseEvent(&t);
        if (s && !s->hover) { s->hover = true; InvalidateRect(h, nullptr, FALSE); }
        break;
    }
    case WM_MOUSELEAVE:
        if (s) { s->hover = false; s->down = false; InvalidateRect(h, nullptr, FALSE); }
        break;
    case WM_LBUTTONDOWN:
        if (s) { s->down = true; SetCapture(h); InvalidateRect(h, nullptr, FALSE); }
        break;
    case WM_LBUTTONUP: {
        if (!s) break;
        s->down = false; ReleaseCapture();
        RECT r; GetClientRect(h, &r);
        POINT p{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        if (PtInRect(&r, p))
            SendMessage(GetParent(h), WM_COMMAND,
                MAKEWPARAM(GetDlgCtrlID(h), BN_CLICKED), (LPARAM)h);
        InvalidateRect(h, nullptr, FALSE);
        break;
    }
    case WM_TIMER:
        if (s && s->pulse) InvalidateRect(h, nullptr, FALSE);
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        PaintBtn(h, dc);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_CAPTURECHANGED:
        // Capture stolen mid-press: drop the down state so the button does
        // not stay rendered pressed until the next mouse move.
        if (s && s->down) { s->down = false; InvalidateRect(h, nullptr, FALSE); }
        break;
    case WM_DESTROY:
        if (s) { delete s; SetWindowLongPtrW(h, GWLP_USERDATA, 0); }
        break;
    case WM_ERASEBKGND: return 1;
    }
    return DefSubclassProc(h, m, w, l);
}

// ======== Logs ========
void AppendLog(HWND edit, const std::wstring& line) {
    int len = GetWindowTextLengthW(edit);
    SendMessageW(edit, EM_SETSEL, len, len);
    std::wstring l = line + L"\r\n";
    SendMessageW(edit, EM_REPLACESEL, FALSE, (LPARAM)l.c_str());
    SendMessageW(edit, WM_VSCROLL, SB_BOTTOM, 0);
}

void AppendLogColored(HWND richEdit, const std::wstring& line, COLORREF c) {
    if (g_uiThreadId && GetCurrentThreadId() != g_uiThreadId) {
        auto* p = new std::wstring(line);
        if (!PostMessageW(richEdit, WM_USER + 3, (WPARAM)c, (LPARAM)p)) delete p;
        return;
    }
    CHARRANGE sel{};
    int len = GetWindowTextLengthW(richEdit);
    sel.cpMin = sel.cpMax = len;
    SendMessageW(richEdit, EM_EXSETSEL, 0, (LPARAM)&sel);

    CHARFORMAT2W cf{};
    cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_COLOR | CFM_BOLD;
    cf.crTextColor = c;
    cf.dwEffects = 0;
    SendMessageW(richEdit, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);

    std::wstring l = line + L"\r\n";
    SendMessageW(richEdit, EM_REPLACESEL, FALSE, (LPARAM)l.c_str());
    SendMessageW(richEdit, WM_VSCROLL, SB_BOTTOM, 0);
}

void ClearLog(HWND richEdit) {
    if (g_uiThreadId && GetCurrentThreadId() != g_uiThreadId) {
        PostMessageW(richEdit, WM_USER + 2, 0, 0);
        return;
    }
    SetWindowTextW(richEdit, L"");
}
