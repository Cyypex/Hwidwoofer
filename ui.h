#pragma once
#include <windows.h>
#include <string>

struct UiColors {
    COLORREF bg       = RGB(10, 20, 36);
    COLORREF panel    = RGB(20, 31, 51);
    COLORREF panelHi  = RGB(28, 42, 68);
    COLORREF panel2   = RGB(16, 25, 42);
    COLORREF accent   = RGB(92, 123, 255);
    COLORREF accentHi = RGB(124, 150, 255);
    COLORREF accentLo = RGB(72, 96, 210);
    COLORREF cyan     = RGB(14, 165, 233);
    COLORREF danger   = RGB(201, 52, 52);
    COLORREF dangerHi = RGB(230, 70, 70);
    COLORREF text     = RGB(228, 233, 241);
    COLORREF textDim  = RGB(130, 144, 173);
    COLORREF textMute = RGB(90, 104, 133);
    COLORREF line     = RGB(36, 51, 72);
    COLORREF lineHi   = RGB(60, 82, 120);
    COLORREF ok       = RGB(59, 214, 118);
    COLORREF warn     = RGB(212, 165, 42);
    COLORREF err      = RGB(230, 70, 70);
};

extern UiColors g_c;

void UiInit();
void UiShutdown();

enum ButtonKind { BK_PRIMARY, BK_DANGER, BK_GHOST, BK_NAV, BK_CHROME_MIN, BK_CHROME_CLOSE };

HWND CreateUiButton(HWND parent, const wchar_t* text, int x, int y, int w, int h, int id, ButtonKind kind);
void SetNavActive(HWND btn, bool active);
void SetButtonIcon(HWND btn, const wchar_t* icon);
void SetButtonPulse(HWND btn, bool pulse);

void AppendLog(HWND edit, const std::wstring& line);
void AppendLogColored(HWND richEdit, const std::wstring& line, COLORREF c);
void ClearLog(HWND richEdit);

void PaintCard(HDC dc, const RECT& r, COLORREF fill, COLORREF border, int radius);
void PaintCardGlow(HDC dc, const RECT& r, COLORREF fill, COLORREF border, COLORREF glow, int radius);
void PaintText(HDC dc, const wchar_t* s, const RECT& r, COLORREF col, int size, bool bold, UINT align);
void PaintStatusDot(HDC dc, int cx, int cy, COLORREF c);
void PaintPill(HDC dc, const RECT& r, const wchar_t* text, COLORREF dot, COLORREF fg, COLORREF bg);
void PaintToggle(HDC dc, const RECT& r, bool on);
void PaintIconGlyph(HDC dc, int cx, int cy, int size, const wchar_t* glyph, COLORREF c);
