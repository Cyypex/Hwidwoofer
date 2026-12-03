@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
where cl >nul 2>&1
if errorlevel 1 (
  set "VS="
  for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
  if "!VS!"=="" (
    echo [-] Visual Studio with C++ workload required.
    exit /b 1
  )
  call "!VS!\VC\Auxiliary\Build\vcvars64.bat" >nul
)
if not exist obj mkdir obj
rc /nologo /fo obj\Spoofer.res Spoofer.rc
if errorlevel 1 (echo [-] RC failed & exit /b 1)
cl /nologo /std:c++17 /EHsc /O2 /W3 /permissive- /utf-8 /DUNICODE /D_UNICODE ^
   /Fe:Spoofer.exe /Fo:obj\ ^
   main.cpp ui.cpp spoof.cpp clean.cpp probe.cpp kmbridge.cpp backup.cpp autoload.cpp hpunlock.cpp advuefi.cpp byovd.cpp hypervisor.cpp panic.cpp ^
   obj\Spoofer.res ^
   user32.lib gdi32.lib gdiplus.lib comctl32.lib comdlg32.lib shell32.lib ole32.lib oleaut32.lib advapi32.lib ^
   setupapi.lib cfgmgr32.lib iphlpapi.lib wbemuuid.lib dwmapi.lib uxtheme.lib ^
   /link /SUBSYSTEM:WINDOWS /MANIFEST:NO
if errorlevel 1 (echo [-] Build failed & exit /b 1)
echo [+] Built: Spoofer.exe
endlocal
