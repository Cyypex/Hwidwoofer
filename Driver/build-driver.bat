@echo off
setlocal enabledelayedexpansion

:: Build appstorflt.sys using the Windows Driver Kit.

if /i not "%VSCMD_ARG_HOST_ARCH%_%VSCMD_ARG_TGT_ARCH%" == "x64_x64" (
  for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
  if "!VS!"=="" ( echo [-] VS not found & exit /b 1 )
  echo [*] Re-entering x64 dev shell...
  call "!VS!\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul
)

set "PF86=%ProgramFiles(x86)%"

set WDK_LIB=
for /d %%a in ("!PF86!\Windows Kits\10\Lib\10.*") do set "WDK_LIB=%%a"
set WDK_INC=
for /d %%a in ("!PF86!\Windows Kits\10\Include\10.*") do set "WDK_INC=%%a"

if "!WDK_INC!"=="" (
  echo [-] Windows Driver Kit not installed.
  exit /b 1
)

echo [+] WDK include: !WDK_INC!
echo [+] WDK lib    : !WDK_LIB!

set WDK_BIN=
for /d %%a in ("!PF86!\Windows Kits\10\bin\10.*") do (
  if exist "%%a\x64\signtool.exe" set "WDK_BIN=%%a\x64"
)
if "!WDK_BIN!"=="" set "WDK_BIN=!PF86!\Windows Kits\10\bin\x64"

if exist "!WDK_BIN!\signtool.exe" (
  echo [+] signtool   : !WDK_BIN!
) else (
  echo [!] signtool.exe not found under Windows Kits\10\bin. Signing will be skipped.
)

pushd appstorflt
if not exist obj mkdir obj

cl /nologo /c /Zi /W3 /O1 /kernel /GS- ^
   /D_AMD64_ /D_WIN64 /DAMD64 ^
   /I"!WDK_INC!\km" /I"!WDK_INC!\km\crt" /I"!WDK_INC!\shared" /I. ^
   /DUNICODE /D_UNICODE /DKMDF_MINIMUM_VERSION_REQUIRED=1.15 ^
   /Fo:obj\ appstorflt.c smbiospatch.c
if errorlevel 1 ( echo [-] cl failed & popd & exit /b 1 )

link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MACHINE:X64 ^
     /LIBPATH:"!WDK_LIB!\km\x64" ^
     /OUT:appstorflt.sys obj\appstorflt.obj obj\smbiospatch.obj ^
     ntoskrnl.lib hal.lib wmilib.lib BufferOverflowFastFailK.lib
if errorlevel 1 ( echo [-] link failed & popd & exit /b 1 )

copy /y appstorflt.inx appstorflt.inf >nul

echo [*] Creating test certificate...
powershell -NoProfile -Command ^
  "$ErrorActionPreference='Stop';" ^
  "try {" ^
  "  $e = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=App Storage Filter' };" ^
  "  if (-not $e) {" ^
  "    $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=App Storage Filter' -CertStoreLocation 'Cert:\CurrentUser\My' -KeyUsage DigitalSignature -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256;" ^
  "  } else { $c = $e[0] }" ^
  "  Export-Certificate -Cert $c -FilePath appstorflt.cer -Force | Out-Null;" ^
  "  Write-Host '[+] Cert in CurrentUser\My, thumbprint:' $c.Thumbprint;" ^
  "  try {" ^
  "    Import-Certificate -FilePath appstorflt.cer -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop | Out-Null;" ^
  "    Import-Certificate -FilePath appstorflt.cer -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' -ErrorAction Stop | Out-Null;" ^
  "    Write-Host '[+] Also imported to LocalMachine trust stores (admin).';" ^
  "  } catch { Write-Host '[~] Not admin; loader will import to trust stores at install time.' }" ^
  "} catch { Write-Host '[!] Cert creation failed:' $_.Exception.Message; exit 1 }"
if errorlevel 1 (
  echo [!] Continuing without signed driver
  goto :done
)

if exist "!WDK_BIN!\signtool.exe" (
  echo [*] Signing appstorflt.sys...
  "!WDK_BIN!\signtool.exe" sign /v /fd SHA256 /s My /n "App Storage Filter" appstorflt.sys
  if errorlevel 1 echo [!] signtool sign returned non-zero
) else (
  echo [!] signtool missing; appstorflt.sys unsigned.
)

:done
echo [+] Built: appstorflt.sys
if exist appstorflt.cer echo [+] Cert:  appstorflt.cer
popd
endlocal
exit /b 0
