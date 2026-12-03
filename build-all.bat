@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo [*] Step 1/2: Building appstorflt.sys (embedded into Spoofer.exe)
pushd "%~dp0Driver"
call "%~dp0Driver\build-driver.bat"
popd

:: Stub placeholders if driver didn't build - lets RC compile the spoofer anyway
if not exist "%~dp0Driver\appstorflt\appstorflt.sys" (
  echo stub > "%~dp0Driver\appstorflt\appstorflt.sys"
  echo stub > "%~dp0Driver\appstorflt\appstorflt.cer"
  echo [!] Driver didn't build - spoofer will embed stubs and need the KM driver installed separately.
) else (
  for %%a in ("%~dp0Driver\appstorflt\appstorflt.sys") do echo [+] appstorflt.sys ready for embedding (%%~za bytes^)
)

echo.
echo [*] Step 2/2: Building Spoofer.exe (embeds driver + cert)
call "%~dp0build.bat"
if errorlevel 1 exit /b 1

echo.
echo ================================================================
echo  Spoofer.exe - single file, drop anywhere, run as admin.
echo  On first launch it offers to install the embedded KM driver.
echo  First install requires one reboot for testsigning to take effect.
echo ================================================================
endlocal
