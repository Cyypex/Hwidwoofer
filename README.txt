HWID Spoofer + KM Driver
========================

Layout:
  Spoofer.exe                     usermode GUI (built from source in root)
  Driver\hwidflt\hwidflt.sys      kernel driver: storage filter + SMBIOS patch
  Loader\hwidflt-loader.exe       installs and starts the driver

Build everything:
  1. Install Visual Studio 2022 with "Desktop development with C++".
  2. Install the Windows Driver Kit (same version as your Win 10/11 SDK):
       https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk
  3. Open "x64 Native Tools Command Prompt for VS 2022" as admin.
  4. cd into this folder.
  5. Run: build-all.bat
     - builds Spoofer.exe
     - builds Driver\hwidflt\hwidflt.sys (needs WDK)
     - builds Loader\hwidflt-loader.exe

If you only need the usermode GUI:
  build.bat
  -> Spoofer.exe (works without the driver)

Usage with the KM driver:
  1. Loader\hwidflt-loader.exe (run as admin)
       - enables testsigning + nointegritychecks
       - copies hwidflt.sys to System32\drivers
       - creates and starts the hwidflt service
       - first run REQUIRES A REBOOT so testsigning takes effect
  2. Reboot. Windows will show "Test Mode" watermark on the desktop.
  3. Run Loader\hwidflt-loader.exe again to start the service.
  4. Spoofer.exe (as admin).
  5. Click SCAN DEVICE. The KM lines flip to [OK]:
       [OK] Raw SMBIOS ('RSMB')
       [OK] Disk IOCTL_STORAGE_QUERY_PROPERTY
       [OK] KM driver (hwidflt.sys)
  6. Click SPOOF HWID. The usermode pass now also pushes:
       - disk IOCTL serial  -> intercepted on every STORAGE_QUERY_PROPERTY
       - SMBIOS Type 1/2 serial + UUID -> patched in physical memory

What hwidflt.sys does:
  * DiskDrive class upper filter. Intercepts IRP_MJ_DEVICE_CONTROL
    with IOCTL_STORAGE_QUERY_PROPERTY, rewrites SerialNumber field of
    the returned STORAGE_DEVICE_DESCRIPTOR. Anti-cheats that call
    DeviceIoControl on \\.\PhysicalDriveN get the spoofed value.
  * SMBIOS physical-memory patch: locates the EPS in the 0xF0000-0xFFFFF
    window, walks the table, overwrites Type 1 System serial + UUID
    and Type 2 Baseboard serial in place.

Caveats:
  * SMBIOS patch may fail on boards that lock the SMBIOS region after
    firmware handoff, or where Windows serves a cached parsed copy
    from a kernel buffer unreachable from our driver. When it fails the
    driver returns STATUS_NOT_FOUND / STATUS_ACCESS_DENIED and the GUI
    shows [KM] instead of [OK]. The registry mirrors + storage filter
    still work regardless.
  * TPM EK and battery EC serial cannot be spoofed without hardware
    work. If Vanguard is in play, disable fTPM/PTT in UEFI.
  * Test-signing voids kernel-mode DRM (PlayReady, some BitLocker modes)
    and some anti-cheats refuse to run on a test-signing box. For a
    machine that needs to play Vanguard titles, use a signed driver
    chain instead.

Uninstall driver:
  sc stop hwidflt
  sc delete hwidflt
  del C:\Windows\System32\drivers\hwidflt.sys
  bcdedit /set testsigning off
  bcdedit /set nointegritychecks off
  reboot
