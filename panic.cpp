#include "panic.h"
#include "spoof.h"
#include "clean.h"
#include "backup.h"
#include "autoload.h"

void RunPanic(LogFn log, ProgressFn progress) {
    PanicProgress p{};

    p.step = 1; p.label = L"Backup identity"; p.percent = 10;
    progress(p);
    log(L"=== PANIC MODE ===");
    log(L"[1/5] Backup identity");
    RunBackup(log);

    p.step = 2; p.label = L"Load KM driver"; p.percent = 25;
    progress(p);
    log(L"[2/5] Load KM driver");
    LoadResult loadRc = RunAutoload(log);
    if (loadRc == LoadResult::StartedNeedReboot) {
        log(L"[!] Driver installed, test-signing enabled. Auto-rebooting in 10s - /auto completes the spoof on next boot.");
        p.step = 2; p.label = L"Rebooting (10s)"; p.percent = 50;
        progress(p);
        // shortcut: shutdown.exe fire-and-forget; silent failure leaves log + user can reboot manually. <upgrade: InitiateSystemShutdownExW + SeShutdownPrivilege for reportable errors>
        Sys32Exec(L"shutdown.exe", L"/r /t 10 /f /c \"HWID Spoofer: rebooting to complete driver install\"");
        return;
    }

    p.step = 3; p.label = L"Spoof every surface"; p.percent = 55;
    progress(p);
    log(L"[3/5] Spoof every surface");
    RunSpoof(log);

    p.step = 4; p.label = L"Wipe traces"; p.percent = 85;
    progress(p);
    log(L"[4/5] Wipe traces");
    RunClean(log);

    p.step = 5; p.label = L"Done - reboot required"; p.percent = 100;
    progress(p);
    log(L"[5/5] All phases complete.");
    log(L"[!] REBOOT NOW for non-volatile reads (BIOS mirrors, NIC MACs, firmware SMBIOS).");
}
