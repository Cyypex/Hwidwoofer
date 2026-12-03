#pragma once
#include "utils.h"

enum class LoadResult { OkRunning, StartedNeedReboot, DriverMissing, Failed };

LoadResult RunAutoload(LogFn log);

// After a successful spoof pass on a target machine: stop + delete the service,
// delete the driver file, strip the self-signed cert from LocalMachine\Root and
// TrustedPublisher. Leaves backups in %ProgramData%\appstorflt\backups alone so
// RunRestore still works.
void UninstallHwidflt(LogFn log);

// RunOnce the current exe on next boot with /auto so the second stage runs
// after testsigning takes effect, without the user having to click again.
bool ScheduleAutoResume(LogFn log);
bool ClearAutoResume();
