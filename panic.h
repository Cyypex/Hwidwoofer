#pragma once
#include "utils.h"

struct PanicProgress {
    int step;           // 0=idle, 1-5 = phase
    const wchar_t* label;
    int percent;
};

typedef void (*ProgressFn)(const PanicProgress&);

void RunPanic(LogFn log, ProgressFn progress);
