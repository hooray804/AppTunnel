#include "ATNLaunchGuard.h"

#include <stdio.h>
#include <stdlib.h>

static const long kMaxCount = 1000;

int ATNLaunchGuardPending(const char *text, double now) {
    if (!text) return 0;
    char *end = NULL;
    long count = strtol(text, &end, 10);
    if (end == text || count <= 0) return 0;
    const char *timeText = end;
    long long at = strtoll(timeText, &end, 10);
    if (end == timeText || at <= 0) return 0;
    // Whole seconds are stored, so allow the fraction dropped by rounding.
    double age = now - (double)at;
    if (!(age >= -1.0 && age <= ATN_LAUNCH_GUARD_WINDOW)) return 0;
    return (int)(count > kMaxCount ? kMaxCount : count);
}

void ATNLaunchGuardFormat(char *out, size_t outLen, int pending, double now) {
    if (pending < 0) pending = 0;
    if (pending >= kMaxCount) pending = (int)kMaxCount - 1;
    snprintf(out, outLen, "%d %lld", pending + 1, (long long)now);
}
