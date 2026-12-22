#ifndef ATN_LAUNCH_GUARD_H
#define ATN_LAUNCH_GUARD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Decides whether earlier launches crashed at startup, from the marker each
// launch writes and removes once it is stable ("<count> <unix seconds>").
//
// A marker left behind is not proof of a crash: iOS also starts apps in the
// background or prewarms them and kills them later without telling them. A
// crash loop is recognized by its pace instead: the user opens the app again
// right away. So unfinished launches only add up while each one starts
// within this many seconds of the one before.
#define ATN_LAUNCH_GUARD_WINDOW 300.0

// Unfinished launches in a row right before one starting at now, 0 if none.
// text is the marker's content or NULL. A marker without a time (written by
// 1.2.1 and older) or from the future (clock changed) counts as none.
int ATNLaunchGuardPending(const char *text, double now);

// Writes the marker for a launch at now with pending unfinished ones before it.
void ATNLaunchGuardFormat(char *out, size_t outLen, int pending, double now);

#ifdef __cplusplus
}
#endif

#endif
