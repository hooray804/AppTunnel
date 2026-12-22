// Host tests for the launch crash guard. Builds with any C compiler:
//   cc -std=c11 -fsanitize=address,undefined -Isrc tests/launch_guard_test.c src/ATNLaunchGuard.c -o /tmp/lg && /tmp/lg

#include "ATNLaunchGuard.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static char marker[64]; // "" = no file

static int launch(double now) {
    int pending = ATNLaunchGuardPending(marker[0] ? marker : NULL, now);
    ATNLaunchGuardFormat(marker, sizeof(marker), pending, now);
    return pending;
}
static void stable(void) { marker[0] = '\0'; }

int main(void) {
    const double t = 1766400000.7;

    // A real crash loop: reopened right away, safe mode (>= 2) on the third.
    stable();
    CHECK(launch(t) == 0, "first launch");
    CHECK(launch(t + 8) == 1, "second launch");
    CHECK(launch(t + 25) == 2, "third launch must see two crashes");
    CHECK(launch(t + 60) == 3, "still looping");
    stable();
    CHECK(launch(t + 70) == 0, "a stable launch resets the count");

    // Slow startup hangs killed by the system watchdog (~20 s) still count.
    stable();
    launch(t); launch(t + 45);
    CHECK(launch(t + 100) == 2, "watchdog kills must count");

    // Background launches and prewarming, killed later by the system.
    stable();
    launch(t); launch(t + 3600);
    CHECK(launch(t + 7200) == 0, "unrelated background launches must not add up");
    stable();
    launch(t); launch(t + 10);
    CHECK(launch(t + 10 + ATN_LAUNCH_GUARD_WINDOW + 5) == 0, "old launches expire");

    // Window edge and sub-second relaunch (stored time is rounded down).
    stable();
    launch(t);
    CHECK(launch(t + ATN_LAUNCH_GUARD_WINDOW - 1) == 1, "inside the window");
    CHECK(ATNLaunchGuardPending("1 1766400001", 1766400000.9) == 1, "rounding must not look like the future");

    // Clock set back, damaged or foreign content, and the 1.2.1 format.
    CHECK(ATNLaunchGuardPending("2 1766400000", 1766300000.0) == 0, "marker from the future");
    CHECK(ATNLaunchGuardPending("2", t) == 0, "old format carries no time");
    CHECK(ATNLaunchGuardPending(NULL, t) == 0 && ATNLaunchGuardPending("", t) == 0, "no marker");
    CHECK(ATNLaunchGuardPending("abc", t) == 0 && ATNLaunchGuardPending("2 abc", t) == 0, "garbage");
    CHECK(ATNLaunchGuardPending("-5 1766400000", t) == 0 && ATNLaunchGuardPending("2 -1", t) == 0, "negative");
    CHECK(ATNLaunchGuardPending("99999999999999999999 1766400000", t) == 1000, "count is capped");
    CHECK(ATNLaunchGuardPending("2 99999999999999999999999", t) == 0, "time overflow");

    char buf[64];
    ATNLaunchGuardFormat(buf, sizeof(buf), 1000, t);
    CHECK(strcmp(buf, "1000 1766400000") == 0, "format caps: %s", buf);
    ATNLaunchGuardFormat(buf, 4, 0, t); // never overruns
    CHECK(strlen(buf) == 3, "short buffer");

    if (failures) return 1;
    printf("all launch guard tests passed\n");
    return 0;
}
