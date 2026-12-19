// Host tests for src/ATNVolumeSequence.c.
// Build: cc -std=c11 -Wall -Wextra -Werror -Isrc tests/volume_sequence_test.c src/ATNVolumeSequence.c
#include "ATNVolumeSequence.h"

#include <stdio.h>

static int failures = 0;
#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, msg);  \
        }                                                                  \
    } while (0)

typedef struct { int dir; double t; } Ev;

// Feeds events; returns how many times the shortcut fired.
static int run(const Ev *evs, int n) {
    ATNVolumeSequence s;
    ATNVolumeSequenceReset(&s);
    int fired = 0;
    for (int i = 0; i < n; i++) fired += ATNVolumeSequenceFeed(&s, evs[i].dir, evs[i].t);
    return fired;
}

#define RUN(arr) run(arr, (int)(sizeof(arr) / sizeof(arr[0])))

int main(void) {
    { Ev e[] = {{1, 1.0}, {-1, 1.4}, {1, 1.8}, {-1, 2.2}};
      CHECK(RUN(e) == 1, "plain up-down-up-down must open"); }

    // Every press reported twice (KVO + notification), a few ms apart.
    { Ev e[] = {{1, 1.0}, {1, 1.02}, {-1, 1.4}, {-1, 1.43}, {1, 1.8}, {1, 1.81}, {-1, 2.2}, {-1, 2.25}};
      CHECK(RUN(e) == 1, "duplicated reports must still open exactly once"); }

    // The old bug: one up-down pair, then the delayed duplicates replayed
    // as a second pair. Same-direction duplicates must not count again.
    { Ev e[] = {{1, 1.0}, {-1, 1.2}, {1, 1.25}, {-1, 1.45}};
      CHECK(RUN(e) == 0, "a single pair plus late duplicates must not open"); }

    { Ev e[] = {{1, 1.0}, {1, 1.1}, {1, 1.2}, {1, 1.3}, {-1, 1.6}, {1, 2.0}, {-1, 2.4}};
      CHECK(RUN(e) == 1, "holding up first still allows the pattern"); }

    { Ev e[] = {{1, 1.0}, {-1, 1.4}, {-1, 1.5}, {-1, 1.6}, {1, 2.0}, {-1, 2.4}};
      CHECK(RUN(e) == 1, "auto-repeat of a held down press is one press"); }

    { Ev e[] = {{1, 1.0}, {-1, 1.4}, {1, 3.0}, {-1, 3.4}};
      CHECK(RUN(e) == 0, "too slow between presses must not open"); }

    { Ev e[] = {{1, 1.0}, {-1, 1.4}, {1, 3.0}, {-1, 3.4}, {1, 3.8}, {-1, 4.2}};
      CHECK(RUN(e) == 1, "a timed-out attempt restarts cleanly"); }

    { Ev e[] = {{1, 1.0}, {-1, 1.5}, {1, 1.51}, {1, 1.9}, {-1, 2.3}, {1, 2.7}, {-1, 3.1}};
      CHECK(RUN(e) == 1, "a reversed duplicate does not disturb a later attempt"); }

    { Ev e[] = {{1, 1.0}, {-1, 1.12}, {1, 1.24}, {-1, 1.36}};
      CHECK(RUN(e) == 1, "fast but human presses (120 ms apart) still open"); }

    { Ev e[] = {{-1, 1.0}, {1, 1.4}, {-1, 1.8}, {1, 2.2}};
      CHECK(RUN(e) == 0, "down-up-down-up must not open"); }

    { Ev e[] = {{-1, 0.5}, {1, 1.0}, {-1, 1.4}, {1, 1.8}, {-1, 2.2}};
      CHECK(RUN(e) == 1, "a stray down before the pattern is ignored"); }

    { Ev e[] = {{1, 1.0}, {-1, 1.4}, {1, 1.8}, {1, 2.3}, {-1, 2.7}, {1, 3.1}, {-1, 3.5}};
      CHECK(RUN(e) == 1, "an extra up restarts the attempt from that press"); }

    { Ev e[] = {{1, 1.0}, {-1, 1.4}, {1, 1.8}, {-1, 2.2}, {1, 2.6}, {-1, 3.0}, {1, 3.4}, {-1, 3.8}};
      CHECK(RUN(e) == 2, "two full patterns open twice"); }

    { Ev e[] = {{0, 1.0}, {1, 1.1}, {0, 1.2}, {-1, 1.5}, {1, 1.9}, {-1, 2.3}};
      CHECK(RUN(e) == 1, "zero-direction events are ignored"); }

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("all volume sequence tests passed\n");
    return 0;
}
