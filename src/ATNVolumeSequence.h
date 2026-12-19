#ifndef ATN_VOLUME_SEQUENCE_H
#define ATN_VOLUME_SEQUENCE_H

// Recognizes the volume-button shortcut: up, down, up, down.
// Plain C so it can be unit tested on any host (tests/volume_sequence_test.c).

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int step;            // presses of the pattern matched so far (0..3)
    int lastDir;         // direction of the last event seen (+1 / -1 / 0)
    double lastEventAt;  // time of that event
    double lastStepAt;   // time the last pattern step was matched
} ATNVolumeSequence;

// Max gap between two pattern presses.
#define ATN_VOLUME_STEP_TIMEOUT 1.2
// Same-direction events closer than this are one press: a held button
// auto-repeats, and the system reports a press through more than one channel.
#define ATN_VOLUME_REPEAT_WINDOW 0.3
// Opposite-direction events closer than this are a late duplicate of an
// earlier press, not a new one: nobody alternates two buttons that fast.
#define ATN_VOLUME_MIN_ALTERNATION 0.08

void ATNVolumeSequenceReset(ATNVolumeSequence *s);

// Feeds one press direction (+1 up, -1 down) observed at time `now`
// (seconds, monotonic). Returns true exactly when the pattern completes.
bool ATNVolumeSequenceFeed(ATNVolumeSequence *s, int dir, double now);

#ifdef __cplusplus
}
#endif

#endif
