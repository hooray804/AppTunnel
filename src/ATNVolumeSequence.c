#include "ATNVolumeSequence.h"

static const int kPattern[4] = {1, -1, 1, -1};

void ATNVolumeSequenceReset(ATNVolumeSequence *s) {
    s->step = 0;
    s->lastDir = 0;
    s->lastEventAt = 0;
    s->lastStepAt = 0;
}

bool ATNVolumeSequenceFeed(ATNVolumeSequence *s, int dir, double now) {
    if (dir != 1 && dir != -1) return false;

    // Duplicates and auto-repeat collapse into the press already counted.
    // The window slides so a held button never produces a second press.
    if (dir == s->lastDir && s->lastEventAt > 0 && now - s->lastEventAt < ATN_VOLUME_REPEAT_WINDOW) {
        s->lastEventAt = now;
        return false;
    }
    if (dir != s->lastDir && s->lastDir != 0 && now - s->lastEventAt < ATN_VOLUME_MIN_ALTERNATION) {
        return false; // leave the state untouched
    }
    s->lastDir = dir;
    s->lastEventAt = now;

    if (s->step > 0 && now - s->lastStepAt > ATN_VOLUME_STEP_TIMEOUT) s->step = 0;

    if (dir == kPattern[s->step]) {
        s->step++;
        s->lastStepAt = now;
        if (s->step == 4) {
            ATNVolumeSequenceReset(s);
            return true;
        }
        return false;
    }
    // Out of order: an "up" can always start a new attempt.
    if (dir == kPattern[0]) {
        s->step = 1;
        s->lastStepAt = now;
    } else {
        s->step = 0;
    }
    return false;
}
