#ifndef ATN_VERSION_H
#define ATN_VERSION_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Compares two versions like "1.2.0", "1.10", "1.2.0-beta1" or "1.2.0~rc1".
// Numeric dot-separated parts compare as numbers (missing parts are 0). A
// pre-release suffix after '-' or '~' sorts before the plain version, and
// two suffixes compare with digit runs as numbers. Build metadata after
// '+' is ignored. Returns <0, 0 or >0.
int ATNVersionCompare(const char *a, const char *b);

// Finds the "Version:" field of a Debian control file. Copies it to out
// (NUL-terminated) and returns 1 if it is present, fits, and uses only
// [0-9A-Za-z.+~-]; otherwise returns 0.
int ATNParseControlVersion(const char *buf, size_t len, char *out, size_t outLen);

#ifdef __cplusplus
}
#endif

#endif
