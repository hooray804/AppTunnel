#include "ATNVersion.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

static int Sign(int v) { return (v > 0) - (v < 0); }

static void ExpectCmp(const char *a, const char *b, int want) {
    int got = Sign(ATNVersionCompare(a, b));
    int rev = Sign(ATNVersionCompare(b, a));
    if (got != want || rev != -want) {
        fprintf(stderr, "compare(%s, %s) = %d (reverse %d), want %d\n", a, b, got, rev, want);
        failures++;
    }
}

static void ExpectParse(const char *control, const char *want) {
    char out[32];
    int ok = ATNParseControlVersion(control, strlen(control), out, sizeof(out));
    if (want == NULL ? ok : (!ok || strcmp(out, want) != 0)) {
        fprintf(stderr, "parse(%s) = %d '%s', want %s\n", control, ok, ok ? out : "", want ? want : "(none)");
        failures++;
    }
}

int main(void) {
    ExpectCmp("1.1.0", "1.0.1", 1);
    ExpectCmp("1.10.0", "1.9.9", 1);
    ExpectCmp("1.1", "1.1.0", 0);
    ExpectCmp("1.1.0.1", "1.1.0", 1);
    ExpectCmp("2.0", "1.99.99", 1);
    ExpectCmp("1.1.0", "1.1.0-beta1", 1);
    ExpectCmp("1.1.0~rc1", "1.1.0-beta2", 1);
    ExpectCmp("1.1.0-beta10", "1.1.0-beta9", 1);
    ExpectCmp("1.1.0-beta1", "1.0.9", 1);
    ExpectCmp("1.1.0+build7", "1.1.0", 0);
    ExpectCmp("1.1.0", "1.1.0", 0);
    ExpectCmp("", "0", 0);
    ExpectCmp("99999999999999999999.0", "1.0", 1); // capped, no overflow

    ExpectParse("Package: x\nName: AppTunnel\nVersion: 1.1.0\nArchitecture: iphoneos-arm64\n", "1.1.0");
    ExpectParse("Version:1.2.0-beta1\r\n", "1.2.0-beta1");
    ExpectParse("Version: \t1.2.0 \r\n", "1.2.0");
    ExpectParse("Package: x\n", NULL);
    ExpectParse("Version: <script>\n", NULL);
    ExpectParse("Version: 1.2.0 extra\n", NULL);
    ExpectParse("Version: 123456789012345678901234567890123\n", NULL);
    ExpectParse("XVersion: 1.0\n", NULL);
    ExpectParse("Version: v1.0\n", NULL);
    ExpectParse("", NULL);

    if (failures) return 1;
    puts("all version tests passed");
    return 0;
}
