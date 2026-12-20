#include "ATNVersion.h"

#include <string.h>

static int IsDigit(char c) { return c >= '0' && c <= '9'; }

// Length of the main part (before '-', '~' or '+').
static size_t MainLen(const char *s) {
    size_t i = 0;
    while (s[i] && s[i] != '-' && s[i] != '~' && s[i] != '+') i++;
    return i;
}

// Pre-release suffix (after '-' or '~', up to '+'), as pointer and length.
static const char *Suffix(const char *s, size_t *len) {
    size_t m = MainLen(s);
    if (s[m] != '-' && s[m] != '~') {
        *len = 0;
        return s + m;
    }
    const char *p = s + m + 1;
    size_t n = 0;
    while (p[n] && p[n] != '+') n++;
    *len = n;
    return p;
}

// Reads the next dot-separated number of a main part; a missing or
// non-numeric part counts as 0. Values are capped so huge inputs cannot
// overflow.
static unsigned long NextNumber(const char **p, const char *end) {
    unsigned long v = 0;
    while (*p < end && IsDigit(**p)) {
        if (v < 100000000UL) v = v * 10 + (unsigned long)(**p - '0');
        (*p)++;
    }
    while (*p < end && **p != '.') (*p)++; // skip stray characters in this part
    if (*p < end) (*p)++;                  // the dot
    return v;
}

// Natural comparison: digit runs compare as numbers, the rest byte-wise.
static int CompareNatural(const char *a, size_t al, const char *b, size_t bl) {
    size_t i = 0, j = 0;
    while (i < al && j < bl) {
        if (IsDigit(a[i]) && IsDigit(b[j])) {
            while (i < al && a[i] == '0') i++;
            while (j < bl && b[j] == '0') j++;
            size_t si = i, sj = j;
            while (i < al && IsDigit(a[i])) i++;
            while (j < bl && IsDigit(b[j])) j++;
            size_t ni = i - si, nj = j - sj;
            if (ni != nj) return ni < nj ? -1 : 1;
            int c = memcmp(a + si, b + sj, ni);
            if (c) return c < 0 ? -1 : 1;
        } else {
            if (a[i] != b[j]) return (unsigned char)a[i] < (unsigned char)b[j] ? -1 : 1;
            i++;
            j++;
        }
    }
    if (i < al) return 1;
    if (j < bl) return -1;
    return 0;
}

int ATNVersionCompare(const char *a, const char *b) {
    if (!a) a = "";
    if (!b) b = "";
    const char *pa = a, *pb = b;
    const char *ea = a + MainLen(a), *eb = b + MainLen(b);
    while (pa < ea || pb < eb) {
        unsigned long va = NextNumber(&pa, ea), vb = NextNumber(&pb, eb);
        if (va != vb) return va < vb ? -1 : 1;
    }
    size_t sa, sb;
    const char *xa = Suffix(a, &sa), *xb = Suffix(b, &sb);
    if (!sa && !sb) return 0;
    if (!sa) return 1;  // 1.2.0 > 1.2.0-beta1
    if (!sb) return -1;
    return CompareNatural(xa, sa, xb, sb);
}

static int ValidVersionChar(char c) {
    return IsDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '+' || c == '~' || c == '-';
}

int ATNParseControlVersion(const char *buf, size_t len, char *out, size_t outLen) {
    if (!buf || !out || outLen == 0) return 0;
    size_t i = 0;
    while (i < len) {
        size_t lineEnd = i;
        while (lineEnd < len && buf[lineEnd] != '\n') lineEnd++;
        static const char key[] = "Version:";
        size_t k = sizeof(key) - 1;
        if (lineEnd - i >= k && memcmp(buf + i, key, k) == 0) {
            size_t s = i + k, e = lineEnd;
            while (s < e && (buf[s] == ' ' || buf[s] == '\t')) s++;
            while (e > s && (buf[e - 1] == ' ' || buf[e - 1] == '\t' || buf[e - 1] == '\r')) e--;
            if (s == e || e - s >= outLen || !IsDigit(buf[s])) return 0;
            for (size_t c = s; c < e; c++) {
                if (!ValidVersionChar(buf[c])) return 0;
            }
            memcpy(out, buf + s, e - s);
            out[e - s] = '\0';
            return 1;
        }
        i = lineEnd + 1;
    }
    return 0;
}
