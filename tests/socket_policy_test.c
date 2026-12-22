// Host-side tests for src/ATNSocketPolicy.c using real loopback sockets.
// Build: cc -std=c11 -Wall -Wextra -Werror -Isrc tests/socket_policy_test.c src/ATNSocketPolicy.c
#define _GNU_SOURCE
#include "ATNSocketPolicy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures = 0;
#define CHECK(cond, ...)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            failures++;                                                   \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);          \
            fprintf(stderr, __VA_ARGS__);                                 \
            fprintf(stderr, "\n");                                        \
        }                                                                 \
    } while (0)

// ---- engine stub: port -> destination registry ----
typedef struct { int used; int v6; uint8_t addr[16]; int addrLen; int port; } Entry;
static Entry registry[65536];
static int registrations = 0;

static int stubRegister(int v6, int localPort, void *addr, int addrLen, int dstPort) {
    Entry *e = &registry[localPort];
    e->used = 1;
    e->v6 = v6;
    memcpy(e->addr, addr, (size_t)addrLen);
    e->addrLen = addrLen;
    e->port = dstPort;
    registrations++;
    return 0;
}

static int stubLookup(int v6, int localPort, void *outAddr, int *outLen, int *outPort) {
    Entry *e = &registry[localPort];
    if (!e->used || e->v6 != v6) return -1;
    memcpy(outAddr, e->addr, (size_t)e->addrLen);
    *outLen = e->addrLen;
    *outPort = e->port;
    return 0;
}

// ---- echo "redirect listener" ----
static void *echoThread(void *arg) {
    int ln = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(ln, NULL, NULL);
        if (c < 0) return NULL;
        char buf[64];
        ssize_t n = read(c, buf, sizeof(buf));
        if (n > 0) (void)!write(c, buf, (size_t)n);
        close(c);
    }
}

static int startEcho(int family, int *portOut) {
    int fd = socket(family, SOCK_STREAM, 0);
    struct sockaddr_storage ss;
    socklen_t len;
    memset(&ss, 0, sizeof(ss));
    if (family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = in6addr_loopback;
        len = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof(*s4);
    }
    if (fd < 0 || bind(fd, (struct sockaddr *)&ss, len) != 0 || listen(fd, 16) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    getsockname(fd, (struct sockaddr *)&ss, &len);
    *portOut = family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&ss)->sin6_port)
                                  : ntohs(((struct sockaddr_in *)&ss)->sin_port);
    pthread_t t;
    pthread_create(&t, NULL, echoThread, (void *)(intptr_t)fd);
    pthread_detach(t);
    return fd;
}

static struct sockaddr_in v4(const char *ip, int port) {
    struct sockaddr_in s;
    memset(&s, 0, sizeof(s));
    s.sin_family = AF_INET;
    s.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &s.sin_addr);
    return s;
}

static struct sockaddr_in6 v6(const char *ip, int port) {
    struct sockaddr_in6 s;
    memset(&s, 0, sizeof(s));
    s.sin6_family = AF_INET6;
    s.sin6_port = htons((uint16_t)port);
    inet_pton(AF_INET6, ip, &s.sin6_addr);
    return s;
}

static int localPort(int fd) {
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    getsockname(fd, (struct sockaddr *)&ss, &len);
    return ss.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&ss)->sin6_port)
                                    : ntohs(((struct sockaddr_in *)&ss)->sin_port);
}

static int echoRoundTrip(int fd) {
    if (write(fd, "ping", 4) != 4) return 0;
    char buf[8] = {0};
    return read(fd, buf, sizeof(buf)) == 4 && memcmp(buf, "ping", 4) == 0;
}

// A foreign tweak's hook of connect/sendto that calls its "original" through
// a slot that leads back into our hook (the YouTube Music + YTMACE crash).
static int foreignConnectCalls = 0;
static int foreignConnect(int fd, const struct sockaddr *addr, socklen_t len) {
    foreignConnectCalls++;
    if (foreignConnectCalls > 50) abort(); // would be the infinite recursion
    return ATNHook_connect(fd, addr, len);
}
static int foreignSendtoCalls = 0;
static ssize_t foreignSendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *a, socklen_t l) {
    foreignSendtoCalls++;
    if (foreignSendtoCalls > 50) abort();
    return ATNHook_sendto(fd, buf, n, flags, a, l);
}
static int otherHook(int fd, const struct sockaddr *addr, socklen_t len) { return connect(fd, addr, len); }

static ATNSocketRealFns realFns;
static ATNSocketEngineFns engineFns = {stubRegister, stubLookup};

static void init(int p4, int p6, bool strict, bool bypass, bool running) {
    ATNSocketPolicyInit(&realFns, &engineFns, p4, p6, strict, bypass);
    ATNSocketPolicySetTunnelRunning(running);
}

int main(void) {
    realFns.connect = connect;
    realFns.sendto = sendto;
    realFns.sendmsg = sendmsg;
    realFns.getpeername = getpeername;

    int p4 = 0, p6 = 0;
    if (startEcho(AF_INET, &p4) < 0) {
        fprintf(stderr, "cannot start IPv4 echo listener\n");
        return 1;
    }
    int haveV6 = startEcho(AF_INET6, &p6) >= 0;

    // 1. Off-device TCP is redirected to the loopback listener while running,
    //    registered under the socket's loopback source port, and getpeername
    //    still reports the destination the app asked for.
    init(p4, p6, false, true, true);
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in dst = v4("203.0.113.5", 443);
        int rc = ATNHook_connect(fd, (struct sockaddr *)&dst, sizeof(dst));
        CHECK(rc == 0, "redirected connect failed: %s", strerror(errno));
        int lp = localPort(fd);
        CHECK(registry[lp].used && registry[lp].port == 443 && registry[lp].addrLen == 4 &&
                  memcmp(registry[lp].addr, &dst.sin_addr, 4) == 0 && !registry[lp].v6,
              "destination not registered under source port %d", lp);
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        CHECK(ATNHook_getpeername(fd, (struct sockaddr *)&peer, &plen) == 0 &&
                  peer.sin_addr.s_addr == dst.sin_addr.s_addr && ntohs(peer.sin_port) == 443,
              "getpeername did not report the original destination");
        CHECK(echoRoundTrip(fd), "no data through redirected socket");
        close(fd);
    }

    // 2. Best-effort mode with the tunnel down: TCP goes out directly.
    init(p4, p6, false, true, false);
    {
        int before = registrations;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        fcntl(fd, F_SETFL, O_NONBLOCK);
        struct sockaddr_in dst = v4("203.0.113.5", 443);
        ATNHook_connect(fd, (struct sockaddr *)&dst, sizeof(dst));
        CHECK(registrations == before, "best-effort mode must not redirect while the tunnel is down");
        close(fd);
    }

    // 3. Strict mode redirects even while the tunnel is down (the engine then
    //    holds or resets the connection) ...
    init(p4, p6, true, true, false);
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in dst = v4("198.51.100.9", 80);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&dst, sizeof(dst)) == 0, "strict redirect failed");
        close(fd);
    }
    // ... and blocks when no redirect listener exists for the family.
    init(0, 0, true, true, true);
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in dst = v4("198.51.100.9", 80);
        errno = 0;
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&dst, sizeof(dst)) == -1 && errno == ENETUNREACH,
              "strict mode must block without a redirect port");
        close(fd);
    }

    // 4. LAN and loopback bypass.
    init(p4, p6, false, true, true);
    {
        int before = registrations;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        fcntl(fd, F_SETFL, O_NONBLOCK);
        struct sockaddr_in lan = v4("192.168.1.1", 80);
        ATNHook_connect(fd, (struct sockaddr *)&lan, sizeof(lan));
        CHECK(registrations == before, "LAN address must bypass when LAN bypass is on");
        close(fd);

        fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in loop = v4("127.0.0.1", p4);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&loop, sizeof(loop)) == 0 && registrations == before,
              "loopback must always pass");
        close(fd);
    }
    init(p4, p6, false, false, true);
    {
        int before = registrations;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in lan = v4("192.168.1.1", 80);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&lan, sizeof(lan)) == 0 && registrations == before + 1,
              "LAN address must be tunneled when LAN bypass is off");
        close(fd);
    }

    // 5. A socket the app already bound (wildcard, fixed port) keeps its port.
    init(p4, p6, false, true, true);
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in any = v4("0.0.0.0", 0);
        bind(fd, (struct sockaddr *)&any, sizeof(any));
        int bound = localPort(fd);
        struct sockaddr_in dst = v4("203.0.113.77", 8443);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&dst, sizeof(dst)) == 0, "pre-bound connect failed");
        CHECK(registry[bound].used && registry[bound].port == 8443, "pre-bound source port not registered");
        CHECK(echoRoundTrip(fd), "no data through pre-bound redirected socket");
        close(fd);
    }

    // 6. IPv6 sockets, including IPv4-mapped destinations.
    if (haveV6) {
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 dst = v6("::ffff:203.0.113.5", 443);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&dst, sizeof(dst)) == 0, "v6 redirect failed");
        int lp = localPort(fd);
        CHECK(registry[lp].used && registry[lp].v6 && registry[lp].addrLen == 4, "mapped dst not reduced to IPv4");
        struct sockaddr_in6 peer;
        socklen_t plen = sizeof(peer);
        CHECK(ATNHook_getpeername(fd, (struct sockaddr *)&peer, &plen) == 0 &&
                  memcmp(&peer.sin6_addr, &dst.sin6_addr, 16) == 0 && ntohs(peer.sin6_port) == 443,
              "v6 getpeername did not report the mapped destination");
        CHECK(echoRoundTrip(fd), "no data through v6 redirected socket");
        close(fd);

        fd = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 dst6 = v6("2001:db8::1", 443);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&dst6, sizeof(dst6)) == 0, "native v6 redirect failed");
        lp = localPort(fd);
        CHECK(registry[lp].used && registry[lp].addrLen == 16, "native v6 dst not registered");
        close(fd);
    } else {
        fprintf(stderr, "note: no IPv6 loopback, skipping v6 cases\n");
    }

    // 7. UDP: QUIC blocked while running, DNS and local traffic pass,
    //    everything off-device blocked in strict mode.
    init(p4, p6, false, true, true);
    {
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in quic = v4("203.0.113.5", 443);
        errno = 0;
        CHECK(ATNHook_connect(u, (struct sockaddr *)&quic, sizeof(quic)) == -1 && errno == ENETUNREACH,
              "QUIC connect must be blocked while the tunnel runs");
        errno = 0;
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&quic, sizeof(quic)) == -1 && errno == EHOSTUNREACH,
              "QUIC sendto must be blocked");
        struct sockaddr_in other = v4("203.0.113.5", 3478);
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&other, sizeof(other)) == 1,
              "non-QUIC UDP passes in best-effort mode");
        struct sockaddr_in loop = v4("127.0.0.1", 9);
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&loop, sizeof(loop)) == 1, "loopback UDP must pass");
        struct msghdr msg;
        struct iovec iov = {(void *)"x", 1};
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &quic;
        msg.msg_namelen = sizeof(quic);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        errno = 0;
        CHECK(ATNHook_sendmsg(u, &msg, 0) == -1 && errno == EHOSTUNREACH, "QUIC sendmsg must be blocked");
        close(u);

        u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in dns = v4("203.0.113.5", 53);
        CHECK(ATNHook_connect(u, (struct sockaddr *)&dns, sizeof(dns)) == 0, "DNS over UDP must pass");
        close(u);
    }
    init(p4, p6, true, true, false);
    {
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in other = v4("203.0.113.5", 3478);
        errno = 0;
        CHECK(ATNHook_connect(u, (struct sockaddr *)&other, sizeof(other)) == -1 && errno == ENETUNREACH,
              "strict mode must block off-device UDP");
        close(u);
    }

    // 7b. WebRTC protection: STUN/TURN ports refused outside strict mode
    //     (even with the tunnel down); other UDP and DNS unaffected; off by
    //     default after init.
    init(p4, p6, false, true, false);
    {
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in stun = v4("203.0.113.5", 3478);
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&stun, sizeof(stun)) == 1,
              "STUN must pass while STUN blocking is off");
        ATNSocketPolicySetBlockSTUN(true);
        int ports[] = {3478, 5349, 19302, 19305, 19309};
        for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
            struct sockaddr_in d = v4("203.0.113.5", ports[i]);
            errno = 0;
            CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&d, sizeof(d)) == -1 && errno == EHOSTUNREACH,
                  "STUN/TURN port must be blocked");
        }
        struct sockaddr_in other = v4("203.0.113.5", 19310);
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&other, sizeof(other)) == 1, "port 19310 must pass");
        struct sockaddr_in dns = v4("203.0.113.5", 53);
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&dns, sizeof(dns)) == 1, "DNS must pass");
        struct sockaddr_in lan = v4("192.168.1.10", 3478);
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&lan, sizeof(lan)) == 1, "LAN STUN passes with LAN bypass");
        close(u);
    }

    // 8. A TCP socket given a destination in sendto is not treated as UDP.
    init(p4, p6, true, true, true);
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in loop = v4("127.0.0.1", p4);
        connect(fd, (struct sockaddr *)&loop, sizeof(loop));
        struct sockaddr_in far = v4("203.0.113.5", 443);
        CHECK(ATNHook_sendto(fd, "ping", 4, 0, (struct sockaddr *)&far, sizeof(far)) != -1 || errno != EHOSTUNREACH,
              "TCP sendto must not be blocked as UDP");
        close(fd);
    }

    // 9. Chaining to another tweak's hook that loops back into ours must run
    //    each hook once and still redirect (no recursion, no stack overflow).
    init(p4, p6, false, true, true);
    {
        CHECK(ATNSocketPolicySetNext(ATNSocketFnConnect, (void *)foreignConnect), "adopting a foreign hook failed");
        CHECK(!ATNSocketPolicySetNext(ATNSocketFnConnect, (void *)otherHook), "only the first foreign hook is adopted");
        CHECK(ATNSocketPolicySetNext(ATNSocketFnSendto, (void *)foreignSendto), "adopting a foreign sendto hook failed");

        int before = registrations;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in dst = v4("203.0.113.5", 443);
        int rc = ATNHook_connect(fd, (struct sockaddr *)&dst, sizeof(dst));
        CHECK(rc == 0, "chained connect failed: %s", strerror(errno));
        CHECK(foreignConnectCalls == 1, "foreign hook ran %d times, want 1", foreignConnectCalls);
        CHECK(registrations == before + 1, "chained connect must register exactly once");
        CHECK(echoRoundTrip(fd), "no data through chained redirected socket");
        close(fd);

        // Entering through the foreign hook first (it owns the app's slot).
        foreignConnectCalls = 0;
        fd = socket(AF_INET, SOCK_STREAM, 0);
        rc = foreignConnect(fd, (struct sockaddr *)&dst, sizeof(dst));
        CHECK(rc == 0 && foreignConnectCalls == 2, "entry via foreign hook failed (rc=%d calls=%d)", rc, foreignConnectCalls);
        close(fd);

        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in mcast = v4("239.255.255.250", 1900); // SSDP
        ssize_t n = ATNHook_sendto(u, "M-SEARCH", 8, 0, (struct sockaddr *)&mcast, sizeof(mcast));
        CHECK(foreignSendtoCalls == 1, "foreign sendto hook ran %d times, want 1", foreignSendtoCalls);
        (void)n;
        close(u);
    }
    // Re-init resets the chain to the system functions.
    init(p4, p6, false, true, true);
    CHECK(ATNSocketPolicySetNext(ATNSocketFnConnect, (void *)otherHook), "re-init must reset the chain");

    // 10. Blocked launch: strict with no redirect listeners at all. Nothing may
    //     leave the device or reach the engine; loopback and LAN still work.
    init(0, 0, true, true, false);
    {
        int before = registrations;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in far = v4("203.0.113.5", 443);
        errno = 0;
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&far, sizeof(far)) == -1 && errno == ENETUNREACH,
              "blocked launch must refuse TCP");
        struct sockaddr_in loop = v4("127.0.0.1", p4);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&loop, sizeof(loop)) == 0, "loopback must work after a refusal");
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        CHECK(ATNHook_getpeername(fd, (struct sockaddr *)&peer, &plen) == 0, "getpeername must work without redirect ports");
        close(fd);
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        errno = 0;
        CHECK(ATNHook_sendto(u, "x", 1, 0, (struct sockaddr *)&far, sizeof(far)) == -1 && errno == EHOSTUNREACH,
              "blocked launch must refuse UDP");
        close(u);
        CHECK(registrations == before, "blocked launch must not call the engine");
    }

    // 11. A tunnel without IPv6: IPv6 destinations are refused at once in both
    //     modes, everything else behaves as before. The decision depends on
    //     the destination only, so an IPv4 socket stands in for the app's
    //     IPv6 one and the test also runs on hosts without IPv6.
    for (int strict = 0; strict <= 1; strict++) {
        init(p4, 0, strict, true, true);
        ATNSocketPolicySetTunnelIPv6(false);
        struct sockaddr_in6 far6 = v6("2001:db8::5", 443);
        int before = registrations;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        errno = 0;
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&far6, sizeof(far6)) == -1 && errno == ENETUNREACH,
              "IPv6 must be refused without tunnel IPv6 (strict=%d)", strict);
        CHECK(registrations == before, "refused IPv6 must not reach the engine");
        CHECK(localPort(fd) == 0, "a refused socket must stay unbound");

        // The app's fallback to IPv4, on the same socket and IPv4-mapped.
        struct sockaddr_in6 mapped = v6("::ffff:203.0.113.5", 443);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&mapped, sizeof(mapped)) == 0 && registrations == before + 1,
              "IPv4-mapped must still be redirected (strict=%d)", strict);
        CHECK(echoRoundTrip(fd), "no data after falling back to IPv4 (strict=%d)", strict);
        close(fd);

        // With tunnel IPv6 the same destination is redirected.
        ATNSocketPolicySetTunnelIPv6(true);
        before = registrations;
        fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(ATNHook_connect(fd, (struct sockaddr *)&far6, sizeof(far6)) == 0 && registrations == before + 1,
              "IPv6 must be redirected when the tunnel has it (strict=%d)", strict);
        close(fd);
    }
    // Tunnel down in best-effort mode: direct IPv6 connections stay allowed.
    init(p4, 0, false, true, false);
    ATNSocketPolicySetTunnelIPv6(false);
    {
        unsigned long long before = ATNSocketPolicyCounters().tcpBlocked;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in6 far6 = v6("2001:db8::5", 443);
        ATNHook_connect(fd, (struct sockaddr *)&far6, sizeof(far6)); // wrong family for this fd: the system refuses it
        CHECK(ATNSocketPolicyCounters().tcpBlocked == before, "best-effort mode without a tunnel must not block IPv6");
        close(fd);
    }

    ATNSocketCounters c = ATNSocketPolicyCounters();
    printf("redirected=%llu tcpBlocked=%llu udpBlocked=%llu\n", (unsigned long long)c.redirected,
           (unsigned long long)c.tcpBlocked, (unsigned long long)c.udpBlocked);
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("all socket policy tests passed\n");
    return 0;
}
