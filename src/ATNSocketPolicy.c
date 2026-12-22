#include "ATNSocketPolicy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <string.h>

static ATNSocketRealFns gReal;      // libSystem implementations
static void *_Atomic gNext[ATNSocketFnCount]; // what each hook forwards to
static _Thread_local int gHookDepth;
static ATNSocketEngineFns gEngine;
static atomic_bool gReady;
static atomic_bool gStrict;
static atomic_bool gBypassLAN;
static atomic_bool gRunning;
static atomic_bool gBlockSTUN;
static atomic_bool gNoTunnelIPv6;
static atomic_int gPort4;
static atomic_int gPort6;

static _Atomic uint64_t gRedirected;
static _Atomic uint64_t gTCPBlocked;
static _Atomic uint64_t gUDPBlocked;

void *ATNSocketPolicySystemFn(ATNSocketFn fn) {
    switch (fn) {
        case ATNSocketFnConnect: return (void *)gReal.connect;
        case ATNSocketFnSendto: return (void *)gReal.sendto;
        case ATNSocketFnSendmsg: return (void *)gReal.sendmsg;
        case ATNSocketFnGetpeername: return (void *)gReal.getpeername;
#ifdef __APPLE__
        case ATNSocketFnConnectx: return (void *)gReal.connectx;
#endif
        default: return NULL;
    }
}

bool ATNSocketPolicySetNext(ATNSocketFn fn, void *hook) {
    if (fn < 0 || fn >= ATNSocketFnCount || !hook) return false;
    void *expected = ATNSocketPolicySystemFn(fn);
    if (!expected) return false;
    if (atomic_load(&gNext[fn]) == hook) return true;
    return atomic_compare_exchange_strong(&gNext[fn], &expected, hook);
}

void ATNSocketPolicyInit(const ATNSocketRealFns *real, const ATNSocketEngineFns *engine,
                         int redirectPort4, int redirectPort6, bool strict, bool bypassLAN) {
    gReal = *real;
    for (int i = 0; i < ATNSocketFnCount; i++) {
        atomic_store(&gNext[i], ATNSocketPolicySystemFn((ATNSocketFn)i));
    }
    gEngine = *engine;
    atomic_store(&gPort4, redirectPort4);
    atomic_store(&gPort6, redirectPort6);
    atomic_store(&gStrict, strict);
    atomic_store(&gBypassLAN, bypassLAN);
    atomic_store(&gBlockSTUN, false);
    atomic_store(&gNoTunnelIPv6, false);
    atomic_store(&gReady, true);
}

void ATNSocketPolicySetTunnelRunning(bool running) { atomic_store(&gRunning, running); }

void ATNSocketPolicySetTunnelIPv6(bool routable) { atomic_store(&gNoTunnelIPv6, !routable); }

void ATNSocketPolicySetBlockSTUN(bool block) { atomic_store(&gBlockSTUN, block); }

static bool IsSTUNPort(uint16_t port) {
    return port == 3478 || port == 5349 || (port >= 19302 && port <= 19309);
}

ATNSocketCounters ATNSocketPolicyCounters(void) {
    ATNSocketCounters c = {
        .redirected = atomic_load(&gRedirected),
        .tcpBlocked = atomic_load(&gTCPBlocked),
        .udpBlocked = atomic_load(&gUDPBlocked),
    };
    return c;
}

// ---- Address helpers ----

typedef struct {
    uint8_t addr[16];
    int addrLen; // 4 or 16 (IPv4-mapped IPv6 is reduced to 4)
    uint16_t port;
} ATNDest;

static bool ParseDest(const struct sockaddr *sa, socklen_t len, ATNDest *out) {
    if (!sa) return false;
    if (sa->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        memcpy(out->addr, &sin->sin_addr, 4);
        out->addrLen = 4;
        out->port = ntohs(sin->sin_port);
        return true;
    }
    if (sa->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            memcpy(out->addr, &sin6->sin6_addr.s6_addr[12], 4);
            out->addrLen = 4;
        } else {
            memcpy(out->addr, &sin6->sin6_addr, 16);
            out->addrLen = 16;
        }
        out->port = ntohs(sin6->sin6_port);
        return true;
    }
    return false;
}

// Loopback and unspecified addresses always stay local; private, link-local
// and multicast ranges too when LAN bypass is on.
static bool DestIsLocal(const ATNDest *d, bool bypassLAN) {
    if (d->addrLen == 4) {
        uint32_t a = ((uint32_t)d->addr[0] << 24) | ((uint32_t)d->addr[1] << 16) |
                     ((uint32_t)d->addr[2] << 8) | d->addr[3];
        if ((a >> 24) == 127 || a == 0) return true;
        if (!bypassLAN) return false;
        return (a >> 24) == 10 ||            // 10.0.0.0/8
               (a >> 20) == 0xAC1 ||         // 172.16.0.0/12
               (a >> 16) == 0xC0A8 ||        // 192.168.0.0/16
               (a >> 16) == 0xA9FE ||        // 169.254.0.0/16
               (a >> 28) == 0xE ||           // 224.0.0.0/4 multicast
               a == 0xFFFFFFFFu;             // broadcast
    }
    static const uint8_t kZero[16] = {0};
    static const uint8_t kLoop[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (memcmp(d->addr, kZero, 16) == 0 || memcmp(d->addr, kLoop, 16) == 0) return true;
    if (!bypassLAN) return false;
    return (d->addr[0] == 0xFE && (d->addr[1] & 0xC0) == 0x80) || // fe80::/10
           (d->addr[0] & 0xFE) == 0xFC ||                         // fc00::/7
           d->addr[0] == 0xFF;                                    // ff00::/8
}

static int SocketType(int fd) {
    int type = 0;
    socklen_t len = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0) return -1;
    return type;
}

static void FillLoopback(int family, uint16_t port, struct sockaddr_storage *ss, socklen_t *len) {
    memset(ss, 0, sizeof(*ss));
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
#ifdef __APPLE__
        sin6->sin6_len = sizeof(*sin6);
#endif
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = in6addr_loopback;
        sin6->sin6_port = htons(port);
        *len = sizeof(*sin6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
#ifdef __APPLE__
        sin->sin_len = sizeof(*sin);
#endif
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin->sin_port = htons(port);
        *len = sizeof(*sin);
    }
}

static uint16_t SockaddrPort(const struct sockaddr_storage *ss) {
    if (ss->ss_family == AF_INET) return ntohs(((const struct sockaddr_in *)ss)->sin_port);
    if (ss->ss_family == AF_INET6) return ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
    return 0;
}

static int RedirectPortFor(int family) {
    if (family == AF_INET) return atomic_load(&gPort4);
    if (family == AF_INET6) return atomic_load(&gPort6);
    return 0;
}

// Binds the socket to a loopback source port if it is not bound yet,
// registers that port with the real destination and returns the redirect
// listener address to connect to instead.
static bool PrepareRedirect(int fd, const ATNDest *d, struct sockaddr_storage *out, socklen_t *outLen) {
    struct sockaddr_storage local;
    socklen_t llen = sizeof(local);
    memset(&local, 0, sizeof(local));
    if (getsockname(fd, (struct sockaddr *)&local, &llen) != 0) return false;
    int family = local.ss_family;
    int rport = RedirectPortFor(family);
    if (rport <= 0 || !gEngine.registerRedirect) return false;

    uint16_t lport = SockaddrPort(&local);
    if (lport == 0) {
        struct sockaddr_storage bindAddr;
        socklen_t blen = 0;
        FillLoopback(family, 0, &bindAddr, &blen);
        if (bind(fd, (struct sockaddr *)&bindAddr, blen) != 0) return false;
        llen = sizeof(local);
        if (getsockname(fd, (struct sockaddr *)&local, &llen) != 0) return false;
        lport = SockaddrPort(&local);
        if (lport == 0) return false;
    }
    uint8_t addr[16];
    memcpy(addr, d->addr, (size_t)d->addrLen);
    if (gEngine.registerRedirect(family == AF_INET6, lport, addr, d->addrLen, d->port) != 0) return false;
    FillLoopback(family, (uint16_t)rport, out, outLen);
    return true;
}

typedef enum { ATNPass = 0, ATNBlock, ATNRedirect } ATNDecision;

static ATNDecision DecideUDP(const ATNDest *d) {
    if (d->port == 53) return ATNPass; // resolver traffic keeps working
    if (atomic_load(&gStrict)) return ATNBlock;
    if (atomic_load(&gBlockSTUN) && IsSTUNPort(d->port)) return ATNBlock; // WebRTC IP discovery
    if (atomic_load(&gRunning) && d->port == 443) return ATNBlock;         // QUIC -> TCP fallback
    return ATNPass;
}

// Decides what to do with a connection attempt. allowPrepare=false is used
// when the caller already fixed the source address (connectx with srcaddr).
static ATNDecision DecideConnect(int fd, const struct sockaddr *sa, socklen_t len, bool allowPrepare,
                                 struct sockaddr_storage *redir, socklen_t *redirLen) {
    if (!atomic_load(&gReady)) return ATNPass;
    ATNDest d;
    if (!ParseDest(sa, len, &d)) return ATNPass;
    if (DestIsLocal(&d, atomic_load(&gBypassLAN))) return ATNPass;

    int type = SocketType(fd);
    if (type == SOCK_STREAM) {
        bool strict = atomic_load(&gStrict);
        if (!atomic_load(&gRunning) && !strict) return ATNPass; // best effort: direct
        // IPv4-mapped destinations are already reduced to IPv4 here. Refused
        // in best-effort mode too: the tunnel is up, so passing the connection
        // on would leak it.
        if (d.addrLen == 16 && atomic_load(&gNoTunnelIPv6)) {
            atomic_fetch_add(&gTCPBlocked, 1);
            return ATNBlock;
        }
        if (allowPrepare && PrepareRedirect(fd, &d, redir, redirLen)) {
            atomic_fetch_add(&gRedirected, 1);
            return ATNRedirect;
        }
        if (strict) {
            atomic_fetch_add(&gTCPBlocked, 1);
            return ATNBlock;
        }
        return ATNPass;
    }
    if (type == SOCK_DGRAM) {
        ATNDecision dec = DecideUDP(&d);
        if (dec == ATNBlock) atomic_fetch_add(&gUDPBlocked, 1);
        return dec;
    }
    return ATNPass;
}

// ---- Hooks ----

typedef int (*ATNConnectFn)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*ATNSendtoFn)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef ssize_t (*ATNSendmsgFn)(int, const struct msghdr *, int);
typedef int (*ATNGetpeernameFn)(int, struct sockaddr *, socklen_t *);

#define ATN_NEXT(fn, type) ((type)atomic_load(&gNext[fn]))

int ATNHook_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (gHookDepth > 0) return gReal.connect(fd, addr, len);
    gHookDepth++;
    int savedErrno = errno;
    struct sockaddr_storage redir;
    socklen_t redirLen = 0;
    ATNConnectFn next = ATN_NEXT(ATNSocketFnConnect, ATNConnectFn);
    int rc;
    switch (DecideConnect(fd, addr, len, true, &redir, &redirLen)) {
        case ATNBlock:
            errno = ENETUNREACH;
            rc = -1;
            break;
        case ATNRedirect:
            errno = savedErrno;
            rc = next(fd, (const struct sockaddr *)&redir, redirLen);
            break;
        case ATNPass:
        default:
            errno = savedErrno;
            rc = next(fd, addr, len);
            break;
    }
    gHookDepth--;
    return rc;
}

// Unconnected UDP sends carry their destination per call. The socket type is
// only queried when the destination would be blocked, keeping the common
// path (connected sockets, local traffic) free of extra syscalls.
static bool ShouldBlockDatagram(int fd, const struct sockaddr *addr, socklen_t len) {
    if (!addr || !atomic_load(&gReady)) return false;
    ATNDest d;
    if (!ParseDest(addr, len, &d)) return false;
    if (DestIsLocal(&d, atomic_load(&gBypassLAN))) return false;
    if (DecideUDP(&d) != ATNBlock) return false;
    if (SocketType(fd) != SOCK_DGRAM) return false;
    atomic_fetch_add(&gUDPBlocked, 1);
    return true;
}

ssize_t ATNHook_sendto(int fd, const void *buf, size_t n, int flags,
                       const struct sockaddr *addr, socklen_t len) {
    if (gHookDepth > 0) return gReal.sendto(fd, buf, n, flags, addr, len);
    if (ShouldBlockDatagram(fd, addr, len)) {
        errno = EHOSTUNREACH;
        return -1;
    }
    gHookDepth++;
    ssize_t rc = ATN_NEXT(ATNSocketFnSendto, ATNSendtoFn)(fd, buf, n, flags, addr, len);
    gHookDepth--;
    return rc;
}

ssize_t ATNHook_sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (gHookDepth > 0) return gReal.sendmsg(fd, msg, flags);
    if (msg && ShouldBlockDatagram(fd, (const struct sockaddr *)msg->msg_name, msg->msg_namelen)) {
        errno = EHOSTUNREACH;
        return -1;
    }
    gHookDepth++;
    ssize_t rc = ATN_NEXT(ATNSocketFnSendmsg, ATNSendmsgFn)(fd, msg, flags);
    gHookDepth--;
    return rc;
}

static int RewritePeer(int fd, struct sockaddr *addr, socklen_t *len, int rc);

int ATNHook_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    if (gHookDepth > 0) return gReal.getpeername(fd, addr, len);
    gHookDepth++;
    int rc = ATN_NEXT(ATNSocketFnGetpeername, ATNGetpeernameFn)(fd, addr, len);
    rc = RewritePeer(fd, addr, len, rc);
    gHookDepth--;
    return rc;
}

// Reports the destination the app asked for instead of the redirect port.
static int RewritePeer(int fd, struct sockaddr *addr, socklen_t *len, int rc) {
    if (rc != 0 || !addr || !len || !atomic_load(&gReady) || !gEngine.lookupRedirect) return rc;

    int family = addr->sa_family;
    int rport = RedirectPortFor(family);
    if (rport <= 0) return rc;
    ATNDest peer;
    if (!ParseDest(addr, *len, &peer) || peer.port != rport || !DestIsLocal(&peer, false)) return rc;

    int savedErrno = errno;
    struct sockaddr_storage local;
    socklen_t llen = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &llen) != 0) {
        errno = savedErrno;
        return rc;
    }
    uint8_t orig[16];
    int origLen = 0, origPort = 0;
    if (gEngine.lookupRedirect(family == AF_INET6, SockaddrPort(&local), orig, &origLen, &origPort) != 0) {
        errno = savedErrno;
        return rc;
    }

    // Report the destination the app asked for, in the socket's family.
    struct sockaddr_storage out;
    socklen_t outLen = 0;
    memset(&out, 0, sizeof(out));
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&out;
#ifdef __APPLE__
        sin6->sin6_len = sizeof(*sin6);
#endif
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons((uint16_t)origPort);
        if (origLen == 4) {
            sin6->sin6_addr.s6_addr[10] = 0xFF;
            sin6->sin6_addr.s6_addr[11] = 0xFF;
            memcpy(&sin6->sin6_addr.s6_addr[12], orig, 4);
        } else {
            memcpy(&sin6->sin6_addr, orig, 16);
        }
        outLen = sizeof(*sin6);
    } else if (origLen == 4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&out;
#ifdef __APPLE__
        sin->sin_len = sizeof(*sin);
#endif
        sin->sin_family = AF_INET;
        sin->sin_port = htons((uint16_t)origPort);
        memcpy(&sin->sin_addr, orig, 4);
        outLen = sizeof(*sin);
    } else {
        errno = savedErrno;
        return rc;
    }
    memcpy(addr, &out, *len < outLen ? *len : outLen);
    *len = outLen;
    errno = savedErrno;
    return rc;
}

#ifdef __APPLE__
typedef int (*ATNConnectxFn)(int, const sa_endpoints_t *, sae_associd_t, unsigned int,
                             const struct iovec *, unsigned int, size_t *, sae_connid_t *);

int ATNHook_connectx(int fd, const sa_endpoints_t *eps, sae_associd_t aid, unsigned int flags,
                     const struct iovec *iov, unsigned int iovcnt, size_t *len, sae_connid_t *cid) {
    if (gHookDepth > 0 || !eps) return gReal.connectx(fd, eps, aid, flags, iov, iovcnt, len, cid);
    gHookDepth++;
    ATNConnectxFn next = ATN_NEXT(ATNSocketFnConnectx, ATNConnectxFn);
    int savedErrno = errno;
    struct sockaddr_storage redir;
    socklen_t redirLen = 0;
    bool allowPrepare = eps->sae_srcaddr == NULL;
    int rc;
    switch (DecideConnect(fd, eps->sae_dstaddr, eps->sae_dstaddrlen, allowPrepare, &redir, &redirLen)) {
        case ATNBlock:
            errno = ENETUNREACH;
            rc = -1;
            break;
        case ATNRedirect: {
            sa_endpoints_t copy = *eps;
            copy.sae_srcif = 0; // an interface binding cannot reach loopback
            copy.sae_dstaddr = (const struct sockaddr *)&redir;
            copy.sae_dstaddrlen = redirLen;
            errno = savedErrno;
            rc = next(fd, &copy, aid, flags, iov, iovcnt, len, cid);
            break;
        }
        case ATNPass:
        default:
            errno = savedErrno;
            rc = next(fd, eps, aid, flags, iov, iovcnt, len, cid);
            break;
    }
    gHookDepth--;
    return rc;
}
#endif
