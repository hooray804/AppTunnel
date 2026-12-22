#ifndef ATN_SOCKET_POLICY_H
#define ATN_SOCKET_POLICY_H

// Socket-level routing for traffic that bypasses NSURLSession and
// Network.framework (Cronet/Chromium, gRPC, custom C/C++ stacks).
//
// TCP connect() to an off-device address is redirected to the engine's
// loopback redirect listener (see engine/redirect.go). UDP is blocked
// where it would leave outside the tunnel: always in strict mode, and for
// QUIC (UDP/443) whenever the tunnel is running, so Chromium falls back to
// TCP that can be redirected. DNS (UDP/53) and local/LAN traffic pass.
//
// Plain C with no Objective-C so it can be unit tested on any POSIX host.

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int (*connect)(int, const struct sockaddr *, socklen_t);
    ssize_t (*sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
    ssize_t (*sendmsg)(int, const struct msghdr *, int);
    int (*getpeername)(int, struct sockaddr *, socklen_t *);
#ifdef __APPLE__
    int (*connectx)(int, const sa_endpoints_t *, sae_associd_t, unsigned int,
                    const struct iovec *, unsigned int, size_t *, sae_connid_t *);
#endif
} ATNSocketRealFns;

typedef struct {
    // Registers a redirected socket's real destination with the engine.
    int (*registerRedirect)(int v6, int localPort, void *addr, int addrLen, int dstPort);
    // Looks the original destination up again (for getpeername).
    int (*lookupRedirect)(int v6, int localPort, void *outAddr, int *outLen, int *outPort);
} ATNSocketEngineFns;

// Must be called once before the hooks are installed. Ports of 0 disable
// redirection for that address family (strict mode then blocks it).
//
// `system` must be libSystem's own implementations. Each hook forwards to
// its "next" function, which starts as the system one and may be switched to
// another tweak's hook of the same symbol (ATNSocketPolicySetNext), so both
// keep working. A hook re-entered on the same thread (the other tweak calling
// its "original" through a slot that leads back here) goes straight to the
// system function, so hook chains can never loop.
void ATNSocketPolicyInit(const ATNSocketRealFns *system, const ATNSocketEngineFns *engine,
                         int redirectPort4, int redirectPort6, bool strict, bool bypassLAN);

typedef enum {
    ATNSocketFnConnect = 0,
    ATNSocketFnSendto,
    ATNSocketFnSendmsg,
    ATNSocketFnGetpeername,
    ATNSocketFnConnectx,
    ATNSocketFnCount
} ATNSocketFn;

// Chains to another hook of fn. Only the first foreign hook is adopted;
// returns true if fn now forwards to `hook`.
bool ATNSocketPolicySetNext(ATNSocketFn fn, void *hook);
void *ATNSocketPolicySystemFn(ATNSocketFn fn);
void ATNSocketPolicySetTunnelRunning(bool running);
// Whether the tunnel can carry IPv6 (assumed so until told otherwise). When
// it cannot, connect() to an IPv6 address is refused right away instead of
// being redirected: a redirected connect() succeeds locally and only then
// resets, so the app takes IPv6 for working and never tries its IPv4 address.
void ATNSocketPolicySetTunnelIPv6(bool routable);
// Refuse UDP to the standard STUN/TURN ports (3478, 5349, 19302-19309)
// outside strict mode too, so native WebRTC stacks cannot learn the real IP.
void ATNSocketPolicySetBlockSTUN(bool block);

typedef struct {
    uint64_t redirected;
    uint64_t tcpBlocked;
    uint64_t udpBlocked;
} ATNSocketCounters;
ATNSocketCounters ATNSocketPolicyCounters(void);

int ATNHook_connect(int fd, const struct sockaddr *addr, socklen_t len);
ssize_t ATNHook_sendto(int fd, const void *buf, size_t n, int flags,
                       const struct sockaddr *addr, socklen_t len);
ssize_t ATNHook_sendmsg(int fd, const struct msghdr *msg, int flags);
int ATNHook_getpeername(int fd, struct sockaddr *addr, socklen_t *len);
#ifdef __APPLE__
int ATNHook_connectx(int fd, const sa_endpoints_t *eps, sae_associd_t aid, unsigned int flags,
                     const struct iovec *iov, unsigned int iovcnt, size_t *len, sae_connid_t *cid);
#endif

#ifdef __cplusplus
}
#endif

#endif
