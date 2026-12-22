#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif

// Rebinds connect/connectx/sendto/sendmsg/getpeername in the host app's own
// images (main executable, bundled frameworks, later-loaded app code) so
// network stacks that bypass NSURLSession and Network.framework still go
// through the tunnel. System libraries and AppTunnel itself (which contains
// the WireGuard engine's own sockets) are never touched. Call once.
void ATNSocketHooksInstall(int redirectPort4, int redirectPort6, BOOL strict, BOOL bypassLAN);
void ATNSocketHooksSetTunnelRunning(BOOL running);
// Whether the tunnel can carry IPv6; see ATNSocketPolicySetTunnelIPv6.
void ATNSocketHooksSetTunnelIPv6(BOOL routable);

// Called for every socket stream pair created from the app's own images
// (CFStreamCreatePairWithSocketToHost/ToCFHost) so a SOCKS proxy can be set
// before the streams open. Set before ATNSocketHooksInstall.
typedef void (*ATNStreamConfigurator)(CFReadStreamRef _Nullable rs, CFWriteStreamRef _Nullable ws, CFStringRef _Nullable host);
void ATNSocketHooksSetStreamConfigurator(ATNStreamConfigurator _Nullable fn);
void ATNSocketHooksSetBlockSTUN(BOOL block);
BOOL ATNSocketHooksInstalled(void);
NSDictionary *ATNSocketHookCounters(void);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END
