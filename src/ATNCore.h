#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, ATNTunnelState) {
    ATNTunnelStateOff = 0,
    ATNTunnelStateUnsupportedOS,
    ATNTunnelStateWaitingVault,
    ATNTunnelStateStarting,
    ATNTunnelStateRunning,
    ATNTunnelStateExternalProxy,
    ATNTunnelStateFailed,
    ATNTunnelStateBlocked,
};

FOUNDATION_EXPORT NSString *const ATNModeWireGuard;
FOUNDATION_EXPORT NSString *const ATNModeHTTP;
FOUNDATION_EXPORT NSString *const ATNModeHTTPS;
FOUNDATION_EXPORT NSString *const ATNModeSOCKS5;
FOUNDATION_EXPORT NSString *const ATNVersionString;
FOUNDATION_EXPORT NSString *const ATNBuildCommit;

#ifdef __cplusplus
extern "C" {
#endif

// "1.0.0 (abc1234)" when built from git, else "1.0.0".
NSString *ATNVersionDisplayString(void);
// Copyright notices and licenses of statically linked third-party code.
NSString *ATNThirdPartyNoticesText(void);

// Settings (persisted per-app in NSUserDefaults; network mode applies on next launch)
BOOL ATNSettingEnabled(void);
void ATNSetSettingEnabled(BOOL enabled);

NSString *ATNSettingMode(void);
NSDictionary<NSString *, NSString *> *ATNSettingProxyServer(void);
BOOL ATNHasStoredProxyPassword(void);
BOOL ATNSaveConnectionSettings(NSString *mode,
                               NSString *_Nullable host,
                               NSString *_Nullable port,
                               NSString *_Nullable username,
                               NSString *_Nullable password,
                               NSString *_Nullable *_Nullable errorOut);

// Universal compatibility options
BOOL ATNSettingWebViewProxy(void);
void ATNSetSettingWebViewProxy(BOOL enabled);

BOOL ATNSettingBypassLAN(void);
void ATNSetSettingBypassLAN(BOOL enabled);

BOOL ATNSettingStrictFailClosed(void);
void ATNSetSettingStrictFailClosed(BOOL enabled);

// Extended routing: app-owned sockets (Cronet etc.) via the tunnel, QUIC
// blocked, and Network.framework's default privacy context proxied.
BOOL ATNSettingExtendedRouting(void);
void ATNSetSettingExtendedRouting(BOOL enabled);

// Leak protection: block WebRTC in web views (it would expose the real IP
// over UDP), and route AVPlayer media through the tunnel (WireGuard mode).
BOOL ATNSettingWebRTCBlock(void);
void ATNSetSettingWebRTCBlock(BOOL enabled);
BOOL ATNSettingMediaRouting(void);
void ATNSetSettingMediaRouting(BOOL enabled);

BOOL ATNSettingFloatingButton(void);
void ATNSetSettingFloatingButton(BOOL enabled);

// Runtime state
BOOL ATNIsSupportedOS(void);
BOOL ATNIsActiveThisLaunch(void);
// YES when any setting that is only read at launch differs from this launch.
BOOL ATNNeedsRestart(void);
// Last engine start error (WireGuard mode), or nil.
NSString *_Nullable ATNEngineLastError(void);
NSString *ATNActiveMode(void);
ATNTunnelState ATNCurrentState(void);
NSDictionary *ATNEngineStatus(void);
NSDictionary *ATNHookCounters(void);
void ATNRequestRebind(BOOL manual);

// WireGuard .conf Keychain vault (this device only)
BOOL ATNHasStoredWGConfig(void);
NSDictionary *_Nullable ATNInspectWGConfig(NSString *confText, NSString *_Nullable *_Nullable errorOut);
BOOL ATNImportWGConfig(NSString *confText, NSString *_Nullable *_Nullable errorOut);
BOOL ATNDeleteWGConfig(NSString *_Nullable *_Nullable errorOut);
NSDictionary *_Nullable ATNStoredWGConfigSummary(void);

// Diagnostics
NSURLSession *_Nullable ATNCreateDiagnosticSession(void);
void ATNResolveInTunnel(NSString *host, void (^completion)(NSDictionary *result));
NSString *ATNBuildDiagnosticsReport(NSDictionary<NSString *, NSString *> *_Nullable extraChecks);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END
