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

// Whether this app's Keychain items can be read by other apps (same signing
// team with a shared access group, or LiveContainer), judged from the access
// group of an existing AppTunnel item.
typedef NS_ENUM(NSInteger, ATNVaultSharing) {
    ATNVaultSharingUnknown = 0, // nothing stored yet
    ATNVaultSharingAppOnly,
    ATNVaultSharingShared,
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

// Connection profiles (Keychain, this device only). The connection
// settings above read and write the selected profile; with none selected
// they use this app's own settings. Selection is per app.
NSArray<NSDictionary *> *ATNListProfiles(NSString *_Nullable *_Nullable errorOut); // id, name, mode, readable, configured
NSString *_Nullable ATNSelectedProfileID(void);
NSString *_Nullable ATNSelectedProfileName(void); // nil if none, or if it cannot be read
BOOL ATNSelectProfile(NSString *_Nullable profileID, NSString *_Nullable *_Nullable errorOut); // nil: this app's settings
NSString *_Nullable ATNCreateProfile(NSString *name, BOOL copyCurrent, NSString *_Nullable *_Nullable errorOut);
BOOL ATNRenameProfile(NSString *profileID, NSString *name, NSString *_Nullable *_Nullable errorOut);
BOOL ATNDeleteProfile(NSString *profileID, NSString *_Nullable *_Nullable errorOut);
ATNVaultSharing ATNCurrentVaultSharing(void);
// Why traffic is blocked this launch, when the user can fix it; else nil.
NSString *_Nullable ATNBlockReason(void);

// Optional update check against the control file on the main branch.
FOUNDATION_EXPORT NSString *const ATNReleasesURL;
BOOL ATNSettingUpdateCheck(void);
// After repeated launch crashes, start once without the optional
// integrations (default on). Off keeps every protection at the cost of a
// possible crash loop.
BOOL ATNSettingSafeModeFallback(void);
void ATNSetSettingSafeModeFallback(BOOL enabled);
void ATNSetSettingUpdateCheck(BOOL enabled);
NSString *_Nullable ATNUpdateLatestVersion(void); // last version seen, if any
NSDate *_Nullable ATNUpdateLastChecked(void);
BOOL ATNUpdateAvailable(void);
// completion runs on the main queue with the latest version or an error text.
void ATNCheckForUpdate(void (^_Nullable completion)(NSString *_Nullable latest, NSString *_Nullable error));
void ATNUpdateInstallAutoCheck(void);

// Debug connection log (in memory, this launch only; applies from next launch)
BOOL ATNSettingDebugLog(void);
void ATNSetSettingDebugLog(BOOL enabled);
BOOL ATNDebugLogActive(void);
void ATNDebugLogInstall(void);
NSString *ATNDebugLogText(void);
NSUInteger ATNDebugLogCount(void);
void ATNDebugLogClear(void);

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
