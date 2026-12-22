#import "ATNCore.h"
#import "ATNEngineBridge.h"
#import "ATNLaunchGuard.h"
#import "ATNSocketHooks.h"
#import "ATNTriggerManager.h"

#import <CFNetwork/CFNetwork.h>
#import <Network/Network.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <arpa/inet.h>
#import <netinet/in.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <sys/socket.h>
#import <sys/utsname.h>
#import <errno.h>
#import <fcntl.h>
#import <unistd.h>

NSString *const ATNModeWireGuard = @"wireguard";
NSString *const ATNModeHTTP = @"http";
NSString *const ATNModeHTTPS = @"https";
NSString *const ATNModeSOCKS5 = @"socks5";
// The version comes from the control file via the Makefile (unquoted, then
// stringified); the fallback only matters for builds outside make.
#define ATN_STR_(x) #x
#define ATN_STR(x) ATN_STR_(x)
#ifdef ATN_VERSION_RAW
#define ATN_VERSION ATN_STR(ATN_VERSION_RAW)
#else
#define ATN_VERSION "1.3.0"
#endif
#ifdef ATN_COMMIT_RAW
#define ATN_COMMIT ATN_STR(ATN_COMMIT_RAW)
#else
#define ATN_COMMIT ""
#endif
NSString *const ATNVersionString = @ATN_VERSION;
NSString *const ATNBuildCommit = @ATN_COMMIT;

static const char kATNThirdPartyNotices[] =
#include "ATNThirdPartyNotices.inc"
    ;

NSString *ATNThirdPartyNoticesText(void) {
    return [[NSString alloc] initWithBytesNoCopy:(void *)kATNThirdPartyNotices
                                          length:sizeof(kATNThirdPartyNotices) - 1
                                        encoding:NSUTF8StringEncoding
                                    freeWhenDone:NO] ?: @"";
}

NSString *ATNVersionDisplayString(void) {
    return ATNBuildCommit.length ? [NSString stringWithFormat:@"%@ (%@)", ATNVersionString, ATNBuildCommit] : ATNVersionString;
}

static NSString *const kPrefsKey = @"ATN.Settings.v1";
static NSString *const kVaultService = @"com.apptunnel.vault";
static NSString *const kVaultWGAccount = @"wg-conf";
static NSString *const kVaultProxyPassAccount = @"proxy-pass";
// Saved connection profiles: one Keychain item per profile (account = UUID,
// label = name, data = JSON record). Which one this app uses is a per-app
// preference ("profileID"); without it the app's own settings above apply,
// exactly as in versions without profiles, so nothing needs migrating.
static NSString *const kProfileService = @"com.apptunnel.profiles";
static const NSInteger kProfileFormat = 1;
static NSString *const kProfileIDPref = @"profileID";

#pragma mark - Runtime State

static atomic_int gState = ATNTunnelStateOff;
static BOOL gActive = NO;
static BOOL gStrictFailClosed = YES;
static BOOL gBypassLAN = YES;
static BOOL gWebViewProxy = YES;
static BOOL gExtendedRouting = YES;
static BOOL gBlockTraffic = NO;
static BOOL gPrivacyContextProxied = NO;
// Set when the previous launches crashed before becoming stable: optional
// integrations (extended routing, WebKit instance hooks) stay off.
static BOOL gSafeMode = NO;

// Launch-lifetime loopback listeners reserved here and handed to the engine
// (redirect IPv4, redirect IPv6, WebKit); -1 once handed over.
static int gAuxFD[4] = {-1, -1, -1, -1};
static int gMediaPort = 0;
static BOOL gWebRTCBlock = YES;
static BOOL gMediaRouting = YES;
static NSDictionary *gStreamSOCKSConfig = nil; // NSStream SOCKS settings, if any
static atomic_uint gMediaAssets;
static atomic_uint gStreamsProxied;
static atomic_uint gJSONShielded;
static atomic_uint gWebRTCConfigs;
static int gRedirectPort4 = 0;
static int gRedirectPort6 = 0;
static int gWebKitPort = 0;

static NSString *gActiveMode = @"";
static int gLocalPort = -1;
static int gReservedFD = -1;
static char gLocalUser[33];
static char gLocalPass[33];

static char gExtHost[256];
static char gExtPort[8];
static char *gExtUser = NULL;
static char *gExtPass = NULL;

static dispatch_queue_t gSerialQueue;

static NSDictionary *gLaunchNetworkSettings = nil;
// Why traffic is blocked, when it is for a reason the user can fix (shown in
// the settings header); nil otherwise.
static NSString *gBlockReason = nil;
static BOOL gDebugLog = NO;

static atomic_uint gSessionsHooked;
static atomic_uint gConfigsHooked;
static atomic_uint gWebViewsHooked;
static atomic_uint gBlockedRequests;
static atomic_uint gRebindCount;

#pragma mark - Preferences

static NSDictionary *LoadPrefs(void) {
    NSDictionary *d = [NSUserDefaults.standardUserDefaults dictionaryForKey:kPrefsKey];
    return [d isKindOfClass:NSDictionary.class] ? d : @{};
}

static void SavePref(NSString *key, id value) {
    NSMutableDictionary *d = [LoadPrefs() mutableCopy];
    d[key] = value;
    [NSUserDefaults.standardUserDefaults setObject:d forKey:kPrefsKey];
}

static void RemovePref(NSString *key) {
    NSMutableDictionary *d = [LoadPrefs() mutableCopy];
    [d removeObjectForKey:key];
    [NSUserDefaults.standardUserDefaults setObject:d forKey:kPrefsKey];
}

static BOOL BoolPref(NSString *key, BOOL defaultVal) {
    id v = LoadPrefs()[key];
    return v != nil ? [v boolValue] : defaultVal;
}

// Whether AppTunnel is on in this app, in strict mode and with extended
// routing is also kept in a small file without data protection, readable
// before the first unlock after a restart when the preferences above are not
// (see HandleLaunchBeforeFirstUnlock). It holds no address, key or name.
static NSString *LaunchMarkerPath(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/AppTunnel.launch"];
}

// "strict-basic" is strict mode with extended routing off. Someone may have
// turned it off because this app crashes with the socket hooks, so a launch
// that cannot read the setting must not install them.
static NSString *const kLaunchMarkerStrict = @"strict";
static NSString *const kLaunchMarkerStrictBasic = @"strict-basic";

static NSData *LaunchMarkerData(BOOL strict) {
    NSString *text = !strict ? @"on" : ATNSettingExtendedRouting() ? kLaunchMarkerStrict : kLaunchMarkerStrictBasic;
    return [text dataUsingEncoding:NSUTF8StringEncoding];
}

static void UpdateLaunchMarker(BOOL enabled, BOOL strict) {
    NSString *path = LaunchMarkerPath();
    if (!enabled) {
        unlink(path.fileSystemRepresentation);
        return;
    }
    NSData *want = LaunchMarkerData(strict);
    if ([[NSData dataWithContentsOfFile:path] isEqualToData:want]) return;
    [want writeToFile:path options:NSDataWritingAtomic | NSDataWritingFileProtectionNone error:NULL];
}

BOOL ATNSettingEnabled(void) { return BoolPref(@"enabled", NO); }
void ATNSetSettingEnabled(BOOL enabled) {
    SavePref(@"enabled", @(enabled));
    UpdateLaunchMarker(enabled, ATNSettingStrictFailClosed());
}

BOOL ATNSettingWebViewProxy(void) { return BoolPref(@"webViewProxy", YES); }
void ATNSetSettingWebViewProxy(BOOL enabled) { SavePref(@"webViewProxy", @(enabled)); }

BOOL ATNSettingBypassLAN(void) { return BoolPref(@"bypassLAN", YES); }
void ATNSetSettingBypassLAN(BOOL enabled) { SavePref(@"bypassLAN", @(enabled)); }

BOOL ATNSettingStrictFailClosed(void) { return BoolPref(@"strictFailClosed", YES); }
void ATNSetSettingStrictFailClosed(BOOL enabled) {
    SavePref(@"strictFailClosed", @(enabled));
    UpdateLaunchMarker(ATNSettingEnabled(), enabled);
}

BOOL ATNSettingExtendedRouting(void) { return BoolPref(@"extendedRouting", YES); }
void ATNSetSettingExtendedRouting(BOOL enabled) {
    SavePref(@"extendedRouting", @(enabled));
    UpdateLaunchMarker(ATNSettingEnabled(), ATNSettingStrictFailClosed());
}

BOOL ATNSettingWebRTCBlock(void) { return BoolPref(@"webRTCBlock", YES); }
void ATNSetSettingWebRTCBlock(BOOL enabled) { SavePref(@"webRTCBlock", @(enabled)); }
BOOL ATNSettingMediaRouting(void) { return BoolPref(@"mediaRouting", YES); }
void ATNSetSettingMediaRouting(BOOL enabled) { SavePref(@"mediaRouting", @(enabled)); }

BOOL ATNSettingDebugLog(void) { return BoolPref(@"debugLog", NO); }
BOOL ATNSettingUpdateCheck(void) { return BoolPref(@"updateCheck", NO); }
BOOL ATNSettingSafeModeFallback(void) { return BoolPref(@"safeModeFallback", YES); }
void ATNSetSettingSafeModeFallback(BOOL enabled) { SavePref(@"safeModeFallback", @(enabled)); }
void ATNSetSettingUpdateCheck(BOOL enabled) { SavePref(@"updateCheck", @(enabled)); }
void ATNSetSettingDebugLog(BOOL enabled) { SavePref(@"debugLog", @(enabled)); }

BOOL ATNSettingFloatingButton(void) { return BoolPref(@"floatingButton", NO); }
void ATNSetSettingFloatingButton(BOOL enabled) {
    SavePref(@"floatingButton", @(enabled));
    ATNTriggerSetFloatingVisible(enabled);
}

static NSString *ModeOrDefault(id m) {
    if ([m isEqual:ATNModeHTTP] || [m isEqual:ATNModeHTTPS] || [m isEqual:ATNModeSOCKS5]) return m;
    return ATNModeWireGuard;
}

static NSString *StringField(NSDictionary *d, NSString *key) {
    id v = d[key];
    return [v isKindOfClass:NSString.class] ? v : @"";
}

static NSString *SelectedProfileID(void) {
    id v = LoadPrefs()[kProfileIDPref];
    return ([v isKindOfClass:NSString.class] && [v length]) ? v : nil;
}

static NSMutableDictionary *ReadProfile(NSString *pid, OSStatus *outStatus, NSDate **outModified);

NSString *ATNSettingMode(void) {
    NSString *pid = SelectedProfileID();
    if (pid) return ModeOrDefault(ReadProfile(pid, NULL, NULL)[@"mode"]);
    return ModeOrDefault(LoadPrefs()[@"mode"]);
}

NSDictionary<NSString *, NSString *> *ATNSettingProxyServer(void) {
    NSString *pid = SelectedProfileID();
    NSDictionary *d = pid ? (ReadProfile(pid, NULL, NULL) ?: @{}) : LoadPrefs();
    return @{@"host": StringField(d, @"host"), @"port": StringField(d, @"port"), @"username": StringField(d, @"username")};
}

// Incremented whenever Keychain-held secrets change (WireGuard profile,
// proxy password) so the UI can tell a restart is needed without hashing them.
static void BumpSecretsRevision(void) {
    SavePref(@"secretsRev", @([LoadPrefs()[@"secretsRev"] integerValue] + 1));
}

// Every setting that is only applied at launch. Values are read through the
// accessors so "unset" and "explicitly default" compare equal.
static NSDictionary *NetworkSettingsSnapshot(void) {
    NSString *mode = ATNSettingMode();
    NSMutableDictionary *d = [@{
        @"enabled": @(ATNSettingEnabled()),
        @"mode": mode,
        @"webViewProxy": @(ATNSettingWebViewProxy()),
        @"bypassLAN": @(ATNSettingBypassLAN()),
        @"strictFailClosed": @(ATNSettingStrictFailClosed()),
        @"extendedRouting": @(ATNSettingExtendedRouting()),
        @"webRTCBlock": @(ATNSettingWebRTCBlock()),
        @"mediaRouting": @(ATNSettingMediaRouting()),
        @"secretsRev": @([LoadPrefs()[@"secretsRev"] integerValue]),
        @"debugLog": @(ATNSettingDebugLog()),
    } mutableCopy];
    // A profile may be edited from another app that shares the Keychain;
    // its modification date makes that show up as "restart needed" here.
    NSString *pid = SelectedProfileID();
    if (pid) {
        NSDate *mod = nil;
        OSStatus st = errSecSuccess;
        ReadProfile(pid, &st, &mod);
        d[@"profileID"] = pid;
        d[@"profileStamp"] = mod ? @(mod.timeIntervalSince1970) : @(st);
    }
    if (![mode isEqualToString:ATNModeWireGuard]) {
        [d addEntriesFromDictionary:ATNSettingProxyServer()];
    }
    return d;
}

BOOL ATNNeedsRestart(void) {
    NSDictionary *now = NetworkSettingsSnapshot();
    NSDictionary *launch = gLaunchNetworkSettings ?: @{};
    if (![launch[@"enabled"] boolValue] && ![now[@"enabled"] boolValue]) return NO;
    return ![now isEqualToDictionary:launch];
}

BOOL ATNIsActiveThisLaunch(void) { return gActive; }
NSString *ATNBlockReason(void) { return gBlockReason; }
BOOL ATNDebugLogActive(void) { return gActive && gDebugLog; }
NSString *ATNActiveMode(void) { return gActive ? gActiveMode : @""; }
ATNTunnelState ATNCurrentState(void) { return (ATNTunnelState)atomic_load(&gState); }

#pragma mark - Dynamic iOS 17+ Network.framework Proxy Symbols

typedef void *(*ATNCreateSOCKS5Fn)(void *endpoint);
typedef void *(*ATNCreateHTTPConnectFn)(void *endpoint, void *tlsOptions);
typedef void (*ATNSetUserPassFn)(void *config, const char *user, const char *pass);
typedef void (*ATNSetFailoverFn)(void *config, bool allowed);
typedef void (*ATNAddExcludedDomainFn)(void *config, const char *domain);

static ATNCreateSOCKS5Fn fnCreateSOCKS5 = NULL;
static ATNCreateHTTPConnectFn fnCreateHTTPConnect = NULL;
static ATNSetUserPassFn fnSetUserPass = NULL;
static ATNSetFailoverFn fnSetFailover = NULL;
static ATNAddExcludedDomainFn fnAddExcludedDomain = NULL;
static SEL selSetProxyConfigs = NULL;

BOOL ATNIsSupportedOS(void) {
    static BOOL ok = NO;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSOperatingSystemVersion minVer = {17, 0, 0};
        if ([NSProcessInfo.processInfo isOperatingSystemAtLeastVersion:minVer]) {
            dlopen("/System/Library/Frameworks/Network.framework/Network", RTLD_LAZY);
            fnCreateSOCKS5 = (ATNCreateSOCKS5Fn)dlsym(RTLD_DEFAULT, "nw_proxy_config_create_socksv5");
            fnCreateHTTPConnect = (ATNCreateHTTPConnectFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_create_http_connect");
            fnSetUserPass = (ATNSetUserPassFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_set_username_and_password");
            fnSetFailover = (ATNSetFailoverFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_set_failover_allowed");
            fnAddExcludedDomain = (ATNAddExcludedDomainFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_add_excluded_domain");
            selSetProxyConfigs = NSSelectorFromString(@"setProxyConfigurations:");
            ok = fnCreateSOCKS5 && fnCreateHTTPConnect && fnSetUserPass && fnSetFailover &&
                 [NSURLSessionConfiguration instancesRespondToSelector:selSetProxyConfigs];
        }
    });
    return ok;
}

#pragma mark - Keychain Vault

static NSMutableDictionary *VaultQuery(NSString *account) {
    return [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kVaultService,
        (__bridge id)kSecAttrAccount: account,
    } mutableCopy];
}

static OSStatus VaultWrite(NSString *account, NSData *data) {
    NSMutableDictionary *q = VaultQuery(account);
    NSDictionary *attrs = @{
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    };
    OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)q, (__bridge CFDictionaryRef)attrs);
    if (st == errSecItemNotFound) {
        [q addEntriesFromDictionary:attrs];
        st = SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    }
    return st;
}

static NSString *VaultReadString(NSString *account, OSStatus *outStatus) {
    NSMutableDictionary *q = VaultQuery(account);
    q[(__bridge id)kSecReturnData] = @YES;
    q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef ref = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &ref);
    if (outStatus) *outStatus = st;
    if (st != errSecSuccess || !ref) return nil;
    NSData *data = CFBridgingRelease(ref);
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSDictionary *ParseGoJSON(char *raw) {
    if (!raw) return nil;
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    ATN_FreeString(raw);
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class] ? obj : nil;
}

NSDictionary *ATNInspectWGConfig(NSString *confText, NSString **errorOut) {
    if (!confText.length) {
        if (errorOut) *errorOut = @"설정이 비어 있습니다.";
        return nil;
    }
    NSDictionary *res = ParseGoJSON(ATN_ValidateConfig((char *)confText.UTF8String));
    if (![res[@"ok"] boolValue]) {
        if (errorOut) *errorOut = [res[@"error"] isKindOfClass:NSString.class] ? res[@"error"] : @"유효하지 않은 .conf 파일입니다.";
        return nil;
    }
    return res;
}

static BOOL ValidateProxyServer(NSString *mode, NSString *host, NSString *port, NSString *user, NSString **errorOut) {
    NSCharacterSet *allowedHost = [NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:"];
    if (!([mode isEqualToString:ATNModeHTTP] || [mode isEqualToString:ATNModeHTTPS] || [mode isEqualToString:ATNModeSOCKS5])) {
        if (errorOut) *errorOut = @"지원하지 않는 프록시 모드입니다.";
        return NO;
    }
    if (!host.length || host.length > 253 || [host rangeOfCharacterFromSet:allowedHost.invertedSet].location != NSNotFound) {
        if (errorOut) *errorOut = @"서버 주소는 프로토콜(http://) 없이 도메인 또는 IP만 입력하세요.";
        return NO;
    }
    if (!port.length || port.length > 5 ||
        [port rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location != NSNotFound ||
        port.integerValue < 1 || port.integerValue > 65535) {
        if (errorOut) *errorOut = @"포트는 1~65535 사이의 숫자여야 합니다.";
        return NO;
    }
    if (user.length > 255 || [user rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet].location != NSNotFound) {
        if (errorOut) *errorOut = @"사용자 이름 형식이 올바르지 않습니다.";
        return NO;
    }
    return YES;
}

#pragma mark - Profiles

static NSMutableDictionary *ProfileQuery(NSString *pid) {
    return [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kProfileService,
        (__bridge id)kSecAttrAccount: pid,
    } mutableCopy];
}

// Reads a profile record. Returns nil with *outStatus set to the Keychain
// status, or to errSecDecode when the item is not a profile this version
// understands (written by a newer version, or damaged); such items are
// never modified.
static NSMutableDictionary *ReadProfile(NSString *pid, OSStatus *outStatus, NSDate **outModified) {
    if (outStatus) *outStatus = errSecItemNotFound;
    if (!pid.length) return nil;
    NSMutableDictionary *q = ProfileQuery(pid);
    q[(__bridge id)kSecReturnData] = @YES;
    q[(__bridge id)kSecReturnAttributes] = @YES;
    q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef ref = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &ref);
    if (outStatus) *outStatus = st;
    if (st != errSecSuccess || !ref) return nil;
    NSDictionary *item = CFBridgingRelease(ref);
    if (![item isKindOfClass:NSDictionary.class]) {
        if (outStatus) *outStatus = errSecDecode;
        return nil;
    }
    if (outModified) {
        id mod = item[(__bridge id)kSecAttrModificationDate];
        *outModified = [mod isKindOfClass:NSDate.class] ? mod : nil;
    }
    NSData *data = item[(__bridge id)kSecValueData];
    id rec = [data isKindOfClass:NSData.class] ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
    id v = [rec isKindOfClass:NSDictionary.class] ? rec[@"v"] : nil;
    if (![v isKindOfClass:NSNumber.class] || [v integerValue] < 1 || [v integerValue] > kProfileFormat) {
        if (outStatus) *outStatus = errSecDecode;
        return nil;
    }
    return [rec mutableCopy];
}

static NSString *ProfileName(NSDictionary *rec) {
    NSString *n = StringField(rec, @"name");
    return n.length ? n : @"이름 없는 프로필";
}

// Writes a whole record (create, or replace an existing item in one
// SecItemUpdate, so a reader never sees a partial profile). Keys this
// version does not know are kept as they are, so a later version can add
// fields to format 1 without this one dropping them when it edits a profile.
static OSStatus StoreProfile(NSString *pid, NSDictionary *rec, BOOL create) {
    NSMutableDictionary *out = [rec mutableCopy] ?: [NSMutableDictionary dictionary];
    for (NSString *k in @[@"name", @"mode", @"conf", @"host", @"port", @"username", @"password"]) {
        id v = out[k];
        if (v && !([v isKindOfClass:NSString.class] && [v length])) [out removeObjectForKey:k];
    }
    out[@"mode"] = ModeOrDefault(rec[@"mode"]);
    out[@"v"] = @(kProfileFormat);
    NSData *data = [NSJSONSerialization dataWithJSONObject:out options:0 error:NULL];
    if (!data) return errSecParam;
    NSDictionary *attrs = @{
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrLabel: ProfileName(out),
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    };
    if (!create) {
        return SecItemUpdate((__bridge CFDictionaryRef)ProfileQuery(pid), (__bridge CFDictionaryRef)attrs);
    }
    NSMutableDictionary *q = ProfileQuery(pid);
    [q addEntriesFromDictionary:attrs];
    return SecItemAdd((__bridge CFDictionaryRef)q, NULL);
}

static NSString *ProfileErrorText(OSStatus st) {
    if (st == errSecItemNotFound) return @"프로필이 삭제되었습니다. 다른 앱에서 지웠을 수 있습니다.";
    if (st == errSecDecode) return @"이 버전에서 읽을 수 없는 프로필입니다. 최신 버전에서 수정하세요.";
    if (st == errSecInteractionNotAllowed) return @"기기 잠금을 해제한 뒤 다시 시도하세요.";
    return [NSString stringWithFormat:@"키체인 오류 (%d)", (int)st];
}

// Read-modify-write of one profile. Refuses to touch a record it cannot
// read, so an unknown or damaged item is never overwritten.
static BOOL UpdateProfile(NSString *pid, void (^mutate)(NSMutableDictionary *rec), NSString **errorOut) {
    OSStatus st = errSecSuccess;
    NSMutableDictionary *rec = ReadProfile(pid, &st, NULL);
    if (!rec) {
        if (errorOut) *errorOut = ProfileErrorText(st);
        return NO;
    }
    mutate(rec);
    st = StoreProfile(pid, rec, NO);
    if (st != errSecSuccess) {
        if (errorOut) *errorOut = ProfileErrorText(st);
        return NO;
    }
    return YES;
}

static NSString *CleanProfileName(NSString *name, NSString **errorOut) {
    NSString *n = [name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    if (!n.length || n.length > 40) {
        if (errorOut) *errorOut = @"프로필 이름은 1~40자로 입력하세요.";
        return nil;
    }
    return n;
}

#pragma mark - Active Connection Settings

// Connection settings live in the selected profile, or, with none selected,
// in this app's own preferences and Keychain items (the pre-profile layout,
// still read and written exactly as before).

static NSString *ActiveWGConf(OSStatus *outStatus) {
    NSString *pid = SelectedProfileID();
    if (!pid) return VaultReadString(kVaultWGAccount, outStatus);
    NSDictionary *rec = ReadProfile(pid, outStatus, NULL);
    NSString *conf = StringField(rec, @"conf");
    if (rec && !conf.length && outStatus) *outStatus = errSecItemNotFound;
    return conf.length ? conf : nil;
}

static NSString *ActiveProxyPassword(OSStatus *outStatus) {
    NSString *pid = SelectedProfileID();
    if (!pid) return VaultReadString(kVaultProxyPassAccount, outStatus);
    NSDictionary *rec = ReadProfile(pid, outStatus, NULL);
    NSString *pass = StringField(rec, @"password");
    if (rec && !pass.length && outStatus) *outStatus = errSecItemNotFound;
    return pass.length ? pass : nil;
}

BOOL ATNHasStoredProxyPassword(void) {
    return ActiveProxyPassword(NULL).length > 0;
}

BOOL ATNHasStoredWGConfig(void) {
    return ActiveWGConf(NULL).length > 0;
}

NSDictionary *ATNStoredWGConfigSummary(void) {
    NSString *raw = ActiveWGConf(NULL);
    return raw.length ? ATNInspectWGConfig(raw, NULL) : nil;
}

BOOL ATNImportWGConfig(NSString *confText, NSString **errorOut) {
    if (!ATNInspectWGConfig(confText, errorOut)) return NO;
    NSString *pid = SelectedProfileID();
    if (pid) {
        return UpdateProfile(pid, ^(NSMutableDictionary *rec) { rec[@"conf"] = confText; }, errorOut);
    }
    OSStatus st = VaultWrite(kVaultWGAccount, [confText dataUsingEncoding:NSUTF8StringEncoding]);
    if (st != errSecSuccess) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"키체인 저장 오류 (%d)", (int)st];
        return NO;
    }
    BumpSecretsRevision();
    return YES;
}

BOOL ATNDeleteWGConfig(NSString **errorOut) {
    NSString *pid = SelectedProfileID();
    if (pid) {
        if (!UpdateProfile(pid, ^(NSMutableDictionary *rec) { [rec removeObjectForKey:@"conf"]; }, errorOut)) return NO;
    } else {
        OSStatus st = SecItemDelete((__bridge CFDictionaryRef)VaultQuery(kVaultWGAccount));
        if (st != errSecSuccess && st != errSecItemNotFound) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"키체인 삭제 오류 (%d)", (int)st];
            return NO;
        }
        if (st == errSecSuccess) BumpSecretsRevision();
    }
    if ([ATNSettingMode() isEqualToString:ATNModeWireGuard]) {
        ATNSetSettingEnabled(NO);
    }
    return YES;
}

BOOL ATNSaveConnectionSettings(NSString *mode,
                               NSString *host,
                               NSString *port,
                               NSString *username,
                               NSString *password,
                               NSString **errorOut) {
    NSString *pid = SelectedProfileID();
    if ([mode isEqualToString:ATNModeWireGuard]) {
        if (!ATNHasStoredWGConfig()) {
            if (errorOut) *errorOut = @"먼저 WireGuard .conf 프로필을 가져오세요.";
            return NO;
        }
        if (pid) {
            return UpdateProfile(pid, ^(NSMutableDictionary *rec) { rec[@"mode"] = ATNModeWireGuard; }, errorOut);
        }
        SavePref(@"mode", ATNModeWireGuard);
        return YES;
    }
    NSString *h = [host stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSString *p = [port stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSString *u = username ?: @"";
    if (!ValidateProxyServer(mode, h, p, u, errorOut)) return NO;

    if (pid) {
        return UpdateProfile(pid, ^(NSMutableDictionary *rec) {
            rec[@"mode"] = mode;
            rec[@"host"] = h;
            rec[@"port"] = p;
            rec[@"username"] = u;
            if (password != nil) rec[@"password"] = password; // empty removes it (see StoreProfile)
        }, errorOut);
    }

    if (password != nil) {
        OSStatus st = password.length
            ? VaultWrite(kVaultProxyPassAccount, [password dataUsingEncoding:NSUTF8StringEncoding])
            : SecItemDelete((__bridge CFDictionaryRef)VaultQuery(kVaultProxyPassAccount));
        if (st != errSecSuccess && st != errSecItemNotFound) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"키체인 저장 오류 (%d)", (int)st];
            return NO;
        }
        if (st == errSecSuccess) BumpSecretsRevision();
    }

    NSMutableDictionary *d = [LoadPrefs() mutableCopy];
    d[@"mode"] = mode;
    d[@"host"] = h;
    d[@"port"] = p;
    d[@"username"] = u;
    [NSUserDefaults.standardUserDefaults setObject:d forKey:kPrefsKey];
    return YES;
}

#pragma mark - Profile Management

NSArray<NSDictionary *> *ATNListProfiles(NSString **errorOut) {
    NSDictionary *q = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kProfileService,
        (__bridge id)kSecReturnAttributes: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
    };
    CFTypeRef ref = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &ref);
    if (st == errSecItemNotFound) return @[];
    if (st != errSecSuccess || !ref) {
        if (errorOut) *errorOut = ProfileErrorText(st);
        return @[];
    }
    NSArray *items = CFBridgingRelease(ref);
    if (![items isKindOfClass:NSArray.class]) return @[];
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    for (NSDictionary *attrs in items) {
        if (![attrs isKindOfClass:NSDictionary.class]) continue;
        NSString *pid = attrs[(__bridge id)kSecAttrAccount];
        if (![pid isKindOfClass:NSString.class] || !pid.length) continue;
        OSStatus rst = errSecSuccess;
        NSDictionary *rec = ReadProfile(pid, &rst, NULL);
        NSString *label = [attrs[(__bridge id)kSecAttrLabel] isKindOfClass:NSString.class] ? attrs[(__bridge id)kSecAttrLabel] : @"";
        NSDate *created = [attrs[(__bridge id)kSecAttrCreationDate] isKindOfClass:NSDate.class]
            ? attrs[(__bridge id)kSecAttrCreationDate] : NSDate.distantPast;
        NSString *mode = ModeOrDefault(rec[@"mode"]);
        BOOL configured = [mode isEqualToString:ATNModeWireGuard] ? StringField(rec, @"conf").length > 0
                                                                 : StringField(rec, @"host").length > 0;
        [out addObject:@{
            @"id": pid,
            @"name": rec ? ProfileName(rec) : (label.length ? label : @"이름 없는 프로필"),
            @"mode": mode,
            @"readable": @(rec != nil),
            @"configured": @(rec != nil && configured),
            @"created": created,
        }];
    }
    [out sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSComparisonResult r = [a[@"created"] compare:b[@"created"]];
        return r != NSOrderedSame ? r : [a[@"id"] compare:b[@"id"]];
    }];
    return out;
}

NSString *ATNSelectedProfileID(void) { return SelectedProfileID(); }

NSString *ATNSelectedProfileName(void) {
    NSString *pid = SelectedProfileID();
    if (!pid) return nil;
    NSDictionary *rec = ReadProfile(pid, NULL, NULL);
    return rec ? ProfileName(rec) : nil;
}

BOOL ATNSelectProfile(NSString *pid, NSString **errorOut) {
    if (!pid.length) {
        RemovePref(kProfileIDPref);
        return YES;
    }
    OSStatus st = errSecSuccess;
    if (!ReadProfile(pid, &st, NULL)) {
        if (errorOut) *errorOut = ProfileErrorText(st);
        return NO;
    }
    SavePref(kProfileIDPref, pid);
    return YES;
}

NSString *ATNCreateProfile(NSString *name, BOOL copyCurrent, NSString **errorOut) {
    NSString *n = CleanProfileName(name, errorOut);
    if (!n) return nil;
    NSMutableDictionary *rec = [NSMutableDictionary dictionaryWithObject:ATNModeWireGuard forKey:@"mode"];
    if (copyCurrent) {
        NSString *cur = SelectedProfileID();
        if (cur) {
            OSStatus st = errSecSuccess;
            NSMutableDictionary *src = ReadProfile(cur, &st, NULL);
            if (!src) {
                if (errorOut) *errorOut = ProfileErrorText(st);
                return nil;
            }
            rec = src;
        } else {
            OSStatus cst = errSecSuccess, pst = errSecSuccess;
            NSString *conf = VaultReadString(kVaultWGAccount, &cst);
            NSString *pass = VaultReadString(kVaultProxyPassAccount, &pst);
            if ((cst != errSecSuccess && cst != errSecItemNotFound) || (pst != errSecSuccess && pst != errSecItemNotFound)) {
                if (errorOut) *errorOut = ProfileErrorText(cst != errSecSuccess && cst != errSecItemNotFound ? cst : pst);
                return nil;
            }
            NSDictionary *prefs = LoadPrefs();
            rec[@"mode"] = ModeOrDefault(prefs[@"mode"]);
            rec[@"host"] = StringField(prefs, @"host");
            rec[@"port"] = StringField(prefs, @"port");
            rec[@"username"] = StringField(prefs, @"username");
            if (conf) rec[@"conf"] = conf;
            if (pass) rec[@"password"] = pass;
        }
    }
    rec[@"name"] = n;
    NSString *pid = NSUUID.UUID.UUIDString;
    OSStatus st = StoreProfile(pid, rec, YES);
    if (st != errSecSuccess) {
        if (errorOut) *errorOut = ProfileErrorText(st);
        return nil;
    }
    return pid;
}

BOOL ATNRenameProfile(NSString *pid, NSString *name, NSString **errorOut) {
    NSString *n = CleanProfileName(name, errorOut);
    if (!n) return NO;
    return UpdateProfile(pid, ^(NSMutableDictionary *rec) { rec[@"name"] = n; }, errorOut);
}

BOOL ATNDeleteProfile(NSString *pid, NSString **errorOut) {
    if (!pid.length) return NO;
    OSStatus st = SecItemDelete((__bridge CFDictionaryRef)ProfileQuery(pid));
    if (st != errSecSuccess && st != errSecItemNotFound) {
        if (errorOut) *errorOut = ProfileErrorText(st);
        return NO;
    }
    if ([SelectedProfileID() isEqualToString:pid]) {
        // Do not fall back to this app's own settings silently: they may
        // point elsewhere (or be empty). The user turns it on again.
        RemovePref(kProfileIDPref);
        ATNSetSettingEnabled(NO);
    }
    return YES;
}

ATNVaultSharing ATNCurrentVaultSharing(void) {
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier;
    for (NSString *service in @[kProfileService, kVaultService]) {
        NSDictionary *q = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
        };
        CFTypeRef ref = NULL;
        if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &ref) != errSecSuccess || !ref) continue;
        NSDictionary *attrs = CFBridgingRelease(ref);
        NSString *group = [attrs isKindOfClass:NSDictionary.class] ? attrs[(__bridge id)kSecAttrAccessGroup] : nil;
        if (![group isKindOfClass:NSString.class] || !group.length) continue;
        if (bundleID.length && [group hasSuffix:[@"." stringByAppendingString:bundleID]]) return ATNVaultSharingAppOnly;
        return ATNVaultSharingShared;
    }
    return ATNVaultSharingUnknown;
}

#pragma mark - Fail-Closed URLProtocol & Immutable Proxy Config

@interface ATNBlockProtocol : NSURLProtocol
@end

@implementation ATNBlockProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    NSString *scheme = request.URL.scheme.lowercaseString;
    return [scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"] ||
           [scheme isEqualToString:@"ws"] || [scheme isEqualToString:@"wss"];
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading {
    atomic_fetch_add(&gBlockedRequests, 1);
    NSError *err = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorNotConnectedToInternet userInfo:nil];
    [self.client URLProtocol:self didFailWithError:err];
}
- (void)stopLoading {}
@end

// Failover policy and exclusions shared by every proxy configuration.
// Loopback is always excluded (the proxy hop itself must never be proxied);
// LAN names only when LAN bypass is on (address ranges cannot be excluded
// here; the engine handles them, see engine/lan.go).
static void ConfigureProxyOptions(id proxy) {
    fnSetFailover((__bridge void *)proxy, !gStrictFailClosed);
    if (!fnAddExcludedDomain) return;
    static const char *kLoopback[] = {"localhost", "127.0.0.1", "::1"};
    static const char *kLAN[] = {"local", "home.arpa"};
    for (size_t i = 0; i < sizeof(kLoopback) / sizeof(kLoopback[0]); i++) {
        fnAddExcludedDomain((__bridge void *)proxy, kLoopback[i]);
    }
    if (gBypassLAN) {
        for (size_t i = 0; i < sizeof(kLAN) / sizeof(kLAN[0]); i++) {
            fnAddExcludedDomain((__bridge void *)proxy, kLAN[i]);
        }
    }
}

static id CachedProxyConfig(void) {
    static id cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (gBlockTraffic) return;
        id proxy = nil;
        if ([gActiveMode isEqualToString:ATNModeWireGuard]) {
            char portBuf[8];
            snprintf(portBuf, sizeof(portBuf), "%d", gLocalPort);
            nw_endpoint_t ep = nw_endpoint_create_host("127.0.0.1", portBuf);
            proxy = ep ? (__bridge_transfer id)fnCreateSOCKS5((__bridge void *)ep) : nil;
            if (proxy) fnSetUserPass((__bridge void *)proxy, gLocalUser, gLocalPass);
        } else {
            nw_endpoint_t ep = nw_endpoint_create_host(gExtHost, gExtPort);
            if (!ep) return;
            if ([gActiveMode isEqualToString:ATNModeSOCKS5]) {
                proxy = (__bridge_transfer id)fnCreateSOCKS5((__bridge void *)ep);
            } else {
                nw_protocol_options_t tls = [gActiveMode isEqualToString:ATNModeHTTPS] ? nw_tls_create_options() : nil;
                proxy = (__bridge_transfer id)fnCreateHTTPConnect((__bridge void *)ep, (__bridge void *)tls);
            }
            if (proxy && gExtUser) fnSetUserPass((__bridge void *)proxy, gExtUser, gExtPass ?: "");
        }
        if (proxy) {
            ConfigureProxyOptions(proxy);
            cached = proxy;
        }
    });
    return cached;
}

// Proxy for WKWebView. WebKit's network process never sends proxy
// credentials (SOCKS5 offers only "no auth", HTTP CONNECT omits
// Proxy-Authorization), so in WireGuard mode it gets a dedicated loopback
// listener that needs none. External proxies are passed through as-is; one
// that requires authentication cannot serve WKWebView (Apple limitation).
static id WebKitProxyConfig(void) {
    static id cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (gBlockTraffic) return;
        if (![gActiveMode isEqualToString:ATNModeWireGuard]) {
            cached = CachedProxyConfig();
            return;
        }
        if (gWebKitPort <= 0) return;
        char portBuf[8];
        snprintf(portBuf, sizeof(portBuf), "%d", gWebKitPort);
        nw_endpoint_t ep = nw_endpoint_create_host("127.0.0.1", portBuf);
        id proxy = ep ? (__bridge_transfer id)fnCreateSOCKS5((__bridge void *)ep) : nil;
        if (proxy) {
            ConfigureProxyOptions(proxy);
            cached = proxy;
        }
    });
    return cached;
}

// Proxy that can never connect: ".invalid" is reserved by RFC 6761 and never
// resolves, and failover is disabled. Used in strict mode when no usable proxy
// exists, so traffic that NSURLProtocol cannot intercept (WKWebView, WebSocket
// and stream tasks) fails instead of silently going out directly.
static id BlackholeProxyConfig(void) {
    static id cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (!fnCreateSOCKS5 || !fnSetFailover) return;
        nw_endpoint_t ep = nw_endpoint_create_host("blocked.apptunnel.invalid", "1080");
        id proxy = ep ? (__bridge_transfer id)fnCreateSOCKS5((__bridge void *)ep) : nil;
        if (proxy) {
            fnSetFailover((__bridge void *)proxy, false);
            cached = proxy;
        }
    });
    return cached;
}

// The proxy to install, or nil to leave the object untouched (best-effort
// mode without a usable proxy).
static id EffectiveProxyConfig(void) {
    id proxy = CachedProxyConfig();
    if (!proxy && gStrictFailClosed) proxy = BlackholeProxyConfig();
    return proxy;
}

static id EffectiveWebKitProxyConfig(void) {
    id proxy = WebKitProxyConfig();
    if (!proxy && gStrictFailClosed) proxy = BlackholeProxyConfig();
    return proxy;
}

// Network.framework's default privacy context covers NWConnection and other
// in-process users of Network.framework that never see an
// NSURLSessionConfiguration. nw_privacy_context_add_proxy is iOS 17+ and
// missing from the build SDK, so only it is looked up dynamically.
//
// NW_DEFAULT_PRIVACY_CONTEXT is NOT an object symbol: the header declares
// `extern const nw_privacy_context_t _nw_privacy_context_default_context`,
// a variable that holds the object. Passing the variable's address (what
// dlsym returns) made Network.framework message a fake object inside its own
// read-only __AUTH_CONST page and crashed every app at launch. Read the
// variable through the SDK declaration instead.
static void ApplyDefaultPrivacyContextProxy(void) {
    typedef void (*ATNPrivacyAddProxyFn)(void *context, void *proxy);
    ATNPrivacyAddProxyFn addProxy = (ATNPrivacyAddProxyFn)dlsym(RTLD_DEFAULT, "nw_privacy_context_add_proxy");
    id proxy = EffectiveProxyConfig();
    nw_privacy_context_t context = NW_DEFAULT_PRIVACY_CONTEXT;
    if (!addProxy || !proxy || !context) return;
    addProxy((__bridge void *)context, (__bridge void *)proxy);
    gPrivacyContextProxied = YES;
}

static void ApplyProxyToConfig(NSURLSessionConfiguration *config) {
    if (!gActive || ![config isKindOfClass:NSURLSessionConfiguration.class]) return;
    @try {
        BOOL usable = CachedProxyConfig() != nil;
        if (!usable && gStrictFailClosed) {
            NSArray *existing = config.protocolClasses ?: @[];
            if (![existing containsObject:ATNBlockProtocol.class]) {
                config.protocolClasses = [@[ATNBlockProtocol.class] arrayByAddingObjectsFromArray:existing];
            }
        }
        id proxy = EffectiveProxyConfig();
        if (!proxy) return;
        config.connectionProxyDictionary = nil;
        ((void (*)(id, SEL, id))objc_msgSend)(config, selSetProxyConfigs, @[proxy]);
        if (usable) atomic_fetch_add(&gConfigsHooked, 1);
    } @catch (NSException *ex) {
        (void)ex;
    }
}

static const void *kATNStoreProxiedKey = &kATNStoreProxiedKey;

// Proxies must be on the data store before its first load: WebKit keeps
// pooled connections to hosts it already contacted (WebKit bug 316948).
// Applied once per store; re-applying would churn the network session.
static void ApplyProxyToWebDataStore(id dataStore) {
    if (!gActive || !gWebViewProxy || !dataStore) return;
    if (![dataStore respondsToSelector:selSetProxyConfigs]) return;
    if (objc_getAssociatedObject(dataStore, kATNStoreProxiedKey)) return;
    @try {
        id proxy = EffectiveWebKitProxyConfig();
        if (proxy) {
            ((void (*)(id, SEL, id))objc_msgSend)(dataStore, selSetProxyConfigs, @[proxy]);
            objc_setAssociatedObject(dataStore, kATNStoreProxiedKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            atomic_fetch_add(&gWebViewsHooked, 1);
        }
    } @catch (NSException *ex) {
        (void)ex;
    }
}

#pragma mark - Objective-C Runtime Swizzling (Zero Jailbreak Dependencies)

static IMP ReplaceIMP(Class cls, SEL sel, IMP replacement) {
    if (!cls) return NULL;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NULL;
    IMP orig = method_getImplementation(m);
    if (!class_addMethod(cls, sel, replacement, method_getTypeEncoding(m))) {
        orig = method_setImplementation(class_getInstanceMethod(cls, sel), replacement);
    }
    return orig;
}

static id (*origDefaultConfig)(id, SEL);
static id (*origEphemeralConfig)(id, SEL);
static id (*origBackgroundConfig)(id, SEL, id);
static id (*origSessionWithConfig)(id, SEL, id);
static id (*origSessionWithDelegate)(id, SEL, id, id, id);
static id (*origSharedSession)(id, SEL);
static void (*origSetHTTP3)(id, SEL, BOOL);
static id (*origWKDefaultStore)(id, SEL);
static id (*origWKNonPersistentStore)(id, SEL);
static id (*origWKStoreForID)(id, SEL, id);
static id (*origWKWebViewInitFrame)(id, SEL, CGRect, id);
static id (*origWKWebViewInitCoder)(id, SEL, id);
static void (*origWKSetProxyConfigs)(id, SEL, id);

static id HookDefaultConfig(id self, SEL _cmd) {
    NSURLSessionConfiguration *c = origDefaultConfig(self, _cmd);
    ApplyProxyToConfig(c);
    return c;
}
static id HookEphemeralConfig(id self, SEL _cmd) {
    NSURLSessionConfiguration *c = origEphemeralConfig(self, _cmd);
    ApplyProxyToConfig(c);
    return c;
}
static id HookBackgroundConfig(id self, SEL _cmd, id identifier) {
    NSURLSessionConfiguration *c = origBackgroundConfig(self, _cmd, identifier);
    ApplyProxyToConfig(c);
    return c;
}
static id HookSessionWithConfig(id self, SEL _cmd, NSURLSessionConfiguration *config) {
    NSURLSessionConfiguration *copy = config ? [config copy] : [NSURLSessionConfiguration defaultSessionConfiguration];
    ApplyProxyToConfig(copy);
    atomic_fetch_add(&gSessionsHooked, 1);
    return origSessionWithConfig(self, _cmd, copy);
}
static id HookSessionWithDelegate(id self, SEL _cmd, NSURLSessionConfiguration *config, id delegate, id queue) {
    NSURLSessionConfiguration *copy = config ? [config copy] : [NSURLSessionConfiguration defaultSessionConfiguration];
    ApplyProxyToConfig(copy);
    atomic_fetch_add(&gSessionsHooked, 1);
    return origSessionWithDelegate(self, _cmd, copy, delegate, queue);
}
static void ATNSharedSessionNoopInvalidate(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
}

static Class ATNSharedSessionClassIMP(id self, SEL _cmd) {
    (void)_cmd;
    return class_getSuperclass(object_getClass(self));
}

// +[NSURLSession sharedSession] must ignore invalidation (documented no-op).
// Our replacement is an ordinary session, so a host app calling
// finishTasksAndInvalidate/invalidateAndCancel on it would invalidate it for
// the rest of the process and every later task would throw. Isa-swizzle the
// instance (KVO-style) to a subclass where both are no-ops.
static void ProtectSharedSession(NSURLSession *session) {
    if (!session) return;
    Class base = object_getClass(session);
    char name[256];
    snprintf(name, sizeof(name), "ATNSharedSession_%s", class_getName(base));
    Class sub = objc_getClass(name);
    if (!sub) {
        sub = objc_allocateClassPair(base, name, 0);
        if (!sub) return;
        class_addMethod(sub, @selector(invalidateAndCancel), (IMP)ATNSharedSessionNoopInvalidate, "v@:");
        class_addMethod(sub, @selector(finishTasksAndInvalidate), (IMP)ATNSharedSessionNoopInvalidate, "v@:");
        class_addMethod(sub, @selector(class), (IMP)ATNSharedSessionClassIMP, "#@:");
        objc_registerClassPair(sub);
    }
    object_setClass(session, sub);
}

static id HookSharedSession(id self, SEL _cmd) {
    static NSURLSession *shared = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        shared = [NSURLSession sessionWithConfiguration:[NSURLSessionConfiguration defaultSessionConfiguration]];
        ProtectSharedSession(shared);
    });
    return shared ?: origSharedSession(self, _cmd);
}
static void HookSetHTTP3(id self, SEL _cmd, BOOL flag) {
    (void)flag;
    origSetHTTP3(self, _cmd, NO);
}
static id HookWKDefaultStore(id self, SEL _cmd) {
    id store = origWKDefaultStore(self, _cmd);
    ApplyProxyToWebDataStore(store);
    return store;
}
static id HookWKNonPersistentStore(id self, SEL _cmd) {
    id store = origWKNonPersistentStore(self, _cmd);
    ApplyProxyToWebDataStore(store);
    return store;
}
static id HookWKStoreForID(id self, SEL _cmd, id identifier) {
    id store = origWKStoreForID(self, _cmd, identifier);
    ApplyProxyToWebDataStore(store);
    return store;
}

static id WebDataStoreOfConfiguration(id configuration) {
    SEL sel = NSSelectorFromString(@"websiteDataStore");
    if (!configuration || ![configuration respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(configuration, sel);
}

// The common path - [[WKWebView alloc] initWithFrame:configuration:] with a
// fresh WKWebViewConfiguration - gets its store from WebKit's C++ side and
// never calls +defaultDataStore, so the class-method hooks alone missed it.
// The configuration's store is proxied right before the web view exists.
@protocol ATNWKUserScriptInit
- (instancetype)initWithSource:(NSString *)source injectionTime:(NSInteger)injectionTime forMainFrameOnly:(BOOL)forMainFrameOnly;
@end

// Hides the WebRTC constructors before any page script runs (all frames).
static NSString *const kATNWebRTCShim =
    @"(function(){try{var n=['RTCPeerConnection','webkitRTCPeerConnection','RTCDataChannel',"
    @"'RTCRtpSender','RTCRtpReceiver','RTCRtpTransceiver','RTCIceCandidate','RTCIceTransport',"
    @"'RTCDtlsTransport','RTCSctpTransport','RTCCertificate'];for(var i=0;i<n.length;i++){try{"
    @"Object.defineProperty(window,n[i],{value:undefined,writable:false,configurable:false,enumerable:false});"
    @"}catch(e){try{delete window[n[i]];}catch(_){}}}}catch(e){}})();";

static const void *kATNWebRTCConfiguredKey = &kATNWebRTCConfiguredKey;

// WebRTC gathers ICE candidates over UDP from WebKit's network process,
// where no proxy applies, so STUN reveals the device's real public IP even
// with all page traffic tunneled. Peer connections are switched off at the
// engine level where WebKit offers the preference, and the JS constructors
// are hidden as a fallback.
static void ApplyWebRTCPolicy(id configuration) {
    if (!gActive || !gWebRTCBlock || gSafeMode || !configuration) return;
    @try {
        SEL prefsSel = NSSelectorFromString(@"preferences");
        if ([configuration respondsToSelector:prefsSel]) {
            id prefs = ((id (*)(id, SEL))objc_msgSend)(configuration, prefsSel);
            SEL off = NSSelectorFromString(@"_setPeerConnectionEnabled:");
            if ([prefs respondsToSelector:off]) ((void (*)(id, SEL, BOOL))objc_msgSend)(prefs, off, NO);
        }
        SEL uccSel = NSSelectorFromString(@"userContentController");
        if (![configuration respondsToSelector:uccSel]) return;
        id ucc = ((id (*)(id, SEL))objc_msgSend)(configuration, uccSel);
        if (!ucc || objc_getAssociatedObject(ucc, kATNWebRTCConfiguredKey)) return;
        Class scriptClass = NSClassFromString(@"WKUserScript");
        SEL initSel = @selector(initWithSource:injectionTime:forMainFrameOnly:);
        SEL addSel = NSSelectorFromString(@"addUserScript:");
        if (!scriptClass || ![scriptClass instancesRespondToSelector:initSel] || ![ucc respondsToSelector:addSel]) return;
        // Typed init call so ARC applies init-family ownership rules.
        id script = [(id<ATNWKUserScriptInit>)[scriptClass alloc] initWithSource:kATNWebRTCShim
                                                                 injectionTime:0 /* AtDocumentStart */
                                                              forMainFrameOnly:NO];
        if (!script) return;
        ((void (*)(id, SEL, id))objc_msgSend)(ucc, addSel, script);
        objc_setAssociatedObject(ucc, kATNWebRTCConfiguredKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        atomic_fetch_add(&gWebRTCConfigs, 1);
    } @catch (NSException *ex) {
        (void)ex;
    }
}

static id HookWKWebViewInitFrame(id self, SEL _cmd, CGRect frame, id configuration) {
    if (gWebViewProxy) ApplyProxyToWebDataStore(WebDataStoreOfConfiguration(configuration));
    ApplyWebRTCPolicy(configuration);
    return origWKWebViewInitFrame(self, _cmd, frame, configuration);
}

static id HookWKWebViewInitCoder(id self, SEL _cmd, id coder) {
    id view = origWKWebViewInitCoder(self, _cmd, coder);
    SEL cfgSel = NSSelectorFromString(@"configuration");
    if (view && [view respondsToSelector:cfgSel]) {
        id cfg = ((id (*)(id, SEL))objc_msgSend)(view, cfgSel);
        if (gWebViewProxy) ApplyProxyToWebDataStore(WebDataStoreOfConfiguration(cfg));
        ApplyWebRTCPolicy(cfg);
    }
    return view;
}

#pragma mark - Host Classification

// True for hosts that must not be tunneled: loopback always, LAN names and
// private ranges when LAN bypass is on.
static BOOL ATNHostIsLocal(NSString *host) {
    if (![host isKindOfClass:NSString.class] || !host.length) return YES;
    NSString *h = host.lowercaseString;
    if ([h hasPrefix:@"["] && [h hasSuffix:@"]"] && h.length > 2) h = [h substringWithRange:NSMakeRange(1, h.length - 2)];
    if ([h isEqualToString:@"localhost"] || [h hasSuffix:@".localhost"]) return YES;
    const char *c = h.UTF8String;
    struct in_addr a4;
    struct in6_addr a6;
    if (c && inet_pton(AF_INET, c, &a4) == 1) {
        uint32_t a = ntohl(a4.s_addr);
        if ((a >> 24) == 127 || a == 0) return YES;
        if (!gBypassLAN) return NO;
        return (a >> 24) == 10 || (a >> 20) == 0xAC1 || (a >> 16) == 0xC0A8 || (a >> 16) == 0xA9FE;
    }
    if (c && inet_pton(AF_INET6, c, &a6) == 1) {
        if (IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_UNSPECIFIED(&a6)) return YES;
        if (IN6_IS_ADDR_V4MAPPED(&a6)) {
            char v4[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &a6.s6_addr[12], v4, sizeof(v4))) return ATNHostIsLocal(@(v4));
        }
        if (!gBypassLAN) return NO;
        return IN6_IS_ADDR_LINKLOCAL(&a6) || (a6.s6_addr[0] & 0xFE) == 0xFC;
    }
    return gBypassLAN && ([h hasSuffix:@".local"] || [h hasSuffix:@".home.arpa"]);
}

#pragma mark - AVFoundation Media Routing

static id (*origAVURLAssetInit)(id, SEL, NSURL *, NSDictionary *);

// AVPlayer loads media in a system process that ignores every in-app proxy
// setting. Remote asset URLs are rewritten to the engine's loopback media
// proxy, which fetches them through the tunnel. In strict mode an asset that
// cannot be routed gets a dead loopback URL instead of leaking.
static NSURL *RouteMediaURL(NSURL *url, NSDictionary *options) {
    if (![url isKindOfClass:NSURL.class]) return nil;
    NSString *scheme = url.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) return nil;
    if (ATNHostIsLocal(url.host)) return nil;
    NSURL *routed = nil;
    if (gMediaPort > 0) {
        // The cookies go over with their domain, path and Secure flag so the
        // proxy sends each only where cookie rules allow: a playlist can
        // point at other hosts and at plain-HTTP URLs.
        NSString *cookie = nil;
        id cookies = [options isKindOfClass:NSDictionary.class] ? options[@"AVURLAssetHTTPCookiesKey"] : nil;
        if ([cookies isKindOfClass:NSArray.class] && [(NSArray *)cookies count]) {
            NSMutableArray *list = [NSMutableArray array];
            for (NSHTTPCookie *c in (NSArray *)cookies) {
                if (![c isKindOfClass:NSHTTPCookie.class] || !c.name.length) continue;
                [list addObject:@{
                    @"name": c.name,
                    @"value": c.value ?: @"",
                    @"domain": c.domain ?: @"",
                    @"path": c.path ?: @"/",
                    @"secure": @(c.isSecure),
                    @"expires": @(c.expiresDate ? (long long)c.expiresDate.timeIntervalSince1970 : 0),
                }];
            }
            NSData *json = list.count ? [NSJSONSerialization dataWithJSONObject:list options:0 error:NULL] : nil;
            if (json) cookie = [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
        }
        const char *raw = url.absoluteString.UTF8String;
        char *local = raw ? ATN_RegisterMedia((char *)raw, (char *)(cookie.UTF8String ?: ""), gMediaPort) : NULL;
        if (local) {
            routed = [NSURL URLWithString:@(local)];
            ATN_FreeString(local);
        }
    }
    if (routed) {
        atomic_fetch_add(&gMediaAssets, 1);
        return routed;
    }
    if (gStrictFailClosed) {
        return [NSURL URLWithString:[NSString stringWithFormat:@"http://127.0.0.1:%d/m/blocked", gMediaPort > 0 ? gMediaPort : 9]];
    }
    return nil;
}

static id HookAVURLAssetInit(id self, SEL _cmd, NSURL *url, NSDictionary *options) {
    NSURL *routed = (gActive && !gSafeMode) ? RouteMediaURL(url, options) : nil;
    return origAVURLAssetInit(self, _cmd, routed ?: url, options);
}

#pragma mark - NSStream / CFStream SOCKS

static NSDictionary *StreamSOCKSConfig(void) {
    if (gStreamSOCKSConfig) return gStreamSOCKSConfig;
    if (gStrictFailClosed) {
        // Nothing can carry the stream; point it at a closed loopback port.
        return @{NSStreamSOCKSProxyHostKey: @"127.0.0.1", NSStreamSOCKSProxyPortKey: @9,
                 NSStreamSOCKSProxyVersionKey: NSStreamSOCKSProxyVersion5};
    }
    return nil;
}

// Socket streams (NSStream getStreamsToHost..., CFStreamCreatePairWithSocket
// ToHost) open their sockets inside CFNetwork, out of reach of the connect()
// rebinding, but honor a per-stream SOCKS proxy.
static void ApplyStreamProxy(CFReadStreamRef rs, CFWriteStreamRef ws, NSString *host) {
    if (!gActive || gSafeMode || ATNHostIsLocal(host)) return;
    NSDictionary *cfg = StreamSOCKSConfig();
    if (!cfg) return;
    BOOL ok = NO;
    if (rs) ok |= CFReadStreamSetProperty(rs, kCFStreamPropertySOCKSProxy, (__bridge CFDictionaryRef)cfg);
    if (ws) ok |= CFWriteStreamSetProperty(ws, kCFStreamPropertySOCKSProxy, (__bridge CFDictionaryRef)cfg);
    if (ok) atomic_fetch_add(&gStreamsProxied, 1);
}

static void ATNApplyCFStreamProxy(CFReadStreamRef rs, CFWriteStreamRef ws, CFStringRef host) {
    ApplyStreamProxy(rs, ws, (__bridge NSString *)host);
}

static void (*origStreamsToHost)(id, SEL, NSString *, NSInteger, NSInputStream *__autoreleasing *, NSOutputStream *__autoreleasing *);

static void HookStreamsToHost(id self, SEL _cmd, NSString *host, NSInteger port,
                              NSInputStream *__autoreleasing *input, NSOutputStream *__autoreleasing *output) {
    origStreamsToHost(self, _cmd, host, port, input, output);
    ApplyStreamProxy(input ? (__bridge CFReadStreamRef)*input : NULL,
                     output ? (__bridge CFWriteStreamRef)*output : NULL, host);
}

#pragma mark - Crash Shield

static id (*origJSONObjectWithData)(id, SEL, NSData *, NSJSONReadingOptions, NSError *__autoreleasing *);

// A request that fails (more likely through a tunnel that is reconnecting)
// delivers nil data. +JSONObjectWithData: throws for nil instead of
// returning an error, and code that skips the error check crashes - as an
// injected tweak in Endel did. Report it as the error it is.
static id HookJSONObjectWithData(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError *__autoreleasing *error) {
    if (!data) {
        if (error) {
            *error = [NSError errorWithDomain:NSCocoaErrorDomain
                                         code:NSPropertyListReadCorruptError
                                     userInfo:@{NSDebugDescriptionErrorKey: @"No data (the request failed)."}];
        }
        atomic_fetch_add(&gJSONShielded, 1);
        return nil;
    }
    return origJSONObjectWithData(self, _cmd, data, opt, error);
}

// Keep the tunnel proxy when the app (e.g. a browser with its own proxy
// option) assigns or clears proxyConfigurations later.
static void HookWKSetProxyConfigs(id self, SEL _cmd, id configs) {
    id ours = (gActive && gWebViewProxy) ? EffectiveWebKitProxyConfig() : nil;
    origWKSetProxyConfigs(self, _cmd, ours ? @[ours] : configs);
}

static void InstallNetworkHooks(void) {
    Class cfgMeta = object_getClass(NSURLSessionConfiguration.class);
    Class sesMeta = object_getClass(NSURLSession.class);

    origDefaultConfig = (id (*)(id, SEL))ReplaceIMP(cfgMeta, @selector(defaultSessionConfiguration), (IMP)HookDefaultConfig);
    origEphemeralConfig = (id (*)(id, SEL))ReplaceIMP(cfgMeta, @selector(ephemeralSessionConfiguration), (IMP)HookEphemeralConfig);
    origBackgroundConfig = (id (*)(id, SEL, id))ReplaceIMP(cfgMeta, @selector(backgroundSessionConfigurationWithIdentifier:), (IMP)HookBackgroundConfig);
    origSessionWithConfig = (id (*)(id, SEL, id))ReplaceIMP(sesMeta, @selector(sessionWithConfiguration:), (IMP)HookSessionWithConfig);
    origSessionWithDelegate = (id (*)(id, SEL, id, id, id))ReplaceIMP(sesMeta, @selector(sessionWithConfiguration:delegate:delegateQueue:), (IMP)HookSessionWithDelegate);
    origSharedSession = (id (*)(id, SEL))ReplaceIMP(sesMeta, @selector(sharedSession), (IMP)HookSharedSession);

    // HTTP/3 is UDP and cannot ride a SOCKS5/CONNECT proxy; keep requests on
    // TCP in every mode, not only strict.
    SEL setHTTP3 = NSSelectorFromString(@"setAssumesHTTP3Capable:");
    if ([NSMutableURLRequest instancesRespondToSelector:setHTTP3]) {
        origSetHTTP3 = (void (*)(id, SEL, BOOL))ReplaceIMP(NSMutableURLRequest.class, setHTTP3, (IMP)HookSetHTTP3);
    }

    if (gExtendedRouting) ApplyDefaultPrivacyContextProxy();

    Class jsonMeta = object_getClass(NSJSONSerialization.class);
    origJSONObjectWithData = (id (*)(id, SEL, NSData *, NSJSONReadingOptions, NSError *__autoreleasing *))ReplaceIMP(
        jsonMeta, @selector(JSONObjectWithData:options:error:), (IMP)HookJSONObjectWithData);

    Class streamMeta = object_getClass(NSStream.class);
    SEL streamsSel = @selector(getStreamsToHostWithName:port:inputStream:outputStream:);
    if ([NSStream respondsToSelector:streamsSel]) {
        origStreamsToHost = (void (*)(id, SEL, NSString *, NSInteger, NSInputStream *__autoreleasing *, NSOutputStream *__autoreleasing *))
            ReplaceIMP(streamMeta, streamsSel, (IMP)HookStreamsToHost);
    }

    Class avAsset = NSClassFromString(@"AVURLAsset");
    if (avAsset && gMediaRouting && !gSafeMode && [gActiveMode isEqualToString:ATNModeWireGuard]) {
        origAVURLAssetInit = (id (*)(id, SEL, NSURL *, NSDictionary *))ReplaceIMP(
            avAsset, @selector(initWithURL:options:), (IMP)HookAVURLAssetInit);
    }

    if (gWebViewProxy || gWebRTCBlock) {
        // Apps launched through LiveContainer (or that load WebKit lazily)
        // have not loaded WebKit yet when this constructor runs, so the
        // classes below would not exist and nothing would be hooked.
        if (!gSafeMode) dlopen("/System/Library/Frameworks/WebKit.framework/WebKit", RTLD_LAZY);
    }
    if (gWebViewProxy) {
        Class wkStore = NSClassFromString(@"WKWebsiteDataStore");
        if (wkStore) {
            if ([wkStore instancesRespondToSelector:selSetProxyConfigs]) {
                origWKSetProxyConfigs = (void (*)(id, SEL, id))ReplaceIMP(wkStore, selSetProxyConfigs, (IMP)HookWKSetProxyConfigs);
            }
            Class wkMeta = object_getClass(wkStore);
            SEL defSel = NSSelectorFromString(@"defaultDataStore");
            SEL nonPersSel = NSSelectorFromString(@"nonPersistentDataStore");
            SEL idSel = NSSelectorFromString(@"dataStoreForIdentifier:");
            origWKDefaultStore = (id (*)(id, SEL))ReplaceIMP(wkMeta, defSel, (IMP)HookWKDefaultStore);
            origWKNonPersistentStore = (id (*)(id, SEL))ReplaceIMP(wkMeta, nonPersSel, (IMP)HookWKNonPersistentStore);
            if ([wkStore respondsToSelector:idSel]) {
                origWKStoreForID = (id (*)(id, SEL, id))ReplaceIMP(wkMeta, idSel, (IMP)HookWKStoreForID);
            }
        }
    }
    Class wkView = (gSafeMode || !(gWebViewProxy || gWebRTCBlock)) ? Nil : NSClassFromString(@"WKWebView");
    if (wkView) {
        origWKWebViewInitFrame = (id (*)(id, SEL, CGRect, id))ReplaceIMP(
            wkView, NSSelectorFromString(@"initWithFrame:configuration:"), (IMP)HookWKWebViewInitFrame);
        origWKWebViewInitCoder = (id (*)(id, SEL, id))ReplaceIMP(
            wkView, @selector(initWithCoder:), (IMP)HookWKWebViewInitCoder);
    }
}

#pragma mark - Engine Lifecycle

// Binds and listens on an ephemeral loopback port; connections queue in the
// backlog until the engine adopts the fd. Returns the fd or -1.
static int ReserveLoopbackListener(int family, int *portOut) {
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_storage ss = {};
    socklen_t len = 0;
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        sin6->sin6_len = sizeof(*sin6);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = in6addr_loopback;
        len = sizeof(*sin6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        sin->sin_len = sizeof(*sin);
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof(*sin);
    }
    if (bind(fd, (struct sockaddr *)&ss, len) != 0 ||
        listen(fd, 256) != 0 ||
        getsockname(fd, (struct sockaddr *)&ss, &len) != 0) {
        close(fd);
        return -1;
    }
    *portOut = family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&ss)->sin6_port)
                                  : ntohs(((struct sockaddr_in *)&ss)->sin_port);
    return fd;
}

static BOOL ReserveLoopbackSocket(void) {
    int port = 0;
    int fd = ReserveLoopbackListener(AF_INET, &port);
    if (fd < 0) return NO;
    gReservedFD = fd;
    gLocalPort = port;
    return YES;
}

// Hands the aux listeners to the engine once. Runs on gSerialQueue, never
// from the constructor: Go exports must not be called before the c-archive
// runtime has finished initializing.
static void HandOffAuxListeners(void) {
    if (gAuxFD[0] < 0 && gAuxFD[1] < 0 && gAuxFD[2] < 0 && gAuxFD[3] < 0) return;
    ATN_StartAux(gAuxFD[0], gAuxFD[1], gAuxFD[2], gAuxFD[3]);
    gAuxFD[0] = gAuxFD[1] = gAuxFD[2] = gAuxFD[3] = -1;
}

static void FillRandomHex(char out[33]) {
    uint8_t bytes[16];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(bytes), bytes) != errSecSuccess) {
        arc4random_buf(bytes, sizeof(bytes));
    }
    for (int i = 0; i < 16; i++) {
        snprintf(out + i * 2, 3, "%02x", bytes[i]);
    }
}

static void SetTunnelState(ATNTunnelState state) {
    atomic_store(&gState, state);
    ATNSocketHooksSetTunnelRunning(state == ATNTunnelStateRunning);
    ATNTriggerRefreshStatus();
}

static void StartWGEngineAsync(void);

// Engine start failures (endpoint DNS not reachable yet, transient errors)
// are retried with exponential backoff, 2 s .. 60 s. Previously a failed
// start was only retried on a network path change or a long background
// period, so a launch while briefly offline could leave the app blocked.
// Only touched on gSerialQueue.
static unsigned gStartFailures = 0;
static BOOL gRetryScheduled = NO;

static void ScheduleEngineRetry(void) {
    if (gRetryScheduled) return;
    gRetryScheduled = YES;
    unsigned exp = MIN(gStartFailures, 5u);
    double delay = MIN(60.0, 2.0 * (double)(1u << exp));
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)), gSerialQueue, ^{
        gRetryScheduled = NO;
        ATNTunnelState st = ATNCurrentState();
        if (st == ATNTunnelStateFailed || st == ATNTunnelStateWaitingVault) StartWGEngineAsync();
    });
}

static void StartWGEngineAsync(void) {
    dispatch_async(gSerialQueue, ^{
        HandOffAuxListeners();
        ATNTunnelState st = ATNCurrentState();
        if (st == ATNTunnelStateRunning) return;
        OSStatus vaultSt = errSecSuccess;
        NSString *conf = ActiveWGConf(&vaultSt);
        if (!conf.length && SelectedProfileID() && (vaultSt == errSecItemNotFound || vaultSt == errSecDecode)) {
            // The selected profile was deleted or emptied (possibly from
            // another app) after launch; nothing to retry.
            gBlockReason = vaultSt == errSecDecode ? @"선택한 프로필을 이 버전에서 읽을 수 없습니다."
                                                   : @"선택한 프로필에 WireGuard 설정이 없습니다.";
            // The app's proxy settings keep pointing at the reserved port for
            // the whole launch, credentials included. Closing it would let
            // another app bind it and receive them, so the engine parks it:
            // a start without a configuration always fails, and a failed
            // start keeps the port and resets connections at once.
            if (gReservedFD >= 0) {
                ATN_StartTunnel((char *)"", gLocalUser, gLocalPass, gReservedFD, gLocalPort);
                gReservedFD = -1;
            }
            SetTunnelState(ATNTunnelStateBlocked);
            return;
        }
        if (!conf.length) {
            // Usually errSecInteractionNotAllowed (before first unlock); the
            // ProtectedDataDidBecomeAvailable observer restarts us then. Keep a
            // slow retry too in case that notification never arrives.
            SetTunnelState(ATNTunnelStateWaitingVault);
            if (vaultSt != errSecItemNotFound) {
                gStartFailures++;
                ScheduleEngineRetry();
            }
            return;
        }
        SetTunnelState(ATNTunnelStateStarting);
        // Before the engine starts, so no IPv6 socket is redirected into a
        // tunnel that cannot carry it. An invalid config fails below anyway.
        NSDictionary *summary = ATNInspectWGConfig(conf, NULL);
        if (summary) ATNSocketHooksSetTunnelIPv6([summary[@"routesIPv6"] boolValue]);
        if (gDebugLog) ATN_SetConnLog(1);
        ATN_SetBypassLAN(gBypassLAN);
        int fd = gReservedFD;
        gReservedFD = -1;
        // On failure the engine keeps the loopback port bound (parked) and
        // reclaims it on the next attempt, so passing -1 later is fine.
        int port = ATN_StartTunnel((char *)conf.UTF8String, gLocalUser, gLocalPass, fd, gLocalPort);
        if (port == gLocalPort) {
            gStartFailures = 0;
            SetTunnelState(ATNTunnelStateRunning);
        } else {
            gStartFailures++;
            SetTunnelState(ATNTunnelStateFailed);
            ScheduleEngineRetry();
        }
    });
}

void ATNRequestRebind(BOOL manual) {
    if (!gActive || ![gActiveMode isEqualToString:ATNModeWireGuard]) return;
    dispatch_async(gSerialQueue, ^{
        static CFAbsoluteTime lastAt = 0;
        CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
        if (!manual && lastAt > 0 && (now - lastAt) < 2.0) return;
        ATNTunnelState st = ATNCurrentState();
        if (st == ATNTunnelStateWaitingVault || st == ATNTunnelStateFailed) {
            lastAt = now;
            StartWGEngineAsync();
            return;
        }
        if (st == ATNTunnelStateRunning) {
            lastAt = now;
            ATN_Rebind();
            atomic_fetch_add(&gRebindCount, 1);
        }
    });
}

// Runs on the main thread as the app returns to the foreground, before its
// own code gets to issue requests: loopback listeners reclaimed while the
// app was suspended are re-bound right away instead of on the next watchdog
// tick, so the first requests after resuming do not fail.
static void EnsureListenersBeforeAppResumes(void) {
    static CFAbsoluteTime lastRun = 0;
    if (!gActive || ![gActiveMode isEqualToString:ATNModeWireGuard]) return;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (now - lastRun < 1.0) return; // app and scene notifications both fire
    lastRun = now;
    ATN_EnsureListeners();
}

static void ObserveAppLifecycle(void) {
    static CFAbsoluteTime bgAt = 0;
    NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
    for (NSString *name in @[@"UISceneWillEnterForegroundNotification", @"UIApplicationWillEnterForegroundNotification"]) {
        [nc addObserverForName:name object:nil queue:nil usingBlock:^(NSNotification *n) {
            (void)n;
            if (NSThread.isMainThread) EnsureListenersBeforeAppResumes();
        }];
    }
    [nc addObserverForName:@"UIApplicationDidEnterBackgroundNotification" object:nil queue:nil usingBlock:^(NSNotification *n) {
        (void)n;
        CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
        dispatch_async(gSerialQueue, ^{ bgAt = now; });
    }];
    [nc addObserverForName:@"UIApplicationWillEnterForegroundNotification" object:nil queue:nil usingBlock:^(NSNotification *n) {
        (void)n;
        CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
        dispatch_async(gSerialQueue, ^{
            // iOS may reclaim a suspended app's sockets within seconds of it
            // leaving the foreground; the old 15 s threshold missed short trips
            // (app switcher, lock screen) and left the tunnel dead. Rebinding
            // is cheap, and the engine watchdog covers anything this misses.
            BOOL shouldRebind = bgAt > 0 && (now - bgAt) > 1.0;
            bgAt = 0;
            if (shouldRebind) ATNRequestRebind(NO);
        });
    }];
    for (NSString *name in @[@"UIApplicationDidBecomeActiveNotification", @"UIApplicationProtectedDataDidBecomeAvailable"]) {
        [nc addObserverForName:name object:nil queue:nil usingBlock:^(NSNotification *n) {
            (void)n;
            if (ATNCurrentState() == ATNTunnelStateWaitingVault) ATNRequestRebind(NO);
        }];
    }

    static nw_path_monitor_t mon = nil;
    static NSString *lastSig = nil;
    mon = nw_path_monitor_create();
    nw_path_monitor_set_queue(mon, gSerialQueue);
    nw_path_monitor_set_update_handler(mon, ^(nw_path_t path) {
        // Include address families and interface names so Wi-Fi -> Wi-Fi
        // roams and IPv4/IPv6 changes also refresh the WireGuard UDP socket.
        NSMutableString *sig = [NSMutableString stringWithFormat:@"%d-%d%d%d-%d%d-%d%d",
            (int)nw_path_get_status(path),
            nw_path_uses_interface_type(path, nw_interface_type_wifi),
            nw_path_uses_interface_type(path, nw_interface_type_cellular),
            nw_path_uses_interface_type(path, nw_interface_type_wired),
            nw_path_has_ipv4(path), nw_path_has_ipv6(path),
            nw_path_is_expensive(path), nw_path_is_constrained(path)];
        nw_path_enumerate_interfaces(path, ^bool(nw_interface_t iface) {
            const char *name = nw_interface_get_name(iface);
            [sig appendFormat:@"/%s", name ?: "?"];
            return true;
        });
        if (lastSig && ![sig isEqualToString:lastSig] && nw_path_get_status(path) == nw_path_status_satisfied) {
            ATNRequestRebind(NO);
        }
        lastSig = sig;
    });
    nw_path_monitor_start(mon);
}

// Strict mode with nothing to route through: NSURLSession, WebKit and media
// are stopped by InstallNetworkHooks, but sockets the app opens itself
// (Cronet, gRPC, C/C++ stacks) are not and would leave from the real IP.
// Redirect ports of 0 make the socket policy refuse every off-device
// connection without ever calling the engine. Follows the extended routing
// setting (and so safe mode), like the normal launch path.
static void InstallBlockedSocketHooks(void) {
    if (!gStrictFailClosed || !gExtendedRouting) return;
    ATNSocketHooksSetStreamConfigurator(ATNApplyCFStreamProxy);
    ATNSocketHooksInstall(0, 0, YES, gBypassLAN);
}

static void StartExternalProxyMode(void) {
    gActive = YES;
    NSDictionary *srv = ATNSettingProxyServer();
    NSString *host = srv[@"host"], *port = srv[@"port"], *user = srv[@"username"], *pass = nil;
    if (!ValidateProxyServer(gActiveMode, host, port, user, NULL)) {
        gBlockTraffic = YES;
    }
    if (!gBlockTraffic && user.length) {
        OSStatus st = errSecSuccess;
        pass = ActiveProxyPassword(&st);
        if (st != errSecSuccess && st != errSecItemNotFound) gBlockTraffic = YES;
    }
    if (!gBlockTraffic) {
        strlcpy(gExtHost, host.UTF8String, sizeof(gExtHost));
        strlcpy(gExtPort, port.UTF8String, sizeof(gExtPort));
        if (user.length) {
            gExtUser = strdup(user.UTF8String);
            gExtPass = strdup((pass ?: @"").UTF8String);
        }
        if ([gActiveMode isEqualToString:ATNModeSOCKS5]) {
            NSMutableDictionary *cfg = [@{
                NSStreamSOCKSProxyHostKey: host,
                NSStreamSOCKSProxyPortKey: @(port.integerValue),
                NSStreamSOCKSProxyVersionKey: NSStreamSOCKSProxyVersion5,
            } mutableCopy];
            if (user.length) {
                cfg[NSStreamSOCKSProxyUserKey] = user;
                cfg[NSStreamSOCKSProxyPasswordKey] = pass ?: @"";
            }
            gStreamSOCKSConfig = cfg;
        }
    }
    SetTunnelState(gBlockTraffic ? ATNTunnelStateBlocked : ATNTunnelStateExternalProxy);
    InstallNetworkHooks();
    if (gBlockTraffic) InstallBlockedSocketHooks();
}

#pragma mark - Diagnostics & Counters

NSDictionary *ATNEngineStatus(void) {
    if (!gActive || ![gActiveMode isEqualToString:ATNModeWireGuard]) return @{@"running": @NO};
    return ParseGoJSON(ATN_GetStatus()) ?: @{@"running": @NO};
}

NSString *ATNEngineLastError(void) {
    if (!gActive || ![gActiveMode isEqualToString:ATNModeWireGuard]) return nil;
    NSDictionary *st = ATNEngineStatus();
    if ([st[@"running"] boolValue]) return nil;
    NSString *err = st[@"error"];
    return ([err isKindOfClass:NSString.class] && err.length) ? err : nil;
}

NSDictionary *ATNHookCounters(void) {
    return @{
        @"configs": @(atomic_load(&gConfigsHooked)),
        @"sessions": @(atomic_load(&gSessionsHooked)),
        @"webviews": @(atomic_load(&gWebViewsHooked)),
        @"blocked": @(atomic_load(&gBlockedRequests)),
        @"rebinds": @(atomic_load(&gRebindCount)),
        @"privacyContext": @(gPrivacyContextProxied),
        @"webkitPort": @(gWebKitPort),
        @"socket": ATNSocketHookCounters(),
        @"media": @(atomic_load(&gMediaAssets)),
        @"streams": @(atomic_load(&gStreamsProxied)),
        @"jsonShielded": @(atomic_load(&gJSONShielded)),
        @"webrtc": @(atomic_load(&gWebRTCConfigs)),
    };
}

NSURLSession *ATNCreateDiagnosticSession(void) {
    if (!gActive) return nil;
    NSURLSessionConfiguration *c = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    c.timeoutIntervalForRequest = 15;
    c.timeoutIntervalForResource = 25;
    c.URLCache = nil;
    c.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    ApplyProxyToConfig(c);
    return [NSURLSession sessionWithConfiguration:c delegate:nil delegateQueue:nil];
}

void ATNResolveInTunnel(NSString *host, void (^completion)(NSDictionary *result)) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *res = (gActive && [gActiveMode isEqualToString:ATNModeWireGuard])
            ? ParseGoJSON(ATN_ResolveDNS((char *)host.UTF8String))
            : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(res ?: @{@"ok": @NO, @"error": @"tunnel inactive"});
        });
    });
}

NSString *ATNBuildDiagnosticsReport(NSDictionary<NSString *, NSString *> *extraChecks) {
    struct utsname u = {};
    uname(&u);
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier ?: @"?";
    NSString *appVer = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"?";

    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    [lines addObject:[NSString stringWithFormat:@"AppTunnel Diagnostics v%@", ATNVersionDisplayString()]];
    [lines addObject:[NSString stringWithFormat:@"Host App: %@ (%@) | %@ | %s",
        bundleID, appVer, NSProcessInfo.processInfo.operatingSystemVersionString, u.machine]];
    [lines addObject:[NSString stringWithFormat:@"Enabled: %@ | Active: %@ | Mode: %@",
        ATNSettingEnabled() ? @"yes" : @"no", gActive ? @"yes" : @"no", gActive ? gActiveMode : ATNSettingMode()]];
    [lines addObject:[NSString stringWithFormat:@"Compat: WebView=%@ LANBypass=%@ Strict=%@",
        ATNSettingWebViewProxy() ? @"on" : @"off",
        ATNSettingBypassLAN() ? @"on" : @"off",
        ATNSettingStrictFailClosed() ? @"on" : @"off"]];
    // Profile names are the user's own text; the report says only whether one is used.
    NSString *pid = SelectedProfileID();
    NSString *profileState = !pid ? @"none (app settings)" : (ReadProfile(pid, NULL, NULL) ? @"selected" : @"selected but missing");
    ATNVaultSharing sharing = ATNCurrentVaultSharing();
    [lines addObject:[NSString stringWithFormat:@"Profile: %@ | saved %lu | keychain %@ | debug log %@",
        profileState, (unsigned long)ATNListProfiles(NULL).count,
        sharing == ATNVaultSharingAppOnly ? @"app-only" : (sharing == ATNVaultSharingShared ? @"shared" : @"unknown"),
        gDebugLog ? @"on" : @"off"]];
    if (gBlockReason) [lines addObject:[NSString stringWithFormat:@"Blocked: %@", gBlockReason]];

    NSDictionary *st = ATNEngineStatus();
    if ([st[@"running"] boolValue]) {
        [lines addObject:[NSString stringWithFormat:@"WireGuard: handshake %@s ago | wgRx %@ B | wgTx %@ B | uptime %@s",
            st[@"handshakeAgeSec"] ?: @-1, st[@"wgRxBytes"] ?: @0, st[@"wgTxBytes"] ?: @0, st[@"uptimeSec"] ?: @0]];
        [lines addObject:[NSString stringWithFormat:@"Proxy: active %@ total %@ failed %@ dnsErr %@ | socks %@ http %@ | redirect %@ webkit %@",
            st[@"active"] ?: @0, st[@"total"] ?: @0, st[@"failed"] ?: @0, st[@"dnsErrors"] ?: @0,
            st[@"socks"] ?: @0, st[@"http"] ?: @0, st[@"redirect"] ?: @0, st[@"webkit"] ?: @0]];
        if (st[@"dnsLookups"]) {
            [lines addObject:[NSString stringWithFormat:@"DNS: lookups %@ | cache hits %@ | not found %@ | failed %@",
                st[@"dnsLookups"], st[@"dnsCacheHits"] ?: @0, st[@"dnsNotFound"] ?: @0, st[@"dnsFailures"] ?: @0]];
        }
        [lines addObject:[NSString stringWithFormat:@"Watchdog: healed %@ | relistens %@ | rebinds %@",
            st[@"healed"] ?: @0, st[@"relistens"] ?: @0, st[@"rebinds"] ?: @0]];
    }

    NSDictionary *c = ATNHookCounters();
    [lines addObject:[NSString stringWithFormat:@"Hooks: configs %@ | sessions %@ | webviews %@ | blocked %@ | rebinds %@",
        c[@"configs"], c[@"sessions"], c[@"webviews"], c[@"blocked"], c[@"rebinds"]]];
    NSDictionary *sk = c[@"socket"];
    if (gSafeMode) [lines addObject:@"SafeMode: yes (previous launches crashed; optional integrations off)"];
    [lines addObject:[NSString stringWithFormat:@"Leak protection: WebRTC %@ (configs %@) | media %@ (assets %@) | streams %@ | json shield %@",
        ATNSettingWebRTCBlock() ? @"blocked" : @"allowed", c[@"webrtc"],
        ATNSettingMediaRouting() ? @"routed" : @"direct", c[@"media"], c[@"streams"], c[@"jsonShielded"]]];
    [lines addObject:[NSString stringWithFormat:@"Extended: %@ | NWContext %@ | WebKit port %@ | sockets %@ (images %@, slots %@, chained %@) redirected %@ tcpBlocked %@ udpBlocked %@",
        ATNSettingExtendedRouting() ? @"on" : @"off", [c[@"privacyContext"] boolValue] ? @"yes" : @"no",
        c[@"webkitPort"], [sk[@"installed"] boolValue] ? @"hooked" : @"off", sk[@"images"], sk[@"slots"],
        sk[@"foreignHooks"], sk[@"redirected"], sk[@"tcpBlocked"], sk[@"udpBlocked"]]];

    for (NSString *k in [extraChecks.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        [lines addObject:[NSString stringWithFormat:@"Check.%@: %@", k, extraChecks[k]]];
    }
    return [lines componentsJoinedByString:@"\n"];
}

#pragma mark - Launch Crash Guard

// Counts launches in quick succession that never became stable (see
// ATNLaunchGuard.h). A file written atomically is used because NSUserDefaults
// persists asynchronously and the write is lost when the process dies right
// away, which is exactly the case this guards against. Without it a crash in
// the constructor would also make the settings screen unreachable.
static const NSInteger kATNCrashedLaunchesBeforeSafeMode = 2;

static NSString *LaunchGuardPath(void) {
    NSString *dir = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
    return dir ? [dir stringByAppendingPathComponent:@"ATN.LaunchGuard"] : nil;
}

static NSString *gGuardBeforeLaunch = nil; // marker as this launch found it
static BOOL gGuardSettled = NO;            // main thread; this launch is no longer counted

static NSInteger ReadAndBumpLaunchGuard(void) {
    NSString *path = LaunchGuardPath();
    if (!path) return 0;
    double now = NSDate.date.timeIntervalSince1970;
    NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
    gGuardBeforeLaunch = text;
    int pending = ATNLaunchGuardPending(text.UTF8String, now);
    char marker[64];
    ATNLaunchGuardFormat(marker, sizeof(marker), pending, now);
    [@(marker) writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    return pending;
}

static void RemoveLaunchGuard(void) {
    gGuardSettled = YES;
    NSString *path = LaunchGuardPath();
    if (path) unlink(path.fileSystemRepresentation);
}

// Takes back only this launch's own count: a background launch that ran fine
// says nothing about earlier crashes, which happened with the UI on screen.
static void UncountLaunch(void) {
    if (gGuardSettled) return;
    gGuardSettled = YES;
    NSString *path = LaunchGuardPath();
    if (!path) return;
    if (gGuardBeforeLaunch.length) {
        [gGuardBeforeLaunch writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    } else {
        unlink(path.fileSystemRepresentation);
    }
}

static void ClearLaunchGuardWhenStable(void) {
    // Launches that never become active are not crashes either: one started
    // in the background (push, background fetch) that is still running a few
    // seconds after launching, or one the user left again at once. Counting
    // them turned on safe mode, which lets sockets and media out from the
    // real IP, although nothing had crashed.
    NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
    __block id launchToken = [nc addObserverForName:@"UIApplicationDidFinishLaunchingNotification"
                                             object:nil
                                              queue:nil
                                         usingBlock:^(NSNotification *n) {
        (void)n;
        if (launchToken) [NSNotificationCenter.defaultCenter removeObserver:launchToken];
        launchToken = nil;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (UIApplication.sharedApplication.applicationState == UIApplicationStateBackground) UncountLaunch();
        });
    }];
    __block id backgroundToken = [nc addObserverForName:@"UIApplicationDidEnterBackgroundNotification"
                                                 object:nil
                                                  queue:nil
                                             usingBlock:^(NSNotification *n) {
        (void)n;
        if (backgroundToken) [NSNotificationCenter.defaultCenter removeObserver:backgroundToken];
        backgroundToken = nil;
        UncountLaunch();
    }];

    __block id token = nil;
    token = [NSNotificationCenter.defaultCenter addObserverForName:@"UIApplicationDidBecomeActiveNotification"
                                                            object:nil
                                                             queue:NSOperationQueue.mainQueue
                                                        usingBlock:^(NSNotification *n) {
        (void)n;
        [NSNotificationCenter.defaultCenter removeObserver:token];
        token = nil;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            RemoveLaunchGuard();
            if (gSafeMode) {
                // Strict users are told plainly: the integrations that keep
                // strict mode's promise for sockets, media and WebRTC are off.
                ATNShowToast(gStrictFailClosed
                    ? @"안전 모드: 이번 실행은 앱 소켓·미디어·WebRTC가 실제 IP로 나갈 수 있습니다"
                    : @"이전 실행이 연속으로 비정상 종료되어 이번 실행은 확장 라우팅 없이 시작했습니다");
            }
        });
    }];
}

#pragma mark - Launch Before First Unlock

// Starts with every route blocked for this launch (in strict mode the
// blackhole proxy; best-effort mode lets traffic through). The reason is
// shown in the settings header.
static void StartBlocked(NSString *reason) {
    gBlockReason = reason;
    gActiveMode = ATNModeWireGuard;
    gBlockTraffic = YES;
    gActive = YES;
    SetTunnelState(ATNTunnelStateBlocked);
    InstallNetworkHooks();
    InstallBlockedSocketHooks();
}

static void ShowToastWhenActive(NSString *message) {
    __block id token = nil;
    token = [NSNotificationCenter.defaultCenter addObserverForName:@"UIApplicationDidBecomeActiveNotification"
                                                            object:nil
                                                             queue:NSOperationQueue.mainQueue
                                                        usingBlock:^(NSNotification *n) {
        (void)n;
        [NSNotificationCenter.defaultCenter removeObserver:token];
        token = nil;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            ATNShowToast(message);
        });
    }];
}

// True when protected data is unavailable: the preferences file exists but
// cannot be opened or, without that file (LiveContainer keeps it
// elsewhere), the Keychain has an AppTunnel item it will not hand out.
static BOOL ProtectedDataLockedAtLaunch(void) {
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier;
    if (bundleID.length) {
        NSString *plist = [NSHomeDirectory() stringByAppendingFormat:@"/Library/Preferences/%@.plist", bundleID];
        int fd = open(plist.fileSystemRepresentation, O_RDONLY);
        if (fd >= 0) {
            close(fd);
            return NO;
        }
        if (errno == EPERM || errno == EACCES) return YES;
    }
    for (NSString *service in @[kVaultService, kProfileService]) {
        NSDictionary *q = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecReturnData: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
        };
        CFTypeRef ref = NULL;
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &ref);
        if (ref) CFRelease(ref);
        if (st == errSecInteractionNotAllowed) return YES;
    }
    return NO;
}

// Before the first unlock after a restart, iOS can launch an app in the
// background (VoIP push, Live Activity, prewarming), and the user may later
// open that same process. Its preferences read as defaults then, "off"
// included, so AppTunnel stayed off for the life of the process and strict
// mode's traffic went out directly. The launch marker says whether this app
// had AppTunnel on: in strict mode such a launch is blocked, otherwise the
// user is told it runs without the tunnel. Either way a restart fixes it.
static void HandleLaunchBeforeFirstUnlock(void) {
    NSData *marker = [NSData dataWithContentsOfFile:LaunchMarkerPath()];
    if (!marker) return;
    if (!ProtectedDataLockedAtLaunch()) {
        UpdateLaunchMarker(NO, NO); // the preferences really say off
        return;
    }
    NSString *mode = [[NSString alloc] initWithData:marker encoding:NSUTF8StringEncoding];
    BOOL basic = [mode isEqualToString:kLaunchMarkerStrictBasic];
    if (!(basic || [mode isEqualToString:kLaunchMarkerStrict]) || !ATNIsSupportedOS()) {
        ShowToastWhenActive(@"재시동 후 첫 잠금 해제 전에 실행돼 이번엔 AppTunnel 없이 동작 중 · 앱을 재시작하세요");
        return;
    }
    gStrictFailClosed = YES;
    gExtendedRouting = !basic;
    ShowToastWhenActive(@"재시동 후 첫 잠금 해제 전에 실행돼 AppTunnel이 연결을 차단 중 · 앱을 재시작하세요");
    StartBlocked(@"기기를 다시 켠 뒤 첫 잠금 해제 전에 실행되어 설정을 읽지 못했습니다.");
}

#pragma mark - Constructor Entrypoint

__attribute__((constructor))
static void ATNEntryPoint(void) {
    @autoreleasepool {
        if ([NSBundle.mainBundle.bundlePath hasSuffix:@".appex"]) return;

        gLaunchNetworkSettings = NetworkSettingsSnapshot();
        gSerialQueue = dispatch_queue_create("com.apptunnel.serial", DISPATCH_QUEUE_SERIAL);
        ATNTriggerInstall();

        if (!ATNSettingEnabled()) {
            HandleLaunchBeforeFirstUnlock();
            return;
        }
        if (!ATNIsSupportedOS()) {
            atomic_store(&gState, ATNTunnelStateUnsupportedOS);
            return;
        }

        gStrictFailClosed = ATNSettingStrictFailClosed();
        UpdateLaunchMarker(YES, gStrictFailClosed);
        gBypassLAN = ATNSettingBypassLAN();
        NSInteger crashedLaunches = ReadAndBumpLaunchGuard();
        gSafeMode = crashedLaunches >= kATNCrashedLaunchesBeforeSafeMode && ATNSettingSafeModeFallback();
        ClearLaunchGuardWhenStable();

        gWebViewProxy = ATNSettingWebViewProxy();
        gExtendedRouting = ATNSettingExtendedRouting() && !gSafeMode;
        gWebRTCBlock = ATNSettingWebRTCBlock();
        gMediaRouting = ATNSettingMediaRouting();
        gDebugLog = ATNSettingDebugLog();
        if (gDebugLog) ATNDebugLogInstall();
        ATNUpdateInstallAutoCheck(); // checks only when the user turned it on

        // A selected profile that is gone or unreadable is a configuration
        // error: block rather than silently fall back to other settings.
        // While the Keychain is still locked (before first unlock) the
        // profile cannot be read yet; the WireGuard path waits for it.
        NSString *pid = SelectedProfileID();
        if (pid) {
            OSStatus pst = errSecSuccess;
            if (!ReadProfile(pid, &pst, NULL) && pst != errSecInteractionNotAllowed) {
                StartBlocked(pst == errSecItemNotFound ? @"선택한 프로필이 삭제되었습니다. 다른 프로필을 고르세요."
                                                       : @"선택한 프로필을 읽을 수 없습니다.");
                return;
            }
        }
        gActiveMode = ATNSettingMode();

        if (![gActiveMode isEqualToString:ATNModeWireGuard]) {
            StartExternalProxyMode();
            return;
        }

        FillRandomHex(gLocalUser);
        FillRandomHex(gLocalPass);
        if (!ReserveLoopbackSocket() && !ReserveLoopbackSocket()) {
            gBlockTraffic = YES;
            gActive = YES;
            SetTunnelState(ATNTunnelStateBlocked);
            InstallNetworkHooks();
            InstallBlockedSocketHooks();
            return;
        }
        if (gExtendedRouting) {
            gAuxFD[0] = ReserveLoopbackListener(AF_INET, &gRedirectPort4);
            gAuxFD[1] = ReserveLoopbackListener(AF_INET6, &gRedirectPort6);
        }
        if (gWebViewProxy) gAuxFD[2] = ReserveLoopbackListener(AF_INET, &gWebKitPort);
        if (gMediaRouting && !gSafeMode) gAuxFD[3] = ReserveLoopbackListener(AF_INET, &gMediaPort);
        // NSStream/CFStream sockets: SOCKS5 to the authenticated main listener.
        gStreamSOCKSConfig = @{
            NSStreamSOCKSProxyHostKey: @"127.0.0.1",
            NSStreamSOCKSProxyPortKey: @(gLocalPort),
            NSStreamSOCKSProxyVersionKey: NSStreamSOCKSProxyVersion5,
            NSStreamSOCKSProxyUserKey: @(gLocalUser),
            NSStreamSOCKSProxyPasswordKey: @(gLocalPass),
        };

        gActive = YES;
        SetTunnelState(ATNTunnelStateStarting);
        InstallNetworkHooks();
        if (gExtendedRouting) {
            // A missing listener (port 0) makes the policy block that family
            // in strict mode and pass it in best-effort mode.
            ATNSocketHooksSetStreamConfigurator(ATNApplyCFStreamProxy);
            ATNSocketHooksInstall(gRedirectPort4, gRedirectPort6, gStrictFailClosed, gBypassLAN);
            ATNSocketHooksSetBlockSTUN(gWebRTCBlock);
        }

        // For libraries that read the environment (libcurl, gRPC, Dart).
        // Clients send plain http:// requests to a proxy as "GET http://..."
        // instead of CONNECT, which the local listener answers with 405, so
        // with http_proxy set every such request failed. The socket hooks
        // route those connections when they are installed; without them it
        // stays set, because a refused request is better than a direct one.
        // Another scheme is no way out: Dart ignores it and httpx refuses to
        // start with socks5h.
        char envProxy[128];
        snprintf(envProxy, sizeof(envProxy), "http://%s:%s@127.0.0.1:%d", gLocalUser, gLocalPass, gLocalPort);
        if (gExtendedRouting && gRedirectPort4 > 0) {
            unsetenv("http_proxy");
        } else {
            setenv("http_proxy", envProxy, 1);
        }
        setenv("https_proxy", envProxy, 1);
        if (gBypassLAN) {
            setenv("no_proxy", "localhost,127.0.0.1,::1,.local,home.arpa", 1);
        } else {
            unsetenv("no_proxy");
        }

        ObserveAppLifecycle();
        StartWGEngineAsync();
    }
}
