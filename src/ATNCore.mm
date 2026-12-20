#import "ATNCore.h"
#import "ATNEngineBridge.h"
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
#define ATN_VERSION "1.0.0"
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

static BOOL BoolPref(NSString *key, BOOL defaultVal) {
    id v = LoadPrefs()[key];
    return v != nil ? [v boolValue] : defaultVal;
}

BOOL ATNSettingEnabled(void) { return BoolPref(@"enabled", NO); }
void ATNSetSettingEnabled(BOOL enabled) { SavePref(@"enabled", @(enabled)); }

BOOL ATNSettingWebViewProxy(void) { return BoolPref(@"webViewProxy", YES); }
void ATNSetSettingWebViewProxy(BOOL enabled) { SavePref(@"webViewProxy", @(enabled)); }

BOOL ATNSettingBypassLAN(void) { return BoolPref(@"bypassLAN", YES); }
void ATNSetSettingBypassLAN(BOOL enabled) { SavePref(@"bypassLAN", @(enabled)); }

BOOL ATNSettingStrictFailClosed(void) { return BoolPref(@"strictFailClosed", YES); }
void ATNSetSettingStrictFailClosed(BOOL enabled) { SavePref(@"strictFailClosed", @(enabled)); }

BOOL ATNSettingExtendedRouting(void) { return BoolPref(@"extendedRouting", YES); }
void ATNSetSettingExtendedRouting(BOOL enabled) { SavePref(@"extendedRouting", @(enabled)); }

BOOL ATNSettingWebRTCBlock(void) { return BoolPref(@"webRTCBlock", YES); }
void ATNSetSettingWebRTCBlock(BOOL enabled) { SavePref(@"webRTCBlock", @(enabled)); }
BOOL ATNSettingMediaRouting(void) { return BoolPref(@"mediaRouting", YES); }
void ATNSetSettingMediaRouting(BOOL enabled) { SavePref(@"mediaRouting", @(enabled)); }

BOOL ATNSettingFloatingButton(void) { return BoolPref(@"floatingButton", NO); }
void ATNSetSettingFloatingButton(BOOL enabled) {
    SavePref(@"floatingButton", @(enabled));
    ATNTriggerSetFloatingVisible(enabled);
}

NSString *ATNSettingMode(void) {
    NSString *m = LoadPrefs()[@"mode"];
    if ([m isEqualToString:ATNModeHTTP] || [m isEqualToString:ATNModeHTTPS] || [m isEqualToString:ATNModeSOCKS5]) {
        return m;
    }
    return ATNModeWireGuard;
}

NSDictionary<NSString *, NSString *> *ATNSettingProxyServer(void) {
    NSDictionary *d = LoadPrefs();
    NSString *host = [d[@"host"] isKindOfClass:NSString.class] ? d[@"host"] : @"";
    NSString *port = [d[@"port"] isKindOfClass:NSString.class] ? d[@"port"] : @"";
    NSString *user = [d[@"username"] isKindOfClass:NSString.class] ? d[@"username"] : @"";
    return @{@"host": host, @"port": port, @"username": user};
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
    } mutableCopy];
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

BOOL ATNHasStoredProxyPassword(void) {
    return VaultReadString(kVaultProxyPassAccount, NULL).length > 0;
}

BOOL ATNHasStoredWGConfig(void) {
    return VaultReadString(kVaultWGAccount, NULL).length > 0;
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

BOOL ATNImportWGConfig(NSString *confText, NSString **errorOut) {
    if (!ATNInspectWGConfig(confText, errorOut)) return NO;
    OSStatus st = VaultWrite(kVaultWGAccount, [confText dataUsingEncoding:NSUTF8StringEncoding]);
    if (st != errSecSuccess) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"키체인 저장 오류 (%d)", (int)st];
        return NO;
    }
    BumpSecretsRevision();
    return YES;
}

BOOL ATNDeleteWGConfig(NSString **errorOut) {
    OSStatus st = SecItemDelete((__bridge CFDictionaryRef)VaultQuery(kVaultWGAccount));
    if (st != errSecSuccess && st != errSecItemNotFound) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"키체인 삭제 오류 (%d)", (int)st];
        return NO;
    }
    if (st == errSecSuccess) BumpSecretsRevision();
    if ([ATNSettingMode() isEqualToString:ATNModeWireGuard]) {
        ATNSetSettingEnabled(NO);
    }
    return YES;
}

NSDictionary *ATNStoredWGConfigSummary(void) {
    NSString *raw = VaultReadString(kVaultWGAccount, NULL);
    return raw.length ? ATNInspectWGConfig(raw, NULL) : nil;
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

BOOL ATNSaveConnectionSettings(NSString *mode,
                               NSString *host,
                               NSString *port,
                               NSString *username,
                               NSString *password,
                               NSString **errorOut) {
    if ([mode isEqualToString:ATNModeWireGuard]) {
        if (!ATNHasStoredWGConfig()) {
            if (errorOut) *errorOut = @"먼저 WireGuard .conf 프로필을 가져오세요.";
            return NO;
        }
        SavePref(@"mode", ATNModeWireGuard);
        return YES;
    }
    NSString *h = [host stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSString *p = [port stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSString *u = username ?: @"";
    if (!ValidateProxyServer(mode, h, p, u, errorOut)) return NO;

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
// LAN names only when LAN bypass is on.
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
        NSString *cookie = nil;
        id cookies = [options isKindOfClass:NSDictionary.class] ? options[@"AVURLAssetHTTPCookiesKey"] : nil;
        if ([cookies isKindOfClass:NSArray.class] && [(NSArray *)cookies count]) {
            cookie = [NSHTTPCookie requestHeaderFieldsWithCookies:cookies][@"Cookie"];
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
        NSString *conf = VaultReadString(kVaultWGAccount, &vaultSt);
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

static void StartExternalProxyMode(void) {
    gActive = YES;
    NSDictionary *srv = ATNSettingProxyServer();
    NSString *host = srv[@"host"], *port = srv[@"port"], *user = srv[@"username"], *pass = nil;
    if (!ValidateProxyServer(gActiveMode, host, port, user, NULL)) {
        gBlockTraffic = YES;
    }
    if (!gBlockTraffic && user.length) {
        OSStatus st = errSecSuccess;
        pass = VaultReadString(kVaultProxyPassAccount, &st);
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

// Counts launches that never stayed active for a few seconds. A file written
// atomically is used because NSUserDefaults persists asynchronously and the
// write is lost when the process dies right away, which is exactly the case
// this guards against. Without it a crash in the constructor would also make
// the settings screen unreachable.
static const NSInteger kATNCrashedLaunchesBeforeSafeMode = 2;

static NSString *LaunchGuardPath(void) {
    NSString *dir = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
    return dir ? [dir stringByAppendingPathComponent:@"ATN.LaunchGuard"] : nil;
}

static NSInteger ReadAndBumpLaunchGuard(void) {
    NSString *path = LaunchGuardPath();
    if (!path) return 0;
    NSInteger pending = [[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL] integerValue];
    if (pending < 0) pending = 0;
    [[NSString stringWithFormat:@"%ld", (long)(pending + 1)] writeToFile:path
                                                              atomically:YES
                                                                encoding:NSUTF8StringEncoding
                                                                   error:NULL];
    return pending;
}

static void ClearLaunchGuardWhenStable(void) {
    __block id token = nil;
    token = [NSNotificationCenter.defaultCenter addObserverForName:@"UIApplicationDidBecomeActiveNotification"
                                                            object:nil
                                                             queue:NSOperationQueue.mainQueue
                                                        usingBlock:^(NSNotification *n) {
        (void)n;
        [NSNotificationCenter.defaultCenter removeObserver:token];
        token = nil;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString *path = LaunchGuardPath();
            if (path) [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
            if (gSafeMode) {
                ATNShowToast(@"이전 실행이 연속으로 비정상 종료되어 이번 실행은 확장 라우팅 없이 시작했습니다");
            }
        });
    }];
}

#pragma mark - Constructor Entrypoint

__attribute__((constructor))
static void ATNEntryPoint(void) {
    @autoreleasepool {
        if ([NSBundle.mainBundle.bundlePath hasSuffix:@".appex"]) return;

        gLaunchNetworkSettings = NetworkSettingsSnapshot();
        gSerialQueue = dispatch_queue_create("com.apptunnel.serial", DISPATCH_QUEUE_SERIAL);
        ATNTriggerInstall();

        if (!ATNSettingEnabled()) return;
        if (!ATNIsSupportedOS()) {
            atomic_store(&gState, ATNTunnelStateUnsupportedOS);
            return;
        }

        gStrictFailClosed = ATNSettingStrictFailClosed();
        gBypassLAN = ATNSettingBypassLAN();
        gSafeMode = ReadAndBumpLaunchGuard() >= kATNCrashedLaunchesBeforeSafeMode;
        ClearLaunchGuardWhenStable();

        gWebViewProxy = ATNSettingWebViewProxy();
        gExtendedRouting = ATNSettingExtendedRouting() && !gSafeMode;
        gWebRTCBlock = ATNSettingWebRTCBlock();
        gMediaRouting = ATNSettingMediaRouting();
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

        char envProxy[128];
        snprintf(envProxy, sizeof(envProxy), "http://%s:%s@127.0.0.1:%d", gLocalUser, gLocalPass, gLocalPort);
        setenv("http_proxy", envProxy, 1);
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
