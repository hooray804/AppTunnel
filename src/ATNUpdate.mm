// Optional update check (off by default): reads the Version field of the
// control file on the repository's main branch and compares it with this
// build. Only the version string is downloaded; nothing is sent besides
// the request itself, which goes through the app's tunnel or proxy like
// any other request.

#import "ATNCore.h"
#import "ATNTriggerManager.h"
#import "ATNVersion.h"

#import <UIKit/UIKit.h>

NSString *const ATNReleasesURL = @"https://github.com/hooray804/AppTunnel/releases/latest";

static NSString *const kControlURL = @"https://raw.githubusercontent.com/hooray804/AppTunnel/refs/heads/main/control";
static NSString *const kStateKey = @"AppTunnelUpdateState"; // {latest, checkedAt, attemptAt, notified}
static const NSTimeInterval kCheckInterval = 24 * 60 * 60;
static const NSTimeInterval kRetryInterval = 60 * 60;
static const NSUInteger kMaxControlBytes = 64 * 1024;

static BOOL gChecking = NO; // main thread only

static NSDictionary *LoadState(void) {
    id d = [NSUserDefaults.standardUserDefaults objectForKey:kStateKey];
    return [d isKindOfClass:NSDictionary.class] ? d : @{};
}

static void SaveState(NSDictionary *changes) {
    NSMutableDictionary *d = [LoadState() mutableCopy];
    [d addEntriesFromDictionary:changes];
    [NSUserDefaults.standardUserDefaults setObject:d forKey:kStateKey];
}

NSString *ATNUpdateLatestVersion(void) {
    id v = LoadState()[@"latest"];
    return [v isKindOfClass:NSString.class] && [v length] ? v : nil;
}

NSDate *ATNUpdateLastChecked(void) {
    id t = LoadState()[@"checkedAt"];
    return [t isKindOfClass:NSNumber.class] ? [NSDate dateWithTimeIntervalSince1970:[t doubleValue]] : nil;
}

BOOL ATNUpdateAvailable(void) {
    NSString *latest = ATNUpdateLatestVersion();
    return latest && ATNVersionCompare(latest.UTF8String, ATNVersionString.UTF8String) > 0;
}

void ATNCheckForUpdate(void (^completion)(NSString *latest, NSString *error)) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gChecking) {
            if (completion) completion(nil, @"이미 확인 중입니다.");
            return;
        }
        gChecking = YES;
        SaveState(@{@"attemptAt": @(NSDate.date.timeIntervalSince1970)});

        NSURLSessionConfiguration *cfg = NSURLSessionConfiguration.ephemeralSessionConfiguration;
        cfg.timeoutIntervalForRequest = 15;
        cfg.timeoutIntervalForResource = 30;
        cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];
        NSURLRequest *req = [NSURLRequest requestWithURL:[NSURL URLWithString:kControlURL]];
        NSURLSessionDataTask *task = [session dataTaskWithRequest:req
                                                completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSString *latest = nil;
            NSString *problem = nil;
            NSInteger status = [resp isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
            if (err) {
                problem = @"서버에 연결하지 못했습니다.";
            } else if (status != 200) {
                problem = [NSString stringWithFormat:@"서버 응답 오류 (HTTP %ld)", (long)status];
            } else if (data.length == 0 || data.length > kMaxControlBytes) {
                problem = @"버전 정보를 읽지 못했습니다.";
            } else {
                char version[64];
                if (ATNParseControlVersion((const char *)data.bytes, data.length, version, sizeof(version))) {
                    latest = [NSString stringWithUTF8String:version];
                } else {
                    problem = @"버전 정보를 읽지 못했습니다.";
                }
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                gChecking = NO;
                if (latest) {
                    SaveState(@{@"latest": latest, @"checkedAt": @(NSDate.date.timeIntervalSince1970)});
                }
                if (completion) completion(latest, problem);
            });
        }];
        [task resume];
        [session finishTasksAndInvalidate];
    });
}

static BOOL gAutoScheduled = NO; // main thread only

static BOOL CheckDue(void) {
    NSDictionary *st = LoadState();
    NSTimeInterval now = NSDate.date.timeIntervalSince1970;
    return now - [st[@"checkedAt"] doubleValue] >= kCheckInterval &&
           now - [st[@"attemptAt"] doubleValue] >= kRetryInterval;
}

// Only through a working tunnel or proxy: before the tunnel is up the
// request would sit on the local proxy until it timed out, and if the
// tunnel failed with strict mode off it would go out directly. Skipping
// records no attempt, so the next activation tries again.
static BOOL TunnelReady(void) {
    ATNTunnelState st = ATNCurrentState();
    return st == ATNTunnelStateRunning || st == ATNTunnelStateExternalProxy;
}

static BOOL AppIsActive(void) {
    return UIApplication.sharedApplication.applicationState == UIApplicationStateActive;
}

// Announces a newer version once, and only while the app is on screen; a
// version found while it was in the background is announced at the next
// activation.
static void AnnounceIfNeeded(void) {
    NSString *latest = ATNUpdateLatestVersion();
    if (!latest || !ATNUpdateAvailable() || !AppIsActive()) return;
    if ([LoadState()[@"notified"] isEqual:latest]) return;
    SaveState(@{@"notified": latest});
    ATNShowToast([NSString stringWithFormat:@"AppTunnel %@ 업데이트가 있습니다 · 설정 > 정보", latest]);
}

static void AutoCheckOnActivation(void) {
    if (!ATNSettingUpdateCheck()) return;
    AnnounceIfNeeded();
    if (gAutoScheduled || gChecking || !CheckDue()) return;
    gAutoScheduled = YES; // one pending check however often the app is activated
    // A few seconds later: the app's own launch requests come first.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        gAutoScheduled = NO;
        if (!ATNSettingUpdateCheck() || gChecking || !CheckDue() || !TunnelReady() || !AppIsActive()) return;
        ATNCheckForUpdate(^(NSString *latest, NSString *error) {
            (void)latest;
            (void)error;
            AnnounceIfNeeded();
        });
    });
}

void ATNUpdateInstallAutoCheck(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        [NSNotificationCenter.defaultCenter addObserverForName:@"UIApplicationDidBecomeActiveNotification"
                                                        object:nil
                                                         queue:NSOperationQueue.mainQueue
                                                    usingBlock:^(NSNotification *n) {
            (void)n;
            AutoCheckOnActivation();
        }];
    });
}
