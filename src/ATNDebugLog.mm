// Debug connection log: off by default, in memory only, this launch only.
//
// Two sources are merged for display:
//  - URL: every NSURLSession task the app starts (full URL and method),
//    captured by wrapping -resume on the session task classes.
//  - Connections: what the WireGuard engine relayed (host, port, TLS server
//    name, plain-HTTP and media URLs, timing, bytes), from ATN_GetConnLog.
// HTTPS paths are encrypted, so for connections the log shows hosts only.

#import "ATNCore.h"
#import "ATNEngineBridge.h"

#import <objc/runtime.h>
#import <os/lock.h>
#import <limits.h>

static const NSUInteger kATNURLLogCapacity = 2000;

static os_unfair_lock gURLLock = OS_UNFAIR_LOCK_INIT;
static NSMutableArray<NSDictionary *> *gURLLog;
static NSUInteger gURLDropped = 0;
static char kATNLoggedKey;

static void ATNRecordTask(id task) {
    if (![task isKindOfClass:NSURLSessionTask.class]) return;
    if (objc_getAssociatedObject(task, &kATNLoggedKey)) return; // resume after suspend, or a subclass calling super
    objc_setAssociatedObject(task, &kATNLoggedKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSURLRequest *req = nil;
    @try {
        req = [(NSURLSessionTask *)task currentRequest] ?: [(NSURLSessionTask *)task originalRequest];
    } @catch (__unused NSException *e) {
        return;
    }
    NSString *url = req.URL.absoluteString;
    if (!url.length) return;
    if (url.length > 2048) url = [[url substringToIndex:2048] stringByAppendingString:@"…"];
    NSString *method = req.HTTPMethod.length ? req.HTTPMethod : @"GET";
    NSString *kind = @"";
    if ([task isKindOfClass:NSURLSessionWebSocketTask.class]) kind = @"WebSocket";
    else if ([task isKindOfClass:NSURLSessionDownloadTask.class]) kind = @"download";
    else if ([task isKindOfClass:NSURLSessionUploadTask.class]) kind = @"upload";
    NSDictionary *entry = @{@"t": @(NSDate.date.timeIntervalSince1970), @"method": method, @"url": url, @"kind": kind};
    os_unfair_lock_lock(&gURLLock);
    if (!gURLLog) gURLLog = [NSMutableArray array];
    [gURLLog addObject:entry];
    if (gURLLog.count > kATNURLLogCapacity) {
        [gURLLog removeObjectsInRange:NSMakeRange(0, gURLLog.count - kATNURLLogCapacity)];
        gURLDropped++;
    }
    os_unfair_lock_unlock(&gURLLock);
}

// Wraps -resume where cls itself implements it (not inherited), keeping
// that class's original implementation.
static void WrapResume(Class cls, NSMutableSet<NSString *> *done) {
    NSString *name = NSStringFromClass(cls);
    if (!name || [done containsObject:name]) return;
    [done addObject:name];
    unsigned int count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    Method resume = NULL;
    for (unsigned int i = 0; i < count; i++) {
        if (method_getName(methods[i]) == @selector(resume)) {
            resume = methods[i];
            break;
        }
    }
    free(methods);
    if (!resume) return;
    typedef void (*ResumeFn)(id, SEL);
    ResumeFn orig = (ResumeFn)method_getImplementation(resume);
    IMP wrapped = imp_implementationWithBlock(^(id task) {
        ATNRecordTask(task);
        orig(task, @selector(resume));
    });
    method_setImplementation(resume, wrapped);
}

void ATNDebugLogInstall(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        @try {
            // The concrete task classes are private and differ by task type and
            // iOS version, so they are found from sample tasks that are never
            // resumed; the session has no delegate and is discarded.
            NSURLSession *session = [NSURLSession sessionWithConfiguration:NSURLSessionConfiguration.ephemeralSessionConfiguration];
            NSURL *url = [NSURL URLWithString:@"https://apptunnel.invalid/"];
            NSURLRequest *req = [NSURLRequest requestWithURL:url];
            NSMutableArray *samples = [NSMutableArray array];
            [samples addObject:[session dataTaskWithURL:url]];
            [samples addObject:[session uploadTaskWithRequest:req fromData:[NSData data]]];
            [samples addObject:[session downloadTaskWithURL:url]];
            [samples addObject:[session webSocketTaskWithURL:[NSURL URLWithString:@"wss://apptunnel.invalid/"]]];
            NSMutableSet<NSString *> *done = [NSMutableSet set];
            for (NSURLSessionTask *t in samples) {
                for (Class c = object_getClass(t); c && c != NSObject.class; c = class_getSuperclass(c)) {
                    WrapResume(c, done);
                }
            }
            [session invalidateAndCancel];
        } @catch (__unused NSException *e) {
        }
    });
}

static NSDictionary *EngineLog(BOOL countOnly) {
    if (![ATNActiveMode() isEqualToString:ATNModeWireGuard]) return nil;
    char *raw = ATN_GetConnLog(countOnly ? ULLONG_MAX : 0);
    if (!raw) return nil;
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    ATN_FreeString(raw);
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class] ? obj : nil;
}

static NSString *FormatBytes(long long b) {
    if (b < 1024) return [NSString stringWithFormat:@"%lldB", b];
    if (b < 1024 * 1024) return [NSString stringWithFormat:@"%.1fKB", b / 1024.0];
    return [NSString stringWithFormat:@"%.1fMB", b / (1024.0 * 1024.0)];
}

static NSString *FormatMs(long long ms) {
    return ms < 1000 ? [NSString stringWithFormat:@"%lldms", ms] : [NSString stringWithFormat:@"%.1fs", ms / 1000.0];
}

static NSString *SourceTitle(NSString *src) {
    if ([src isEqualToString:@"app"]) return @"앱";
    if ([src isEqualToString:@"webview"]) return @"웹뷰";
    if ([src isEqualToString:@"socket"]) return @"소켓";
    if ([src isEqualToString:@"media"]) return @"미디어";
    return src ?: @"?";
}

static NSString *Str(id v) { return [v isKindOfClass:NSString.class] ? v : @""; }

NSUInteger ATNDebugLogCount(void) {
    os_unfair_lock_lock(&gURLLock);
    NSUInteger n = gURLLog.count;
    os_unfair_lock_unlock(&gURLLock);
    id engine = EngineLog(YES)[@"count"];
    return n + ([engine isKindOfClass:NSNumber.class] ? [engine unsignedIntegerValue] : 0);
}

NSString *ATNDebugLogText(void) {
    os_unfair_lock_lock(&gURLLock);
    NSArray<NSDictionary *> *urls = [gURLLog copy] ?: @[];
    NSUInteger dropped = gURLDropped;
    os_unfair_lock_unlock(&gURLLock);
    NSArray *engine = EngineLog(NO)[@"entries"];
    if (![engine isKindOfClass:NSArray.class]) engine = @[];

    NSMutableArray<NSDictionary *> *rows = [NSMutableArray array]; // {t, line}
    for (NSDictionary *u in urls) {
        NSString *kind = Str(u[@"kind"]);
        NSString *line = [NSString stringWithFormat:@"URL     %@ %@%@", u[@"method"], u[@"url"],
                          kind.length ? [NSString stringWithFormat:@"  (%@)", kind] : @""];
        [rows addObject:@{@"t": u[@"t"], @"line": line}];
    }
    for (NSDictionary *e in engine) {
        if (![e isKindOfClass:NSDictionary.class]) continue;
        NSString *src = Str(e[@"src"]);
        NSMutableString *line = [NSMutableString stringWithFormat:@"%-6@  ", SourceTitle(src)];
        NSString *url = Str(e[@"url"]);
        if ([src isEqualToString:@"media"] && url.length) {
            [line appendString:url];
        } else {
            NSString *host = Str(e[@"host"]);
            BOOL v6 = [host containsString:@":"];
            [line appendFormat:v6 ? @"[%@]:%@" : @"%@:%@", host, e[@"port"] ?: @0];
            NSString *sni = Str(e[@"sni"]);
            if (sni.length && ![sni isEqualToString:host]) [line appendFormat:@" (%@)", sni];
            if (url.length) [line appendFormat:@"  %@", url];
        }
        NSString *err = Str(e[@"err"]);
        long long status = [e[@"status"] longLongValue];
        if (err.length) {
            [line appendFormat:@"  → 실패: %@", err];
        } else {
            if (status) [line appendFormat:@"  → %lld", status];
            if ([e[@"open"] boolValue]) {
                [line appendFormat:@"  · 연결 %@ · 진행 중", FormatMs([e[@"dialMs"] longLongValue])];
            } else {
                [line appendFormat:@"  · %@", FormatMs([e[@"durMs"] longLongValue])];
            }
            long long up = [e[@"up"] longLongValue], down = [e[@"down"] longLongValue];
            if (up || down) [line appendFormat:@" · ↑%@ ↓%@", FormatBytes(up), FormatBytes(down)];
        }
        [rows addObject:@{@"t": @([e[@"t"] doubleValue] / 1000.0), @"line": line}];
    }
    [rows sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [b[@"t"] compare:a[@"t"]]; // newest first
    }];

    NSDateFormatter *fmt = [NSDateFormatter new];
    fmt.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    fmt.dateFormat = @"HH:mm:ss.SSS";

    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"AppTunnel 연결 기록 · %@ · %@\n", NSBundle.mainBundle.bundleIdentifier ?: @"?", ATNVersionDisplayString()];
    [out appendFormat:@"항목 %lu개 (최신순) · 이번 실행 동안만 메모리에 보관\n", (unsigned long)rows.count];
    if (dropped) [out appendString:@"오래된 URL 항목 일부는 용량 제한으로 지워졌습니다.\n"];
    [out appendString:@"• URL: 앱이 NSURLSession으로 요청한 전체 주소\n"
                      @"• 앱/웹뷰/소켓/미디어: 터널로 나간 연결. HTTPS는 암호화되어 도메인(괄호 안 SNI)까지만 보입니다.\n"
                      @"• 주소에 로그인 토큰 등이 들어 있을 수 있으니 공유할 때 주의하세요.\n\n"];
    if (!rows.count) [out appendString:@"(아직 기록이 없습니다)\n"];
    for (NSDictionary *r in rows) {
        NSDate *d = [NSDate dateWithTimeIntervalSince1970:[r[@"t"] doubleValue]];
        [out appendFormat:@"%@  %@\n", [fmt stringFromDate:d], r[@"line"]];
    }
    return out;
}

void ATNDebugLogClear(void) {
    os_unfair_lock_lock(&gURLLock);
    [gURLLog removeAllObjects];
    gURLDropped = 0;
    os_unfair_lock_unlock(&gURLLock);
    if ([ATNActiveMode() isEqualToString:ATNModeWireGuard]) ATN_ClearConnLog();
}
