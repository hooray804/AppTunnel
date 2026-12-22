#import "ATNTriggerManager.h"
#import "ATNCore.h"
#import "ATNSettingsViewController.h"

#import "ATNVolumeSequence.h"

#import <AVFoundation/AVFoundation.h>
#import <QuartzCore/QuartzCore.h>

static void *kATNVolumeKVOContext = &kATNVolumeKVOContext;

static UIWindow *ATNFindKeyWindow(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        if (ws.activationState != UISceneActivationStateForegroundActive &&
            ws.activationState != UISceneActivationStateForegroundInactive) {
            continue;
        }
        for (UIWindow *w in ws.windows) {
            if (w.isKeyWindow && !w.isHidden) return w;
        }
        for (UIWindow *w in ws.windows) {
            if (!w.isHidden && w.windowLevel == UIWindowLevelNormal) return w;
        }
    }
    return nil;
}

@interface ATNTriggerHost : NSObject {
    ATNVolumeSequence _sequence;
}
@property(nonatomic, strong, nullable) UIButton *floatingPill;
@property(nonatomic, strong, nullable) UIView *statusDot;
@property(nonatomic) BOOL volumeObserverInstalled;
@property(nonatomic) float lastNotifiedVolume;
@property(nonatomic) CFTimeInterval lastKVOEventAt;
@property(nonatomic) BOOL waitingForOtherAudio; // shortcut off while another app plays
@end

@implementation ATNTriggerHost

+ (instancetype)shared {
    static ATNTriggerHost *inst = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        inst = [ATNTriggerHost new];
        inst.lastNotifiedVolume = -1.0f;
        ATNVolumeSequenceReset(&inst->_sequence);
    });
    return inst;
}

// Volume button presses reach us through two channels: KVO on
// AVAudioSession.outputVolume and the system volume notification. Each
// channel derives the direction from its own previous value, and the
// sequence matcher collapses duplicates (see ATNVolumeSequence.c). Mixing
// both channels into one "last volume", as before, let a late notification
// be replayed as an extra press (one up/down pair could open the settings)
// or a duplicate reset an attempt in progress.
- (void)ensureVolumeObserver {
    AVAudioSession *session = AVAudioSession.sharedInstance;
    if (!self.volumeObserverInstalled) {
        self.volumeObserverInstalled = YES;
        [session addObserver:self
                  forKeyPath:@"outputVolume"
                     options:NSKeyValueObservingOptionNew | NSKeyValueObservingOptionOld
                     context:kATNVolumeKVOContext];
        NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
        [nc addObserver:self selector:@selector(handleSystemVolumeNotification:) name:@"SystemVolumeDidChange" object:nil];
        [nc addObserver:self selector:@selector(handleSystemVolumeNotification:) name:@"AVSystemController_SystemVolumeDidChangeNotification" object:nil];
    }

    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive) return;
    // Buttons only change the media volume (and so outputVolume) while an
    // audio session is active. Activate only a mixable session: activating
    // a non-mixable category the app chose would stop other apps' audio.
    NSString *category = session.category;
    // An app that never chose a category has SoloAmbient, which silences other
    // apps when it plays a sound; Ambient mixes instead. In an app that does
    // not use AppTunnel, leave that alone while another app is playing: the
    // shortcut can wait until the music stops, the app's behavior must not
    // change. With nothing else playing the two sound the same.
    self.waitingForOtherAudio = NO;
    if ([category isEqualToString:AVAudioSessionCategorySoloAmbient]) {
        if (!ATNSettingEnabled() && session.isOtherAudioPlaying) {
            self.waitingForOtherAudio = YES;
            return;
        }
        if ([session setCategory:AVAudioSessionCategoryAmbient
                     withOptions:AVAudioSessionCategoryOptionMixWithOthers
                           error:nil]) {
            category = AVAudioSessionCategoryAmbient;
        }
    }
    BOOL mixable = [category isEqualToString:AVAudioSessionCategoryAmbient] ||
                   (session.categoryOptions & AVAudioSessionCategoryOptionMixWithOthers);
    if (mixable) [session setActive:YES error:nil];
}

- (void)resetSequence {
    ATNVolumeSequenceReset(&_sequence);
}

- (void)feedVolumeDirection:(int)dir at:(CFTimeInterval)t {
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive) {
        [self resetSequence];
        return;
    }
    if (ATNVolumeSequenceFeed(&_sequence, dir, t)) {
        UIImpactFeedbackGenerator *haptic = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium];
        [haptic impactOccurred];
        ATNPresentSettings();
    }
}

static int ATNVolumeDirection(float from, float to) {
    float delta = to - from;
    if (delta > 0.001f) return 1;
    if (delta < -0.001f) return -1;
    return 0;
}

- (void)handleSystemVolumeNotification:(NSNotification *)note {
    NSDictionary *info = note.userInfo;
    if (![info isKindOfClass:NSDictionary.class]) return;
    NSString *reason = info[@"Reason"] ?: info[@"AVSystemController_AudioVolumeChangeReasonNotificationParameter"];
    if ([reason isKindOfClass:NSString.class] && ![reason isEqualToString:@"ExplicitVolumeChange"]) return;
    NSNumber *volNum = info[@"Volume"] ?: info[@"AVSystemController_AudioVolumeNotificationParameter"];
    if (![volNum isKindOfClass:NSNumber.class]) return;
    float vol = volNum.floatValue;
    CFTimeInterval t = CACurrentMediaTime();
    dispatch_async(dispatch_get_main_queue(), ^{
        float prev = self.lastNotifiedVolume;
        self.lastNotifiedVolume = vol;
        int dir = prev >= 0.0f ? ATNVolumeDirection(prev, vol) : 0;
        BOOL atBound = dir == 0 && (vol >= 0.999f || vol <= 0.001f);
        // KVO cannot see a press at the top or bottom of the range (the
        // volume does not change); only the notification reports it.
        if (atBound) dir = vol >= 0.999f ? 1 : -1;
        // While KVO is delivering, it already covers every in-range press;
        // using the notification too would only add late duplicates.
        BOOL kvoAlive = self.lastKVOEventAt > 0 && t - self.lastKVOEventAt < 5.0;
        if (kvoAlive && !atBound) return;
        [self feedVolumeDirection:dir at:t];
    });
}

- (void)observeValueForKeyPath:(NSString *)keyPath
                      ofObject:(id)object
                        change:(NSDictionary<NSKeyValueChangeKey, id> *)change
                       context:(void *)context {
    if (context != kATNVolumeKVOContext) {
        [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
        return;
    }
    NSNumber *newVal = change[NSKeyValueChangeNewKey];
    NSNumber *oldVal = change[NSKeyValueChangeOldKey];
    if (![newVal isKindOfClass:NSNumber.class] || ![oldVal isKindOfClass:NSNumber.class]) return;
    int dir = ATNVolumeDirection(oldVal.floatValue, newVal.floatValue);
    if (dir == 0) return;
    CFTimeInterval t = CACurrentMediaTime(); // KVO may fire on any thread
    dispatch_async(dispatch_get_main_queue(), ^{
        self.lastKVOEventAt = t;
        [self feedVolumeDirection:dir at:t];
    });
}

- (void)attachToCurrentWindow {
    [self ensureVolumeObserver];

    UIWindow *win = ATNFindKeyWindow();
    if (!win) return;

    [self updateFloatingPillVisibility:ATNSettingFloatingButton() inWindow:win];

    static NSString *const kHintShownKey = @"ATN.FirstLaunchHintShown.v2";
    if (![NSUserDefaults.standardUserDefaults boolForKey:kHintShownKey]) {
        [NSUserDefaults.standardUserDefaults setBool:YES forKey:kHintShownKey];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            ATNShowToast(self.waitingForOtherAudio
                ? @"음악을 멈추고 앱으로 돌아온 뒤 볼륨 업·다운·업·다운을 누르면 AppTunnel 설정이 열립니다"
                : @"볼륨 업·다운·업·다운으로 AppTunnel 설정을 열 수 있습니다");
        });
    }
}

- (void)clampPillToBounds:(UIView *)superview animated:(BOOL)animated {
    UIView *v = self.floatingPill;
    if (!v || !superview) return;
    CGRect bounds = superview.bounds;
    if (CGRectGetWidth(bounds) <= 0 || CGRectGetHeight(bounds) <= 0) return;
    UIEdgeInsets safe = superview.safeAreaInsets;
    CGFloat halfW = CGRectGetWidth(v.bounds) * 0.5;
    CGFloat halfH = CGRectGetHeight(v.bounds) * 0.5;
    CGFloat targetX = (v.center.x < CGRectGetMidX(bounds))
        ? (safe.left + halfW + 10.0)
        : (CGRectGetWidth(bounds) - safe.right - halfW - 10.0);
    CGFloat minY = safe.top + halfH + 12.0;
    CGFloat maxY = MAX(minY, CGRectGetHeight(bounds) - safe.bottom - halfH - 12.0);
    CGFloat targetY = MAX(minY, MIN(maxY, v.center.y));
    CGPoint target = CGPointMake(targetX, targetY);
    if (animated) {
        [UIView animateWithDuration:0.25 delay:0 options:UIViewAnimationOptionCurveEaseOut animations:^{
            v.center = target;
        } completion:nil];
    } else {
        v.center = target;
    }
}

- (void)updateFloatingPillVisibility:(BOOL)visible inWindow:(UIWindow *)win {
    if (!visible) {
        [self.floatingPill removeFromSuperview];
        self.floatingPill = nil;
        self.statusDot = nil;
        return;
    }
    if (!win) return;
    if (!self.floatingPill) {
        UIButton *pill = [UIButton buttonWithType:UIButtonTypeCustom];
        pill.frame = CGRectMake(CGRectGetWidth(win.bounds) - 56.0, 140.0, 44.0, 44.0);
        pill.backgroundColor = [UIColor.secondarySystemBackgroundColor colorWithAlphaComponent:0.88];
        pill.layer.cornerRadius = 22.0;
        pill.layer.borderWidth = 0.5;
        pill.layer.borderColor = [UIColor.separatorColor colorWithAlphaComponent:0.4].CGColor;
        pill.layer.shadowColor = UIColor.blackColor.CGColor;
        pill.layer.shadowOpacity = 0.18;
        pill.layer.shadowOffset = CGSizeMake(0, 2);
        pill.layer.shadowRadius = 6.0;

        UIImageSymbolConfiguration *symCfg = [UIImageSymbolConfiguration configurationWithPointSize:17.0 weight:UIImageSymbolWeightSemibold];
        [pill setImage:[UIImage systemImageNamed:@"lock.shield.fill" withConfiguration:symCfg] forState:UIControlStateNormal];
        pill.tintColor = UIColor.labelColor;
        [pill addTarget:self action:@selector(pillTapped) forControlEvents:UIControlEventTouchUpInside];

        UIView *dot = [[UIView alloc] initWithFrame:CGRectMake(31.0, 5.0, 9.0, 9.0)];
        dot.layer.cornerRadius = 4.5;
        dot.layer.borderWidth = 1.5;
        dot.layer.borderColor = UIColor.systemBackgroundColor.CGColor;
        dot.userInteractionEnabled = NO;
        [pill addSubview:dot];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePillPan:)];
        [pill addGestureRecognizer:pan];

        self.floatingPill = pill;
        self.statusDot = dot;
    }

    if (self.floatingPill.superview != win) {
        [win addSubview:self.floatingPill];
    }
    [win bringSubviewToFront:self.floatingPill];
    [self clampPillToBounds:win animated:NO];
    [self refreshDotColor];
}

- (void)refreshDotColor {
    if (!self.statusDot) return;
    ATNTunnelState st = ATNCurrentState();
    switch (st) {
        case ATNTunnelStateRunning:
        case ATNTunnelStateExternalProxy:
            self.statusDot.backgroundColor = UIColor.systemGreenColor;
            break;
        case ATNTunnelStateStarting:
        case ATNTunnelStateWaitingVault:
            self.statusDot.backgroundColor = UIColor.systemOrangeColor;
            break;
        case ATNTunnelStateFailed:
        case ATNTunnelStateBlocked:
            self.statusDot.backgroundColor = UIColor.systemRedColor;
            break;
        default:
            self.statusDot.backgroundColor = UIColor.systemGrayColor;
            break;
    }
}

- (void)pillTapped {
    ATNPresentSettings();
}

- (void)handlePillPan:(UIPanGestureRecognizer *)pan {
    UIView *v = pan.view;
    UIView *superview = v.superview;
    if (!v || !superview) return;
    CGPoint delta = [pan translationInView:superview];
    v.center = CGPointMake(v.center.x + delta.x, v.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:superview];

    if (pan.state == UIGestureRecognizerStateEnded || pan.state == UIGestureRecognizerStateCancelled) {
        [self clampPillToBounds:superview animated:YES];
    }
}

@end

void ATNTriggerInstall(void) {
    NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) {
        (void)n;
        [[ATNTriggerHost shared] attachToCurrentWindow];
    }];
    [nc addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) {
        (void)n;
        [[ATNTriggerHost shared] resetSequence];
    }];
    [nc addObserverForName:UIWindowDidBecomeKeyNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) {
        (void)n;
        [[ATNTriggerHost shared] attachToCurrentWindow];
    }];
    [nc addObserverForName:UIDeviceOrientationDidChangeNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) {
        (void)n;
        UIWindow *win = ATNFindKeyWindow();
        if (win) [[ATNTriggerHost shared] clampPillToBounds:win animated:YES];
    }];
}

void ATNTriggerSetFloatingVisible(BOOL visible) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [[ATNTriggerHost shared] updateFloatingPillVisibility:visible inWindow:ATNFindKeyWindow()];
    });
}

void ATNTriggerRefreshStatus(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [[ATNTriggerHost shared] refreshDotColor];
    });
}

static BOOL ATNIsSettingsNavigation(UIViewController *vc) {
    if (![vc isKindOfClass:UINavigationController.class]) return NO;
    UIViewController *root = [(UINavigationController *)vc viewControllers].firstObject;
    return [root isKindOfClass:ATNSettingsViewController.class];
}

void ATNPresentSettings(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *top = ATNFindKeyWindow().rootViewController;
        if (!top) return;
        if (ATNIsSettingsNavigation(top)) return;
        while (top.presentedViewController != nil) {
            top = top.presentedViewController;
            if (ATNIsSettingsNavigation(top)) return;
        }
        if (top.isBeingDismissed || top.isBeingPresented) return;
        ATNSettingsViewController *vc = [ATNSettingsViewController new];
        UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
        nav.modalPresentationStyle = UIModalPresentationPageSheet;
        [top presentViewController:nav animated:YES completion:nil];
    });
}

void ATNShowToast(NSString *message) {
    if (!message.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *win = ATNFindKeyWindow();
        if (!win) return;

        UILabel *label = [UILabel new];
        label.translatesAutoresizingMaskIntoConstraints = NO;
        label.text = message;
        label.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightMedium];
        label.textColor = UIColor.labelColor;
        label.numberOfLines = 2;
        label.textAlignment = NSTextAlignmentCenter;

        UIView *pill = [UIView new];
        pill.translatesAutoresizingMaskIntoConstraints = NO;
        pill.backgroundColor = [UIColor.secondarySystemBackgroundColor colorWithAlphaComponent:0.95];
        pill.layer.cornerRadius = 18.0;
        pill.layer.borderWidth = 0.5;
        pill.layer.borderColor = [UIColor.separatorColor colorWithAlphaComponent:0.35].CGColor;
        pill.alpha = 0.0;
        [pill addSubview:label];
        [win addSubview:pill];

        [NSLayoutConstraint activateConstraints:@[
            [label.topAnchor constraintEqualToAnchor:pill.topAnchor constant:10.0],
            [label.bottomAnchor constraintEqualToAnchor:pill.bottomAnchor constant:-10.0],
            [label.leadingAnchor constraintEqualToAnchor:pill.leadingAnchor constant:16.0],
            [label.trailingAnchor constraintEqualToAnchor:pill.trailingAnchor constant:-16.0],
            [pill.centerXAnchor constraintEqualToAnchor:win.centerXAnchor],
            [pill.leadingAnchor constraintGreaterThanOrEqualToAnchor:win.leadingAnchor constant:24.0],
            [pill.trailingAnchor constraintLessThanOrEqualToAnchor:win.trailingAnchor constant:-24.0],
            [pill.bottomAnchor constraintEqualToAnchor:win.safeAreaLayoutGuide.bottomAnchor constant:-28.0]
        ]];

        [UIView animateWithDuration:0.22 animations:^{
            pill.alpha = 1.0;
        } completion:^(BOOL finished) {
            (void)finished;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                [UIView animateWithDuration:0.25 animations:^{
                    pill.alpha = 0.0;
                } completion:^(BOOL done) {
                    (void)done;
                    [pill removeFromSuperview];
                }];
            });
        }];
    });
}
