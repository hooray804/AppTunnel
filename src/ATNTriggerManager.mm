#import "ATNTriggerManager.h"
#import "ATNCore.h"
#import "ATNSettingsViewController.h"

#import <objc/runtime.h>

static const void *kATNGestureAttachedKey = &kATNGestureAttachedKey;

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

@interface ATNTriggerHost : NSObject <UIGestureRecognizerDelegate>
@property(nonatomic, strong, nullable) UIButton *floatingPill;
@property(nonatomic, strong, nullable) UIView *statusDot;
@end

@implementation ATNTriggerHost

+ (instancetype)shared {
    static ATNTriggerHost *inst = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        inst = [ATNTriggerHost new];
    });
    return inst;
}

- (void)attachToCurrentWindow {
    UIWindow *win = ATNFindKeyWindow();
    if (!win) return;

    if (!objc_getAssociatedObject(win, kATNGestureAttachedKey)) {
        UILongPressGestureRecognizer *press = [[UILongPressGestureRecognizer alloc]
            initWithTarget:self action:@selector(handleThreeFingerPress:)];
        press.numberOfTouchesRequired = 3;
        press.minimumPressDuration = 0.65;
        press.cancelsTouchesInView = NO;
        press.delaysTouchesBegan = NO;
        press.delegate = self;
        [win addGestureRecognizer:press];
        objc_setAssociatedObject(win, kATNGestureAttachedKey, press, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }

    [self updateFloatingPillVisibility:ATNSettingFloatingButton() inWindow:win];

    static NSString *const kHintShownKey = @"ATN.FirstLaunchHintShown";
    if (![NSUserDefaults.standardUserDefaults boolForKey:kHintShownKey]) {
        [NSUserDefaults.standardUserDefaults setBool:YES forKey:kHintShownKey];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            ATNShowToast(@"세 손가락으로 길게 눌러 AppTunnel 설정을 열 수 있습니다");
        });
    }
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer
shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)otherGestureRecognizer {
    (void)gestureRecognizer;
    (void)otherGestureRecognizer;
    return YES;
}

- (void)handleThreeFingerPress:(UILongPressGestureRecognizer *)gr {
    if (gr.state == UIGestureRecognizerStateBegan) {
        UIImpactFeedbackGenerator *haptic = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium];
        [haptic impactOccurred];
        ATNPresentSettings();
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
        // Walk the whole presentation chain: with an alert or the diagnostics
        // report on top of the dashboard, the old top-only check stacked a
        // second dashboard on it.
        if (ATNIsSettingsNavigation(top)) return;
        while (top.presentedViewController != nil) {
            top = top.presentedViewController;
            if (ATNIsSettingsNavigation(top)) return;
        }
        // Presenting from a controller that is mid-dismissal is dropped by UIKit.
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
