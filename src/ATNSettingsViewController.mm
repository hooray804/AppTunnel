#import "ATNSettingsViewController.h"
#import "ATNCore.h"
#import "ATNTriggerManager.h"

#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <stdlib.h>

// Matches the engine's own .conf size limit; checked before reading so a
// wrong pick (video, archive) is not loaded into memory.
static const unsigned long long kATNMaxConfBytes = 64 * 1024;

// Decodes .conf bytes: UTF-8 (with or without BOM) first, then UTF-16 with a
// BOM as written by some Windows editors.
static NSString *ATNDecodeConfData(NSData *data) {
    if (!data.length) return nil;
    NSString *txt = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (txt) return txt;
    const uint8_t *b = (const uint8_t *)data.bytes;
    if (data.length >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF))) {
        return [[NSString alloc] initWithData:data encoding:NSUTF16StringEncoding];
    }
    return nil;
}

typedef NS_ENUM(NSInteger, ATNSection) {
    ATNSectionControl = 0,
    ATNSectionProfiles,
    ATNSectionProfileOrServer,
    ATNSectionCompatibility,
    ATNSectionLeakProtection,
    ATNSectionDiagnostics,
    ATNSectionAbout,
    ATNSectionCount
};

static NSString *const kATNRepositoryURL = @"https://github.com/hooray804/AppTunnel";

static NSString *ATNModeTitle(NSString *mode) {
    if ([mode isEqualToString:ATNModeHTTP]) return @"HTTP";
    if ([mode isEqualToString:ATNModeHTTPS]) return @"HTTPS";
    if ([mode isEqualToString:ATNModeSOCKS5]) return @"SOCKS5";
    return @"WireGuard";
}

static NSString *ATNStateTitle(ATNTunnelState st) {
    switch (st) {
        case ATNTunnelStateOff: return @"비활성";
        case ATNTunnelStateUnsupportedOS: return @"iOS 17 이상 필요";
        case ATNTunnelStateWaitingVault: return @"키체인 잠금 해제 대기 중";
        case ATNTunnelStateStarting: return @"터널 시작 중…";
        case ATNTunnelStateRunning: return @"WireGuard 실행 중";
        case ATNTunnelStateExternalProxy: return @"외부 프록시 적용 중";
        case ATNTunnelStateFailed: return @"엔진 오류 (차단됨)";
        case ATNTunnelStateBlocked: return @"설정 오류 (차단됨)";
    }
    return @"알 수 없음";
}

static UIColor *ATNStateColor(ATNTunnelState st) {
    switch (st) {
        case ATNTunnelStateRunning:
        case ATNTunnelStateExternalProxy:
            return UIColor.systemGreenColor;
        case ATNTunnelStateStarting:
        case ATNTunnelStateWaitingVault:
            return UIColor.systemOrangeColor;
        case ATNTunnelStateFailed:
        case ATNTunnelStateBlocked:
        case ATNTunnelStateUnsupportedOS:
            return UIColor.systemRedColor;
        default:
            return UIColor.secondaryLabelColor;
    }
}

static NSString *ATNFormatBytes(long long b) {
    if (b < 0) b = 0;
    if (b < 1024) return [NSString stringWithFormat:@"%lld B", b];
    double kb = b / 1024.0;
    if (kb < 1024.0) return [NSString stringWithFormat:@"%.1f KB", kb];
    double mb = kb / 1024.0;
    if (mb < 1024.0) return [NSString stringWithFormat:@"%.1f MB", mb];
    return [NSString stringWithFormat:@"%.2f GB", mb / 1024.0];
}

#pragma mark - Report Modal

@interface ATNReportViewController : UIViewController
@property(nonatomic, copy) NSString *reportText;
@end

@implementation ATNReportViewController

- (instancetype)initWithTitle:(NSString *)title text:(NSString *)text {
    self = [super init];
    if (self) {
        self.title = title;
        self.reportText = text ?: @"";
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"닫기" style:UIBarButtonItemStylePlain target:self action:@selector(closeTapped)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"복사" style:UIBarButtonItemStyleDone target:self action:@selector(copyTapped)];

    UITextView *tv = [[UITextView alloc] initWithFrame:CGRectZero];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.editable = NO;
    tv.backgroundColor = UIColor.systemBackgroundColor;
    tv.textColor = UIColor.labelColor;
    tv.font = [UIFont monospacedSystemFontOfSize:12.0 weight:UIFontWeightRegular];
    tv.textContainerInset = UIEdgeInsetsMake(14.0, 14.0, 20.0, 14.0);
    tv.text = self.reportText;
    [self.view addSubview:tv];

    [NSLayoutConstraint activateConstraints:@[
        [tv.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [tv.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor]
    ]];
}

- (void)closeTapped {
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)copyTapped {
    UIPasteboard.generalPasteboard.string = self.reportText;
    ATNShowToast(@"클립보드에 복사했습니다");
}

@end

#pragma mark - Settings View Controller

@interface ATNSettingsViewController () <UITextFieldDelegate>
@property(nonatomic, strong) UISwitch *enabledSwitch;
@property(nonatomic, strong) UISegmentedControl *modeControl;
@property(nonatomic, strong) UITextField *hostField;
@property(nonatomic, strong) UITextField *portField;
@property(nonatomic, strong) UITextField *userField;
@property(nonatomic, strong) UITextField *passField;

@property(nonatomic, strong) UISwitch *webViewSwitch;
@property(nonatomic, strong) UISwitch *lanBypassSwitch;
@property(nonatomic, strong) UISwitch *strictSwitch;
@property(nonatomic, strong) UISwitch *safeModeSwitch;
@property(nonatomic, strong) UISwitch *floatingSwitch;
@property(nonatomic, strong) UISwitch *extendedSwitch;
@property(nonatomic, strong) UISwitch *webRTCSwitch;
@property(nonatomic, strong) UISwitch *mediaSwitch;

@property(nonatomic, copy, nullable) NSDictionary *wgSummary;
@property(nonatomic, copy) NSArray<NSDictionary *> *profiles;
@property(nonatomic, strong) UISwitch *debugSwitch;
@property(nonatomic, strong) UISwitch *updateSwitch;
@property(nonatomic, copy, nullable) NSString *updateStatus;
// Keychain-backed values the table asks for on every layout pass; read once
// per reload instead (each read is an XPC round trip to securityd).
@property(nonatomic, copy, nullable) NSString *selectedProfileID;
@property(nonatomic, copy, nullable) NSString *selectedProfileName;
@property(nonatomic) ATNVaultSharing vaultSharing;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSString *> *checks;
@property(nonatomic, copy, nullable) NSString *countrySummary;
@property(nonatomic, copy, nullable) NSString *diagSummary;
@property(nonatomic, strong, nullable) NSURLSession *diagSession;
@property(nonatomic) BOOL busy;
@end

// The switches are kept for the life of the screen and put into a new cell
// on every reload. A reload that animates (reloadSections/reloadRows) keeps
// the old cell alive meanwhile; both cells' accessory managers then took
// the switch back from each other on every layout pass, and the main
// thread looped until the watchdog killed the app. The old cell gives the
// switch up first.
static void ATNSetSharedAccessory(UITableViewCell *cell, UIView *view) {
    UIView *owner = view.superview;
    while (owner && ![owner isKindOfClass:UITableViewCell.class]) owner = owner.superview;
    if (owner && owner != cell) ((UITableViewCell *)owner).accessoryView = nil;
    cell.accessoryView = view;
}

@implementation ATNSettingsViewController

- (instancetype)init {
    return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)dealloc {
    [self.diagSession invalidateAndCancel];
    self.diagSession = nil;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"AppTunnel";
    self.tableView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    self.tableView.estimatedRowHeight = 52.0;

    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"닫기" style:UIBarButtonItemStylePlain target:self action:@selector(closeTapped)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"arrow.clockwise"]
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(refreshTapped)];

    self.checks = [NSMutableDictionary dictionary];

    self.enabledSwitch = [self makeSwitch:ATNSettingEnabled() action:@selector(enabledChanged:)];
    self.webViewSwitch = [self makeSwitch:ATNSettingWebViewProxy() action:@selector(compatSwitchChanged:)];
    self.lanBypassSwitch = [self makeSwitch:ATNSettingBypassLAN() action:@selector(compatSwitchChanged:)];
    self.strictSwitch = [self makeSwitch:ATNSettingStrictFailClosed() action:@selector(compatSwitchChanged:)];
    self.safeModeSwitch = [self makeSwitch:ATNSettingSafeModeFallback() action:@selector(compatSwitchChanged:)];
    self.floatingSwitch = [self makeSwitch:ATNSettingFloatingButton() action:@selector(floatingChanged:)];
    self.extendedSwitch = [self makeSwitch:ATNSettingExtendedRouting() action:@selector(compatSwitchChanged:)];
    self.webRTCSwitch = [self makeSwitch:ATNSettingWebRTCBlock() action:@selector(compatSwitchChanged:)];
    self.mediaSwitch = [self makeSwitch:ATNSettingMediaRouting() action:@selector(compatSwitchChanged:)];
    self.debugSwitch = [self makeSwitch:ATNSettingDebugLog() action:@selector(debugLogChanged:)];
    self.updateSwitch = [self makeSwitch:ATNSettingUpdateCheck() action:@selector(updateCheckChanged:)];
    self.profiles = @[];

    self.modeControl = [[UISegmentedControl alloc] initWithItems:@[@"WireGuard", @"HTTP", @"HTTPS", @"SOCKS5"]];
    [self.modeControl addTarget:self action:@selector(modeChanged:) forControlEvents:UIControlEventValueChanged];

    self.hostField = [self makeField:@"예: proxy.example.com" text:@"" kb:UIKeyboardTypeURL secure:NO];
    self.portField = [self makeField:@"예: 8080" text:@"" kb:UIKeyboardTypeNumberPad secure:NO];
    self.userField = [self makeField:@"선택 사항" text:@"" kb:UIKeyboardTypeASCIICapable secure:NO];
    self.passField = [self makeField:@"선택 사항" text:@"" kb:UIKeyboardTypeASCIICapable secure:YES];

    [self reloadConnectionFields];
    [self reloadAll];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    if (self.isBeingDismissed) {
        [self.diagSession invalidateAndCancel];
        self.diagSession = nil;
    }
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    UIView *hdr = self.tableView.tableHeaderView;
    CGFloat w = CGRectGetWidth(self.tableView.bounds);
    if (hdr && w > 0 && fabs(CGRectGetWidth(hdr.frame) - w) > 0.5) {
        [self rebuildHeaderCard];
    }
}

#pragma mark - UI Helpers

- (UISwitch *)makeSwitch:(BOOL)on action:(SEL)action {
    UISwitch *sw = [UISwitch new];
    sw.on = on;
    [sw addTarget:self action:action forControlEvents:UIControlEventValueChanged];
    return sw;
}

- (UITextField *)makeField:(NSString *)placeholder text:(NSString *)text kb:(UIKeyboardType)kb secure:(BOOL)secure {
    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectZero];
    tf.placeholder = placeholder;
    tf.text = text ?: @"";
    tf.keyboardType = kb;
    tf.secureTextEntry = secure;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.spellCheckingType = UITextSpellCheckingTypeNo;
    tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    tf.textAlignment = NSTextAlignmentRight;
    tf.font = [UIFont systemFontOfSize:15.0];
    tf.delegate = self;
    tf.returnKeyType = UIReturnKeyDone;
    return tf;
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    return YES;
}

- (NSInteger)indexForMode:(NSString *)mode {
    if ([mode isEqualToString:ATNModeHTTP]) return 1;
    if ([mode isEqualToString:ATNModeHTTPS]) return 2;
    if ([mode isEqualToString:ATNModeSOCKS5]) return 3;
    return 0;
}

- (NSString *)selectedMode {
    switch (self.modeControl.selectedSegmentIndex) {
        case 1: return ATNModeHTTP;
        case 2: return ATNModeHTTPS;
        case 3: return ATNModeSOCKS5;
        default: return ATNModeWireGuard;
    }
}

- (BOOL)isWGSelected {
    return [[self selectedMode] isEqualToString:ATNModeWireGuard];
}

- (BOOL)needsRestart {
    return ATNNeedsRestart();
}

// Loads the mode and proxy fields from wherever connection settings live
// now (selected profile or this app). Not part of reloadAll so that edits
// in progress survive unrelated refreshes.
- (void)reloadConnectionFields {
    self.modeControl.selectedSegmentIndex = [self indexForMode:ATNSettingMode()];
    NSDictionary<NSString *, NSString *> *srv = ATNSettingProxyServer();
    self.hostField.text = srv[@"host"];
    self.portField.text = srv[@"port"];
    self.userField.text = srv[@"username"];
    self.passField.text = @"";
}

- (void)reloadAll {
    self.wgSummary = ATNStoredWGConfigSummary();
    self.profiles = ATNListProfiles(NULL);
    self.selectedProfileID = ATNSelectedProfileID();
    self.selectedProfileName = self.selectedProfileID ? ATNSelectedProfileName() : nil;
    self.vaultSharing = ATNCurrentVaultSharing();
    self.updateSwitch.on = ATNSettingUpdateCheck();
    self.debugSwitch.on = ATNSettingDebugLog();
    self.enabledSwitch.on = ATNSettingEnabled();
    self.webViewSwitch.on = ATNSettingWebViewProxy();
    self.lanBypassSwitch.on = ATNSettingBypassLAN();
    self.strictSwitch.on = ATNSettingStrictFailClosed();
    self.safeModeSwitch.on = ATNSettingSafeModeFallback();
    self.floatingSwitch.on = ATNSettingFloatingButton();
    self.extendedSwitch.on = ATNSettingExtendedRouting();
    self.webRTCSwitch.on = ATNSettingWebRTCBlock();
    self.mediaSwitch.on = ATNSettingMediaRouting();
    self.passField.placeholder = ATNHasStoredProxyPassword() ? @"저장됨 (변경 시 입력)" : @"선택 사항";
    [self rebuildHeaderCard];
    [self.tableView reloadData];
}

#pragma mark - Header Dashboard

- (void)rebuildHeaderCard {
    CGFloat w = CGRectGetWidth(self.tableView.bounds);
    if (w <= 0) w = UIScreen.mainScreen.bounds.size.width;

    UIView *wrap = [[UIView alloc] initWithFrame:CGRectMake(0, 0, w, 0)];
    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    card.layer.cornerRadius = 16.0;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    [wrap addSubview:card];

    ATNTunnelState st = ATNCurrentState();
    UIColor *col = ATNStateColor(st);

    UIView *dot = [UIView new];
    dot.translatesAutoresizingMaskIntoConstraints = NO;
    dot.backgroundColor = col;
    dot.layer.cornerRadius = 5.0;

    UILabel *titleLbl = [UILabel new];
    titleLbl.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightSemibold];
    titleLbl.textColor = UIColor.labelColor;
    titleLbl.text = ATNStateTitle(st);

    UILabel *badge = [UILabel new];
    badge.translatesAutoresizingMaskIntoConstraints = NO;
    badge.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightSemibold];
    badge.textColor = col;
    badge.backgroundColor = [col colorWithAlphaComponent:0.14];
    badge.layer.cornerRadius = 8.0;
    badge.layer.masksToBounds = YES;
    NSString *modeLabel = ATNIsActiveThisLaunch()
        ? ATNModeTitle(ATNActiveMode())
        : (ATNSettingEnabled() ? [NSString stringWithFormat:@"%@ (대기)", ATNModeTitle(ATNSettingMode())] : @"꺼짐");
    badge.text = [NSString stringWithFormat:@"  %@  ", modeLabel];

    UIStackView *topRow = [[UIStackView alloc] initWithArrangedSubviews:@[dot, titleLbl, [UIView new], badge]];
    topRow.axis = UILayoutConstraintAxisHorizontal;
    topRow.alignment = UIStackViewAlignmentCenter;
    topRow.spacing = 8.0;
    [NSLayoutConstraint activateConstraints:@[
        [dot.widthAnchor constraintEqualToConstant:10.0],
        [dot.heightAnchor constraintEqualToConstant:10.0],
        [badge.heightAnchor constraintEqualToConstant:22.0]
    ]];

    UILabel *subLbl = [UILabel new];
    subLbl.numberOfLines = 0;
    subLbl.font = [UIFont systemFontOfSize:13.0];
    subLbl.textColor = UIColor.secondaryLabelColor;
    subLbl.text = [self statusDetailTextForState:st];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[topRow, subLbl]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 8.0;

    if ([self needsRestart]) {
        UIView *banner = [UIView new];
        banner.backgroundColor = [UIColor.systemOrangeColor colorWithAlphaComponent:0.14];
        banner.layer.cornerRadius = 10.0;

        UILabel *bLbl = [UILabel new];
        bLbl.translatesAutoresizingMaskIntoConstraints = NO;
        bLbl.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
        bLbl.textColor = UIColor.systemOrangeColor;
        bLbl.numberOfLines = 0;
        bLbl.text = @"변경된 네트워크 설정은 앱 재시작 후 적용됩니다.";

        UIButtonConfiguration *btnCfg = [UIButtonConfiguration filledButtonConfiguration];
        btnCfg.baseBackgroundColor = UIColor.systemOrangeColor;
        btnCfg.baseForegroundColor = UIColor.whiteColor;
        btnCfg.cornerStyle = UIButtonConfigurationCornerStyleMedium;
        btnCfg.contentInsets = NSDirectionalEdgeInsetsMake(5.0, 10.0, 5.0, 10.0);
        btnCfg.attributedTitle = [[NSAttributedString alloc] initWithString:@"앱 종료" attributes:@{
            NSFontAttributeName: [UIFont systemFontOfSize:12.5 weight:UIFontWeightSemibold],
            NSForegroundColorAttributeName: UIColor.whiteColor,
        }];
        UIButton *quitBtn = [UIButton buttonWithConfiguration:btnCfg primaryAction:nil];
        quitBtn.translatesAutoresizingMaskIntoConstraints = NO;
        [quitBtn addTarget:self action:@selector(quitAppTapped) forControlEvents:UIControlEventTouchUpInside];

        [banner addSubview:bLbl];
        [banner addSubview:quitBtn];
        [NSLayoutConstraint activateConstraints:@[
            [bLbl.leadingAnchor constraintEqualToAnchor:banner.leadingAnchor constant:10.0],
            [bLbl.topAnchor constraintEqualToAnchor:banner.topAnchor constant:8.0],
            [bLbl.bottomAnchor constraintEqualToAnchor:banner.bottomAnchor constant:-8.0],
            [quitBtn.leadingAnchor constraintGreaterThanOrEqualToAnchor:bLbl.trailingAnchor constant:8.0],
            [quitBtn.trailingAnchor constraintEqualToAnchor:banner.trailingAnchor constant:-10.0],
            [quitBtn.centerYAnchor constraintEqualToAnchor:banner.centerYAnchor]
        ]];
        [quitBtn setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [stack addArrangedSubview:banner];
    }

    [card addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [card.topAnchor constraintEqualToAnchor:wrap.topAnchor constant:12.0],
        [card.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:16.0],
        [card.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-16.0],
        [card.bottomAnchor constraintEqualToAnchor:wrap.bottomAnchor constant:-6.0],
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:14.0],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14.0],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-14.0]
    ]];

    CGSize sz = [wrap systemLayoutSizeFittingSize:CGSizeMake(w, UILayoutFittingCompressedSize.height)
                    withHorizontalFittingPriority:UILayoutPriorityRequired
                          verticalFittingPriority:UILayoutPriorityFittingSizeLevel];
    wrap.frame = CGRectMake(0, 0, w, ceil(sz.height));
    self.tableView.tableHeaderView = wrap;
}

- (NSString *)statusDetailTextForState:(ATNTunnelState)st {
    NSString *appName = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleDisplayName"]
        ?: [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleName"]
        ?: @"현재 앱";
    if (st == ATNTunnelStateRunning) {
        NSDictionary *es = ATNEngineStatus();
        long long age = [es[@"handshakeAgeSec"] longLongValue];
        NSString *hs = age < 0 ? @"핸드셰이크 대기" : [NSString stringWithFormat:@"핸드셰이크 %lld초 전", age];
        return [NSString stringWithFormat:@"%@ · 수신 %@ / 송신 %@\n활성 연결 %@개 (누적 %@개)",
            hs,
            ATNFormatBytes([es[@"wgRxBytes"] longLongValue]),
            ATNFormatBytes([es[@"wgTxBytes"] longLongValue]),
            es[@"active"] ?: @0,
            es[@"total"] ?: @0];
    }
    if (st == ATNTunnelStateFailed) {
        NSString *err = ATNEngineLastError();
        return [NSString stringWithFormat:@"엔진을 시작하지 못했습니다%@\n잠시 후 자동으로 다시 시도합니다.",
            err ? [NSString stringWithFormat:@": %@", err] : @""];
    }
    if (st == ATNTunnelStateBlocked) {
        NSString *reason = ATNBlockReason();
        return reason ? [NSString stringWithFormat:@"%@ 트래픽을 차단하고 있습니다. 설정을 확인한 뒤 앱을 재시작하세요.", reason]
                      : @"프록시 설정이나 키체인을 읽지 못해 트래픽을 차단하고 있습니다. 설정을 확인한 뒤 앱을 재시작하세요.";
    }
    if (st == ATNTunnelStateExternalProxy) {
        NSDictionary *c = ATNHookCounters();
        return [NSString stringWithFormat:@"%@ 트래픽이 외부 %@ 프록시로 라우팅됩니다.\n세션 %@개 · WebView %@개 적용됨",
            appName, ATNModeTitle(ATNActiveMode()), c[@"sessions"] ?: @0, c[@"webviews"] ?: @0];
    }
    return [NSString stringWithFormat:@"시스템 VPN 없이 '%@' 앱 내부 트래픽만 독립적으로 라우팅합니다. (볼륨 업·다운·업·다운으로 열기)", appName];
}

#pragma mark - Actions

- (void)closeTapped {
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)refreshTapped {
    [self reloadAll];
    ATNShowToast(@"상태를 새로고침했습니다");
}

- (void)quitAppTapped {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"앱 종료"
                                                                message:@"변경된 네트워크 설정을 적용하기 위해 앱을 종료합니다. 종료 후 다시 실행해 주세요."
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"취소" style:UIAlertActionStyleCancel handler:nil]];
    [ac addAction:[UIAlertAction actionWithTitle:@"종료" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        (void)a;
        [NSUserDefaults.standardUserDefaults synchronize];
        exit(0);
    }]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)enabledChanged:(UISwitch *)sw {
    if (sw.on) {
        if ([self isWGSelected] && !ATNHasStoredWGConfig()) {
            sw.on = NO;
            ATNShowToast(@"먼저 WireGuard .conf 파일을 가져오세요");
            return;
        }
        NSString *err = nil;
        NSString *pass = self.passField.text.length ? self.passField.text : nil;
        if (!ATNSaveConnectionSettings([self selectedMode], self.hostField.text, self.portField.text, self.userField.text, pass, &err)) {
            sw.on = NO;
            [self showAlert:@"설정 확인" message:err ?: @"설정을 저장할 수 없습니다."];
            return;
        }
        self.passField.text = @"";
    }
    ATNSetSettingEnabled(sw.on);
    [self reloadAll];
}

- (void)modeChanged:(UISegmentedControl *)seg {
    (void)seg;
    [self.view endEditing:YES];
    if ([self isWGSelected] && ATNHasStoredWGConfig()) {
        ATNSaveConnectionSettings(ATNModeWireGuard, nil, nil, nil, nil, NULL);
    }
    [self reloadAll];
}

- (void)compatSwitchChanged:(UISwitch *)sw {
    if (sw == self.webViewSwitch) ATNSetSettingWebViewProxy(sw.on);
    else if (sw == self.lanBypassSwitch) ATNSetSettingBypassLAN(sw.on);
    else if (sw == self.extendedSwitch) ATNSetSettingExtendedRouting(sw.on);
    else if (sw == self.webRTCSwitch) ATNSetSettingWebRTCBlock(sw.on);
    else if (sw == self.mediaSwitch) ATNSetSettingMediaRouting(sw.on);
    else if (sw == self.strictSwitch) ATNSetSettingStrictFailClosed(sw.on);
    else if (sw == self.safeModeSwitch) ATNSetSettingSafeModeFallback(sw.on);
    ATNShowToast(@"앱 재시작 후 적용됩니다");
    [self rebuildHeaderCard];
}

- (void)floatingChanged:(UISwitch *)sw {
    ATNSetSettingFloatingButton(sw.on);
}

- (void)saveProxyTapped {
    [self.view endEditing:YES];
    NSString *err = nil;
    NSString *pass = self.passField.text.length ? self.passField.text : nil;
    if (!ATNSaveConnectionSettings([self selectedMode], self.hostField.text, self.portField.text, self.userField.text, pass, &err)) {
        [self showAlert:@"저장 실패" message:err ?: @"입력을 확인하세요."];
        return;
    }
    self.passField.text = @"";
    ATNShowToast([NSString stringWithFormat:@"%@ 프록시 설정을 저장했습니다", ATNModeTitle([self selectedMode])]);
    [self reloadAll];
}

- (void)importFile {
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypeItem, UTTypePlainText, UTTypeData] asCopy:YES];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)importClipboard {
    NSString *txt = UIPasteboard.generalPasteboard.string;
    if (!txt.length) {
        ATNShowToast(@"클립보드가 비어 있습니다");
        return;
    }
    if ([txt lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > kATNMaxConfBytes) {
        [self showAlert:@"설정 오류" message:@"클립보드 내용이 너무 큽니다 (최대 64KB)."];
        return;
    }
    [self applyWGConf:txt];
}

- (void)applyWGConf:(NSString *)txt {
    NSString *err = nil;
    if (!ATNImportWGConfig(txt, &err)) {
        [self showAlert:@"설정 오류" message:err ?: @"유효하지 않은 WireGuard 설정입니다."];
        return;
    }
    ATNSaveConnectionSettings(ATNModeWireGuard, nil, nil, nil, nil, NULL);
    ATNSetSettingEnabled(YES);
    self.modeControl.selectedSegmentIndex = 0;
    ATNShowToast(@"WireGuard 설정을 저장했습니다. 앱을 재시작하면 연결됩니다");
    [self reloadAll];
}

- (void)deleteWGConf {
    NSString *profileName = ATNSelectedProfileName();
    NSString *msg = profileName
        ? [NSString stringWithFormat:@"'%@' 프로필에서 .conf 설정을 지우고 이 앱의 VPN을 끕니다. 이 프로필을 쓰는 다른 앱도 연결할 수 없게 됩니다.", profileName]
        : @"키체인에서 .conf 설정을 삭제하고 VPN을 끕니다.";
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"WireGuard 설정 삭제"
                                                                message:msg
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"취소" style:UIAlertActionStyleCancel handler:nil]];
    [ac addAction:[UIAlertAction actionWithTitle:@"삭제" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        (void)a;
        NSString *err = nil;
        if (!ATNDeleteWGConfig(&err)) {
            [self showAlert:@"삭제 실패" message:err ?: @"삭제할 수 없습니다."];
            return;
        }
        ATNShowToast(@"WireGuard 설정을 삭제했습니다");
        [self reloadAll];
    }]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)controller;
    NSURL *url = urls.firstObject;
    if (!url) return;
    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSError *err = nil;
    NSNumber *size = nil;
    [url getResourceValue:&size forKey:NSURLFileSizeKey error:NULL];
    BOOL tooLarge = size && size.unsignedLongLongValue > kATNMaxConfBytes;
    NSData *data = tooLarge ? nil : [NSData dataWithContentsOfURL:url options:NSDataReadingUncached error:&err];
    if (scoped) [url stopAccessingSecurityScopedResource];
    if (tooLarge || data.length > kATNMaxConfBytes) {
        [self showAlert:@"파일 읽기 실패" message:@"WireGuard .conf 파일이 아닌 것 같습니다 (최대 64KB)."];
        return;
    }
    NSString *txt = ATNDecodeConfData(data);
    if (!txt.length) {
        [self showAlert:@"파일 읽기 실패"
                message:err.localizedDescription ?: @"파일을 읽을 수 없거나 텍스트(UTF-8) 형식이 아닙니다."];
        return;
    }
    [self applyWGConf:txt];
}

#pragma mark - Profiles

- (NSString *)profilesFooter {
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    if (self.selectedProfileID && !self.selectedProfileName) {
        [parts addObject:@"⚠︎ 선택한 프로필을 찾을 수 없어 연결이 차단됩니다. 다른 항목을 고르세요."];
    }
    [parts addObject:@"프로필에 WireGuard 또는 프록시 설정을 저장해 두고 앱마다 골라 쓸 수 있습니다. 어떤 항목을 쓸지는 앱마다 따로 정해지고, 앱을 다시 실행하면 적용됩니다. 밀어서 이름을 바꾸거나 삭제할 수 있습니다."];
    switch (self.vaultSharing) {
        case ATNVaultSharingShared:
            [parts addObject:@"이 앱의 키체인은 같은 인증서로 서명한 다른 앱(또는 LiveContainer 안의 앱)과 공유됩니다. 프로필 목록과 '이 앱의 연결 설정'의 WireGuard 설정·프록시 비밀번호가 그 앱들과 함께 쓰이므로, 앱마다 다른 서버를 쓰려면 프로필을 고르세요."];
            break;
        case ATNVaultSharingAppOnly:
            [parts addObject:@"이 앱의 키체인은 이 앱 전용입니다. 프로필도 이 앱에서만 보입니다."];
            break;
        default:
            break;
    }
    return [parts componentsJoinedByString:@"\n\n"];
}

- (void)selectProfile:(NSDictionary *)profile {
    NSString *pid = profile[@"id"];
    if ([pid ?: @"" isEqualToString:ATNSelectedProfileID() ?: @""]) return;
    if (profile && ![profile[@"readable"] boolValue]) {
        [self showAlert:@"프로필을 쓸 수 없음" message:@"이 버전에서 읽을 수 없는 프로필입니다. 최신 버전의 AppTunnel에서 확인하세요."];
        return;
    }
    [self.view endEditing:YES];
    NSString *err = nil;
    if (!ATNSelectProfile(pid, &err)) {
        [self showAlert:@"프로필 선택 실패" message:err ?: @"프로필을 선택할 수 없습니다."];
        [self reloadAll];
        return;
    }
    [self reloadConnectionFields];
    [self reloadAll];
    BOOL configured = profile ? [profile[@"configured"] boolValue]
                              : ([ATNSettingMode() isEqualToString:ATNModeWireGuard] ? ATNHasStoredWGConfig() : ATNSettingProxyServer()[@"host"].length > 0);
    if (!configured) {
        ATNShowToast(@"아직 연결 설정이 없습니다. 아래에서 설정하세요");
    } else if (ATNSettingEnabled()) {
        ATNShowToast(@"앱 재시작 후 적용됩니다");
    }
}

- (void)createProfileTapped {
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"새 프로필"
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    NSString *current = ATNSelectedProfileName();
    NSString *copyTitle = current ? [NSString stringWithFormat:@"'%@' 복제", current] : @"이 앱의 연결 설정으로 만들기";
    [sheet addAction:[UIAlertAction actionWithTitle:copyTitle style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        (void)a;
        [self promptProfileName:nil title:@"프로필 이름" completion:^(NSString *name) { [self createProfileNamed:name copyCurrent:YES]; }];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"빈 프로필" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        (void)a;
        [self promptProfileName:nil title:@"프로필 이름" completion:^(NSString *name) { [self createProfileNamed:name copyCurrent:NO]; }];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"취소" style:UIAlertActionStyleCancel handler:nil]];
    UIPopoverPresentationController *pop = sheet.popoverPresentationController;
    if (pop) {
        pop.sourceView = self.tableView;
        NSIndexPath *ip = [NSIndexPath indexPathForRow:(NSInteger)self.profiles.count + 1 inSection:ATNSectionProfiles];
        pop.sourceRect = [self.tableView rectForRowAtIndexPath:ip];
    }
    [self presentViewController:sheet animated:YES completion:nil];
}

- (void)promptProfileName:(NSString *)initial title:(NSString *)title completion:(void (^)(NSString *name))completion {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:title message:@"1~40자" preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.text = initial ?: @"";
        tf.placeholder = @"예: 일본 서버";
        tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];
    __weak UIAlertController *weakAC = ac;
    [ac addAction:[UIAlertAction actionWithTitle:@"취소" style:UIAlertActionStyleCancel handler:nil]];
    [ac addAction:[UIAlertAction actionWithTitle:@"저장" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        (void)a;
        completion(weakAC.textFields.firstObject.text ?: @"");
    }]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)createProfileNamed:(NSString *)name copyCurrent:(BOOL)copyCurrent {
    NSString *err = nil;
    NSString *pid = ATNCreateProfile(name, copyCurrent, &err);
    if (!pid) {
        [self showAlert:@"프로필을 만들지 못했습니다" message:err ?: @"다시 시도하세요."];
        return;
    }
    [self reloadAll];
    // Selecting the new profile is left to the user (one tap), so making a
    // profile never changes what this app connects with by itself.
    ATNShowToast(@"프로필을 만들었습니다. 눌러서 이 앱에 적용하세요");
}

- (UISwipeActionsConfiguration *)tableView:(UITableView *)tableView trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    (void)tableView;
    if (indexPath.section != ATNSectionProfiles || indexPath.row < 1 || indexPath.row > (NSInteger)self.profiles.count) return nil;
    NSDictionary *p = self.profiles[(NSUInteger)indexPath.row - 1];
    UIContextualAction *del = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive title:@"삭제"
        handler:^(UIContextualAction *action, UIView *view, void (^done)(BOOL)) {
            (void)action; (void)view;
            [self confirmDeleteProfile:p];
            done(YES);
        }];
    UIContextualAction *rename = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleNormal title:@"이름 변경"
        handler:^(UIContextualAction *action, UIView *view, void (^done)(BOOL)) {
            (void)action; (void)view;
            [self promptProfileName:p[@"name"] title:@"이름 변경" completion:^(NSString *name) {
                NSString *err = nil;
                if (!ATNRenameProfile(p[@"id"], name, &err)) {
                    [self showAlert:@"이름을 바꾸지 못했습니다" message:err ?: @"다시 시도하세요."];
                }
                [self reloadAll];
            }];
            done(YES);
        }];
    rename.backgroundColor = UIColor.systemBlueColor;
    NSArray *actions = [p[@"readable"] boolValue] ? @[del, rename] : @[del];
    UISwipeActionsConfiguration *cfg = [UISwipeActionsConfiguration configurationWithActions:actions];
    cfg.performsFirstActionWithFullSwipe = NO;
    return cfg;
}

- (void)confirmDeleteProfile:(NSDictionary *)p {
    BOOL inUse = [p[@"id"] isEqualToString:ATNSelectedProfileID() ?: @""];
    NSString *msg = inUse
        ? @"이 앱이 쓰고 있는 프로필입니다. 삭제하면 이 앱의 VPN이 꺼집니다. 이 프로필을 쓰는 다른 앱은 다음 실행부터 연결이 차단됩니다."
        : @"이 프로필을 쓰는 다른 앱은 다음 실행부터 연결이 차단됩니다.";
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"'%@' 삭제", p[@"name"]]
                                                                message:msg
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"취소" style:UIAlertActionStyleCancel handler:nil]];
    [ac addAction:[UIAlertAction actionWithTitle:@"삭제" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        (void)a;
        NSString *err = nil;
        if (!ATNDeleteProfile(p[@"id"], &err)) {
            [self showAlert:@"삭제 실패" message:err ?: @"삭제할 수 없습니다."];
            return;
        }
        if (inUse) [self reloadConnectionFields];
        ATNShowToast(@"프로필을 삭제했습니다");
        [self reloadAll];
    }]];
    [self presentViewController:ac animated:YES completion:nil];
}

#pragma mark - Updates

- (NSString *)lastCheckedText {
    NSDate *checked = ATNUpdateLastChecked();
    if (!checked) return [NSString stringWithFormat:@"현재 %@", ATNVersionString];
    NSDateFormatter *f = [NSDateFormatter new];
    f.dateStyle = NSDateFormatterShortStyle;
    f.timeStyle = NSDateFormatterShortStyle;
    return [NSString stringWithFormat:@"최신 버전입니다 · %@ 확인", [f stringFromDate:checked]];
}

- (void)updateCheckChanged:(UISwitch *)sw {
    ATNSetSettingUpdateCheck(sw.on);
    if (sw.on && !ATNUpdateLastChecked()) [self checkForUpdateNow];
}

- (void)checkForUpdateNow {
    self.updateStatus = @"확인 중…";
    [self reloadAboutUpdateRow];
    __weak ATNSettingsViewController *weakSelf = self;
    ATNCheckForUpdate(^(NSString *latest, NSString *error) {
        ATNSettingsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.updateStatus = latest ? nil : (error ?: @"확인하지 못했습니다.");
        [strongSelf reloadAboutUpdateRow];
        if (latest && ATNUpdateAvailable()) {
            UIAlertController *ac = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"AppTunnel %@", latest]
                                                                        message:[NSString stringWithFormat:@"새 버전이 있습니다 (현재 %@). 릴리스 페이지에서 받을 수 있습니다.", ATNVersionString]
                                                                 preferredStyle:UIAlertControllerStyleAlert];
            [ac addAction:[UIAlertAction actionWithTitle:@"나중에" style:UIAlertActionStyleCancel handler:nil]];
            [ac addAction:[UIAlertAction actionWithTitle:@"릴리스 열기" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
                (void)a;
                [strongSelf openReleases];
            }]];
            [strongSelf presentViewController:ac animated:YES completion:nil];
        } else if (latest) {
            ATNShowToast(@"최신 버전입니다");
        }
    });
}

- (void)reloadAboutUpdateRow {
    NSIndexPath *ip = [NSIndexPath indexPathForRow:2 inSection:ATNSectionAbout];
    if ([self.tableView numberOfSections] > ATNSectionAbout) {
        [self.tableView reloadRowsAtIndexPaths:@[ip] withRowAnimation:UITableViewRowAnimationNone];
    }
}

- (void)openReleases {
    NSURL *url = [NSURL URLWithString:ATNReleasesURL];
    if (url) [UIApplication.sharedApplication openURL:url options:@{} completionHandler:nil];
}

#pragma mark - Debug Log

- (NSArray<NSString *> *)diagnosticsRows {
    NSMutableArray<NSString *> *rows = [@[@"country", @"diag", @"report"] mutableCopy];
    if (ATNIsActiveThisLaunch() && [ATNActiveMode() isEqualToString:ATNModeWireGuard]) [rows addObject:@"rebind"];
    [rows addObject:@"debug"];
    if (ATNDebugLogActive()) {
        [rows addObject:@"debugView"];
        [rows addObject:@"debugClear"];
    }
    return rows;
}

- (void)debugLogChanged:(UISwitch *)sw {
    ATNSetSettingDebugLog(sw.on);
    ATNShowToast(sw.on ? @"앱 재시작 후 기록을 시작합니다" : @"앱 재시작 후 기록을 멈춥니다");
    [self rebuildHeaderCard];
}

#pragma mark - Diagnostics

- (NSURLSession *)activeDiagSession {
    if (!self.diagSession) self.diagSession = ATNCreateDiagnosticSession();
    return self.diagSession;
}

- (void)fetchURL:(NSString *)urlStr range:(NSString *)range completion:(void (^)(NSHTTPURLResponse *r, NSData *d, NSError *e, NSTimeInterval sec))cb {
    NSURLSession *s = [self activeDiagSession];
    if (!s) {
        cb(nil, nil, [NSError errorWithDomain:@"AppTunnel" code:1 userInfo:nil], 0);
        return;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    if (range.length) [req setValue:range forHTTPHeaderField:@"Range"];
    CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
    [[s dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
        NSTimeInterval dt = CFAbsoluteTimeGetCurrent() - t0;
        NSHTTPURLResponse *http = [resp isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)resp : nil;
        dispatch_async(dispatch_get_main_queue(), ^{ cb(http, data, error, dt); });
    }] resume];
}

// Only the row whose text changes; the section also holds the debug switch.
- (void)reloadDiagnosticsRow:(NSString *)row {
    NSArray<NSString *> *rows = [self diagnosticsRows];
    NSUInteger i = [rows indexOfObject:row];
    if (i == NSNotFound || [self.tableView numberOfRowsInSection:ATNSectionDiagnostics] != (NSInteger)rows.count) {
        [self.tableView reloadData];
        return;
    }
    [self.tableView reloadRowsAtIndexPaths:@[[NSIndexPath indexPathForRow:(NSInteger)i inSection:ATNSectionDiagnostics]]
                          withRowAnimation:UITableViewRowAnimationNone];
}

- (void)runCountryCheck {
    if (self.busy) return;
    if (!ATNIsActiveThisLaunch()) {
        ATNShowToast(@"먼저 VPN/프록시를 켜고 앱을 재시작해 주세요");
        return;
    }
    self.busy = YES;
    self.countrySummary = @"조회 중…";
    [self reloadDiagnosticsRow:@"country"];

    __weak ATNSettingsViewController *weakSelf = self;
    [self fetchURL:@"https://www.cloudflare.com/cdn-cgi/trace" range:nil completion:^(NSHTTPURLResponse *r, NSData *d, NSError *e, NSTimeInterval sec) {
        __strong ATNSettingsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.busy = NO;
        if (e || r.statusCode != 200 || !d.length) {
            NSString *msg = e
                ? [NSString stringWithFormat:@"실패 (%@)", e.localizedDescription ?: @"알 수 없는 오류"]
                : [NSString stringWithFormat:@"실패 (HTTP %ld)", (long)r.statusCode];
            strongSelf.countrySummary = msg;
            strongSelf.checks[@"country"] = msg;
        } else {
            NSString *body = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"";
            NSString *loc = @"?", *ip = @"?";
            for (NSString *line in [body componentsSeparatedByString:@"\n"]) {
                if ([line hasPrefix:@"loc="]) loc = [line substringFromIndex:4];
                else if ([line hasPrefix:@"ip="]) ip = [line substringFromIndex:3];
            }
            strongSelf.countrySummary = [NSString stringWithFormat:@"국가: %@ · IP: %@ (%.1f초)", loc, ip, sec];
            strongSelf.checks[@"country"] = [NSString stringWithFormat:@"loc=%@ %.1fs", loc, sec];
        }
        [strongSelf reloadAll];
    }];
}

- (void)runFullDiagnostics {
    if (self.busy) return;
    if (!ATNIsActiveThisLaunch()) {
        ATNShowToast(@"먼저 VPN/프록시를 켜고 앱을 재시작해 주세요");
        return;
    }
    self.busy = YES;
    self.diagSummary = @"진단 중…";
    [self reloadDiagnosticsRow:@"diag"];

    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    __weak ATNSettingsViewController *weakSelf = self;
    if ([ATNActiveMode() isEqualToString:ATNModeWireGuard]) {
        ATNResolveInTunnel(@"www.google.com", ^(NSDictionary *res) {
            __strong ATNSettingsViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            BOOL ok = [res[@"ok"] boolValue];
            [lines addObject:ok
                ? [NSString stringWithFormat:@"터널 DNS: 정상 (%@개, %@ms)", res[@"count"], res[@"ms"]]
                : [NSString stringWithFormat:@"터널 DNS: 실패 (%@)", res[@"error"] ?: @"failed"]];
            strongSelf.checks[@"dns"] = ok ? @"ok" : @"failed";
            [strongSelf runHTTPChecksWithLines:lines];
        });
    } else {
        [lines addObject:@"DNS: 외부 프록시 서버에서 조회"];
        [self runHTTPChecksWithLines:lines];
    }
}

- (void)runHTTPChecksWithLines:(NSMutableArray<NSString *> *)lines {
    __weak ATNSettingsViewController *weakSelf = self;
    [self fetchURL:@"https://www.google.com/generate_204" range:nil completion:^(NSHTTPURLResponse *r, NSData *d, NSError *e, NSTimeInterval sec) {
        (void)d;
        __strong ATNSettingsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        BOOL ok = !e && r.statusCode == 204;
        if (e) {
            [lines addObject:[NSString stringWithFormat:@"HTTPS 연결: 실패 (%@ %ld, %.1f초)", e.domain, (long)e.code, sec]];
            strongSelf.checks[@"https"] = [NSString stringWithFormat:@"%@ %ld %.1fs", e.domain, (long)e.code, sec];
        } else {
            [lines addObject:[NSString stringWithFormat:@"HTTPS 연결: %@ (HTTP %ld, %.1f초)", ok ? @"정상" : @"실패", (long)r.statusCode, sec]];
            strongSelf.checks[@"https"] = [NSString stringWithFormat:@"HTTP %ld %.1fs", (long)r.statusCode, sec];
        }
        strongSelf.busy = NO;
        strongSelf.diagSummary = ok ? @"정상 통과" : @"실패 — 리포트 확인";
        [strongSelf reloadAll];
        [strongSelf showReportWithPrefix:lines];
    }];
}

- (void)showReportWithPrefix:(NSArray<NSString *> *)prefix {
    NSMutableString *txt = [NSMutableString string];
    if (prefix.count) {
        [txt appendString:[prefix componentsJoinedByString:@"\n"]];
        [txt appendString:@"\n\n--- 상세 진단 리포트 ---\n"];
    }
    [txt appendString:ATNBuildDiagnosticsReport(self.checks)];
    ATNReportViewController *vc = [[ATNReportViewController alloc] initWithTitle:@"진단 리포트" text:txt];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    [self presentViewController:nav animated:YES completion:nil];
}

- (void)showAlert:(NSString *)title message:(NSString *)msg {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"확인" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

#pragma mark - UITableViewDataSource

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void)tableView;
    return ATNSectionCount;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    switch ((ATNSection)section) {
        case ATNSectionControl: return 2;
        case ATNSectionProfiles: return (NSInteger)self.profiles.count + 2;
        case ATNSectionProfileOrServer:
            if ([self isWGSelected]) return self.wgSummary ? 4 : 2;
            return 5;
        case ATNSectionCompatibility: return 6;
        case ATNSectionLeakProtection: return 2;
        case ATNSectionDiagnostics: return (NSInteger)[self diagnosticsRows].count;
        case ATNSectionAbout: return 5;
        default: return 0;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void)tableView;
    switch ((ATNSection)section) {
        case ATNSectionControl: return @"연결 제어";
        case ATNSectionProfiles: return @"프로필";
        case ATNSectionProfileOrServer: return [self isWGSelected] ? @"WireGuard 설정" : @"외부 프록시 서버";
        case ATNSectionCompatibility: return @"범용 호환성 및 접근";
        case ATNSectionLeakProtection: return @"누수 방지";
        case ATNSectionDiagnostics: return @"연결 확인 및 진단";
        case ATNSectionAbout: return @"정보";
        default: return nil;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void)tableView;
    if (section == ATNSectionCompatibility) {
        return @"• 확장 라우팅: 유튜브·유튜브 뮤직처럼 자체 네트워크 엔진(Chromium/Cronet)을 쓰는 앱에 필요합니다. QUIC(UDP)은 막아 TCP로 바꿉니다.\n"
               @"• 엄격 차단: 터널이 준비되지 않았거나 실패하면 연결을 막아 실제 IP가 새지 않게 합니다. 끄면 이때 직접 연결됩니다.\n"
               @"• 충돌 시 안전 모드: 앱이 시작 직후 연속 두 번 종료되면 다음 한 번은 확장 라우팅·미디어 터널링·WebRTC 차단 없이 시작합니다. 그동안 이 기능들이 막던 연결은 실제 IP로 나갈 수 있습니다. 끄면 보호는 유지되지만 문제가 계속되면 앱이 계속 종료될 수 있습니다.\n"
               @"• 패스키, Apple Pay, 푸시 알림 같은 시스템 기능은 자동으로 터널에서 제외됩니다.";
    }
    if (section == ATNSectionLeakProtection) {
        return @"• WebRTC는 프록시를 거치지 않는 UDP로 실제 IP를 드러낼 수 있어 기본으로 막습니다. 웹 화상통화가 필요하면 끄세요.\n"
               @"• 미디어 터널링을 켜면 AirPlay로 다른 기기에 넘긴 영상은 재생되지 않을 수 있습니다.\n"
               @"• 푸시 알림, iCloud 같은 시스템 프로세스의 통신은 앱 단위로 터널링할 수 없습니다.";
    }
    if (section == ATNSectionAbout) {
        return @"자동 업데이트 확인을 켜면 AppTunnel이 켜진 앱에서 하루 한 번 GitHub의 최신 버전 번호만 확인하고, 새 버전이 있으면 한 번 알려 줍니다.\n\n"
               @"어느 화면에서든 볼륨 업 → 다운 → 업 → 다운을 누르면 이 설정을 열 수 있습니다.";
    }
    if (section == ATNSectionProfiles) return [self profilesFooter];
    if (section == ATNSectionProfileOrServer) {
        NSString *name = self.selectedProfileName;
        return name ? [NSString stringWithFormat:@"여기서 바꾼 내용은 '%@' 프로필에 저장되며, 이 프로필을 쓰는 다른 앱에도 함께 적용됩니다.", name] : nil;
    }
    if (section == ATNSectionDiagnostics && [[self diagnosticsRows] containsObject:@"debug"]) {
        return @"연결 기록은 앱이 요청한 URL과 터널로 나간 연결을 이번 실행 동안만 메모리에 남깁니다. HTTPS는 암호화되어 도메인까지만 보입니다. 켜고 끈 설정은 앱을 다시 실행하면 적용됩니다.";
    }
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    (void)tableView;
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.font = [UIFont systemFontOfSize:15.5];
    cell.detailTextLabel.font = [UIFont systemFontOfSize:12.5];
    cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    cell.detailTextLabel.numberOfLines = 0;

    switch ((ATNSection)indexPath.section) {
        case ATNSectionControl: {
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            if (indexPath.row == 0) {
                cell.textLabel.text = @"앱 전용 VPN · 프록시 사용";
                cell.detailTextLabel.text = @"변경 후 앱을 재시작하면 적용됩니다";
                ATNSetSharedAccessory(cell, self.enabledSwitch);
            } else {
                self.modeControl.translatesAutoresizingMaskIntoConstraints = NO;
                [cell.contentView addSubview:self.modeControl];
                [NSLayoutConstraint activateConstraints:@[
                    [self.modeControl.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:8.0],
                    [self.modeControl.bottomAnchor constraintEqualToAnchor:cell.contentView.bottomAnchor constant:-8.0],
                    [self.modeControl.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:12.0],
                    [self.modeControl.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-12.0]
                ]];
            }
            break;
        }
        case ATNSectionProfiles: {
            NSString *selected = self.selectedProfileID;
            NSInteger n = (NSInteger)self.profiles.count;
            if (indexPath.row == 0) {
                cell.textLabel.text = @"이 앱의 연결 설정";
                cell.detailTextLabel.text = @"프로필 없이 이 앱에만 저장된 설정 사용";
                cell.imageView.image = [UIImage systemImageNamed:@"app"];
                cell.imageView.tintColor = UIColor.secondaryLabelColor;
                cell.accessoryType = selected ? UITableViewCellAccessoryNone : UITableViewCellAccessoryCheckmark;
            } else if (indexPath.row <= n) {
                NSDictionary *p = self.profiles[(NSUInteger)indexPath.row - 1];
                BOOL readable = [p[@"readable"] boolValue];
                cell.textLabel.text = p[@"name"];
                cell.detailTextLabel.text = !readable ? @"이 버전에서 읽을 수 없음"
                    : ([p[@"configured"] boolValue] ? ATNModeTitle(p[@"mode"]) : [NSString stringWithFormat:@"%@ · 아직 설정 없음", ATNModeTitle(p[@"mode"])]);
                cell.imageView.image = [UIImage systemImageNamed:@"person.crop.rectangle.stack"];
                cell.imageView.tintColor = readable ? UIColor.systemBlueColor : UIColor.systemOrangeColor;
                cell.accessoryType = [selected isEqualToString:p[@"id"]] ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
            } else {
                cell.textLabel.text = @"새 프로필 만들기";
                cell.textLabel.textColor = UIColor.systemBlueColor;
                cell.imageView.image = [UIImage systemImageNamed:@"plus.circle"];
                cell.imageView.tintColor = UIColor.systemBlueColor;
            }
            break;
        }
        case ATNSectionProfileOrServer: {
            if ([self isWGSelected]) {
                BOOL has = self.wgSummary != nil;
                if (has && indexPath.row == 0) {
                    cell.selectionStyle = UITableViewCellSelectionStyleNone;
                    NSString *ep = self.wgSummary[@"endpoint"] ?: @"-";
                    NSString *addrs = [self.wgSummary[@"addresses"] isKindOfClass:NSArray.class] ? [self.wgSummary[@"addresses"] componentsJoinedByString:@", "] : @"-";
                    NSString *dns = [self.wgSummary[@"dns"] isKindOfClass:NSArray.class] ? [self.wgSummary[@"dns"] componentsJoinedByString:@", "] : @"-";
                    cell.textLabel.text = [NSString stringWithFormat:@"Endpoint: %@", ep];
                    cell.detailTextLabel.text = [NSString stringWithFormat:@"주소: %@ · DNS: %@ · MTU %@", addrs, dns, self.wgSummary[@"mtu"] ?: @"-"];
                    cell.imageView.image = [UIImage systemImageNamed:@"checkmark.shield.fill"];
                    cell.imageView.tintColor = UIColor.systemGreenColor;
                } else {
                    NSInteger idx = has ? indexPath.row - 1 : indexPath.row;
                    if (idx == 0) {
                        cell.textLabel.text = @".conf 파일에서 가져오기";
                        cell.imageView.image = [UIImage systemImageNamed:@"doc.badge.plus"];
                        cell.imageView.tintColor = UIColor.systemBlueColor;
                        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
                    } else if (idx == 1) {
                        cell.textLabel.text = @"클립보드에서 붙여넣기";
                        cell.imageView.image = [UIImage systemImageNamed:@"doc.on.clipboard"];
                        cell.imageView.tintColor = UIColor.systemBlueColor;
                        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
                    } else {
                        cell.textLabel.text = @"저장된 WireGuard 설정 삭제";
                        cell.textLabel.textColor = UIColor.systemRedColor;
                        cell.imageView.image = [UIImage systemImageNamed:@"trash"];
                        cell.imageView.tintColor = UIColor.systemRedColor;
                    }
                }
            } else {
                if (indexPath.row < 4) {
                    cell.selectionStyle = UITableViewCellSelectionStyleNone;
                    NSArray<NSString *> *titles = @[@"서버 주소", @"포트", @"사용자 이름", @"비밀번호"];
                    NSArray<UITextField *> *fields = @[self.hostField, self.portField, self.userField, self.passField];
                    UILabel *t = [UILabel new];
                    t.translatesAutoresizingMaskIntoConstraints = NO;
                    t.text = titles[(NSUInteger)indexPath.row];
                    t.font = [UIFont systemFontOfSize:15.0];
                    [t setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
                    UITextField *f = fields[(NSUInteger)indexPath.row];
                    f.translatesAutoresizingMaskIntoConstraints = NO;
                    [cell.contentView addSubview:t];
                    [cell.contentView addSubview:f];
                    [NSLayoutConstraint activateConstraints:@[
                        [t.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:16.0],
                        [t.centerYAnchor constraintEqualToAnchor:cell.contentView.centerYAnchor],
                        [f.leadingAnchor constraintEqualToAnchor:t.trailingAnchor constant:12.0],
                        [f.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-16.0],
                        [f.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:11.0],
                        [f.bottomAnchor constraintEqualToAnchor:cell.contentView.bottomAnchor constant:-11.0]
                    ]];
                } else {
                    cell.textLabel.text = [NSString stringWithFormat:@"%@ 프록시 설정 저장", ATNModeTitle([self selectedMode])];
                    cell.textLabel.textColor = UIColor.systemBlueColor;
                    cell.textLabel.font = [UIFont systemFontOfSize:15.5 weight:UIFontWeightSemibold];
                    cell.textLabel.textAlignment = NSTextAlignmentCenter;
                }
            }
            break;
        }
        case ATNSectionCompatibility: {
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            if (indexPath.row == 0) {
                cell.textLabel.text = @"WKWebView 프록시 적용";
                cell.detailTextLabel.text = @"인앱 웹뷰도 동일 터널로 라우팅 (Safari 로그인 창은 제외)";
                ATNSetSharedAccessory(cell, self.webViewSwitch);
            } else if (indexPath.row == 1) {
                cell.textLabel.text = @"로컬 / LAN 주소 예외";
                cell.detailTextLabel.text = @"localhost·.local·사설 IP는 직접 연결 (AirPlay 등)";
                ATNSetSharedAccessory(cell, self.lanBypassSwitch);
            } else if (indexPath.row == 2) {
                cell.textLabel.text = @"엄격 차단 모드 (Fail-Closed)";
                cell.detailTextLabel.text = @"터널이 안 될 때 직접 연결하지 않고 차단";
                ATNSetSharedAccessory(cell, self.strictSwitch);
            } else if (indexPath.row == 3) {
                cell.textLabel.text = @"충돌 시 안전 모드";
                cell.detailTextLabel.text = @"연속 비정상 종료 후 한 번은 추가 기능 없이 시작";
                ATNSetSharedAccessory(cell, self.safeModeSwitch);
            } else if (indexPath.row == 4) {
                cell.textLabel.text = @"확장 라우팅";
                cell.detailTextLabel.text = @"앱 자체 네트워크 엔진의 연결도 터널로 (WireGuard 모드)";
                ATNSetSharedAccessory(cell, self.extendedSwitch);
            } else {
                cell.textLabel.text = @"플로팅 빠른 설정 버튼 표시";
                cell.detailTextLabel.text = @"화면 가장자리에 드래그 가능한 상태 아이콘 표시";
                ATNSetSharedAccessory(cell, self.floatingSwitch);
            }
            break;
        }
        case ATNSectionLeakProtection: {
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            if (indexPath.row == 0) {
                cell.textLabel.text = @"WebRTC 차단";
                cell.detailTextLabel.text = @"웹뷰의 WebRTC와 STUN 포트를 막아 실제 IP 노출 방지";
                ATNSetSharedAccessory(cell, self.webRTCSwitch);
            } else {
                cell.textLabel.text = @"미디어(AVPlayer) 터널링";
                cell.detailTextLabel.text = @"시스템 플레이어가 받는 영상·음악도 터널로 (WireGuard 모드)";
                ATNSetSharedAccessory(cell, self.mediaSwitch);
            }
            break;
        }
        case ATNSectionDiagnostics: {
            NSString *row = [self diagnosticsRows][(NSUInteger)indexPath.row];
            if ([row isEqualToString:@"country"]) {
                cell.textLabel.text = @"출구 IP · 국가 확인";
                cell.detailTextLabel.text = self.countrySummary ?: @"터널을 통해 외부 IP와 국가 코드를 확인합니다";
                cell.imageView.image = [UIImage systemImageNamed:@"globe"];
                cell.imageView.tintColor = UIColor.systemBlueColor;
                cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            } else if ([row isEqualToString:@"diag"]) {
                cell.textLabel.text = @"연결 진단 실행";
                cell.detailTextLabel.text = self.diagSummary ?: @"터널 DNS 및 HTTPS 연결 상태를 점검합니다";
                cell.imageView.image = [UIImage systemImageNamed:@"stethoscope"];
                cell.imageView.tintColor = UIColor.systemGreenColor;
                cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            } else if ([row isEqualToString:@"report"]) {
                cell.textLabel.text = @"상세 진단 리포트 보기";
                cell.detailTextLabel.text = @"훅 적용 횟수와 엔진 통계를 확인·복사합니다";
                cell.imageView.image = [UIImage systemImageNamed:@"doc.text.magnifyingglass"];
                cell.imageView.tintColor = UIColor.secondaryLabelColor;
                cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            } else if ([row isEqualToString:@"rebind"]) {
                cell.textLabel.text = @"터널 소켓 수동 재바인딩";
                cell.detailTextLabel.text = @"보통 자동으로 복구됩니다. 계속 응답이 없을 때만 사용하세요";
                cell.textLabel.textColor = UIColor.systemBlueColor;
            } else if ([row isEqualToString:@"debug"]) {
                cell.selectionStyle = UITableViewCellSelectionStyleNone;
                cell.textLabel.text = @"연결 기록 (디버그)";
                cell.detailTextLabel.text = ATNDebugLogActive() ? @"이번 실행에서 기록 중" : @"앱이 접속하는 주소를 기록합니다";
                ATNSetSharedAccessory(cell, self.debugSwitch);
            } else if ([row isEqualToString:@"debugView"]) {
                cell.textLabel.text = @"연결 기록 보기";
                cell.detailTextLabel.text = [NSString stringWithFormat:@"%lu개 항목 · 최신순", (unsigned long)ATNDebugLogCount()];
                cell.imageView.image = [UIImage systemImageNamed:@"list.bullet.rectangle"];
                cell.imageView.tintColor = UIColor.systemIndigoColor;
                cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            } else {
                cell.textLabel.text = @"연결 기록 지우기";
                cell.textLabel.textColor = UIColor.systemRedColor;
            }
            break;
        }
        case ATNSectionAbout: {
            if (indexPath.row == 0) {
                cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
                cell.textLabel.font = [UIFont systemFontOfSize:15.5];
                cell.textLabel.text = @"버전";
                cell.detailTextLabel.text = ATNVersionDisplayString();
                cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
                cell.imageView.image = [UIImage systemImageNamed:@"info.circle"];
                cell.imageView.tintColor = UIColor.secondaryLabelColor;
            } else if (indexPath.row == 1) {
                cell.selectionStyle = UITableViewCellSelectionStyleNone;
                cell.textLabel.text = @"자동 업데이트 확인";
                cell.detailTextLabel.text = @"하루 한 번 새 버전이 있는지 확인";
                ATNSetSharedAccessory(cell, self.updateSwitch);
            } else if (indexPath.row == 2) {
                BOOL available = ATNUpdateAvailable();
                cell.textLabel.text = available ? [NSString stringWithFormat:@"새 버전 %@ 받기", ATNUpdateLatestVersion()] : @"지금 업데이트 확인";
                cell.textLabel.textColor = available ? UIColor.systemGreenColor : UIColor.systemBlueColor;
                cell.detailTextLabel.text = self.updateStatus ?: [self lastCheckedText];
                cell.imageView.image = [UIImage systemImageNamed:available ? @"arrow.down.circle.fill" : @"arrow.triangle.2.circlepath"];
                cell.imageView.tintColor = available ? UIColor.systemGreenColor : UIColor.systemBlueColor;
                if (available) cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            } else if (indexPath.row == 3) {
                cell.textLabel.text = @"오픈소스 라이선스";
                cell.detailTextLabel.text = @"wireguard-go, gVisor, Go 등 포함된 구성 요소의 고지";
                cell.imageView.image = [UIImage systemImageNamed:@"doc.plaintext"];
                cell.imageView.tintColor = UIColor.secondaryLabelColor;
                cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            } else {
                cell.textLabel.text = @"GitHub 저장소";
                cell.detailTextLabel.text = @"github.com/hooray804/AppTunnel";
                cell.imageView.image = [UIImage systemImageNamed:@"chevron.left.forwardslash.chevron.right"];
                cell.imageView.tintColor = UIColor.secondaryLabelColor;
                cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            }
            break;
        }
        default: break;
    }
    return cell;
}

#pragma mark - UITableViewDelegate

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == ATNSectionProfileOrServer) {
        if ([self isWGSelected]) {
            BOOL has = self.wgSummary != nil;
            if (has && indexPath.row == 0) return;
            NSInteger idx = has ? indexPath.row - 1 : indexPath.row;
            if (idx == 0) [self importFile];
            else if (idx == 1) [self importClipboard];
            else [self deleteWGConf];
        } else if (indexPath.row == 4) {
            [self saveProxyTapped];
        }
    } else if (indexPath.section == ATNSectionProfiles) {
        NSInteger n = (NSInteger)self.profiles.count;
        if (indexPath.row == 0) [self selectProfile:nil];
        else if (indexPath.row <= n) [self selectProfile:self.profiles[(NSUInteger)indexPath.row - 1]];
        else [self createProfileTapped];
    } else if (indexPath.section == ATNSectionDiagnostics) {
        NSString *row = [self diagnosticsRows][(NSUInteger)indexPath.row];
        if ([row isEqualToString:@"country"]) [self runCountryCheck];
        else if ([row isEqualToString:@"diag"]) [self runFullDiagnostics];
        else if ([row isEqualToString:@"report"]) [self showReportWithPrefix:nil];
        else if ([row isEqualToString:@"rebind"]) {
            ATNRequestRebind(YES);
            ATNShowToast(@"터널 소켓 재바인딩을 요청했습니다");
        } else if ([row isEqualToString:@"debugView"]) {
            ATNReportViewController *vc = [[ATNReportViewController alloc] initWithTitle:@"연결 기록" text:ATNDebugLogText()];
            UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
            [self presentViewController:nav animated:YES completion:nil];
        } else if ([row isEqualToString:@"debugClear"]) {
            ATNDebugLogClear();
            ATNShowToast(@"연결 기록을 지웠습니다");
            [self reloadAll];
        }
    } else if (indexPath.section == ATNSectionAbout) {
        if (indexPath.row == 0) {
            UIPasteboard.generalPasteboard.string = [NSString stringWithFormat:@"AppTunnel %@", ATNVersionDisplayString()];
            ATNShowToast(@"버전 정보를 복사했습니다");
        } else if (indexPath.row == 2) {
            if (ATNUpdateAvailable()) [self openReleases];
            else [self checkForUpdateNow];
        } else if (indexPath.row == 3) {
            NSString *text = [NSString stringWithFormat:@"AppTunnel %@\n\n%@", ATNVersionDisplayString(), ATNThirdPartyNoticesText()];
            ATNReportViewController *vc = [[ATNReportViewController alloc] initWithTitle:@"오픈소스 라이선스" text:text];
            UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
            [self presentViewController:nav animated:YES completion:nil];
        } else if (indexPath.row == 4) {
            NSURL *url = [NSURL URLWithString:kATNRepositoryURL];
            if (url) [UIApplication.sharedApplication openURL:url options:@{} completionHandler:nil];
        }
    }
}

@end
