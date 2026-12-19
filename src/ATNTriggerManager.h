#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif

// Installs universal in-app triggers (3-finger long press + optional floating pill)
// on the host app's key window once UIKit finishes launching.
void ATNTriggerInstall(void);

// Shows or hides the optional draggable floating quick-access pill.
void ATNTriggerSetFloatingVisible(BOOL visible);

// Presents the AppTunnel settings sheet over the topmost view controller.
void ATNPresentSettings(void);

// Displays a brief translucent toast notice inside the active window.
void ATNShowToast(NSString *message);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END
