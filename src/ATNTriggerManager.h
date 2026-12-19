#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif

void ATNTriggerInstall(void);
void ATNTriggerSetFloatingVisible(BOOL visible);
void ATNTriggerRefreshStatus(void);
void ATNPresentSettings(void);
void ATNShowToast(NSString *message);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END
