#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
// Called only after explicit toolbar selection. Returns YES when this
// independent controller owns the action; page/controller binding callbacks
// prevent using stale selection after asynchronous preflight.
FOUNDATION_EXPORT BOOL SCShowUserAppAction(NSWindow *window,NSDictionary *row,NSString *page,
    BOOL (^isCurrent)(void),void (^refresh)(void));
NS_ASSUME_NONNULL_END
