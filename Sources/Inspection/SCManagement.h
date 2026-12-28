#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT void SCManageSelection(NSWindow *parent, NSString *page, NSArray *rows, NSDictionary *selected, void (^refresh)(void));
NS_ASSUME_NONNULL_END
