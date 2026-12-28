#import <AppKit/AppKit.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCDeveloperInspect(NSURL * _Nullable directory, SCCancellationToken *token, NSArray *protections, void (^issue)(NSString *));
FOUNDATION_EXPORT void SCDeveloperManage(NSWindow * _Nullable parent, NSDictionary *row, void (^refresh)(void));
NS_ASSUME_NONNULL_END
