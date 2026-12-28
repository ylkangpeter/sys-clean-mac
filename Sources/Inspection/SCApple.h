#ifndef SC_APPLE_H
#define SC_APPLE_H
#import <AppKit/AppKit.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCAppleInspect(NSString *page, SCCancellationToken *token, NSArray<NSString *> *protections, void (^issue)(NSString *));
FOUNDATION_EXPORT void SCAppleManage(NSWindow *parent, NSDictionary *row, void (^refresh)(void));
NS_ASSUME_NONNULL_END
#endif
