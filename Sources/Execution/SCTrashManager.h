#import <AppKit/AppKit.h>
#import "SCCore.h"

// A read-only snapshot. An issue means that inventory may be incomplete.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCTrashInventory(SCCancellationToken *token,
    NSArray<NSString *> *protections, void (^issue)(NSString *));
FOUNDATION_EXPORT void SCShowTrashManager(NSWindow *parent, void (^refresh)(void));
