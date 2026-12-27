#import <Foundation/Foundation.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// Only known package manager layout, directory metadata. Never execute brew,
// discovered package scripts or package manager internals.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCInspectPackageInventory(SCCancellationToken *token,NSArray<NSString *> *protections);
NS_ASSUME_NONNULL_END
