#import <Foundation/Foundation.h>
#import "SCScanEngine.h"
NS_ASSUME_NONNULL_BEGIN
// User-triggered, metadata-only inventory of fixed current-account developer
// cache/data directories. No tools are executed; paths are not cleanup rules.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCDeveloperInventory(SCCancellationToken *token, SCIssueSink issue);
NS_ASSUME_NONNULL_END
