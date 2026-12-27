#import <Foundation/Foundation.h>
#import "SCScanEngine.h"
NS_ASSUME_NONNULL_BEGIN
// Explicit user-selected source and existing destination folder. Only reads
// source metadata and destination directory/statfs metadata; never copies,
// writes, launches a process, alters configuration or removes source files.
// Status = ready (observed preflight only), incomplete, not_ready.
FOUNDATION_EXPORT NSDictionary *SCMigrationPlan(NSURL *source,NSURL *destination,SCCancellationToken *token,SCIssueSink issue);
NS_ASSUME_NONNULL_END
