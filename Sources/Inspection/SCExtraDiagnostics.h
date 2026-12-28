#import <Foundation/Foundation.h>
#include <sys/types.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// Explicitly selected local folder/file only. Never open file contents to
// resolve an alias, follow a symbolic link, visit another volume or modify files.
FOUNDATION_EXPORT NSDictionary *SCShortcutAudit(NSURL *root, SCCancellationToken *token);
FOUNDATION_EXPORT NSDictionary *SCFileUsage(NSURL *file, SCCancellationToken *token);
// Local read-only fixed command summaries, with no raw output or process IDs.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCExtraSystemDiagnostics(SCCancellationToken *token);
// Pure synthetic parsers: nil/unrecognized/error -> unknown.
FOUNDATION_EXPORT NSNumber * _Nullable SCSystemExtensionCount(NSData * _Nullable data);
FOUNDATION_EXPORT NSDictionary * _Nullable SCLaunchOverrideCounts(NSData * _Nullable data);
FOUNDATION_EXPORT NSNumber * _Nullable SCVisibleFileProcessCount(NSData * _Nullable data,int exitCode,pid_t ownPID);
NS_ASSUME_NONNULL_END
