#ifndef SC_METADATA_ANALYZER_H
#define SC_METADATA_ANALYZER_H
#import <Foundation/Foundation.h>
#import "SCScanEngine.h"

NS_ASSUME_NONNULL_BEGIN
typedef NS_ENUM(NSInteger, SCMetadataMode) {
    SCMetadataModeSpace = 0,
    SCMetadataModeLargeFiles = 1,
    SCMetadataModeSuspectedDuplicates = 2
};

// Each call is scoped to exactly one explicitly user-selected local directory
// or mounted volume. The caller must obtain consent (e.g. NSOpenPanel) before
// calling; selecting a startup volume does not include its separately mounted
// APFS Data volume. Only stat/dirent metadata is read, never file contents.
// No symlink traversal, network mounts, privilege escalation, or mutation.
// Result: rows, logicalBytes, allocatedBytes, uniqueFiles, visited, skipped,
// partial, cancelled, omitted, scope. Totals describe distinct regular files
// observed in this selected scope, NOT physical reclaimable storage.
FOUNDATION_EXPORT NSDictionary *SCMetadataAnalyze(NSURL *rootURL, SCMetadataMode mode,
    SCCancellationToken *token, NSUInteger minimumMiB, SCIssueSink issue);

// Compatibility wrapper for callers with stable page IDs. Uses only one root.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCBroadAnalyze(NSURL *userSelectedRoot,
    NSString *page, SCCancellationToken *token, NSUInteger largeMB,
    NSUInteger duplicateMB, SCIssueSink issue);

// Reveal only the original immutable row from this in-process scan, with
// fresh nofollow root/component/snapshot checks. This is read-only UI
// navigation, never cleanup authorization.
FOUNDATION_EXPORT BOOL SCMetadataRowCanReveal(NSDictionary *row);
FOUNDATION_EXPORT BOOL SCBroadRowCanReveal(NSDictionary *row);

#ifdef SC_METADATA_TESTING
// Test-only lowered bounds, not a production override to bypass limits.
FOUNDATION_EXPORT NSDictionary *SCMetadataTestAnalyze(NSURL *rootURL, SCMetadataMode mode,
    SCCancellationToken *token, NSUInteger minimumMiB, SCIssueSink issue,
    NSUInteger maxEntries, NSUInteger maxDepth, NSUInteger maxRows, NSUInteger maxCandidates);
#endif
NS_ASSUME_NONNULL_END
#endif
