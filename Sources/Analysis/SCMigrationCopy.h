#import <Foundation/Foundation.h>
#import "SCScanEngine.h"
NS_ASSUME_NONNULL_BEGIN
// Explicit opt-in to read source contents and reread destination bytes for
// SHA-256 verification. New private generated subfolder only. The source is
// never changed, no destination overwrite, no application configuration edit.
// The selected destination receives exclusively created private pending and completed receipts.
// `result`: status verified/partial/rejected, reason, createdPath, copiedFiles,
// verifiedFiles, bytesWritten, copySession (opaque in-process recovery handle).
FOUNDATION_EXPORT NSDictionary *SCMigrationExecuteCopy(NSURL *source, NSURL *destination,
    BOOL contentConsent, SCCancellationToken *token, SCIssueSink issue);
// Non-destructive rollback: only rename the unchanged generated copy into a
// recovery-named sibling inside the selected destination. No deletion. Requires
// separate confirmation. Changed/unknown additions disable this action.
FOUNDATION_EXPORT NSDictionary *SCMigrationIsolateCopy(NSDictionary *copyResult, BOOL confirmed);
// Reopen a unique completed receipt within the explicitly selected destination.
// All source/generated metadata and file bytes are checked again with consent;
// a receipt alone is never an authorization to operate on either tree.
FOUNDATION_EXPORT NSDictionary *SCMigrationResumeCopy(NSURL *source, NSURL *destination,
    BOOL contentConsent, SCCancellationToken *token, SCIssueSink issue);
// A scoped, user-visible command that sets a recognized cache environment
// variable for a single command. Never executes it or edits existing config.
FOUNDATION_EXPORT NSString * _Nullable SCMigrationCacheCommand(NSDictionary *copyResult);

#ifdef SC_MIGRATION_COPY_TESTING
FOUNDATION_EXPORT NSDictionary *SCMigrationTestCopy(NSURL *source, NSURL *destination,
    NSURL *privateFixtureRoot, BOOL contentConsent, SCCancellationToken *token, SCIssueSink issue,
    NSUInteger failAfterFiles);
FOUNDATION_EXPORT NSDictionary *SCMigrationTestResume(NSURL *source, NSURL *destination,
    NSURL *privateFixtureRoot, BOOL contentConsent, SCCancellationToken *token);
FOUNDATION_EXPORT NSString * _Nullable SCMigrationTestCacheCommand(NSString *kind, NSString *path);
#endif
NS_ASSUME_NONNULL_END
