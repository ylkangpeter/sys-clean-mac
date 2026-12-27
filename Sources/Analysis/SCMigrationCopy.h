#import <Foundation/Foundation.h>
#import "SCScanEngine.h"
NS_ASSUME_NONNULL_BEGIN
// Explicit opt-in to read source contents and reread destination bytes for
// SHA-256 verification. New private generated subfolder only. The source is
// never changed, no destination overwrite, no application configuration edit.
// `result`: status verified/partial/rejected, reason, createdPath, copiedFiles,
// verifiedFiles, bytesWritten, copySession (opaque in-process recovery handle).
FOUNDATION_EXPORT NSDictionary *SCMigrationExecuteCopy(NSURL *source, NSURL *destination,
    BOOL contentConsent, SCCancellationToken *token, SCIssueSink issue);
// Non-destructive rollback: only rename the unchanged generated copy into a
// recovery-named sibling inside the selected destination. No deletion. Requires
// separate confirmation. Changed/unknown additions disable this action.
FOUNDATION_EXPORT NSDictionary *SCMigrationIsolateCopy(NSDictionary *copyResult, BOOL confirmed);
#ifdef SC_MIGRATION_COPY_TESTING
FOUNDATION_EXPORT NSDictionary *SCMigrationTestCopy(NSURL *source, NSURL *destination,
    NSURL *privateFixtureRoot, BOOL contentConsent, SCCancellationToken *token, SCIssueSink issue,
    NSUInteger failAfterFiles);
#endif
NS_ASSUME_NONNULL_END
