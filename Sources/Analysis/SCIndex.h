#import <Foundation/Foundation.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// Persistent, read-only inventory. Pages are display snapshots, not cleanup authority.
// Machine state is independent of localized issue text. Limited coverage is
// intentional (e.g. other volumes, cloud items); partial coverage includes
// unexpected unreadable metadata. Both publish a *committed* read-only index.
// A failed or cancelled scan never exposes a current page. Cancellation
// before commit rolls back; a late cancellation may leave a new on-disk index
// but cannot browse it through this result.
typedef NS_ENUM(NSUInteger, SCIndexCompletion){
    SCIndexCompletionFailed=0,
    SCIndexCompletionComplete,
    SCIndexCompletionLimited,
    SCIndexCompletionPartial,
    SCIndexCompletionCancelled
};
typedef struct {
    SCIndexCompletion completion;
    NSUInteger excluded;
    NSUInteger unavailable;
    NSUInteger totalIndexed;
    BOOL totalKnown;
    BOOL committed;
    char generation[37]; // UUID of this exact scope's committed generation
} SCIndexScanStatus;
static inline BOOL SCIndexStatusCanBrowse(SCIndexScanStatus status){
    return status.committed&&(status.completion==SCIndexCompletionComplete||status.completion==SCIndexCompletionLimited||
           status.completion==SCIndexCompletionPartial);
}
// Count, page and optional unfiltered first-page summary are from one SQLite
// read transaction against the exact generation. nil means failure, clear,
// or a newer scan (including another scope); never fall back to stale rows.
FOUNDATION_EXPORT NSDictionary * _Nullable SCIndexQuery(SCIndexScanStatus expected,NSUInteger offset,NSString *query);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCIndexScanWithStatus(NSURL *directory, SCCancellationToken *token,
    NSArray *protections, SCIndexScanStatus * _Nonnull status, void (^issue)(NSString *));
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCIndexScan(NSURL *directory, SCCancellationToken *token, NSArray *protections, void (^issue)(NSString *));
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCIndexPage(NSUInteger offset, NSString *query);
FOUNDATION_EXPORT NSUInteger SCIndexCount(NSString *query);
// Totals count each device/inode once, including hard links.
FOUNDATION_EXPORT NSDictionary *SCIndexSummary(void);
NS_ASSUME_NONNULL_END

FOUNDATION_EXPORT BOOL SCIndexRowCanReveal(NSDictionary * _Nonnull row);
FOUNDATION_EXPORT BOOL SCIndexClear(void);
