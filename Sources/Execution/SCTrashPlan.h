#import <Foundation/Foundation.h>
#import "SCCore.h"

NS_ASSUME_NONNULL_BEGIN

// A plan describes an explicitly selected set of scan snapshots. "ready" means
// the review succeeded, NOT permission to modify a pathname. "canExecute"
// remains false until independent production safety evidence exists.
//
// Creating a new preview invalidates the previous one. Call Invalidate on
// selection/protection/rule changes and new scans. Only the original in-process
// plan can be submitted once. Submit only after the user's explicit confirmation.
FOUNDATION_EXPORT NSDictionary *SCTrashPreview(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial);
FOUNDATION_EXPORT void SCTrashInvalidatePreview(void);

// Reports per-item outcomes; does not delete or move files in production.
// "bytes" = verified requested logical bytes, "movedBytes" = actually moved
// logical bytes (always zero here). A skipped/blocked outcome is not recovery
// or freed-space evidence.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCTrashPerformPreview(NSDictionary *plan,
    NSArray<NSString *> *currentProtections, SCCancellationToken *token);

#ifdef SC_TRASH_TESTING
// Test-only injection compiled away in every production build. The synthetic
// adapter is in-memory only, and is never used as proof of real cleanup.
typedef BOOL (^SCTrashSyntheticReviewer)(NSDictionary *, NSArray<NSString *> *);
typedef NS_ENUM(NSInteger, SCTrashSyntheticResult) {
    SCTrashSyntheticFailed = 0,
    SCTrashSyntheticSucceeded = 1,
    SCTrashSyntheticUncertain = 2
};
typedef SCTrashSyntheticResult (^SCTrashSyntheticMove)(NSDictionary *);
FOUNDATION_EXPORT NSDictionary *SCTrashSyntheticPreview(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial,
    SCTrashSyntheticReviewer reviewer);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCTrashSyntheticPerform(NSDictionary *plan,
    NSArray<NSString *> *protections, SCCancellationToken *token,
    SCTrashSyntheticReviewer reviewer, SCTrashSyntheticMove move);

// Optional native test is not compiled or run by default. It requires a
// genuinely isolated local test account, moves only its own synthetic fixture,
// and leaves all prior Trash contents untouched. No fallback deletion.
#ifdef SC_TRASH_NATIVE_FIXTURE_TEST
FOUNDATION_EXPORT BOOL SCTrashNativeFixtureTest(void);
#endif
#endif

NS_ASSUME_NONNULL_END
