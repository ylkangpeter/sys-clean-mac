#import <Foundation/Foundation.h>
#import "SCCore.h"

NS_ASSUME_NONNULL_BEGIN

// A plan describes an explicitly selected set of reviewed scan snapshots.
// Execute only after explicit user confirmation.
//
// Creating a new preview invalidates the previous one. Call Invalidate on
// selection/protection/rule changes and new scans. Only the original in-process
// plan can be submitted once. Submit only after the user's explicit confirmation.
FOUNDATION_EXPORT NSDictionary *SCTrashPreview(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial);
FOUNDATION_EXPORT NSDictionary *SCTrashPreviewWithToken(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial,
    SCCancellationToken *token);
FOUNDATION_EXPORT void SCTrashInvalidatePreview(void);

// Reports per-item outcomes. "bytes" is requested logical size; "movedBytes"
// counts only a confirmed move to Trash, not freed disk space.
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
FOUNDATION_EXPORT NSDictionary *SCTrashTestJournalOrdering(BOOL (^begin)(void),
    SCTrashSyntheticResult (^move)(void), BOOL (^finish)(SCTrashSyntheticResult));
FOUNDATION_EXPORT NSDictionary *SCTrashSyntheticPreview(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial,
    SCTrashSyntheticReviewer reviewer);
FOUNDATION_EXPORT NSDictionary *SCTrashSyntheticPreviewWithToken(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial,
    SCCancellationToken *token, SCTrashSyntheticReviewer reviewer);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCTrashSyntheticPerform(NSDictionary *plan,
    NSArray<NSString *> *protections, SCCancellationToken *token,
    SCTrashSyntheticReviewer reviewer, SCTrashSyntheticMove move);

#endif

NS_ASSUME_NONNULL_END
