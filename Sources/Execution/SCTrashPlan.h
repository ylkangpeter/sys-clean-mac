#import <Foundation/Foundation.h>
#import "SCCore.h"

NS_ASSUME_NONNULL_BEGIN

// A plan describes explicitly selected original scan snapshots. A ready
// production plan canExecute only after eligible user-file review and an
// independent survivor check for every selected verified duplicate. The UI
// must obtain explicit confirmation before calling PerformPreview.
//
// Creating a new preview invalidates the previous one. Call Invalidate on
// selection/protection/rule changes and new scans. Only the original in-process
// plan can be submitted once. Submit only after the user's explicit confirmation.
FOUNDATION_EXPORT NSDictionary *SCTrashPreview(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial);
FOUNDATION_EXPORT void SCTrashInvalidatePreview(void);

// On explicit confirmation, moves reviewed ordinary files via system Trash
// only, rechecking identity/scope/protection/activity and duplicate survivor.
// No permanent removal or fallback. "movedBytes" is verified logical bytes
// moved to Trash, NOT disk space freed. Pathname-based native Trash has a
// residual same-UID check/use race; a native result that cannot be confirmed
// stops remaining operations without retry. A durable, locked Pending history
// event is mandatory before every native move; a failed result append also
// stops remaining operations. journalHandled/journalPersisted indicate that
// the result has its own journal trail and must not be logged a second time.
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
// Exercises the same pre-record -> move -> result-record ordering as the
// production boundary, solely with synthetic callbacks. No real history or
// file operation is called by this test helper.
FOUNDATION_EXPORT NSDictionary *SCTrashTestJournalOrdering(BOOL (^begin)(void),
    SCTrashSyntheticResult (^move)(void),BOOL (^finish)(SCTrashSyntheticResult));
FOUNDATION_EXPORT NSDictionary *SCTrashSyntheticPreview(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, BOOL partial,
    SCTrashSyntheticReviewer reviewer);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCTrashSyntheticPerform(NSDictionary *plan,
    NSArray<NSString *> *protections, SCCancellationToken *token,
    SCTrashSyntheticReviewer reviewer, SCTrashSyntheticMove move);
FOUNDATION_EXPORT NSDictionary *SCTrashTestBroadPreview(NSArray<NSDictionary *> *scanRows,
    NSSet<NSString *> *selected,NSArray<NSString *> *protections,BOOL partial);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCTrashTestBroadPerform(NSDictionary *plan,
    NSArray<NSString *> *protections,SCCancellationToken *token,SCTrashSyntheticMove move);

// Optional native test is not compiled or run by default. It requires a
// genuinely isolated local test account, moves only its own synthetic fixture,
// and leaves all prior Trash contents untouched. No fallback deletion.
#ifdef SC_TRASH_NATIVE_FIXTURE_TEST
FOUNDATION_EXPORT BOOL SCTrashNativeFixtureTest(void);
#endif
#endif

NS_ASSUME_NONNULL_END
