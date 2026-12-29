#import <Foundation/Foundation.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// Default roots come from the real account. Custom scans require an explicit folder.
// Returned immutable dictionaries are display snapshots, NOT cleanup authorization.
// path/name/category/status/detail/risk, optional bytes,allocated,modified.
typedef void (^SCIssueSink)(NSString *);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCAnalyze(NSString *page,
  SCCancellationToken *token, NSArray<NSString *> *protections,
  NSUInteger largeMB, NSUInteger duplicateMB, SCIssueSink issue);
// Only original eligible scan observations can enter a confirmed cleanup plan.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCAnalyzeDirectory(NSURL *directory, NSString *page,
    SCCancellationToken *token, NSArray *protections, NSUInteger largeMB, NSUInteger dupMB, SCIssueSink issue);
// A fresh manual observation of one file. An index row is never cleanup authority.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCAnalyzeFile(NSURL *file,SCCancellationToken *token,
    NSArray *protections,SCIssueSink issue);
// Fresh explicitly selected ordinary file or whole directory observation; directories
// carry an immutable metadata manifest of every descendant, never a cleanup grant.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCAnalyzeItem(NSURL *item,SCCancellationToken *token,
    NSArray<NSString *> *protections,SCIssueSink issue);
// Bridge original metadata rows into freshly issued file observations. Returns
// nil unless every selection and required unselected duplicate survivor passes.
FOUNDATION_EXPORT NSArray<NSDictionary *> *_Nullable SCObserveMetadataSelection(
    NSArray<NSDictionary *> *rows, NSSet<NSString *> *selected,
    NSArray<NSString *> *protections, SCCancellationToken *token);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCAnalyzeRule(NSURL *directory,BOOL recursive,
    SCCancellationToken *token,NSArray *protections,SCIssueSink issue);
FOUNDATION_EXPORT NSDictionary<NSString *,NSString *> *SCDeveloperRoots(NSString *home);
FOUNDATION_EXPORT BOOL SCOriginalIsProtected(NSString *path, NSArray<NSString *> *protections);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCReviewedRules(void);
FOUNDATION_EXPORT BOOL SCPathIsProtected(NSString *path, NSArray<NSString *> *protections);
FOUNDATION_EXPORT BOOL SCScanRowCanReveal(NSDictionary *row, NSArray<NSString *> *protections);
// Descriptor-bound, size-bounded read-only content access for verified regular
// scan observations (e.g. thumbnail hashing). Never authorizes mutation.
FOUNDATION_EXPORT NSData * _Nullable SCScanRowReadBoundedData(NSDictionary *row,
    NSArray<NSString *> *protections, NSUInteger maxBytes,
    SCCancellationToken * _Nullable token);
FOUNDATION_EXPORT NSString *_Nullable SCCurrentHome(void);
FOUNDATION_EXPORT BOOL SCScanRowCanTrash(NSDictionary *row,NSArray *protections);
FOUNDATION_EXPORT BOOL SCScanRowCanTrashWithToken(NSDictionary *row,NSArray *protections,SCCancellationToken *_Nullable token);
// Detailed reason is available for a refused review, including the first
// offending descendant in a folder manifest. Never use it as authorization.
FOUNDATION_EXPORT BOOL SCScanRowReview(NSDictionary *row,NSArray *protections,
    SCCancellationToken *_Nullable token,NSString * _Nullable * _Nonnull reason);
NS_ASSUME_NONNULL_END
