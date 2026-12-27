#import <Foundation/Foundation.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// All production scan roots are derived from the current real account.
// Returned immutable dictionaries are display snapshots, NOT cleanup authorization.
// path/name/category/status/detail/risk, optional bytes,allocated,modified.
typedef void (^SCIssueSink)(NSString *);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCAnalyze(NSString *page,
  SCCancellationToken *token, NSArray<NSString *> *protections,
  NSUInteger largeMB, NSUInteger duplicateMB, SCIssueSink issue);
FOUNDATION_EXPORT BOOL SCPathIsProtected(NSString *path, NSArray<NSString *> *protections);
FOUNDATION_EXPORT BOOL SCScanRowCanReveal(NSDictionary *row, NSArray<NSString *> *protections);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCReviewedRules(void);
FOUNDATION_EXPORT NSString *_Nullable SCCurrentHome(void);
NS_ASSUME_NONNULL_END
