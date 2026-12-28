#import <Foundation/Foundation.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// Persistent, read-only inventory. Pages are display snapshots, not cleanup authority.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCIndexScan(NSURL *directory, SCCancellationToken *token, NSArray *protections, void (^issue)(NSString *));
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCIndexPage(NSUInteger offset, NSString *query);
FOUNDATION_EXPORT NSUInteger SCIndexCount(NSString *query);
// Totals count each device/inode once, including hard links.
FOUNDATION_EXPORT NSDictionary *SCIndexSummary(void);
NS_ASSUME_NONNULL_END

FOUNDATION_EXPORT BOOL SCIndexRowCanReveal(NSDictionary * _Nonnull row);
FOUNDATION_EXPORT BOOL SCIndexClear(void);
