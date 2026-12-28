#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
// Shows the current space-analysis result and the saved history for this exact scope.
FOUNDATION_EXPORT void SCShowSnapshots(NSWindow *parent, NSArray<NSDictionary *> *rows,
                                       NSString *scope, BOOL complete);
FOUNDATION_EXPORT NSArray *SCReadSnapshots(NSString *scope);
FOUNDATION_EXPORT BOOL SCStoreSnapshotRows(NSString *scope,NSArray *rows);
FOUNDATION_EXPORT NSArray * _Nullable SCSnapshotChanges(NSArray *history,NSInteger days);
NS_ASSUME_NONNULL_END
