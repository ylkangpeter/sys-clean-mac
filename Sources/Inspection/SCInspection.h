#ifndef SC_INSPECTION_H
#define SC_INSPECTION_H

#import <Foundation/Foundation.h>
#import "SCCore.h"

NS_ASSUME_NONNULL_BEGIN

// Synchronous read-only inspection. Rows are snapshots for presentation, not
// authorization. Call from asynchronous workers, never wait for a worker
// synchronously from main (AppKit running state is captured on main). Pages: 应用管理, 启动项, 系统检查. Protections are absolute or
// ~/ paths, or bundle:/rule: IDs; malformed policy rejects the scan. Callback is synchronous and
// must not reenter. Cancellation discards returned observations.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCInspect(NSString *page,
    SCCancellationToken *token,
    NSArray<NSString *> *protections,
    void (^issue)(NSString *message));

// Revalidates a displayed inspection row against the current policy before
// enabling Finder reveal. Never authorizes another operation.
FOUNDATION_EXPORT BOOL SCInspectionRowCanReveal(NSDictionary *row, NSArray<NSString *> *protections);

// User-owned ordinary app only; permits Finder guidance, not deletion. MDM absence not established.
FOUNDATION_EXPORT BOOL SCInspectionRowCanGuideUninstall(NSDictionary *row, NSArray<NSString *> *protections);
NS_ASSUME_NONNULL_END
#endif
