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

// Revalidate selection against current protections and filesystem identity.
FOUNDATION_EXPORT BOOL SCInspectionRowCanManage(NSDictionary *row, NSArray<NSString *> *protections);

// User-owned ordinary app only; permits Finder guidance, not deletion. MDM absence not established.
FOUNDATION_EXPORT BOOL SCInspectionRowCanGuideUninstall(NSDictionary *row, NSArray<NSString *> *protections);
// Action candidate snapshots from verified local user application and legacy
// session Login Items. Metadata only; never sufficient mutation authorization.
FOUNDATION_EXPORT NSDictionary * _Nullable SCInspectionUserAppFingerprint(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token);
// Older-version cleanup must retain a freshly verified newer peer; latest, parallel and unknown versions are not automatic cleanup candidates.
FOUNDATION_EXPORT BOOL SCInspectionVersionRemovalAllowed(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token);
// Removes an exact current user Login Item only after caller confirmation and
// separate fresh management-negative check. No launchd changes.
typedef NSArray<NSString *> * _Nullable (^SCInspectionProtectionRead)(void);
FOUNDATION_EXPORT BOOL SCInspectionRemoveConfirmedLoginItem(NSDictionary *row,NSArray<NSString *> *protections,SCInspectionProtectionRead fresh);
// Explicit recovery confirmation only; current normal user login list, visible app,
// no execution or launchd/profile changes. Returns localized outcome key.
FOUNDATION_EXPORT NSString *SCInspectionRestoreConfirmedLoginItem(NSDictionary *row,NSArray<NSString *> *protections,SCInspectionProtectionRead fresh);
// Removes only a selected local recovery record; never changes OS settings.
FOUNDATION_EXPORT BOOL SCInspectionForgetLoginRecoveryRecord(NSDictionary *row,NSArray<NSString *> *protections);
// Internal confirmed-plan executor: pinned source and private Trash binding,
// no fallback. Returns localized outcome key. Caller verifies management/use.
FOUNDATION_EXPORT NSString *SCInspectionMoveConfirmedAppToTrash(NSDictionary *row,NSArray<NSString *> *protections,NSDictionary *fingerprint,SCCancellationToken *token);
NS_ASSUME_NONNULL_END
#endif
