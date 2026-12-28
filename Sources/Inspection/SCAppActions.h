#import <Foundation/Foundation.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// Explicit confirmation in UI is mandatory. In-memory one-use preview, fresh
// evidence and policy checked again. No fallback or permanent removal.
FOUNDATION_EXPORT NSDictionary * _Nullable SCAppTrashPrepare(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token);
FOUNDATION_EXPORT NSString *SCAppTrashPerformConfirmed(NSDictionary *preview,NSArray<NSString *> *protections,SCCancellationToken *token);
FOUNDATION_EXPORT void SCAppTrashInvalidatePreview(void);
FOUNDATION_EXPORT BOOL SCAppTrashCandidate(NSDictionary *row);
NS_ASSUME_NONNULL_END
