#import <Foundation/Foundation.h>
#import "SCCore.h"
NS_ASSUME_NONNULL_BEGIN
// Explicit system-inspection action: bounded local, read-only observations.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCSystemStorageDiagnostics(SCCancellationToken *token);
// Pure fixture parser: nil or unrecognized output is unknown, never "disabled" or zero.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCSystemStorageRowsFromEvidence(NSData * _Nullable sip, NSData * _Nullable gatekeeper, NSData * _Nullable fileVault, NSData * _Nullable snapshots);
NS_ASSUME_NONNULL_END
