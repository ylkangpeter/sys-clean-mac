#ifndef SC_MANAGEMENT_INSPECTOR_H
#define SC_MANAGEMENT_INSPECTOR_H
#import <Foundation/Foundation.h>
#import "SCCore.h"

NS_ASSUME_NONNULL_BEGIN
// Explicit user-started, local, read-only management inspection. No root,
// network, profile changes, logging of raw output, or cleanup authorization.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCInspectManagement(SCCancellationToken *token);

// Pure parser for bounded synthetic fixtures and captured tool output.
// Inputs nil or unsupported format mean unknown, not unmanaged.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCManagementRowsFromEvidence(
    NSData * _Nullable enrollment, NSData * _Nullable configuration,
    SCCancellationToken *token);
NS_ASSUME_NONNULL_END
#endif
