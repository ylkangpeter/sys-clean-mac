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
// Pure parser for known launchctl overrides and aggregate TCP states.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCManagementNetworkRowsFromEvidence(
    NSData * _Nullable launchOverrides, NSData * _Nullable tcpTable,
    SCCancellationToken *token);
FOUNDATION_EXPORT NSDictionary *SCManagementFirewallRowFromEvidence(NSData * _Nullable data);
// Conservative freshness gate for ordinary user-authorized actions. Explicit
// negative visible enrollment and empty parsed visible profiles required.
FOUNDATION_EXPORT BOOL SCManagementAllowsOrdinaryMigration(SCCancellationToken *token);
FOUNDATION_EXPORT BOOL SCManagementOrdinaryActionEvidence(NSData * _Nullable enrollment, NSData * _Nullable configuration);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCManagementReceiptRows(NSData * _Nullable data);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCInspectPackageReceipts(SCCancellationToken *token,NSArray<NSString *> *protections);
// Pure parser of bounded synthetic fixed-receipt metadata.
FOUNDATION_EXPORT NSString * _Nullable SCManagementReceiptVersionFromEvidence(NSData * _Nullable data,NSString *identifier);
NS_ASSUME_NONNULL_END
#endif
