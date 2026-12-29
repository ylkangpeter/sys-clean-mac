#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSUInteger SCHistoryDays(void);
FOUNDATION_EXPORT NSUInteger SCHistoryCapacity(void);
FOUNDATION_EXPORT BOOL SCSetHistoryLimits(NSUInteger days, NSUInteger bytes);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCRedactedHistory(NSArray<NSDictionary *> *rows);
FOUNDATION_EXPORT BOOL SCValidProtection(NSString *entry);
// Case-insensitive literal terminal extension match. The stored token is
// lower-case ASCII, e.g. ext:pdf; never separate a suffix into a path grant.
FOUNDATION_EXPORT BOOL SCProtectionMatchesExtension(NSString *path, NSArray<NSString *> *protections);
FOUNDATION_EXPORT NSNotificationName const SCProtectionDidChangeNotification;
// Effective policy contains saved protections and session-only ignore entries.
FOUNDATION_EXPORT NSArray<NSString *> *_Nullable SCLoadProtections(void);
FOUNDATION_EXPORT NSArray<NSString *> *_Nullable SCLoadSavedProtections(void);
FOUNDATION_EXPORT NSArray<NSString *> *SCSessionIgnoredPaths(void);
// Changes are additive; caller invalidates plans and requires rescans.
FOUNDATION_EXPORT BOOL SCAddProtectedPath(NSString *path, BOOL sessionOnly);
// One shared envelope provides a single preferences update for restore.
FOUNDATION_EXPORT id _Nullable SCStoredPreferenceSection(NSString *section, NSString *legacyKey);
FOUNDATION_EXPORT BOOL SCSetPreferenceSection(NSString *section, id value);
FOUNDATION_EXPORT BOOL SCSetPreferencesBackupSections(NSArray *protections, NSDictionary *ruleEnvelope);
FOUNDATION_EXPORT BOOL SCHistoryAutoRetentionEnabled(void);
FOUNDATION_EXPORT void SCSetHistoryAutoRetentionEnabled(BOOL enabled);
FOUNDATION_EXPORT BOOL SCExportPrivateJSON(NSData *data, NSURL *destination, NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSData * _Nullable SCImportPrivateJSON(NSURL *source, NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL SCSaveProtections(NSArray<NSString *> *entries);
FOUNDATION_EXPORT BOOL SCAppendHistory(NSDictionary *entry, NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCReadHistory(NSString * _Nullable * _Nullable error);
// Private, append-only per-target cleanup journal. Begin holds the validated
// exclusive history-file lock until Finish or transaction destruction. It
// rejects damaged history and unresolved prior attempts; no file operation is
// authorized by history. Pending is fsynced before the caller's native move.
@class SCTrashJournalTransaction;
FOUNDATION_EXPORT SCTrashJournalTransaction * _Nullable SCTrashJournalBegin(NSString *planID,NSString *path,NSString * _Nullable * _Nullable error);
// Same durable lock and unresolved-history gate for restore and permanent
// Trash deletion. The operation is part of the immutable journal chain.
FOUNDATION_EXPORT SCTrashJournalTransaction * _Nullable SCTrashJournalBeginOperation(
    NSString *planID,NSString *path,NSString *page,NSDictionary *review,NSString * _Nullable * _Nullable error);
// Finish persists the observed outcome (moved/deleted/restored/copied, failed or uncertain) only
// once and releases the lock. Failure leaves an unresolved/unknown journal;
// the caller must stop subsequent moves, never replay them.
FOUNDATION_EXPORT BOOL SCTrashJournalFinish(SCTrashJournalTransaction *transaction,NSString *outcome,
    uint64_t movedBytes,NSString * _Nullable * _Nullable error);
// History presents the latest journal event. An interrupted or uncertain
// attempt needs explicit acknowledgement; acknowledgement does not assert
// that the source moved or authorize any filesystem operation.
FOUNDATION_EXPORT BOOL SCTrashJournalNeedsReview(NSDictionary *record);
FOUNDATION_EXPORT BOOL SCTrashJournalAcknowledge(NSString *journalID,NSString *expectedOutcome,
    NSString * _Nullable * _Nullable error);
// Returns nil on any unreadable/damaged history; empty array means no pending
// or uncertain operations. Does not prune or modify history.
FOUNDATION_EXPORT NSArray<NSDictionary *> * _Nullable SCTrashJournalUnresolved(NSString * _Nullable * _Nullable error);
// Pure filter and CSV serializer. By default omit stored paths; even path-free
// exports are private operation history. Dates with unknown legacy timezone
// are excluded by an explicit date filter, but never automatically pruned.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCFilterHistory(NSArray<NSDictionary *> *records,
    NSString *query, NSDate * _Nullable since);
FOUNDATION_EXPORT NSData * _Nullable SCHistoryCSVData(NSArray<NSDictionary *> *records,
    BOOL includePaths, NSString * _Nullable * _Nullable error);
// Only after the user chooses a new local file and explicitly consents to
// export. Never overwrite an existing object or traverse a symlink.
FOUNDATION_EXPORT BOOL SCExportHistoryCSV(NSArray<NSDictionary *> *records, BOOL includePaths,
    NSURL *destination, NSString * _Nullable * _Nullable error);
// These affect only SysClean's private history. Caller must confirm explicitly.
// Optional 90-day retention is off by default. No system configuration restoration.
FOUNDATION_EXPORT BOOL SCClearHistory(NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL SCPruneHistory90Days(NSDate *now, NSUInteger * _Nullable removed,
    NSString * _Nullable * _Nullable error);
#ifdef SC_STORAGE_TESTING
// Pure maintenance transformation: validates all records, retains unknown
// timestamps and preserves original lines exactly, with no filesystem access.
FOUNDATION_EXPORT NSData * _Nullable SCStorageTestPruneData(NSData *data, NSDate *now, NSUInteger *removed);
FOUNDATION_EXPORT NSData * _Nullable SCStorageTestLimitData(NSData *data, NSDate *now, NSUInteger days, NSUInteger target, NSUInteger *removed);
FOUNDATION_EXPORT NSArray<NSDictionary *> * _Nullable SCStorageTestHistoryDisplay(NSData *data);
FOUNDATION_EXPORT BOOL SCStorageTestJournalAllowsMove(NSData *data);
FOUNDATION_EXPORT BOOL SCStorageTestJournalAllowsClear(NSData *data);
FOUNDATION_EXPORT NSInteger SCStorageTestPendingRecovery(id _Nullable currentList, NSData *stateDigest, id _Nullable pendingRecord);
FOUNDATION_EXPORT BOOL SCStorageTestAcquireFlock(int fd, BOOL exclusive, int * _Nullable outErrno);
typedef NS_ENUM(NSInteger, SCStorageTestProtectionFault) {
    SCStorageTestProtectionFaultNone = 0,
    SCStorageTestProtectionFaultBeforePrefs = 1,
    SCStorageTestProtectionFaultPrefsSyncAfterMutate = 2,
    SCStorageTestProtectionFaultPrefsSyncNoMutate = 3,
    SCStorageTestProtectionFaultWriteMarker = 4,
    SCStorageTestProtectionFaultRemovePending = 5,
};
FOUNDATION_EXPORT NSArray<NSString *> * _Nullable SCStorageTestProtectionTransaction(
    NSString *directory,
    NSMutableDictionary *prefsState,
    NSArray<NSString *> * _Nullable replacement,
    BOOL saving,
    SCStorageTestProtectionFault fault);
#endif
NS_ASSUME_NONNULL_END
