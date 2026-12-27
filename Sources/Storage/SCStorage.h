#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT BOOL SCValidProtection(NSString *entry);
// Case-insensitive literal terminal extension match. The stored token is
// lower-case ASCII, e.g. ext:pdf; never separate a suffix into a path grant.
FOUNDATION_EXPORT BOOL SCProtectionMatchesExtension(NSString *path, NSArray<NSString *> *protections);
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
FOUNDATION_EXPORT BOOL SCExportPrivateJSON(NSData *data, NSURL *destination, NSString **error);
FOUNDATION_EXPORT NSData * _Nullable SCImportPrivateJSON(NSURL *source, NSString **error);
FOUNDATION_EXPORT BOOL SCSaveProtections(NSArray<NSString *> *entries);
FOUNDATION_EXPORT BOOL SCAppendHistory(NSDictionary *entry, NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCReadHistory(NSString * _Nullable * _Nullable error);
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
#endif
NS_ASSUME_NONNULL_END
