#import <Foundation/Foundation.h>
#import "SCScanEngine.h"

NS_ASSUME_NONNULL_BEGIN

/* Custom rule definitions only; a rule is never a capability to traverse,
 * read file contents, authorize cleanup, or execute anything. All storage and
 * matching are local. JSON schema: {"version":1,"rules":[{...}]}.
 * Each rule requires the following exact fields:
 *   name, root: NSString (root fully qualified, under this account's ordinary
 *   Desktop/Documents/Downloads/Pictures/Music/Movies directories).
 *   include/exclude/extensions: NSArray<NSString *> (basename globs * and ?,
 *   case-insensitive; extension entries omit the leading dot; empty extensions
 *   matches any extension, exclude has precedence). Include cannot be empty.
 *   days/minBytes: nonnegative integers; minimum age in 24-hour days, bytes.
 *   recursive/enabled: property-list/JSON boolean values.
 * Whole standard directories require a nontrivial filter; a whole home, system,
 * package, hidden tree, Library, external-volume or other user's directory is
 * never a valid rule root. Symlinks and protected entries remain subject to
 * the metadata scanner and independent review/Trash gates.
 */
FOUNDATION_EXPORT NSDictionary * _Nullable SCNormalizeCustomRule(NSDictionary *rule,
    NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary *> * _Nullable SCLoadCustomRules(
    NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL SCSaveCustomRules(NSArray<NSDictionary *> *rules,
    NSString * _Nullable * _Nullable error);

// Pure import/export; neither automatically saves a rule nor performs a scan.
// UTF-8 JSON only, bounded to 256 KiB (all rules, including encoded output).
FOUNDATION_EXPORT NSArray<NSDictionary *> * _Nullable SCCustomRulesImportJSON(NSData *data,
    NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSData * _Nullable SCCustomRulesExportJSON(NSArray<NSDictionary *> *rules,
    NSString * _Nullable * _Nullable error);

// Pure metadata matching helper. Relative components are distinct directory
// entry names, not paths. No filesystem access. This never authorizes cleanup.
FOUNDATION_EXPORT BOOL SCCustomRuleMatchesMetadata(NSDictionary *rule,
    NSArray<NSString *> *relativeComponents, uint64_t bytes, NSDate *modified, NSDate *now);

// Explicitly requested preview only. The caller must obtain a new user-picked
// directory URL (e.g. NSOpenPanel) for this run, with path exactly the rule root.
// SCMetadataAnalyzeFiles enumerates metadata only, respecting recursive/direct.
// The returned `rows` are the issued, unmodified ordinary metadata row pointers
// that match the rule AND pass independent current cleanup review. Never make a
// copy or set preview yourself. `matched` counts matching observed rows before
// review, `excludedNotReviewable` counts rejected matching rows; `partial`,
// `cancelled`, `omitted`, `visited`, `scope` reflect observed metadata coverage.
// A partial/cancelled/invalid result is not a cleanup plan. Pass the original
// rows and report.partial to SCTrashPreview for explicitly checked selections;
// final confirmation and independent current protections/identity are required.
// Errors in the rule/selection/prerequisites include a localized `error` string;
// this helper does not persist paths or content in diagnostic/history logs.
FOUNDATION_EXPORT NSDictionary *SCPreviewCustomRule(NSDictionary *rule,
    NSURL *explicitlySelectedRoot, SCCancellationToken *token,
    NSArray<NSString *> *protections, SCIssueSink issue);

// Strict backup envelope, local protections and custom rules only. Import
// merges and refuses conflicting definitions; existing settings never removed.
// Caller must show counts and obtain explicit confirmation. Restore compares
// expected snapshots before making a single combined preference update.
FOUNDATION_EXPORT NSData * _Nullable SCPreferencesBackupData(NSArray *protections,NSArray *rules,NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSDictionary * _Nullable SCPreferencesBackupParse(NSData *data,NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSDictionary * _Nullable SCPreferencesBackupMerge(NSDictionary *incoming,NSArray *currentProtections,NSArray *currentRules,NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL SCPreferencesBackupRestore(NSDictionary *incoming,NSArray *expectedProtections,NSArray *expectedRules,NSString * _Nullable * _Nullable error);
NS_ASSUME_NONNULL_END
