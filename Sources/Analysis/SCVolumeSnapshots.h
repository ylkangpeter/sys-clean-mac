#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
// Consumes a completed or partial SPACE metadata report. Does not rescan.
// Bounded first-level and optional complete nested branch names/aggregates
// are retained. No file content; old schema-1 root records remain valid.
FOUNDATION_EXPORT NSDictionary *_Nullable SCVolumeSnapshotFromReport(NSDictionary *report);
// Stable normalized rectangles, positive logical sizes only, at most 64 tiles.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCVolumeTreemap(NSDictionary *snapshot);
// Display a branch from the in-memory metadata tree. Rows are observed
// logical aggregates; tiles contain relativeComponents for directory-only
// drill-down. The remainder is observed but not individually represented.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCVolumeBranchTreemap(NSDictionary *branch);
// Compares two observations only when same authenticated root/filesystem and
// no partial/cancelled/truncated root observations. Optional deepRows compare
// only complete partitions with matching directory identity in both records;
// omitted/unmatched branches never imply zero size. Rows are read-only history.
FOUNDATION_EXPORT NSDictionary *SCCompareVolumeSnapshots(NSDictionary *baseline, NSDictionary *current);
// Eligible saved baselines are strictly earlier, complete and the exact same
// authenticated root/filesystem. Conflicting duplicate timestamps are excluded.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCVolumeEligibleBaselines(NSArray<NSDictionary *> *saved,NSDictionary *current);
// days=0 last earlier snapshot; 7 or 30 closest timestamp to target day.
// Reports actual time span and offset from the desired target; no extrapolation.
FOUNDATION_EXPORT NSDictionary *_Nullable SCVolumeChooseBaseline(NSArray<NSDictionary *> *saved,
    NSDictionary *current,NSUInteger days);
// Ascending complete comparable points including the unsaved current
// observation, with logical totals and net change/average. No scan or saving.
FOUNDATION_EXPORT NSDictionary *SCVolumeTrend(NSArray<NSDictionary *> *saved,NSDictionary *current);
FOUNDATION_EXPORT NSString *SCVolumeSnapshotDateLabel(NSString *timestamp);
// Caller must explicitly confirm local persistence of selected scope and child
// names. Bounded, private, owner-only local store; no automatic saving/upload.
FOUNDATION_EXPORT BOOL SCSaveVolumeSnapshot(NSDictionary *snapshot, NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCLoadVolumeSnapshots(NSString *_Nullable *_Nullable error);
NS_ASSUME_NONNULL_END
