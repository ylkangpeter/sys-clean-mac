#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
// Consumes a completed or partial SPACE metadata report. Does not rescan.
// Only bounded first-level names and aggregate sizes are retained. No content.
FOUNDATION_EXPORT NSDictionary *_Nullable SCVolumeSnapshotFromReport(NSDictionary *report);
// Stable normalized rectangles, positive logical sizes only, at most 64 tiles.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCVolumeTreemap(NSDictionary *snapshot);
// Compares two observations only when same authenticated root/filesystem and
// no partial/cancelled/truncated observations. Rows are historical, not actionable.
FOUNDATION_EXPORT NSDictionary *SCCompareVolumeSnapshots(NSDictionary *baseline, NSDictionary *current);
// Caller must explicitly confirm local persistence of selected scope and child
// names. Bounded, private, owner-only local store; no automatic saving/upload.
FOUNDATION_EXPORT BOOL SCSaveVolumeSnapshot(NSDictionary *snapshot, NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCLoadVolumeSnapshots(NSString *_Nullable *_Nullable error);
NS_ASSUME_NONNULL_END
