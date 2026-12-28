#ifndef SC_VOLUME_USAGE_H
#define SC_VOLUME_USAGE_H
#import <Foundation/Foundation.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN
// Returns exact bytes in total/used/available/unavailableFree, or nil on invalid
// counters. This is filesystem capacity accounting, not scan-derived sizes.
FOUNDATION_EXPORT NSDictionary *_Nullable SCVolumeUsageFromBlocks(uint64_t blockSize,
    uint64_t blocks,uint64_t freeBlocks,uint64_t availableBlocks);

// Local mounted filesystems only. Cached kernel statfs metadata, without
// opening files, listing their contents, contacting network mounts or scanning.
// Each row has mountPath, fileSystem, readOnly and the four byte-count fields.
// partial indicates an incomplete or unavailable inventory.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCMountedLocalVolumeUsage(BOOL *_Nullable partial);

// Human-readable rows for the overview. Total/available are per mounted
// filesystem, never summed across APFS shared containers.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCVolumeOverviewRows(NSArray<NSDictionary *> *records);

// Picks a display-only preference using path components, not a filesystem or
// security identity check. Never treat this match as a selected scan scope.
FOUNDATION_EXPORT NSDictionary *_Nullable SCVolumeUsageForPath(NSArray<NSDictionary *> *records,
    NSString *_Nullable path);
NS_ASSUME_NONNULL_END
#endif
