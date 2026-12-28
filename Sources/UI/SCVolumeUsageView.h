#ifndef SC_VOLUME_USAGE_VIEW_H
#define SC_VOLUME_USAGE_VIEW_H
#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
// Capacity preview only. Selecting a mounted volume changes the chart, not the
// actual scan scope, and never starts a scan or grants access.
@interface SCVolumeUsageView : NSView
@property(nonatomic,readonly,copy,nullable) NSDictionary *selectedVolume;
@property(nonatomic,copy,nullable) void (^recordsRefreshed)(NSArray<NSDictionary *> *records, BOOL partial);
- (void)refreshForScopePath:(nullable NSString *)scopePath;
- (void)setVolumeRecords:(NSArray<NSDictionary *> *)records preferredPath:(nullable NSString *)path partial:(BOOL)partial;
@end

// A separate visualization of observed logical file sizes, not a competing
// interpretation of filesystem used/available capacity.
@interface SCObservedUsageView : NSView
@property(nonatomic,copy,nullable) void (^directorySelected)(NSArray<NSString *> *relativeComponents);
- (void)showCategoryReport:(NSDictionary *)report;
- (void)showSpaceSnapshot:(NSDictionary *)snapshot;
- (void)showSpaceBranch:(NSDictionary *)branch;
@end

// Read-only historical logical-size graph drawn from saved observations and
// current scan. Never reads files or fabricates intermediate samples.
@interface SCVolumeTrendView : NSView
- (instancetype)initWithFrame:(NSRect)frame trend:(NSDictionary *)trend;
@end
NS_ASSUME_NONNULL_END
#endif
