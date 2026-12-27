#ifndef SC_VOLUME_USAGE_VIEW_H
#define SC_VOLUME_USAGE_VIEW_H
#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
// Capacity preview only. Selecting a mounted volume changes the chart, not the
// actual scan scope, and never starts a scan or grants access.
@interface SCVolumeUsageView : NSView
@property(nonatomic,readonly,copy,nullable) NSDictionary *selectedVolume;
- (void)refreshForScopePath:(nullable NSString *)scopePath;
- (void)setVolumeRecords:(NSArray<NSDictionary *> *)records preferredPath:(nullable NSString *)path partial:(BOOL)partial;
@end

// A separate visualization of observed logical file sizes, not a competing
// interpretation of filesystem used/available capacity.
@interface SCObservedUsageView : NSView
- (void)showCategoryReport:(NSDictionary *)report;
- (void)showSpaceSnapshot:(NSDictionary *)snapshot;
@end
NS_ASSUME_NONNULL_END
#endif
