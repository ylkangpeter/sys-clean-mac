#import <AppKit/AppKit.h>

NS_ASSUME_NONNULL_BEGIN
// Edits the same thresholds used by both scan controllers. Values are only
// persisted after both fields have passed validation.
@interface SCThresholdSettingsView : NSView
@property(nonatomic, copy, nullable) void (^valuesSaved)(NSInteger largeMiB, NSInteger duplicateMiB);
- (void)setLargeMiB:(NSInteger)largeMiB duplicateMiB:(NSInteger)duplicateMiB;
- (void)updateLanguage;
- (void)save:(nullable id)sender;
@end
NS_ASSUME_NONNULL_END
