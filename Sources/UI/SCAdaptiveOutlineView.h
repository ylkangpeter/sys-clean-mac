#import <AppKit/AppKit.h>

/// A results table that fills its scroll viewport while giving name and path
/// the space left over after the compact metadata columns have been sized.
@interface SCAdaptiveOutlineView : NSOutlineView
- (void)sc_fitColumnsToViewport;
@end

@interface SCOutlineRowView : NSTableRowView
@property(nonatomic) NSInteger hierarchyLevel;
@property(nonatomic) CGFloat hierarchyIndent;
@property(nonatomic) CGFloat hierarchyOrigin;
@end
