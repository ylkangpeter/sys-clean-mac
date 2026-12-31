#import "SCAdaptiveOutlineView.h"
#include <math.h>

@implementation SCOutlineRowView
- (void)drawRect:(NSRect)dirtyRect {
    [super drawRect:dirtyRect];
    if(self.hierarchyLevel<=0)return;
    [[NSColor.separatorColor colorWithAlphaComponent:0.55] setStroke];
    NSBezierPath *lines=[NSBezierPath bezierPath];lines.lineWidth=1;
    for(NSInteger level=0;level<self.hierarchyLevel;level++){
        CGFloat x=self.hierarchyOrigin+level*self.hierarchyIndent+8;
        [lines moveToPoint:NSMakePoint(x,0)];[lines lineToPoint:NSMakePoint(x,NSHeight(self.bounds))];
    }
    [lines stroke];
}
@end

@interface SCAdaptiveOutlineView ()
@property(nonatomic) BOOL scSizingColumns;
@property(nonatomic,weak) NSClipView *scObservedClip;
@end

@implementation SCAdaptiveOutlineView
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])){self.indentationPerLevel=18;self.indentationMarkerFollowsCell=YES;}
    return self;
}
- (void)viewDidMoveToSuperview {
    [super viewDidMoveToSuperview];
    if (self.scObservedClip)
        [NSNotificationCenter.defaultCenter removeObserver:self name:NSViewFrameDidChangeNotification object:self.scObservedClip];
    NSClipView *clip = self.enclosingScrollView.contentView;
    self.scObservedClip = clip;
    if (clip) {
        self.enclosingScrollView.scrollerStyle = NSScrollerStyleOverlay;
        clip.postsFrameChangedNotifications = YES;
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(sc_clipFrameChanged:)
                                                    name:NSViewFrameDidChangeNotification object:clip];
        [self sc_fitColumnsToViewport];
    }
}
- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}
- (void)sc_clipFrameChanged:(NSNotification *)notification {
    (void)notification;
    [self sc_fitColumnsToViewport];
}
- (void)layout {
    [super layout];
    [self sc_fitColumnsToViewport];
}

- (void)sc_fitColumnsToViewport {
    if (self.scSizingColumns || !self.enclosingScrollView) return;
    CGFloat available = NSWidth(self.enclosingScrollView.contentView.bounds);
    if (available <= 0) return;
    NSArray<NSTableColumn *> *columns = self.tableColumns;
    NSMutableArray<NSTableColumn *> *flexible = [NSMutableArray array];
    CGFloat fixed = 0;
    NSUInteger visibleCount = 0;
    NSDictionary<NSString *, NSNumber *> *widths = @{
        @"pick": @44, @"category": @78, @"bytes": @84,
        @"allocated": @76, @"modified": @96, @"risk": @62,
        @"status": @100
    };
    self.scSizingColumns = YES;
    for (NSTableColumn *column in columns) {
        if (column.hidden) continue;
        visibleCount++;
        column.maxWidth = CGFLOAT_MAX;
        NSNumber *width = widths[column.identifier];
        if (!width) {
            [flexible addObject:column];
            continue;
        }
        column.minWidth = 30;
        column.width = width.doubleValue;
        fixed += column.width;
    }
    // Respect minimum readable widths when the window is extremely narrow.
    // The scroll view then provides horizontal scrolling instead of clipping.
    CGFloat spacing = visibleCount > 1 ? (visibleCount - 1) * self.intercellSpacing.width : 0;
    CGFloat remaining = MAX(0, floor(available) - fixed - spacing - 1);
    CGFloat weight = 0;
    for (NSTableColumn *column in flexible)
        weight += [column.identifier isEqualToString:@"path"] ? 1.35 : 1.0;
    CGFloat assigned = 0;
    for (NSUInteger index = 0; index < flexible.count; index++) {
        NSTableColumn *column = flexible[index];
        CGFloat share = [column.identifier isEqualToString:@"path"] ? 1.35 : 1.0;
        column.minWidth = [column.identifier isEqualToString:@"name"] ? 110 : 45;
        CGFloat reserve = 0;
        for(NSUInteger j=index+1;j<flexible.count;j++)reserve += [flexible[j].identifier isEqualToString:@"name"] ? 110 : 45;
        CGFloat width = index + 1 == flexible.count ? remaining - assigned : MIN(remaining-assigned-reserve, floor(remaining * share / weight));
        column.width = MAX(column.minWidth, width);
        assigned += column.width;
    }
    self.scSizingColumns = NO;
}
@end
