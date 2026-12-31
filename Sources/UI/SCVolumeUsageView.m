#import "SCVolumeUsageView.h"
#import "SCVolumeUsage.h"
#import "SCVolumeSnapshots.h"
#import "SCLocalization.h"
#import "SCLanguage.h"
#import <math.h>

static NSTextField *Text(NSString *title,CGFloat size,BOOL bold){
    NSTextField *label=[NSTextField labelWithString:title];
    label.font=bold?[NSFont boldSystemFontOfSize:size]:[NSFont systemFontOfSize:size];
    label.lineBreakMode=NSLineBreakByTruncatingTail;
    return label;
}
static NSColor *UsageColor(NSUInteger index){
    switch(index){
        case 0:return NSColor.systemBlueColor;
        case 1:return NSColor.systemOrangeColor;
        default:{
            // Quaternary label ink is intentionally translucent. Filling the
            // native chart with it can leave a transparent strip in the
            // backing image (seen as black by PNG viewers). Resolve the
            // semantic colors against the card's background instead.
            NSColor *background=[NSColor.controlBackgroundColor colorUsingColorSpace:NSColorSpace.sRGBColorSpace];
            NSColor *label=[NSColor.labelColor colorUsingColorSpace:NSColorSpace.sRGBColorSpace];
            NSColor *neutral=[background blendedColorWithFraction:0.15 ofColor:label];
            return [neutral colorWithAlphaComponent:1.0]?:NSColor.grayColor;
        }
    }
}
@interface SCVolumeBar : NSView
@property(nonatomic,copy) NSDictionary *record;
@end
@implementation SCVolumeBar
- (BOOL)isOpaque{return NO;}
- (void)viewDidChangeEffectiveAppearance{[super viewDidChangeEffectiveAppearance];self.needsDisplay=YES;}
- (void)setRecord:(NSDictionary *)record{
    _record=[record copy];self.needsDisplay=YES;
}
- (void)drawRect:(NSRect)dirtyRect{
    (void)dirtyRect;
    NSRect bounds=NSInsetRect(self.bounds,0,0.5);
    if(bounds.size.width<=0||bounds.size.height<=0)return;
    NSBezierPath *track=[NSBezierPath bezierPathWithRoundedRect:bounds xRadius:5 yRadius:5];
    [UsageColor(2) setFill];[track fill];
    uint64_t total=[self.record[@"total"] unsignedLongLongValue];
    if(!total)return;
    long double used=[self.record[@"used"] unsignedLongLongValue];
    long double unavailable=[self.record[@"unavailableFree"] unsignedLongLongValue];
    CGFloat first=(CGFloat)(bounds.size.width*(used/(long double)total));
    CGFloat second=(CGFloat)(bounds.size.width*((used+unavailable)/(long double)total));
    first=MAX(0,MIN(bounds.size.width,first));second=MAX(first,MIN(bounds.size.width,second));
    [NSGraphicsContext saveGraphicsState];[track addClip];
    if(first>0){[UsageColor(0) setFill];NSRectFill(NSMakeRect(NSMinX(bounds),NSMinY(bounds),first,bounds.size.height));}
    if(second>first){[UsageColor(1) setFill];NSRectFill(NSMakeRect(NSMinX(bounds)+first,NSMinY(bounds),second-first,bounds.size.height));}
    if(second<bounds.size.width){[UsageColor(2) setFill];NSRectFill(NSMakeRect(NSMinX(bounds)+second,NSMinY(bounds),bounds.size.width-second,bounds.size.height));}
    [NSGraphicsContext restoreGraphicsState];
}
@end

@interface SCVolumeUsageView ()
@property(nonatomic,copy) NSArray<NSDictionary *> *records;
@property(nonatomic,copy,nullable) NSDictionary *selectedVolume;
@property(nonatomic,strong) NSTextField *titleLabel;
@property(nonatomic,strong) NSPopUpButton *volumes;
@property(nonatomic,strong) NSButton *refreshButton;
@property(nonatomic,strong) NSTextField *usageText;
@property(nonatomic,strong) NSTextField *note;
@property(nonatomic,strong) SCVolumeBar *bar;
@property(nonatomic,strong) NSArray<NSTextField *> *legend;
@property(nonatomic,copy,nullable) NSString *lastScope;
@property(nonatomic) BOOL partial;
@property(nonatomic) NSUInteger refreshGeneration;
@end
@implementation SCVolumeUsageView
- (instancetype)initWithFrame:(NSRect)frame{
    if((self=[super initWithFrame:frame])){
        _records=@[];
        NSTextField *title=Text(SCL(@"volume.title"),14,YES);_titleLabel=title;
        _volumes=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
        _volumes.target=self;_volumes.action=@selector(volumeChanged:);
        _volumes.accessibilityLabel=SCL(@"volume.choose");
        _refreshButton=[NSButton buttonWithTitle:SCL(@"volume.refresh") target:self action:@selector(refreshClicked:)];
        _refreshButton.bezelStyle=NSBezelStyleRounded;
        NSStackView *top=[NSStackView stackViewWithViews:@[title,_volumes,_refreshButton]];
        top.orientation=NSUserInterfaceLayoutOrientationHorizontal;top.alignment=NSLayoutAttributeCenterY;top.spacing=10;
        [title setContentHuggingPriority:NSLayoutPriorityDefaultHigh forOrientation:NSLayoutConstraintOrientationHorizontal];
        [_volumes setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
        [_volumes setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
        [_volumes.widthAnchor constraintGreaterThanOrEqualToConstant:110].active=YES;
        [_refreshButton setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];

        _usageText=Text(@"",12,YES);_usageText.textColor=NSColor.labelColor;
        _bar=[SCVolumeBar new];_bar.accessibilityElement=YES;_bar.accessibilityRole=NSAccessibilityGroupRole;
        NSMutableArray *labels=[NSMutableArray array];
        for(NSUInteger i=0;i<3;i++){
            NSTextField *label=Text(@"",11,NO);label.textColor=NSColor.secondaryLabelColor;
            [labels addObject:label];
        }
        _legend=[labels copy];
        NSStackView *legend=[NSStackView stackViewWithViews:_legend];
        legend.orientation=NSUserInterfaceLayoutOrientationHorizontal;legend.alignment=NSLayoutAttributeCenterY;
        legend.distribution=NSStackViewDistributionFillEqually;legend.spacing=8;
        _note=Text(@"",10,NO);_note.textColor=NSColor.secondaryLabelColor;
        _note.lineBreakMode=NSLineBreakByWordWrapping;_note.maximumNumberOfLines=2;
        _note.cell.wraps=YES;
        NSArray *views=@[top,_usageText,_bar,legend,_note];
        for(NSView *view in views){view.translatesAutoresizingMaskIntoConstraints=NO;[self addSubview:view];
            [NSLayoutConstraint activateConstraints:@[
                [view.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
                [view.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12]]];}
        [NSLayoutConstraint activateConstraints:@[
            [top.topAnchor constraintEqualToAnchor:self.topAnchor constant:7],
            [_usageText.topAnchor constraintEqualToAnchor:top.bottomAnchor constant:3],
            [_bar.topAnchor constraintEqualToAnchor:_usageText.bottomAnchor constant:5],
            [_bar.heightAnchor constraintEqualToConstant:16],
            [legend.topAnchor constraintEqualToAnchor:_bar.bottomAnchor constant:4],
            [_note.topAnchor constraintEqualToAnchor:legend.bottomAnchor constant:3]
        ]];
        NSLayoutConstraint *bottom=[_note.bottomAnchor constraintLessThanOrEqualToAnchor:self.bottomAnchor constant:-5];
        bottom.priority=NSLayoutPriorityDefaultHigh;bottom.active=YES;
        [self render];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(languageChanged:) name:SCLanguageDidChangeNotification object:nil];
    }return self;
}
- (void)dealloc{[NSNotificationCenter.defaultCenter removeObserver:self];}
- (void)languageChanged:(NSNotification *)notification{
    (void)notification;
    self.titleLabel.stringValue=SCL(@"volume.title");self.volumes.accessibilityLabel=SCL(@"volume.choose");
    self.refreshButton.title=SCL(@"volume.refresh");
    [self setVolumeRecords:self.records preferredPath:self.selectedVolume[@"mountPath"] partial:self.partial];
}
- (BOOL)isOpaque{return NO;}
- (void)drawRect:(NSRect)dirtyRect{
    (void)dirtyRect;
    NSBezierPath *box=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds,0.5,0.5) xRadius:8 yRadius:8];
    [NSColor.controlBackgroundColor setFill];[box fill];
    box.lineWidth=1;[NSColor.separatorColor setStroke];[box stroke];
}
- (void)setVolumeRecords:(NSArray<NSDictionary *> *)records preferredPath:(NSString *)path partial:(BOOL)partial{
    self.records=[records copy]?:@[];self.partial=partial;
    NSDictionary *preferred=SCVolumeUsageForPath(self.records,path);
    self.selectedVolume=preferred?:self.records.firstObject;
    [self.volumes removeAllItems];
    for(NSDictionary *record in self.records){
        NSString *mount=record[@"mountPath"]?:@"";
        NSString *kind=record[@"fileSystem"]?:@"";
        // Native printable text, not a markup string, and never persisted.
        NSString *title=[NSString stringWithFormat:SCL(@"volume.mount_format"),mount,kind];
        [self.volumes addItemWithTitle:title];
        self.volumes.lastItem.representedObject=record;
        if([record isEqual:self.selectedVolume])[self.volumes selectItem:self.volumes.lastItem];
    }
    if(!self.records.count)[self.volumes addItemWithTitle:SCL(@"volume.no_mounts")];
    self.volumes.enabled=self.records.count>0;
    [self render];
}
- (void)refreshForScopePath:(NSString *)scopePath{
    BOOL changed=![scopePath?:@"" isEqual:self.lastScope?:@""];
    NSString *preference=[(changed?scopePath:(self.selectedVolume[@"mountPath"]?:scopePath)) copy];
    self.lastScope=[scopePath copy];NSUInteger generation=++self.refreshGeneration;
    __weak SCVolumeUsageView *weakSelf=self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        BOOL partial=NO;NSArray *volumes=SCMountedLocalVolumeUsage(&partial);
        dispatch_async(dispatch_get_main_queue(),^{
            SCVolumeUsageView *owner=weakSelf;if(!owner||owner.refreshGeneration!=generation)return;
            [owner setVolumeRecords:volumes preferredPath:preference partial:partial];
            if(owner.recordsRefreshed)owner.recordsRefreshed(volumes,partial);
        });
    });
}
- (void)refreshClicked:(id)sender{(void)sender;[self refreshForScopePath:self.lastScope];}
- (void)volumeChanged:(NSPopUpButton *)sender{
    id record=sender.selectedItem.representedObject;
    if([record isKindOfClass:NSDictionary.class]&&[self.records containsObject:record]){
        self.selectedVolume=record;[self render];
    }
}
- (void)render{
    NSDictionary *row=self.selectedVolume;
    self.bar.record=row;
    self.usageText.stringValue=row?[NSString stringWithFormat:SCL(@"volume.total_available"),
        SCFormatBytes(row[@"total"]),SCFormatBytes(row[@"available"])]:SCL(@"volume.no_capacity");
    self.usageText.accessibilityLabel=self.usageText.stringValue;
    NSArray *names=@[SCL(@"volume.used"),SCL(@"volume.unavailable"),SCL(@"volume.available")];
    NSArray *keys=@[@"used",@"unavailableFree",@"available"];
    NSMutableArray *speech=[NSMutableArray array];
    for(NSUInteger i=0;i<3;i++){
        NSString *caption=[NSString stringWithFormat:SCL(@"volume.legend"),names[i],SCFormatBytes(row[keys[i]])];
        NSMutableAttributedString *text=[[NSMutableAttributedString alloc]initWithString:@"● " attributes:@{NSForegroundColorAttributeName:UsageColor(i)}];
        [text appendAttributedString:[[NSAttributedString alloc]initWithString:caption attributes:@{NSForegroundColorAttributeName:NSColor.secondaryLabelColor}]];
        self.legend[i].attributedStringValue=text;self.legend[i].accessibilityLabel=caption;
        [speech addObject:caption];
    }
    self.bar.accessibilityLabel=[speech componentsJoinedByString:@", "];
    NSString *note=SCL(@"volume.scope_note");
    if(self.partial)note=[note stringByAppendingFormat:@" %@",SCL(@"volume.partial")];
    self.note.stringValue=note;self.note.toolTip=note;
    self.bar.toolTip=SCL(@"volume.accounting_note");
}
@end


static NSColor *ObservedColor(NSUInteger index){
    NSArray *colors=@[NSColor.systemBlueColor,NSColor.systemTealColor,NSColor.systemPurpleColor,
        NSColor.systemGreenColor,NSColor.systemOrangeColor,NSColor.systemPinkColor,NSColor.systemGrayColor];
    return colors[index%colors.count];
}
@interface SCObservedGraph : NSView
@property(nonatomic,copy) NSArray<NSDictionary *> *segments;
@property(nonatomic,copy) NSArray<NSDictionary *> *tiles;
@property(nonatomic,copy) void (^directorySelected)(NSArray<NSString *> *);
@end
@implementation SCObservedGraph
- (BOOL)isFlipped{return YES;}
- (BOOL)isOpaque{return NO;}
- (void)viewDidChangeEffectiveAppearance{[super viewDidChangeEffectiveAppearance];self.needsDisplay=YES;}
- (void)setSegments:(NSArray<NSDictionary *> *)segments{_segments=[segments copy];self.needsDisplay=YES;}
- (void)setTiles:(NSArray<NSDictionary *> *)tiles{_tiles=[tiles copy];self.needsDisplay=YES;}
- (void)mouseDown:(NSEvent *)event{
    if(!self.directorySelected||!self.tiles.count)return;
    NSPoint p=[self convertPoint:event.locationInWindow fromView:nil];NSRect bounds=self.bounds;
    if(NSIsEmptyRect(bounds)||!NSPointInRect(p,bounds))return;
    for(NSDictionary *tile in self.tiles){
        NSRect r=NSMakeRect([tile[@"x"] doubleValue]*bounds.size.width,[tile[@"y"] doubleValue]*bounds.size.height,
            [tile[@"width"] doubleValue]*bounds.size.width,[tile[@"height"] doubleValue]*bounds.size.height);
        NSArray *parts=tile[@"relativeComponents"];
        if(NSPointInRect(p,r)&&[parts isKindOfClass:NSArray.class]&&parts.count){self.directorySelected(parts);return;}
    }
}
- (void)drawRect:(NSRect)dirtyRect{
    (void)dirtyRect;NSRect b=self.bounds;if(NSIsEmptyRect(b))return;
    if(self.tiles.count){
        for(NSUInteger i=0;i<self.tiles.count;i++){
            NSDictionary *tile=self.tiles[i];
            NSRect r=NSMakeRect([tile[@"x"] doubleValue]*b.size.width,[tile[@"y"] doubleValue]*b.size.height,
                [tile[@"width"] doubleValue]*b.size.width,[tile[@"height"] doubleValue]*b.size.height);
            if(!NSContainsRect(NSInsetRect(b,-0.5,-0.5),r)||r.size.width<1||r.size.height<1)continue;
            r=NSInsetRect(r,MIN(1,r.size.width/4),MIN(1,r.size.height/4));
            NSColor *tileColor=ObservedColor(i);
            [tileColor setFill];[[NSBezierPath bezierPathWithRoundedRect:r xRadius:3 yRadius:3] fill];
            if(r.size.width>=66&&r.size.height>=23){
                [NSGraphicsContext saveGraphicsState];NSRectClip(r);
                NSMutableParagraphStyle *style=[NSMutableParagraphStyle new];style.lineBreakMode=NSLineBreakByTruncatingTail;
                NSColor *rgb=[tileColor colorUsingColorSpace:NSColorSpace.sRGBColorSpace];
                CGFloat red=rgb?rgb.redComponent:0,green=rgb?rgb.greenComponent:0,blue=rgb?rgb.blueComponent:0;
                CGFloat (^linear)(CGFloat)=^CGFloat(CGFloat c){return c<=0.04045?c/12.92:pow((c+0.055)/1.055,2.4);};
                CGFloat luminance=0.2126*linear(red)+0.7152*linear(green)+0.0722*linear(blue);
                NSColor *textColor=luminance>0.179?NSColor.blackColor:NSColor.whiteColor;
                NSDictionary *attr=@{NSFontAttributeName:[NSFont boldSystemFontOfSize:11],
                    NSForegroundColorAttributeName:textColor,NSParagraphStyleAttributeName:style};
                NSString *caption=[NSString stringWithFormat:@"%@ · %@",tile[@"name"]?:@"",SCFormatBytes(tile[@"logicalBytes"])];
                [caption drawInRect:NSInsetRect(r,5,4) withAttributes:attr];
                [NSGraphicsContext restoreGraphicsState];
            }
        }
        return;
    }
    long double sum=0;for(NSDictionary *seg in self.segments)sum+=[seg[@"bytes"] unsignedLongLongValue];
    NSBezierPath *track=[NSBezierPath bezierPathWithRoundedRect:b xRadius:5 yRadius:5];
    [NSColor.quaternaryLabelColor setFill];[track fill];if(sum<=0)return;
    [NSGraphicsContext saveGraphicsState];[track addClip];long double cumulative=0;
    for(NSUInteger i=0;i<self.segments.count;i++){
        long double bytes=[self.segments[i][@"bytes"] unsignedLongLongValue];if(bytes<=0)continue;
        CGFloat left=(CGFloat)(b.size.width*cumulative/sum);cumulative+=bytes;
        CGFloat end=MIN(b.size.width,(CGFloat)(b.size.width*cumulative/sum));
        [ObservedColor(i) setFill];NSRectFill(NSMakeRect(left,0,MAX(0,end-left),b.size.height));
    }
    [NSGraphicsContext restoreGraphicsState];
}
@end

@interface SCObservedUsageView ()
@property(nonatomic,strong) NSTextField *heading;
@property(nonatomic,strong) NSTextField *legend;
@property(nonatomic,strong) NSTextField *note;
@property(nonatomic,strong) SCObservedGraph *graph;
@end
@implementation SCObservedUsageView
- (instancetype)initWithFrame:(NSRect)frame{
    if((self=[super initWithFrame:frame])){
        _heading=Text(@"",12,YES);_legend=Text(@"",10,NO);_note=Text(@"",10,NO);
        _note.textColor=NSColor.secondaryLabelColor;_legend.textColor=NSColor.secondaryLabelColor;
        _legend.maximumNumberOfLines=2;_legend.lineBreakMode=NSLineBreakByWordWrapping;_legend.cell.wraps=YES;
        _graph=[SCObservedGraph new];_graph.accessibilityElement=YES;_graph.accessibilityRole=NSAccessibilityGroupRole;
        for(NSView *v in @[_heading,_legend,_note,_graph]){
            v.translatesAutoresizingMaskIntoConstraints=NO;[self addSubview:v];
            [NSLayoutConstraint activateConstraints:@[[v.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
                [v.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12]]];}
        NSLayoutConstraint *minGraph=[_graph.heightAnchor constraintGreaterThanOrEqualToConstant:12];minGraph.priority=NSLayoutPriorityDefaultHigh;
        [NSLayoutConstraint activateConstraints:@[
           [_heading.topAnchor constraintEqualToAnchor:self.topAnchor constant:6],
           [_graph.topAnchor constraintEqualToAnchor:_heading.bottomAnchor constant:4],
           [_legend.topAnchor constraintEqualToAnchor:_graph.bottomAnchor constant:4],
           [_note.topAnchor constraintEqualToAnchor:_legend.bottomAnchor constant:3],minGraph
        ]];
        NSLayoutConstraint *bottom=[_note.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-5];
        bottom.priority=NSLayoutPriorityDefaultHigh;bottom.active=YES;
    }return self;
}
- (void)setDirectorySelected:(void (^)(NSArray<NSString *> *))directorySelected{
    _directorySelected=[directorySelected copy];self.graph.directorySelected=_directorySelected;
}
- (BOOL)isOpaque{return NO;}
- (void)drawRect:(NSRect)dirtyRect{
    (void)dirtyRect;NSBezierPath *box=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds,0.5,0.5) xRadius:7 yRadius:7];
    [NSColor.controlBackgroundColor setFill];[box fill];box.lineWidth=1;[NSColor.separatorColor setStroke];[box stroke];
}
- (void)showCategoryReport:(NSDictionary *)report{
    NSDictionary *usage=report[@"categoryLogicalBytes"];
    NSArray *keys=@[@"images",@"video",@"audio",@"documents",@"apps",@"archive",@"other"];
    NSArray *names=@[SCL(@"volume.category.images"),SCL(@"volume.category.video"),SCL(@"volume.category.audio"),
        SCL(@"volume.category.documents"),SCL(@"volume.category.apps"),SCL(@"volume.category.archive"),SCL(@"volume.category.other")];
    NSMutableArray *segments=[NSMutableArray array],*speech=[NSMutableArray array];
    NSMutableAttributedString *legend=[NSMutableAttributedString new];
    for(NSUInteger i=0;i<keys.count;i++){
        NSNumber *bytes=[usage[keys[i]] isKindOfClass:NSNumber.class]?usage[keys[i]]:@0;
        [segments addObject:@{@"bytes":bytes}];if(!bytes.unsignedLongLongValue)continue;
        NSString *caption=[NSString stringWithFormat:SCL(@"volume.legend"),names[i],SCFormatBytes(bytes)];
        [speech addObject:caption];
        [legend appendAttributedString:[[NSAttributedString alloc]initWithString:@"● " attributes:@{NSForegroundColorAttributeName:ObservedColor(i)}]];
        [legend appendAttributedString:[[NSAttributedString alloc]initWithString:[caption stringByAppendingString:@"   "] attributes:@{NSForegroundColorAttributeName:NSColor.secondaryLabelColor}]];
    }
    self.heading.stringValue=[NSString stringWithFormat:SCL(@"volume.categories_title"),SCFormatBytes(report[@"logicalBytes"])];
    self.graph.segments=segments;self.graph.tiles=@[];
    self.legend.attributedStringValue=legend.length?legend:[[NSAttributedString alloc]initWithString:SCL(@"volume.categories_none")];
    self.legend.toolTip=[speech componentsJoinedByString:@" · "];
    self.graph.accessibilityLabel=[speech componentsJoinedByString:@", "];
    NSString *note=[NSString stringWithFormat:SCL(@"volume.categories_note"),report[@"scope"]?:@""];
    if([report[@"partial"] boolValue]||[report[@"cancelled"] boolValue])note=[note stringByAppendingFormat:@" %@",SCL(@"parity.space_map_partial")];
    self.note.stringValue=note;self.note.toolTip=note;
}
- (void)showSpaceSnapshot:(NSDictionary *)snapshot{
    NSArray *tiles=SCVolumeTreemap(snapshot);
    self.heading.stringValue=SCL(@"parity.space_map_title");self.graph.tiles=tiles;self.graph.segments=@[];
    NSMutableArray *speech=[NSMutableArray array];
    for(NSDictionary *tile in tiles)[speech addObject:[NSString stringWithFormat:@"%@ · %@",tile[@"name"]?:@"",SCFormatBytes(tile[@"logicalBytes"])]];
    self.graph.accessibilityLabel=[speech componentsJoinedByString:@", "];self.graph.toolTip=self.graph.accessibilityLabel;
    self.legend.stringValue=[NSString stringWithFormat:SCL(@"volume.space_scope"),SCFormatBytes(snapshot[@"logicalBytes"]),snapshot[@"scope"]?:@""];
    self.legend.toolTip=self.legend.stringValue;
    self.note.stringValue=SCL(@"parity.space_map_note");
    if([snapshot[@"partial"] boolValue])self.note.stringValue=[self.note.stringValue stringByAppendingFormat:@" %@",SCL(@"parity.space_map_partial")];
    self.note.toolTip=self.note.stringValue;
}
- (void)showSpaceBranch:(NSDictionary *)branch{
    NSArray *tiles=SCVolumeBranchTreemap(branch);
    self.heading.stringValue=SCL(@"parity.space_map_title");self.graph.tiles=tiles;self.graph.segments=@[];
    NSMutableArray *speech=[NSMutableArray array];
    for(NSDictionary *tile in tiles)[speech addObject:[NSString stringWithFormat:@"%@ · %@",tile[@"name"]?:@"",SCFormatBytes(tile[@"logicalBytes"])]];
    self.graph.accessibilityLabel=[speech componentsJoinedByString:@", "];
    self.graph.toolTip=[NSString stringWithFormat:@"%@\n%@",SCL(@"space.tree.tile_hint"),self.graph.accessibilityLabel];
    self.legend.stringValue=[NSString stringWithFormat:SCL(@"volume.space_scope"),SCFormatBytes(branch[@"logicalBytes"]),branch[@"path"]?:@""];
    self.legend.toolTip=self.legend.stringValue;
    NSString *note=[NSString stringWithFormat:@"%@ %@",SCL(@"parity.space_map_note"),SCL(@"space.tree.tile_hint")];
    if([branch[@"partial"] boolValue])note=[note stringByAppendingFormat:@" %@",SCL(@"parity.space_map_partial")];
    if([branch[@"omitted"] unsignedIntegerValue])note=[note stringByAppendingFormat:@" %@",SCL(@"space.tree.display_limited")];
    self.note.stringValue=note;self.note.toolTip=note;
}
@end

@interface SCVolumeTrendView ()
@property(nonatomic,copy) NSDictionary *trend;
@end
@implementation SCVolumeTrendView
- (instancetype)initWithFrame:(NSRect)frame trend:(NSDictionary *)trend{
    if((self=[super initWithFrame:frame])){
        _trend=[trend copy];self.accessibilityElement=YES;self.accessibilityRole=NSAccessibilityGroupRole;
        NSMutableArray *labels=[NSMutableArray array];
        for(NSDictionary *p in trend[@"points"])[labels addObject:[NSString stringWithFormat:@"%@ · %@",SCVolumeSnapshotDateLabel(p[@"timestamp"]),SCFormatBytes(p[@"logicalBytes"])]];
        self.accessibilityLabel=[labels componentsJoinedByString:@", "];self.toolTip=self.accessibilityLabel;
    }return self;
}
- (BOOL)isFlipped{return YES;}
- (void)drawRect:(NSRect)dirtyRect{
    (void)dirtyRect;[NSColor.controlBackgroundColor setFill];NSRectFill(self.bounds);
    NSArray *points=self.trend[@"points"];if(points.count<2)return;
    NSRect graph=NSMakeRect(70,14,MAX(0,self.bounds.size.width-86),MAX(0,self.bounds.size.height-48));
    if(graph.size.width<20||graph.size.height<20)return;
    double start=[points.firstObject[@"seconds"] doubleValue],end=[points.lastObject[@"seconds"] doubleValue];
    long double minimum=[self.trend[@"minBytes"] unsignedLongLongValue],maximum=[self.trend[@"maxBytes"] unsignedLongLongValue];
    if(!(end>start)||maximum<minimum)return;
    NSDictionary *attr=@{NSFontAttributeName:[NSFont systemFontOfSize:10],NSForegroundColorAttributeName:NSColor.secondaryLabelColor};
    [SCFormatBytes(self.trend[@"maxBytes"]) drawInRect:NSMakeRect(5,NSMinY(graph),63,16) withAttributes:attr];
    [SCFormatBytes(self.trend[@"minBytes"]) drawInRect:NSMakeRect(5,NSMaxY(graph)-13,63,16) withAttributes:attr];
    [NSColor.separatorColor setStroke];NSBezierPath *axes=[NSBezierPath bezierPath];
    [axes moveToPoint:NSMakePoint(NSMinX(graph),NSMinY(graph))];[axes lineToPoint:NSMakePoint(NSMinX(graph),NSMaxY(graph))];
    [axes lineToPoint:NSMakePoint(NSMaxX(graph),NSMaxY(graph))];[axes stroke];
    NSMutableArray<NSValue *> *coordinates=[NSMutableArray array];NSBezierPath *line=[NSBezierPath bezierPath];line.lineWidth=2.2;
    for(NSDictionary *p in points){
        double t=([p[@"seconds"] doubleValue]-start)/(end-start);
        long double v=[p[@"logicalBytes"] unsignedLongLongValue];
        CGFloat y=maximum==minimum?NSMidY(graph):NSMaxY(graph)-(CGFloat)((v-minimum)/(maximum-minimum))*graph.size.height;
        NSPoint location=NSMakePoint(NSMinX(graph)+t*graph.size.width,y);
        if(coordinates.count)[line lineToPoint:location];else[line moveToPoint:location];
        [coordinates addObject:[NSValue valueWithPoint:location]];
    }
    [NSColor.systemBlueColor setStroke];[line stroke];[NSColor.systemBlueColor setFill];
    for(NSValue *value in coordinates){NSPoint p=value.pointValue;[[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(p.x-3,p.y-3,6,6)] fill];}
    NSString *first=SCVolumeSnapshotDateLabel(points.firstObject[@"timestamp"]),*last=SCVolumeSnapshotDateLabel(points.lastObject[@"timestamp"]);
    [first drawInRect:NSMakeRect(NSMinX(graph),NSMaxY(graph)+7,graph.size.width/2,20) withAttributes:attr];
    NSMutableParagraphStyle *right=[NSMutableParagraphStyle new];right.alignment=NSTextAlignmentRight;
    NSMutableDictionary *rightAttrs=[attr mutableCopy];rightAttrs[NSParagraphStyleAttributeName]=right;
    [last drawInRect:NSMakeRect(NSMidX(graph),NSMaxY(graph)+7,graph.size.width/2,20) withAttributes:rightAttrs];
}
@end
