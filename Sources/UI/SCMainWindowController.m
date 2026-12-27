#import "SCLocalization.h"
#import "SCMainWindowController.h"
#import "SCScanEngine.h"
#import "SCMetadataAnalyzer.h"
#import "SCVolumeUsageView.h"
#import "SCVolumeSnapshots.h"
#import "SCDeveloperInventory.h"
#import "SCMigrationPlan.h"
#import "SCCustomRules.h"
#import "SCInspection.h"
#import "SCManagementInspector.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import <sys/mount.h>
#import <QuartzCore/QuartzCore.h>
#import <stdint.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>

static NSArray<NSString *> *Pages(void){
    return @[SCPageOverview,SCPageCleanup,SCPageSpace,SCPageLarge,SCPageDuplicates,SCPageApplications,SCPageStartup,SCPageSystem,SCPageHistory,SCPageSettings,SCPageDeveloper,SCPageMigration,SCPageCustomRules];
}
static BOOL BroadPage(NSString *p){return [@[SCPageSpace,SCPageLarge,SCPageDuplicates] containsObject:p?:@""];}
static BOOL ReviewPage(NSString *p){return [@[SCPageCleanup,SCPageLarge,SCPageDuplicates,SCPageCustomRules] containsObject:p?:@""];}
static NSString *SizeText(NSNumber *num){
    return SCFormatBytes(num);
}
static NSString *DateText(id obj){
    return SCFormatDate(obj);
}
static NSButton *Button(NSString *title,id target,SEL action){
    NSButton *b=[NSButton buttonWithTitle:title target:target action:action];
    b.bezelStyle=NSBezelStyleRounded; return b;
}
// The content pane owns its background. This also makes cached AppKit
// display opaque when the window server cannot supply a native capture.
// Frame isolation and the layer mask keep the backdrop out of navigation.
@interface SCContentBackdrop : NSView
@end
@implementation SCContentBackdrop
- (BOOL)isOpaque {return YES;}
- (void)drawRect:(NSRect)dirtyRect{
    [NSColor.windowBackgroundColor setFill];NSRectFill(dirtyRect);
}
- (void)viewDidChangeEffectiveAppearance{
    [super viewDidChangeEffectiveAppearance];self.needsDisplay=YES;
}
@end

// Use explicit native navigation buttons rather than a zero-sized table
// document view. This keeps the sidebar visible even before any scan rows exist.
@interface SCNavigationBackground : NSView
@end
@implementation SCNavigationBackground
- (BOOL)isOpaque { return YES; }
- (void)drawRect:(NSRect)rect {
    [NSColor.controlBackgroundColor setFill];NSRectFill(rect);
    [NSColor.separatorColor setFill];NSRectFill(NSMakeRect(NSMaxX(self.bounds)-1,0,1,self.bounds.size.height));
}
@end

@interface SCNavigationButton : NSButton
@property(nonatomic) BOOL pageSelected;
- (void)refreshTitleStyle;
@end
@implementation SCNavigationButton
- (void)setPageSelected:(BOOL)pageSelected {
    _pageSelected=pageSelected;[self refreshTitleStyle];self.needsDisplay=YES;
}
- (void)refreshTitleStyle {
    NSMutableParagraphStyle *style=[NSMutableParagraphStyle new];style.alignment=NSTextAlignmentLeft;
    style.firstLineHeadIndent=10;style.headIndent=10;style.lineBreakMode=NSLineBreakByTruncatingTail;
    NSColor *color=self.pageSelected?NSColor.alternateSelectedControlTextColor:NSColor.labelColor;
    if(!self.enabled&&!self.pageSelected)color=NSColor.disabledControlTextColor;
    self.attributedTitle=[[NSAttributedString alloc]initWithString:self.title?:@"" attributes:@{
        NSForegroundColorAttributeName:color,NSFontAttributeName:[NSFont systemFontOfSize:14],
        NSParagraphStyleAttributeName:style}];
}
- (void)drawRect:(NSRect)rect {
    (void)rect;
    // The NSButton still supplies native accessibility, actions, focus and
    // keyboard/mouse handling. Draw the stable navigation label explicitly;
    // AppKit's borderless button cell can omit its attributed title in cached
    // display or on an inactive embedded window.
    if(self.pageSelected){
        [NSColor.selectedContentBackgroundColor setFill];
        [[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds,0,2) xRadius:6 yRadius:6] fill];
    }else if(self.highlighted){
        [NSColor.selectedControlColor setFill];
        [[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds,0,2) xRadius:6 yRadius:6] fill];
    }
    if(self.window.firstResponder==self){
        [NSColor.keyboardFocusIndicatorColor setStroke];
        NSBezierPath *focus=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(self.bounds,1,3) xRadius:5 yRadius:5];
        focus.lineWidth=1;[focus stroke];
    }
    NSFont *font=[NSFont systemFontOfSize:14];
    NSColor *text=self.pageSelected?NSColor.alternateSelectedControlTextColor:
        (self.enabled?NSColor.labelColor:NSColor.disabledControlTextColor);
    NSMutableParagraphStyle *style=[NSMutableParagraphStyle new];style.alignment=NSTextAlignmentLeft;
    style.lineBreakMode=NSLineBreakByTruncatingTail;
    NSDictionary *attributes=@{NSForegroundColorAttributeName:text,NSFontAttributeName:font,NSParagraphStyleAttributeName:style};
    NSString *label=self.title?:@"";
    NSSize size=[label sizeWithAttributes:attributes];
    CGFloat lineHeight=ceil(MAX(size.height,font.ascender-font.descender))+2;
    NSRect labelRect=NSMakeRect(10,floor((self.bounds.size.height-lineHeight)/2),
        MAX(0,self.bounds.size.width-20),lineHeight);
    [label drawInRect:labelRect withAttributes:attributes];
}
@end

static NSTextField *Label(NSString *s,CGFloat size,BOOL bold){
    NSTextField *t=[NSTextField labelWithString:s];
    t.font=bold?[NSFont boldSystemFontOfSize:size]:[NSFont systemFontOfSize:size];
    t.lineBreakMode=NSLineBreakByTruncatingTail;return t;
}
static NSTableColumn *Column(NSString *idn,NSString *title,CGFloat width){
    NSTableColumn *c=[[NSTableColumn alloc]initWithIdentifier:idn];
    c.title=title;c.width=width;c.minWidth=45;return c;
}
static NSScrollView *Scroll(NSView *doc,BOOL horizontal){
    NSScrollView *s=[NSScrollView new];s.documentView=doc;s.hasVerticalScroller=YES;s.hasHorizontalScroller=horizontal;
    s.autohidesScrollers=YES;s.borderType=NSBezelBorder;s.drawsBackground=YES;s.backgroundColor=NSColor.controlBackgroundColor;return s;
}
@interface SCMainWindowController ()
@property(nonatomic,strong) NSView *sidebar;
@property(nonatomic,strong) NSView *rightPane;
@property(nonatomic,copy) NSArray<SCNavigationButton *> *navigationButtons;
@property(nonatomic,strong) NSTableView *table;
@property(nonatomic,strong) NSTextField *heading;
@property(nonatomic,strong) NSTextField *summary;
@property(nonatomic,strong) SCVolumeUsageView *volumeUsage;
@property(nonatomic,strong) NSLayoutConstraint *volumeUsageHeight;
@property(nonatomic,strong) NSLayoutConstraint *volumeUsageGap;
@property(nonatomic,strong) SCObservedUsageView *observedUsage;
@property(nonatomic,strong) NSLayoutConstraint *observedHeight;
@property(nonatomic,strong) NSLayoutConstraint *observedGap;
@property(nonatomic,strong) NSSearchField *search;
@property(nonatomic,strong) NSButton *scan;
@property(nonatomic,strong) NSButton *cancel;
@property(nonatomic,strong) NSButton *locate;
@property(nonatomic,strong) NSButton *preview;
@property(nonatomic,strong) NSButton *trash;
@property(nonatomic,strong) NSButton *add;
@property(nonatomic,strong) NSButton *remove;
@property(nonatomic,strong) NSButton *options;
@property(nonatomic,strong) NSButton *scopeButton;
@property(nonatomic,strong) NSButton *volumeButton;
@property(nonatomic,strong) NSButton *accessButton;
@property(nonatomic,strong) NSButton *verifyDuplicates;
@property(nonatomic,strong) NSButton *saveSnapshot;
@property(nonatomic,strong) NSButton *compareSnapshot;
@property(nonatomic,strong) NSButton *migrationSourceButton;
@property(nonatomic,strong) NSButton *migrationDestinationButton;
@property(nonatomic,strong) NSButton *migrationGuideButton;
@property(nonatomic,strong) NSButton *osGuideButton;
@property(nonatomic,strong) NSButton *customAdd;
@property(nonatomic,strong) NSButton *customEdit;
@property(nonatomic,strong) NSButton *customRemove;
@property(nonatomic,strong) NSButton *customImport;
@property(nonatomic,strong) NSButton *customExport;
@property(nonatomic,strong) NSButton *customBack;
@property(nonatomic,strong) NSButton *historyExport;
@property(nonatomic,strong) NSButton *historyPrune;
@property(nonatomic,strong) NSButton *historyClear;
@property(nonatomic,strong) NSPopUpButton *historyPeriod;
@property(nonatomic,strong) NSStackView *scopeToolbar;
@property(nonatomic,strong) NSStackView *extraToolbar;
@property(nonatomic,copy) NSDictionary *spaceSnapshot;
@property(nonatomic,copy) NSURL *migrationSource;
@property(nonatomic,copy) NSURL *migrationDestination;
@property(nonatomic,copy) NSArray<NSString *> *migrationGuide;
@property(nonatomic,copy) NSArray<NSDictionary *> *historyRecords;
@property(nonatomic,copy) NSArray<NSDictionary *> *filteredHistory;
@property(nonatomic) BOOL historyValid;
@property(nonatomic) BOOL customResults;
@property(nonatomic) BOOL customValid;
@property(nonatomic,copy) NSArray<NSDictionary *> *customRules;
@property(nonatomic,copy) NSDictionary *activeCustomRule;
@property(nonatomic,copy) NSURL *activeCustomRoot;
@property(nonatomic) BOOL verifiedScan;
@property(nonatomic,copy) NSURL *broadRoot;
@property(nonatomic,copy) NSDictionary *broadSummary;
@property(nonatomic,strong) NSPopUpButton *languagePopup;
@property(nonatomic,strong) NSTextField *languageLabel;
@property(nonatomic,strong) NSProgressIndicator *spinner;
@property(nonatomic,strong) NSTextView *details;
@property(nonatomic,copy) NSArray<NSDictionary *> *rows;
@property(nonatomic,copy) NSArray<NSDictionary *> *visible;
@property(nonatomic,copy) NSArray<NSString *> *diagnostics;
@property(nonatomic,strong) NSMutableSet<NSString *> *selection;
@property(nonatomic,strong) SCCancellationToken *token;
@property(nonatomic,copy) NSString *page;
@property(nonatomic,copy) NSString *taskID;
@property(nonatomic) BOOL busy;
@property(nonatomic) BOOL partial;
@property(nonatomic) NSUInteger issueCount;
@property(nonatomic) NSUInteger largeMB;
@property(nonatomic) NSUInteger dupMB;
@end
@implementation SCMainWindowController
- (instancetype)init {
    NSWindow *w=[[NSWindow alloc]initWithContentRect:NSMakeRect(0,0,1080,700)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    if((self=[super initWithWindow:w])){
        w.title=@"SysClean Mac";w.minSize=NSMakeSize(900,560);w.delegate=self;
        w.opaque=YES;w.backgroundColor=NSColor.windowBackgroundColor;
        w.contentView=[[NSView alloc] initWithFrame:w.contentView.bounds];
        w.contentView.wantsLayer=YES;w.contentView.layer.masksToBounds=YES;
        self.page=SCPageOverview;self.selection=[NSMutableSet set];self.rows=@[];self.visible=@[];self.diagnostics=@[];
        NSInteger l=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCLargeMB"];
        NSInteger d=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCDuplicateMB"];
        self.largeMB=l>=1&&l<=102400?l:100;self.dupMB=d>=1&&d<=102400?d:1;
        [self setupViews];[self refreshNavigation];
        [self loadPage];[w center];
    }return self;
}
- (void)setupViews{
    NSView *root=self.window.contentView;
    // Keep the two panes in distinct nonoverlapping, sibling frame regions.
    // The right pane contains flexible Auto Layout children, but must not
    // expand or paint outside its 208pt offset and obscure navigation.
    NSRect bounds=root.bounds;
    const CGFloat navWidth=208;
    NSView *right=[[SCContentBackdrop alloc] initWithFrame:NSMakeRect(navWidth,0,MAX(0,bounds.size.width-navWidth),bounds.size.height)];
    right.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
    right.wantsLayer=YES;right.layer.masksToBounds=YES;
    [root addSubview:right];self.rightPane=right;
    self.sidebar=[[SCNavigationBackground alloc]initWithFrame:NSMakeRect(0,0,navWidth,bounds.size.height)];
    self.sidebar.autoresizingMask=NSViewHeightSizable;
    self.sidebar.wantsLayer=YES;self.sidebar.layer.masksToBounds=YES;
    [root addSubview:self.sidebar positioned:NSWindowAbove relativeTo:right];
    NSMutableArray<SCNavigationButton *> *navButtons=[NSMutableArray array];
    NSArray<NSString *> *pages=Pages();
    for(NSUInteger i=0;i<pages.count;i++){
        SCNavigationButton *button=[[SCNavigationButton alloc]initWithFrame:
            NSMakeRect(10,MAX(0,self.sidebar.bounds.size.height-14-34*i-32),navWidth-20,32)];
        button.autoresizingMask=NSViewMinYMargin;button.bordered=NO;
        button.alignment=NSTextAlignmentLeft;button.font=[NSFont systemFontOfSize:14];
        [button setButtonType:NSButtonTypeMomentaryChange];
        button.title=SCPageLabel(pages[i]);button.tag=(NSInteger)i;
        button.target=self;button.action=@selector(navigationClicked:);
        button.accessibilityLabel=button.title;
        button.pageSelected=[self.page isEqual:pages[i]];
        [self.sidebar addSubview:button];[navButtons addObject:button];
    }
    self.navigationButtons=[navButtons copy];
    self.heading=Label(SCPageLabel(SCPageOverview),23,YES);self.summary=Label(@"",13,NO);self.summary.textColor=NSColor.secondaryLabelColor;
    self.summary.lineBreakMode=NSLineBreakByWordWrapping;self.summary.maximumNumberOfLines=2;
    self.summary.cell.wraps=YES;
    self.volumeUsage=[[SCVolumeUsageView alloc]initWithFrame:NSZeroRect];
    self.volumeUsage.hidden=YES;
    self.observedUsage=[[SCObservedUsageView alloc]initWithFrame:NSZeroRect];self.observedUsage.hidden=YES;
    self.scan=Button(SCL(@"ui.scan"),self,@selector(startScan:));self.cancel=Button(SCL(@"ui.cancel"),self,@selector(cancel:));
    self.locate=Button(SCL(@"ui.reveal.in.finder"),self,@selector(reveal:));self.preview=Button(SCL(@"ui.preview.selection"),self,@selector(preview:));
    self.trash=Button(SCL(@"ui.trash.disabled"),self,NULL);self.trash.enabled=NO;self.trash.hidden=YES;
    self.add=Button(SCL(@"ui.add.protection"),self,@selector(addProtection:));self.remove=Button(SCL(@"ui.remove.protection"),self,@selector(removeProtection:));
    self.options=Button(SCL(@"ui.analysis.thresholds"),self,@selector(options:));
    self.scopeButton=Button(SCL(@"ui.scope.choose"),self,@selector(chooseScope:));
    self.volumeButton=Button(SCL(@"ui.scope.startup"),self,@selector(chooseStartupVolume:));
    self.accessButton=Button(SCL(@"ui.scope.access_help"),self,@selector(accessHelp:));
    self.verifyDuplicates=Button(SCL(@"parity.verify_duplicates"),self,@selector(verifyDuplicateContents:));
    self.saveSnapshot=Button(SCL(@"parity.save_snapshot"),self,@selector(saveSpaceSnapshot:));
    self.compareSnapshot=Button(SCL(@"parity.compare_snapshot"),self,@selector(compareSpaceSnapshot:));
    self.migrationSourceButton=Button(SCL(@"parity.choose_source"),self,@selector(chooseMigrationSource:));
    self.migrationDestinationButton=Button(SCL(@"parity.choose_destination"),self,@selector(chooseMigrationDestination:));
    self.migrationGuideButton=Button(SCL(@"parity.show_guide"),self,@selector(showMigrationGuide:));
    self.osGuideButton=Button(SCL(@"parity.manage_in_macos"),self,@selector(showOSGuidance:));
    self.customAdd=Button(SCL(@"parity.custom_add"),self,@selector(addCustomRule:));
    self.customEdit=Button(SCL(@"parity.custom_edit"),self,@selector(editCustomRule:));
    self.customRemove=Button(SCL(@"parity.custom_remove"),self,@selector(removeCustomRule:));
    self.customImport=Button(SCL(@"parity.custom_import"),self,@selector(importCustomRules:));
    self.customExport=Button(SCL(@"parity.custom_export"),self,@selector(exportCustomRules:));
    self.customBack=Button(SCL(@"parity.custom_back"),self,@selector(backToCustomRules:));
    self.historyExport=Button(SCL(@"parity.export_history"),self,@selector(exportHistory:));
    self.historyPrune=Button(SCL(@"parity.prune_history"),self,@selector(pruneHistory:));
    self.historyClear=Button(SCL(@"parity.clear_history"),self,@selector(clearHistory:));
    self.historyPeriod=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    self.historyPeriod.accessibilityLabel=SCL(@"parity.history_period");self.historyPeriod.target=self;self.historyPeriod.action=@selector(filter:);
    NSArray *periods=@[SCL(@"parity.history_all"),SCL(@"parity.history_7"),SCL(@"parity.history_30"),SCL(@"parity.history_90")];
    NSArray *days=@[@0,@7,@30,@90];
    for(NSUInteger i=0;i<periods.count;i++){[self.historyPeriod addItemWithTitle:periods[i]];self.historyPeriod.lastItem.representedObject=days[i];}
    self.languageLabel=Label(SCL(@"settings.language_label"),12,NO);
    self.languagePopup=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    self.languagePopup.target=self;self.languagePopup.action=@selector(languageChoice:);
    for(NSString *choice in SCLanguageChoices()){
        [self.languagePopup addItemWithTitle:SCLanguageLabel(choice)];
        self.languagePopup.lastItem.representedObject=choice;
        if([choice isEqual:SCLanguagePreference()])[self.languagePopup selectItem:self.languagePopup.lastItem];
    }
    self.search=[NSSearchField new];[self updateSearchPrompt];
    self.search.delegate=self;self.search.target=self;self.search.action=@selector(filter:);
    self.spinner=[NSProgressIndicator new];self.spinner.style=NSProgressIndicatorStyleSpinning;self.spinner.controlSize=NSControlSizeSmall;
    self.spinner.displayedWhenStopped=NO;
    NSStackView *primary=[NSStackView stackViewWithViews:@[self.scan,self.cancel,self.locate,self.preview,self.add,self.remove,self.options,self.osGuideButton,self.customBack,self.spinner]];
    self.scopeToolbar=[NSStackView stackViewWithViews:@[self.scopeButton,self.volumeButton,self.accessButton,self.verifyDuplicates,self.migrationSourceButton,self.migrationDestinationButton,self.migrationGuideButton,self.languageLabel,self.languagePopup,self.historyPeriod]];
    self.extraToolbar=[NSStackView stackViewWithViews:@[self.saveSnapshot,self.compareSnapshot,self.customAdd,self.customEdit,self.customRemove,self.customImport,self.customExport,self.historyExport,self.historyPrune,self.historyClear]];
    for(NSStackView *row in @[primary,self.scopeToolbar,self.extraToolbar]){
        row.detachesHiddenViews=YES;row.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        row.spacing=5;row.alignment=NSLayoutAttributeCenterY;
        row.distribution=NSStackViewDistributionGravityAreas;
    }
    NSStackView *toolbar=[NSStackView stackViewWithViews:@[primary,self.scopeToolbar,self.extraToolbar]];
    toolbar.orientation=NSUserInterfaceLayoutOrientationVertical;toolbar.alignment=NSLayoutAttributeLeading;
    toolbar.spacing=3;toolbar.detachesHiddenViews=YES;
    self.table=[NSTableView new];self.table.backgroundColor=NSColor.controlBackgroundColor;self.table.delegate=self;self.table.dataSource=self;self.table.rowHeight=28;
    self.table.target=self;self.table.doubleAction=@selector(reveal:);self.table.usesAlternatingRowBackgroundColors=YES;
    self.table.allowsColumnReordering=NO;self.table.allowsMultipleSelection=NO;self.table.columnAutoresizingStyle=NSTableViewNoColumnAutoresizing;
    NSTableColumn *pick=Column(@"pick",SCL(@"ui.select"),64);
    NSButtonCell *checkbox=[[NSButtonCell alloc]init];[checkbox setButtonType:NSButtonTypeSwitch];checkbox.title=@"";
    pick.dataCell=checkbox;pick.editable=YES;[self.table addTableColumn:pick];
    for(NSArray *c in @[@[@"name",SCL(@"ui.name"),@210],@[@"category",SCL(@"ui.type"),@110],@[@"bytes",SCL(@"ui.logical.size"),@110],@[@"allocated",SCL(@"ui.allocated.size"),@108],@[@"modified",SCL(@"ui.modified"),@145],@[@"risk",SCL(@"ui.risk"),@74],@[@"status",SCL(@"ui.status"),@155],@[@"path",SCL(@"ui.path"),@350]]){
        NSTableColumn *col=Column(c[0],c[1],[c[2] doubleValue]);col.editable=NO;
        col.sortDescriptorPrototype=[NSSortDescriptor sortDescriptorWithKey:c[0] ascending:YES selector:@selector(compare:)];
        [self.table addTableColumn:col];
    }
    NSScrollView *scroll=Scroll(self.table,YES);
    self.details=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,100,80)];self.details.editable=NO;
    self.details.font=[NSFont systemFontOfSize:12];self.details.backgroundColor=NSColor.textBackgroundColor;self.details.textColor=NSColor.textColor;self.details.textContainerInset=NSMakeSize(8,8);
    self.details.autoresizingMask=NSViewWidthSizable;self.details.horizontallyResizable=NO;self.details.verticallyResizable=YES;
    NSScrollView *detailScroll=Scroll(self.details,NO);
    NSArray *views=@[self.heading,self.summary,self.volumeUsage,self.observedUsage,toolbar,self.search,scroll,detailScroll];
    for(NSView *v in views){v.translatesAutoresizingMaskIntoConstraints=NO;[right addSubview:v];
        [NSLayoutConstraint activateConstraints:@[[v.leadingAnchor constraintEqualToAnchor:right.leadingAnchor constant:15],
            [v.trailingAnchor constraintEqualToAnchor:right.trailingAnchor constant:-15]]];}
    self.volumeUsageHeight=[self.volumeUsage.heightAnchor constraintEqualToConstant:0];
    self.volumeUsageGap=[self.volumeUsage.topAnchor constraintEqualToAnchor:self.summary.bottomAnchor];
    self.observedHeight=[self.observedUsage.heightAnchor constraintEqualToConstant:0];
    self.observedGap=[self.observedUsage.topAnchor constraintEqualToAnchor:self.volumeUsage.bottomAnchor];
    [NSLayoutConstraint activateConstraints:@[
        self.volumeUsageHeight,self.volumeUsageGap,self.observedHeight,self.observedGap,
        [self.heading.topAnchor constraintEqualToAnchor:right.topAnchor constant:16],
        [self.summary.topAnchor constraintEqualToAnchor:self.heading.bottomAnchor constant:8],
        [toolbar.topAnchor constraintEqualToAnchor:self.observedUsage.bottomAnchor constant:10],
        [self.search.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor constant:8],
        [scroll.topAnchor constraintEqualToAnchor:self.search.bottomAnchor constant:8],
        [detailScroll.topAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:8],
        [detailScroll.heightAnchor constraintEqualToConstant:118],
        [detailScroll.bottomAnchor constraintEqualToAnchor:right.bottomAnchor constant:-14]
    ]];
}
- (void)refreshNavigation {
    NSArray<NSString *> *pages=Pages();
    for(SCNavigationButton *button in self.navigationButtons){
        NSInteger i=button.tag;
        button.enabled=!self.busy;
        button.pageSelected=(i>=0&&(NSUInteger)i<pages.count&&[self.page isEqual:pages[i]]);
    }
}
- (BOOL)selectPageAtIndex:(NSUInteger)index {
    NSArray<NSString *> *pages=Pages();if(self.busy||index>=pages.count)return NO;
    if(![self.page isEqual:pages[index]]){self.page=pages[index];[self loadPage];}
    [self refreshNavigation];return YES;
}
- (void)navigationClicked:(SCNavigationButton *)sender {
    if(sender.tag>=0)[self selectPageAtIndex:(NSUInteger)sender.tag];
}
- (void)updateSearchPrompt {
    NSString *prompt=SCL(@"ui.filter.by.name.path.type.status.or");
    // Set the actual search cell placeholder explicitly. The control's built-in
    // localized Search label may otherwise be inherited from macOS.
    NSSearchFieldCell *cell=(NSSearchFieldCell *)self.search.cell;
    cell.placeholderString=prompt;
    cell.placeholderAttributedString=[[NSAttributedString alloc]initWithString:prompt
        attributes:@{NSForegroundColorAttributeName:NSColor.placeholderTextColor,NSFontAttributeName:self.search.font?:[NSFont systemFontOfSize:13]}];
}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tv{
    return tv==self.table?(NSInteger)self.visible.count:0;
}
- (id)tableView:(NSTableView *)tv objectValueForTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv!=self.table||row<0||row>=(NSInteger)self.visible.count)return nil;
    NSDictionary *r=self.visible[row];NSString *k=col.identifier;
    if([k isEqual:@"pick"])return @([self.selection containsObject:r[@"id"]?:@""]);
    if([k isEqual:@"bytes"]||[k isEqual:@"allocated"])return SizeText(r[k]);
    if([k isEqual:@"modified"])return DateText(r[k]);
    if([k isEqual:@"category"])return SCRowCategoryLabel(r);
    return r[k]?:@"—";
}
- (BOOL)canSelectRow:(NSDictionary *)row {
    if(self.busy||self.partial||!ReviewPage(self.page)||![row[@"preview"] boolValue]||
       ![row[@"id"] isKindOfClass:NSString.class]||![row[@"id"] length])return NO;
    if([self.page isEqual:SCPageDuplicates]&&(!self.verifiedScan||![row[@"duplicateVerified"] boolValue]))return NO;
    if([self.page isEqual:SCPageCustomRules]&&!self.customResults)return NO;
    return YES;
}
- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.table&&[col.identifier isEqual:@"pick"]&&row>=0&&row<(NSInteger)self.visible.count)
        [cell setEnabled:[self canSelectRow:self.visible[row]]];
}
- (BOOL)tableView:(NSTableView *)tv shouldEditTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    return tv==self.table&&[col.identifier isEqual:@"pick"]&&row>=0&&row<(NSInteger)self.visible.count&&
        [self canSelectRow:self.visible[row]];
}
- (void)tableView:(NSTableView *)tv setObjectValue:(id)value forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(![self tableView:tv shouldEditTableColumn:col row:row])return;
    NSString *i=self.visible[row][@"id"];if(!i)return;
    if([value boolValue]&&self.selection.count>=300&&![self.selection containsObject:i]){
        [self alert:SCL(@"parity.review_trash") info:SCL(@"parity.selection_limit")];[self.table reloadData];return;
    }
    SCTrashInvalidatePreview();
    if([value boolValue])[self.selection addObject:i];else[self.selection removeObject:i];[self updateControls];
}
- (void)tableViewSelectionDidChange:(NSNotification *)n{
    if(n.object==self.table)[self updateDetails];
}
- (void)tableView:(NSTableView *)tv sortDescriptorsDidChange:(NSArray<NSSortDescriptor *> *)old{
    (void)old;if(tv==self.table)[self filter:nil];
}
- (void)controlTextDidChange:(NSNotification *)n{if(n.object==self.search)[self filter:nil];}
- (void)filter:(id)sender{
    (void)sender; NSString *term=self.search.stringValue;
    if([self.page isEqual:SCPageHistory]){
        NSUInteger days=[self.historyPeriod.selectedItem.representedObject unsignedIntegerValue];
        NSDate *since=days?[NSDate dateWithTimeIntervalSinceNow:-(NSTimeInterval)days*86400]:nil;
        self.filteredHistory=SCFilterHistory(self.historyRecords?:@[],term?:@"",since);
        self.rows=[self historyDisplayRows:self.filteredHistory];term=@"";
    }
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in self.rows){
        NSMutableArray *vals=[NSMutableArray array];
        for(NSString *key in @[@"name",@"category",@"status",@"risk",@"detail",@"path"])if([r[key] isKindOfClass:NSString.class])[vals addObject:[key isEqual:@"category"]?SCRowCategoryLabel(r):r[key]];
        [vals addObject:SizeText(r[@"bytes"])];
        if(!term.length||[[vals componentsJoinedByString:@" "] localizedCaseInsensitiveContainsString:term])[out addObject:r];
    }
    NSArray<NSSortDescriptor *> *sort=self.table.sortDescriptors;
    if(sort.count){
        NSString *key=[sort.firstObject key];BOOL asc=sort.firstObject.ascending;
        [out sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
            id x=[key isEqual:@"category"]?SCRowCategoryLabel(a):a[key],y=[key isEqual:@"category"]?SCRowCategoryLabel(b):b[key];NSComparisonResult r=NSOrderedSame;
            if(!x&&y)r=NSOrderedAscending;else if(x&&!y)r=NSOrderedDescending;
            else if(x&&y&&[x respondsToSelector:@selector(compare:)])r=(NSComparisonResult)[x compare:y];
            if(!asc)r=(NSComparisonResult)-r;return r;
        }];
    }
    self.visible=[out copy];[self.table reloadData];[self.table deselectAll:nil];[self updateDetails];
}
- (void)updateControls{
    [self refreshNavigation];
    BOOL cleanup=[self.page isEqual:SCPageCleanup],settings=[self.page isEqual:SCPageSettings],broad=BroadPage(self.page);
    BOOL space=[self.page isEqual:SCPageSpace],dup=[self.page isEqual:SCPageDuplicates],history=[self.page isEqual:SCPageHistory];
    BOOL overview=[self.page isEqual:SCPageOverview],custom=[self.page isEqual:SCPageCustomRules],migration=[self.page isEqual:SCPageMigration];
    BOOL customList=custom&&!self.customResults,review=ReviewPage(self.page)&&!customList&&(!dup||self.verifiedScan);
    BOOL app=[self.page isEqual:SCPageApplications],startup=[self.page isEqual:SCPageStartup],system=[self.page isEqual:SCPageSystem];
    BOOL selected=self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.visible.count;
    self.scan.hidden=settings||history||(custom&&self.customResults);
    self.scan.title=overview?SCL(@"ui.refresh"):(customList?SCL(@"parity.custom_preview"):SCL(@"ui.scan"));
    self.scan.enabled=!self.busy&&(!broad||self.broadRoot!=nil)&&
        (!migration||(self.migrationSource&&self.migrationDestination))&&
        (!customList||(self.customValid&&selected&&[self.visible[self.table.selectedRow][@"rule"][@"enabled"] boolValue]));
    self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||overview||history||migration||customList||[self.page isEqual:SCPageDeveloper];
    self.locate.enabled=!self.busy&&selected;
    self.preview.hidden=!review;self.preview.title=SCL(@"parity.review_trash");
    self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;self.trash.hidden=YES;
    self.add.hidden=!settings;self.remove.hidden=!settings;self.options.hidden=!settings;
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&selected;self.options.enabled=!self.busy;
    self.scopeButton.hidden=!broad;self.volumeButton.hidden=!broad;self.accessButton.hidden=!broad;
    self.scopeButton.enabled=!self.busy;self.volumeButton.enabled=!self.busy;self.accessButton.enabled=!self.busy;
    self.verifyDuplicates.hidden=!dup;self.verifyDuplicates.enabled=!self.busy&&self.broadRoot!=nil;
    self.saveSnapshot.hidden=!space;self.compareSnapshot.hidden=!space;
    self.saveSnapshot.enabled=!self.busy&&self.spaceSnapshot!=nil;self.compareSnapshot.enabled=!self.busy&&self.spaceSnapshot!=nil;
    self.migrationSourceButton.hidden=!migration;self.migrationDestinationButton.hidden=!migration;self.migrationGuideButton.hidden=!migration;
    self.migrationSourceButton.enabled=!self.busy;self.migrationDestinationButton.enabled=!self.busy;self.migrationGuideButton.enabled=!self.busy&&self.migrationGuide.count>0;
    self.osGuideButton.hidden=!(app||startup||system);self.osGuideButton.enabled=!self.busy;
    self.languagePopup.hidden=!settings;self.languageLabel.hidden=!settings;self.languagePopup.enabled=!self.busy;
    self.customAdd.hidden=!customList;self.customEdit.hidden=!customList;self.customRemove.hidden=!customList;
    self.customImport.hidden=!customList;self.customExport.hidden=!customList;self.customBack.hidden=!(custom&&self.customResults);
    self.customAdd.enabled=!self.busy&&self.customValid;self.customEdit.enabled=!self.busy&&self.customValid&&selected;
    self.customRemove.enabled=!self.busy&&self.customValid&&selected;self.customImport.enabled=!self.busy&&self.customValid;
    self.customExport.enabled=!self.busy&&self.customValid&&self.customRules.count>0;self.customBack.enabled=!self.busy;
    self.historyPeriod.hidden=!history;self.historyExport.hidden=!history;self.historyPrune.hidden=!history;self.historyClear.hidden=!history;
    self.historyPeriod.enabled=self.historyValid;self.historyExport.enabled=self.historyValid&&self.filteredHistory.count>0;
    self.historyPrune.enabled=self.historyValid&&self.historyRecords.count>0;self.historyClear.enabled=self.historyValid&&self.historyRecords.count>0;
    self.scopeToolbar.hidden=!(broad||migration||settings||history);
    self.extraToolbar.hidden=!(space||customList||history);
    [self.table tableColumnWithIdentifier:@"pick"].hidden=!review;
    if(self.busy)self.summary.stringValue=SCL(@"ui.reading.in.the.background.cancel.at.any");
    else if(cleanup&&self.rows.count)self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.observed.lu.skips.errors.lu.selected.lu"),
        (unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,
        self.partial?SCL(@"parity.partial_readonly"):SCL(@"parity.preview_ready")];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.visible.count){
        NSDictionary *r=self.visible[idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
         r[@"name"]?:@"",r[@"path"]?:@"",r[@"detail"]?:@"",r[@"status"]?:@""];
    }else {
        NSString *base=SCL(@"ui.read.only.tool.unknown.areas.are.not");
        if([self.page isEqual:SCPageDeveloper])base=SCL(@"parity.developer_note");
        else if([self.page isEqual:SCPageMigration]&&self.migrationGuide.count)base=[self.migrationGuide componentsJoinedByString:@"\n"];
        else if([self.page isEqual:SCPageCustomRules])base=self.customResults?SCL(@"parity.custom_results_note"):SCL(@"parity.custom_note");
        if(BroadPage(self.page)){
            NSMutableArray *lines=[NSMutableArray arrayWithObject:SCL(@"ui.scope.metadata_help")];
            if(self.broadRoot.path.length)[lines addObject:[NSString stringWithFormat:SCL(@"ui.scope.selected"),self.broadRoot.path]];
            if([self.page isEqual:SCPageDuplicates])[lines addObject:self.verifiedScan?SCL(@"parity.verified_ready"):SCL(@"ui.scope.suspected_help")];
            if([self.page isEqual:SCPageLarge])[lines addObject:SCL(@"parity.preview_ready")];
            [lines addObject:SCL(@"ui.scope.protected_note")];base=[lines componentsJoinedByString:@"\n"];
        }
        if(self.diagnostics.count)base=[NSString stringWithFormat:SCL(@"ui.skips.and.errors.up.to.300.shown"),base,[self.diagnostics componentsJoinedByString:@"\n"]];
        self.details.string=base;
    }
    [self updateControls];
}
- (void)loadPage{
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.broadSummary=nil;self.diagnostics=@[];self.issueCount=0;self.partial=NO;
    self.verifiedScan=NO;self.spaceSnapshot=nil;self.customResults=NO;self.activeCustomRule=nil;self.activeCustomRoot=nil;
    self.migrationGuide=nil;
    self.heading.stringValue=SCPageLabel(self.page);self.search.stringValue=@"";[self updateSearchPrompt];
    BOOL showUsage=[self.page isEqual:SCPageLarge];
    self.volumeUsage.hidden=!showUsage;self.volumeUsageHeight.constant=showUsage?126:0;
    self.volumeUsageGap.constant=showUsage?8:0;
    [self hideObservedUsage];
#ifndef SC_I18N_TESTING
    if(showUsage)[self.volumeUsage refreshForScopePath:self.broadRoot.path];
#endif
    self.summary.stringValue=SCL(@"ui.click.scan.to.inspect.the.permitted.scope");
    if([self.page isEqual:SCPageSettings]){
        NSArray *p=SCLoadProtections();NSMutableArray *rows=[NSMutableArray array];
        for(NSString *s in p){[rows addObject:@{@"name":s,@"path":[s hasPrefix:@"/"]?s:@"",
            @"category":SCCategoryProtection,@"status":SCL(@"ui.protected"), @"detail":SCL(@"ui.protection.takes.precedence.protected.paths.and.intersecting"),@"protection":s}];}
        if(!p)self.summary.stringValue=SCL(@"ui.protection.settings.are.damaged.scanning.stopped.restore");
        else self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.user.protections.lu.large.files.lu.mib"),(unsigned long)p.count,(unsigned long)self.largeMB,(unsigned long)self.dupMB];
        self.rows=rows;
    }else if([self.page isEqual:SCPageHistory]){
        NSString *error=nil;self.historyRecords=SCReadHistory(&error);self.historyValid=self.historyRecords!=nil&&!error;
        self.filteredHistory=self.historyRecords?:@[];
        self.summary.stringValue=error?:SCL(@"ui.ordinary.scans.save.only.a.summary.confirmed");
    }else if([self.page isEqual:SCPageDeveloper]){
        self.summary.stringValue=SCL(@"parity.developer_note");
    }else if([self.page isEqual:SCPageMigration]){
        self.summary.stringValue=[NSString stringWithFormat:SCL(@"parity.migration_setup"),
            self.migrationSource.path?:SCL(@"parity.unknown_value"),self.migrationDestination.path?:SCL(@"parity.unknown_value")];
    }else if([self.page isEqual:SCPageCustomRules]){
        [self loadCustomRuleRows];
    }else if(BroadPage(self.page)){
        self.summary.stringValue=self.broadRoot.path.length?[NSString stringWithFormat:SCL(@"ui.scope.selected"),self.broadRoot.path]:SCL(@"ui.scope.none");
    }else if([self.page isEqual:SCPageOverview]){
        self.summary.stringValue=SCL(@"ui.capacity.of.the.current.account.s.internal");
        [self showOverview];
    }
    [self filter:nil];[self updateControls];
}
- (void)showOverview{
    NSString *home=SCCurrentHome();struct statfs s;
    NSNumber *internal=nil;
    if(home&&[[NSURL fileURLWithPath:home] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]&&internal.boolValue&&statfs(home.fileSystemRepresentation,&s)==0&&(s.f_flags&MNT_LOCAL)){
        uint64_t unit=s.f_bsize,total=s.f_blocks,free=s.f_bavail;
        if(unit&&total<=UINT64_MAX/unit&&free<=UINT64_MAX/unit)self.rows=@[
          @{@"name":SCL(@"ui.total.volume.capacity"),@"bytes":@(unit*total),@"category":SCCategoryCapacity,@"status":SCL(@"ui.read.only"),@"detail":SCL(@"ui.system.reported.volume.capacity.not.the.scanned")},
          @{@"name":SCL(@"ui.available.volume.space"),@"bytes":@(unit*free),@"category":SCCategoryCapacity,@"status":SCL(@"ui.read.only"),@"detail":SCL(@"ui.current.available.space.estimate")}];
    }
    if(!self.rows.count)self.rows=@[@{@"name":SCL(@"ui.internal.volume.capacity"),@"status":SCL(@"ui.unknown"),@"detail":SCL(@"ui.could.not.verify.the.current.user.s")}];
}
- (void)chooseScope:(id)sender {
    (void)sender;if(self.busy||!BroadPage(self.page))return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=NO;
    panel.allowsMultipleSelection=NO;panel.canCreateDirectories=NO;panel.resolvesAliases=NO;
    panel.showsHiddenFiles=YES;panel.title=SCL(@"ui.scope.select_title");
    panel.prompt=SCL(@"ui.scope.select_prompt");panel.message=SCL(@"ui.scope.select_message");
    panel.directoryURL=self.broadRoot?:[NSURL fileURLWithPath:@"/" isDirectory:YES];
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK)return;
        if(panel.URL.isFileURL&&panel.URL.path.length){self.broadRoot=[panel.URL copy];[self loadPage];}
        else [self alert:SCL(@"ui.scope.invalid") info:SCL(@"ui.scope.invalid_message")];
    }];
}
- (void)chooseStartupVolume:(id)sender {
    (void)sender;if(self.busy||!BroadPage(self.page))return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.scope.startup_title");
    a.informativeText=SCL(@"ui.scope.startup_message");
    [a addButtonWithTitle:SCL(@"ui.scope.select_prompt")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn){self.broadRoot=[NSURL fileURLWithPath:@"/" isDirectory:YES];[self loadPage];}
    }];
}
- (void)accessHelp:(id)sender {
    (void)sender;if(self.busy)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.scope.help_title");a.informativeText=SCL(@"ui.scope.help_message");
    [a addButtonWithTitle:SCL(@"ui.scope.open_settings")];[a addButtonWithTitle:SCL(@"ui.close")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSURL *url=[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"];
        if(!url||![[NSWorkspace sharedWorkspace] openURL:url])
            [self alert:SCL(@"ui.scope.help_title") info:SCL(@"ui.scope.settings_unavailable")];
    }];
}
- (void)startScan:(id)sender{
    (void)sender;if(self.busy)return;
    if([self.page isEqual:SCPageCustomRules]&&!self.customResults){[self previewCustomRule:nil];return;}
    [self startScanWithVerifiedDuplicates:NO];
}
- (void)verifyDuplicateContents:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageDuplicates]||!self.broadRoot)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.verify_title");a.informativeText=SCL(@"parity.verify_message");
    [a addButtonWithTitle:SCL(@"parity.verify_action")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn)[self startScanWithVerifiedDuplicates:YES];
    }];
}
- (void)startScanWithVerifiedDuplicates:(BOOL)verify {
    if([self.page isEqual:SCPageOverview]){[self loadPage];return;}
    NSString *page=self.page;BOOL broad=BroadPage(page);
    BOOL migration=[page isEqual:SCPageMigration],developer=[page isEqual:SCPageDeveloper],custom=[page isEqual:SCPageCustomRules]&&self.customResults;
    NSURL *migrationSource=self.migrationSource,*migrationDestination=self.migrationDestination;
    NSDictionary *rule=self.activeCustomRule;NSURL *customRoot=self.activeCustomRoot;
    if(migration&&(!migrationSource||!migrationDestination))return;
    if(custom&&(!rule||!customRoot))return;
    self.verifiedScan=verify&&[page isEqual:SCPageDuplicates];self.spaceSnapshot=nil;self.migrationGuide=nil;
    [self hideObservedUsage];
    BOOL verified=self.verifiedScan;
    NSURL *scope=[self.broadRoot copy];
    if(broad&&!scope){self.summary.stringValue=SCL(@"ui.scope.none");return;}
    // Broad metadata analysis is not constrained by cleanup protection entries;
    // any later individual cleanup review reloads current protections and revalidates.
    NSArray *p=broad?@[]:SCLoadProtections();
    if(!p){self.summary.stringValue=SCL(@"ui.could.not.read.the.protection.list.scanning");
        if(custom){self.customResults=NO;self.activeCustomRule=nil;self.activeCustomRoot=nil;[self loadCustomRuleRows];[self filter:nil];}
        return;}
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.broadSummary=nil;
    self.diagnostics=@[];self.issueCount=0;self.partial=NO;self.busy=YES;
    self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    self.taskID=NSUUID.UUID.UUIDString;NSString *taskID=self.taskID;
    NSUInteger large=self.largeMB,dup=self.dupMB;
    [self.spinner startAnimation:nil];[self filter:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSMutableArray *issues=[NSMutableArray array];__block NSUInteger issueCount=0;__block BOOL incomplete=NO;
            void (^issue)(NSString *)=^(NSString *s){++issueCount;if(SCIsIncompleteIssue(s))incomplete=YES;if(issues.count<300&&s)[issues addObject:SCDisplayIssue(s)];};
            NSArray *result=nil;NSDictionary *metadata=nil,*migrationPlan=nil,*rulePlan=nil;
            @try {
                if(broad){
                    SCMetadataMode mode=[page isEqual:SCPageSpace]?SCMetadataModeSpace:
                        ([page isEqual:SCPageLarge]?SCMetadataModeLargeFiles:SCMetadataModeSuspectedDuplicates);
                    NSUInteger minimum=mode==SCMetadataModeLargeFiles?large:(mode==SCMetadataModeSuspectedDuplicates?dup:0);
                    metadata=verified?SCMetadataAnalyzeVerifiedDuplicates(scope,token,minimum,YES,issue):SCMetadataAnalyze(scope,mode,token,minimum,issue);result=metadata[@"rows"];
                    if(!metadata||[metadata[@"partial"] boolValue])incomplete=YES;
                }else if(developer){result=SCDeveloperInventory(token,issue);}
                else if(migration){migrationPlan=SCMigrationPlan(migrationSource,migrationDestination,token,issue);result=migrationPlan[@"rows"];}
                else if(custom){rulePlan=SCPreviewCustomRule(rule,customRoot,token,p,issue);result=rulePlan[@"rows"];
                    if(!rulePlan||[rulePlan[@"partial"] boolValue])incomplete=YES;}
                else if([@[SCPageApplications,SCPageStartup,SCPageSystem] containsObject:page]){
                    result=SCInspect(page,token,p,issue);
                    if([page isEqual:SCPageSystem]&&!token.isCancelled)
                        result=[(result?:@[]) arrayByAddingObjectsFromArray:SCInspectManagement(token)];
                }
                else if([page isEqual:SCPageCleanup])result=SCAnalyze(page,token,p,large,dup,issue);
            }@catch(NSException *e){(void)e;issue(SCIncompleteIssue(SCL(@"ui.internal.task.exception.results.were.not.published")));result=@[];}
            if(!result)result=@[];
            BOOL cancelled=token.isCancelled||[metadata[@"cancelled"] boolValue]||[rulePlan[@"cancelled"] boolValue];
            NSUInteger observed=broad?[metadata[@"uniqueFiles"] unsignedIntegerValue]:result.count;
            NSUInteger skips=broad?MAX(issueCount,[metadata[@"skipped"] unsignedIntegerValue]):
                (custom?MAX(issueCount,[rulePlan[@"skipped"] unsignedIntegerValue]):issueCount);
            // Store summary only. No absolute paths, metadata identities, content or secrets.
            NSMutableDictionary *history=[@{@"page":page,@"timestamp":SCHistoryTimestampNow(),@"count":@(observed),@"issues":@(skips),@"cancelled":@(cancelled),@"partial":@(incomplete)} mutableCopy];
            if(broad){history[@"metadataOnly"]=@(!verified);history[@"logicalBytes"]=metadata[@"logicalBytes"]?:@0;history[@"allocatedBytes"]=metadata[@"allocatedBytes"]?:@0;}
            NSString *historyError=nil;
            if(!SCAppendHistory(history,&historyError)&&historyError)issue(historyError);
            NSArray *finished=[result copy],*notes=[issues copy];NSUInteger count=MAX(skips,issueCount);
            dispatch_async(dispatch_get_main_queue(),^{
                if(![self.taskID isEqual:taskID])return;
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];
                BOOL stale=!broad&&!migration&&!developer&&![SCLoadProtections() isEqual:p];
                self.partial=cancelled||token.isCancelled||stale||incomplete;
                self.rows=stale?@[]:finished;self.diagnostics=notes;self.issueCount=count;
                if(broad){
                    self.broadSummary=metadata;
                    if([page isEqual:SCPageSpace]&&!cancelled){
                        self.spaceSnapshot=SCVolumeSnapshotFromReport(metadata?:@{});
                        if(self.spaceSnapshot)[self showSpaceUsage:self.spaceSnapshot];
                    }else if([page isEqual:SCPageLarge]&&[metadata[@"categoryLogicalBytes"] isKindOfClass:NSDictionary.class]){
                        [self showObservedCategories:metadata];
                    }
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.scope.summary"),
                        cancelled||token.isCancelled?SCL(@"ui.canceled.partial.results"):(self.partial?SCL(@"ui.scope.finish_partial"):SCL(@"ui.scope.finish_complete")),
                        scope.path?:@"",(unsigned long)observed,(unsigned long)[metadata[@"visited"] unsignedIntegerValue],
                        (unsigned long)count,SizeText(metadata[@"logicalBytes"]),SizeText(metadata[@"allocatedBytes"])];
                }else if(migration){
                    self.migrationGuide=[migrationPlan[@"guide"] isKindOfClass:NSArray.class]?migrationPlan[@"guide"]:@[];
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"parity.migration_report"),migrationPlan[@"reason"]?:SCL(@"parity.operation_failed"),SizeText(migrationPlan[@"sourceBytes"]),SizeText(migrationPlan[@"destinationFreeBytes"])];
                }else if(custom){
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"parity.custom_result"),rulePlan[@"matched"]?:@0,rulePlan[@"excludedNotReviewable"]?:@0,rulePlan[@"visited"]?:@0,
                        rulePlan[@"error"]?:(self.partial?SCL(@"parity.partial_readonly"):SCL(@"parity.custom_results_note"))];
                }else self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.lu.items.skips.errors.lu.registered.scope"),
                   stale?SCL(@"ui.protection.changed.results.discarded"):(cancelled||token.isCancelled?SCL(@"ui.canceled.partial.results"):(count?SCL(@"ui.finished.with.skips"):SCL(@"ui.finished"))),
                   (unsigned long)self.rows.count,(unsigned long)count];
                [self filter:nil];
            });
        }
    });
}
- (void)cancel:(id)sender{(void)sender;SCTrashInvalidatePreview();[self.token cancel];self.summary.stringValue=SCL(@"ui.canceling.the.current.system.call.may.still");}
- (void)reveal:(id)sender{
    (void)sender;if(self.busy)return;NSInteger row=self.table.selectedRow;
    if(row<0||row>=(NSInteger)self.visible.count)return;NSDictionary *r=self.visible[row];
    NSString *path=r[@"path"];
    if(BroadPage(self.page)||([self.page isEqual:SCPageCustomRules]&&self.customResults)){
        if(!path.length||!SCBroadRowCanReveal(r)){
            [self alert:SCL(@"ui.could.not.reveal.safely") info:SCL(@"ui.scope.no_reveal")];return;
        }
        [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];return;
    }
    NSArray *p=SCLoadProtections();
    if(!p||!path.length||SCPathIsProtected(path,p)||
        !(SCScanRowCanReveal(r,p)||SCInspectionRowCanReveal(r,p))){
        [self alert:SCL(@"ui.could.not.reveal.safely") info:SCL(@"ui.the.path.may.have.changed.be.protected")];return;
    }
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)alert:(NSString *)title info:(NSString *)info{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info;[a addButtonWithTitle:SCL(@"ui.ok")];[a beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)preview:(id)sender{
    (void)sender;if(self.busy||self.partial||!self.selection.count||!ReviewPage(self.page))return;
    if([self.page isEqual:SCPageCustomRules]&&![SCLoadCustomRules(NULL) isEqual:self.customRules]){
        SCTrashInvalidatePreview();[self loadPage];[self alert:SCL(@"parity.custom_preview") info:SCL(@"parity.rules_changed")];return;
    }
    NSArray *p=SCLoadProtections();if(!p){[self alert:SCL(@"ui.invalid.protection.list") info:SCL(@"ui.preview.stopped")];return;}
    NSArray *snapshot=[self.rows copy];NSSet *selected=[self.selection copy];
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSDictionary *plan=SCTrashPreview(snapshot,selected,p,NO);
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self updateControls];
                if(token.isCancelled||![SCLoadProtections() isEqual:p]){SCTrashInvalidatePreview();return;}
                [self presentPlan:plan];
            });
        }
    });
}
- (void)presentPlan:(NSDictionary *)plan{
    NSArray *valid=plan[@"targets"]?:@[],*skipped=plan[@"skipped"]?:@[];
    if(!valid.count){SCTrashInvalidatePreview();[self alert:SCL(@"ui.no.previewable.items") info:plan[@"detail"]?:SCL(@"ui.selected.items.may.have.changed.scan.again")];return;}
    uint64_t allocated=0;NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *r in valid){
        uint64_t m=[r[@"allocated"] unsignedLongLongValue];allocated=UINT64_MAX-allocated<m?UINT64_MAX:allocated+m;
        if(lines.count<300)[lines addObject:r[@"path"]?:r[@"name"]?:@""];
    }
    for(NSDictionary *r in skipped)if(lines.count<300)[lines addObject:[NSString stringWithFormat:SCL(@"ui.skipped"),r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?:SCL(@"ui.safety.check.failed")]];
    if(valid.count+skipped.count>300)[lines addObject:SCL(@"ui.showing.up.to.300.items.all.others")];
    BOOL canMove=[plan[@"ready"] boolValue]&&[plan[@"canExecute"] boolValue]&&valid.count>0&&
        valid.count+skipped.count<=300&&[plan[@"selectedCount"] unsignedIntegerValue]<=300;
    NSAlert *a=[NSAlert new];a.messageText=SCL(canMove?@"parity.move_confirm":@"parity.review_blocked");
    a.informativeText=[NSString stringWithFormat:SCL(canMove?@"parity.move_confirm_message":@"ui.reviewed.lu.items.selected.logical.size.allocated"),
        (unsigned long)valid.count,plan[@"selectedCount"]?:@0,SizeText(plan[@"bytes"]),SizeText(@(allocated)),plan[@"detail"]?:@""];
    NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,180)];t.editable=NO;t.string=[lines componentsJoinedByString:@"\n"];
    NSScrollView *s=Scroll(t,YES);s.frame=NSMakeRect(0,0,600,180);a.accessoryView=s;
    if(canMove)[a addButtonWithTitle:SCL(@"parity.move_button")];[a addButtonWithTitle:SCL(@"ui.close")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(canMove&&response==NSAlertFirstButtonReturn)[self confirmPlan:plan];else SCTrashInvalidatePreview();
    }];
}
- (void)confirmPlan:(NSDictionary *)plan {
    if(self.busy||![plan[@"ready"] boolValue]||![plan[@"canExecute"] boolValue]||
       [plan[@"targets"] count]+[plan[@"skipped"] count]>300||[plan[@"selectedCount"] unsignedIntegerValue]>300)return;
    if([self.page isEqual:SCPageCustomRules]&&![SCLoadCustomRules(NULL) isEqual:self.customRules]){
        SCTrashInvalidatePreview();[self loadPage];[self alert:SCL(@"parity.custom_preview") info:SCL(@"parity.rules_changed")];return;
    }
    NSArray *protection=SCLoadProtections();
    if(!protection){SCTrashInvalidatePreview();[self alert:SCL(@"ui.invalid.protection.list") info:SCL(@"ui.execution.condition.review.stopped")];return;}
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSArray *outcomes=SCTrashPerformPreview(plan,protection,token);
            NSMutableArray *lines=[NSMutableArray array];BOOL recorded=YES,uncertain=NO;NSUInteger moved=0;uint64_t movedBytes=0;
            NSMutableSet *movedIDs=[NSMutableSet set];
            for(NSDictionary *r in outcomes){
                if([r[@"outcome"] isEqual:@"moved"]){
                    moved++;uint64_t bytes=[r[@"movedBytes"] unsignedLongLongValue];
                    movedBytes=UINT64_MAX-movedBytes<bytes?UINT64_MAX:movedBytes+bytes;
                    if([r[@"id"] isKindOfClass:NSString.class])[movedIDs addObject:r[@"id"]];
                }else if([r[@"outcome"] isEqual:@"uncertain"])uncertain=YES;
                if(lines.count<300)[lines addObject:[NSString stringWithFormat:@"%@：%@\n%@",r[@"status"]?:SCL(@"ui.unknown"),r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?:@""]];
                // Only explicit confirmed review outcomes are saved, never a file's contents.
                NSDictionary *entry=@{@"page":SCPageReview,@"timestamp":SCHistoryTimestampNow(),
                  @"planID":plan[@"planID"]?:@"",@"path":r[@"path"]?:@"",@"outcome":r[@"outcome"]?:@"unknown",
                  @"result":r[@"outcome"]?:@"unknown",@"movedBytes":r[@"movedBytes"]?:@0,@"count":@1,@"issues":@0,@"cancelled":@(token.isCancelled)};
                if(recorded&&!SCAppendHistory(entry,NULL))recorded=NO;
            }
            if(outcomes.count>300)[lines addObject:SCL(@"ui.showing.up.to.100.results.see.local")];
            NSString *summary=[NSString stringWithFormat:SCL(@"parity.move_summary"),(unsigned long)moved,SizeText(@(movedBytes)),
                (unsigned long)(outcomes.count-moved),recorded?SCL(@"ui.results.were.recorded.in.local.history"):SCL(@"ui.history.could.not.be.saved.completely")];
            if(uncertain)summary=[summary stringByAppendingFormat:@"\n%@",SCL(@"parity.move_uncertain")];
            NSString *report=[lines componentsJoinedByString:@"\n"];
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self.selection removeAllObjects];
                // A moved or uncertain target invalidates this scan's cleanup authority.
                // Keep only informational remaining rows; a fresh scan is required.
                NSMutableArray *remaining=[NSMutableArray array];
                for(NSDictionary *row in self.rows)if(![movedIDs containsObject:row[@"id"]?:@""])[remaining addObject:row];
                self.rows=remaining;self.partial=YES;[self filter:nil];[self updateControls];
                NSAlert *reportAlert=[NSAlert new];reportAlert.messageText=SCL(@"parity.move_results");
                reportAlert.informativeText=summary;
                NSTextView *text=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,560,220)];text.editable=NO;text.string=report;
                NSScrollView *sc=Scroll(text,YES);sc.frame=NSMakeRect(0,0,560,220);reportAlert.accessoryView=sc;
                [reportAlert addButtonWithTitle:SCL(@"ui.close")];[reportAlert beginSheetModalForWindow:self.window completionHandler:nil];
            });
        }
    });
}
- (void)hideObservedUsage{
    self.observedUsage.hidden=YES;self.observedHeight.constant=0;self.observedGap.constant=0;
}
- (void)showObservedCategories:(NSDictionary *)report{
    [self.observedUsage showCategoryReport:report];self.observedUsage.hidden=NO;
    self.observedHeight.constant=90;self.observedGap.constant=6;
}
- (void)showSpaceUsage:(NSDictionary *)snapshot{
    [self.observedUsage showSpaceSnapshot:snapshot];self.observedUsage.hidden=NO;
    self.observedHeight.constant=150;self.observedGap.constant=6;
}
- (void)showTextSheet:(NSString *)title info:(NSString *)info text:(NSString *)text{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info?:@"";
    NSTextView *content=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,560,240)];
    content.editable=NO;content.string=text?:@"";content.font=[NSFont systemFontOfSize:12];
    NSScrollView *sc=Scroll(content,YES);sc.frame=NSMakeRect(0,0,560,240);a.accessoryView=sc;
    [a addButtonWithTitle:SCL(@"ui.close")];[a beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)chooseDirectory:(NSString *)message initial:(NSURL *)initial completion:(void (^)(NSURL *))completion{
    if(self.busy)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=NO;
    panel.allowsMultipleSelection=NO;panel.canCreateDirectories=NO;panel.resolvesAliases=NO;
    panel.showsHiddenFiles=YES;panel.title=message;panel.message=message;
    panel.prompt=SCL(@"ui.scope.select_prompt");panel.directoryURL=initial;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response==NSModalResponseOK&&panel.URL.isFileURL&&panel.URL.path.length)completion([panel.URL copy]);
    }];
}
- (void)chooseMigrationSource:(id)sender{
    (void)sender;if(![self.page isEqual:SCPageMigration]||self.busy)return;
    [self chooseDirectory:SCL(@"parity.source_prompt") initial:self.migrationSource completion:^(NSURL *url){
        self.migrationSource=url;[self loadPage];
    }];
}
- (void)chooseMigrationDestination:(id)sender{
    (void)sender;if(![self.page isEqual:SCPageMigration]||self.busy)return;
    [self chooseDirectory:SCL(@"parity.destination_prompt") initial:self.migrationDestination completion:^(NSURL *url){
        self.migrationDestination=url;[self loadPage];
    }];
}
- (void)showMigrationGuide:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageMigration]||!self.migrationGuide.count)return;
    [self showTextSheet:SCL(@"parity.migration_guide") info:[NSString stringWithFormat:SCL(@"parity.migration_setup"),self.migrationSource.path?:SCL(@"parity.unknown_value"),self.migrationDestination.path?:SCL(@"parity.unknown_value")] text:[self.migrationGuide componentsJoinedByString:@"\n\n"]];
}
- (void)showOSGuidance:(id)sender{
    (void)sender;if(self.busy)return;
    NSString *key=[self.page isEqual:SCPageApplications]?@"parity.apps_guidance":
       ([self.page isEqual:SCPageStartup]?@"parity.startup_guidance":@"parity.system_guidance");
    if([self.page isEqual:SCPageApplications]&&self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.visible.count){
        NSDictionary *row=self.visible[self.table.selectedRow];NSArray *protections=SCLoadProtections();
        if(protections&&SCInspectionRowCanGuideUninstall(row,protections)){
            NSAlert *a=[NSAlert new];a.messageText=SCL(@"inspection.parity.uninstall_guide");a.informativeText=SCL(@"inspection.parity.uninstall_detail");
            [a addButtonWithTitle:SCL(@"ui.reveal.in.finder")];[a addButtonWithTitle:SCL(@"ui.close")];
            [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
                if(response==NSAlertFirstButtonReturn){NSArray *fresh=SCLoadProtections();
                    if(fresh&&SCInspectionRowCanGuideUninstall(row,fresh)&&self.table.selectedRow>=0&&self.visible[self.table.selectedRow]==row)[self reveal:nil];}
            }];return;
        }
    }
    [self alert:SCL(@"parity.manage_in_macos") info:SCL(key)];
}
- (void)saveSpaceSnapshot:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceSnapshot)return;
    NSDictionary *snapshot=self.spaceSnapshot;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.save_snapshot_title");a.informativeText=SCL(@"parity.save_snapshot_message");
    [a addButtonWithTitle:SCL(@"ui.save")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn||self.spaceSnapshot!=snapshot)return;
        NSString *error=nil;BOOL saved=SCSaveVolumeSnapshot(snapshot,&error);
        [self alert:SCL(@"parity.save_snapshot") info:saved?SCL(@"parity.save_snapshot_done"):(error?:SCL(@"parity.operation_failed"))];
    }];
}
- (void)compareSpaceSnapshot:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceSnapshot)return;
    NSDictionary *current=self.spaceSnapshot;NSString *error=nil;NSArray *snapshots=SCLoadVolumeSnapshots(&error);
    if(!snapshots.count){[self alert:SCL(@"parity.compare_title") info:error?:SCL(@"parity.no_snapshots")];return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.compare_title");a.informativeText=SCL(@"parity.compare_message");
    NSPopUpButton *picker=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(0,0,520,30) pullsDown:NO];
    for(NSDictionary *snapshot in snapshots){
        NSString *title=[NSString stringWithFormat:@"%@ · %@",SCHistoryDateLabel(snapshot[@"timestamp"]),snapshot[@"scope"]?:@""];
        // Entries may have the same title; use a distinct menu item rather
        // than silently replacing another saved timestamp.
        NSMenuItem *item=[[NSMenuItem alloc]initWithTitle:title action:NULL keyEquivalent:@""];
        item.representedObject=snapshot;[picker.menu addItem:item];
    }
    [picker selectItemAtIndex:0];a.accessoryView=picker;
    [a addButtonWithTitle:SCL(@"parity.compare_action")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn||self.spaceSnapshot!=current)return;
        NSDictionary *baseline=picker.selectedItem.representedObject;
        NSDictionary *result=SCCompareVolumeSnapshots(baseline?:@{},current);
        NSMutableArray *lines=[NSMutableArray array];
        if([result[@"comparable"] boolValue]){
            long long d=[result[@"deltaBytes"] longLongValue];uint64_t magnitude=d<0?(uint64_t)(-(d+1))+1:(uint64_t)d;
            [lines addObject:[NSString stringWithFormat:SCL(@"parity.compare_line"),SCL(@"parity.total_logical"),[NSString stringWithFormat:@"%@%@",d<0?@"−":@"+",SizeText(@(magnitude))]]];
        }
        for(NSDictionary *row in result[@"rows"]){
            NSNumber *delta=row[@"deltaBytes"];long long d=delta.longLongValue;
            uint64_t magnitude=d<0?(uint64_t)(-(d+1))+1:(uint64_t)d;
            NSString *change=[NSString stringWithFormat:@"%@%@",d<0?@"−":@"+",SizeText(@(magnitude))];
            [lines addObject:[NSString stringWithFormat:SCL(@"parity.compare_line"),row[@"name"]?:@"",change]];
        }
        [self showTextSheet:SCL(@"parity.compare_results") info:result[@"reason"]?:SCL(@"parity.compare_message") text:[lines componentsJoinedByString:@"\n"]];
    }];
}

- (NSArray<NSDictionary *> *)historyDisplayRows:(NSArray<NSDictionary *> *)entries{
    NSMutableArray *rows=[NSMutableArray array];
    for(NSDictionary *entry in entries){
        NSString *name=SCHistoryPageLabel(entry[@"page"]);
        NSString *time=SCHistoryDateLabel(entry[@"timestamp"]);
        NSString *detail=[NSString stringWithFormat:SCL(@"ui.count.skips.errors.canceled.result"),entry[@"count"]?:@0,entry[@"issues"]?:@0,
            [entry[@"cancelled"] boolValue]?SCL(@"common.yes"):SCL(@"common.no"),SCHistoryResultLabel(entry)];
        if([entry[@"metadataOnly"] boolValue])detail=[detail stringByAppendingFormat:@"\n%@",
            [NSString stringWithFormat:SCL(@"history.metadata_summary"),SizeText(entry[@"logicalBytes"]),SizeText(entry[@"allocatedBytes"])]];
        [rows addObject:@{@"name":name,@"category":SCCategoryHistory,@"status":time,
            @"path":[entry[@"path"] isKindOfClass:NSString.class]?entry[@"path"]:@"",
            @"detail":detail,@"bytes":entry[@"movedBytes"]?:@0}];
    }return rows;
}
- (void)exportHistory:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageHistory]||!self.historyValid||!self.filteredHistory.count)return;
    NSArray *entries=[self.filteredHistory copy];
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.export_history_title");a.informativeText=SCL(@"parity.export_history_message");
    NSButton *include=[NSButton checkboxWithTitle:SCL(@"parity.include_paths") target:nil action:NULL];
    include.state=NSControlStateValueOff;include.frame=NSMakeRect(0,0,400,26);a.accessoryView=include;
    [a addButtonWithTitle:SCL(@"parity.export")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        BOOL includePaths=include.state==NSControlStateValueOn;
        NSSavePanel *panel=[NSSavePanel savePanel];panel.allowedFileTypes=@[@"csv"];panel.nameFieldStringValue=@"SysClean-History.csv";
        [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse saved){
            if(saved!=NSModalResponseOK)return;
            NSString *error=nil;BOOL ok=SCExportHistoryCSV(entries,includePaths,panel.URL,&error);
            [self alert:SCL(@"parity.export_history") info:ok?SCL(@"parity.export_done"):(error?:SCL(@"parity.operation_failed"))];
        }];
    }];
}
- (void)historyMaintenance:(BOOL)clear{
    if(self.busy||![self.page isEqual:SCPageHistory]||!self.historyValid)return;
    NSAlert *a=[NSAlert new];a.messageText=clear?SCL(@"parity.clear_title"):SCL(@"parity.prune_title");
    a.informativeText=clear?SCL(@"parity.clear_message"):SCL(@"parity.prune_message");
    [a addButtonWithTitle:SCL(@"parity.delete_records")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *error=nil;NSUInteger removed=0;
        BOOL ok=clear?SCClearHistory(&error):SCPruneHistory90Days([NSDate date],&removed,&error);
        NSString *info=ok?(clear?SCL(@"parity.clear_done"):[NSString stringWithFormat:SCL(@"parity.prune_done"),(unsigned long)removed]):
            (error?:SCL(@"parity.operation_failed"));
        [self loadPage];[self alert:a.messageText info:info];
    }];
}
- (void)clearHistory:(id)sender{(void)sender;[self historyMaintenance:YES];}
- (void)pruneHistory:(id)sender{(void)sender;[self historyMaintenance:NO];}

- (void)loadCustomRuleRows{
    NSString *error=nil;self.customRules=SCLoadCustomRules(&error);self.customValid=self.customRules!=nil&&!error;
    NSMutableArray *rows=[NSMutableArray array];
    for(NSUInteger i=0;i<self.customRules.count;i++){
        NSDictionary *rule=self.customRules[i];
        NSString *detail=[NSString stringWithFormat:SCL(@"parity.custom_rule_details"),
            [rule[@"include"] componentsJoinedByString:@", "],[rule[@"exclude"] componentsJoinedByString:@", "],
            [rule[@"extensions"] componentsJoinedByString:@", "],rule[@"days"],rule[@"minBytes"],
            [rule[@"recursive"] boolValue]?SCL(@"common.yes"):SCL(@"common.no")];
        [rows addObject:@{@"name":rule[@"name"],@"path":rule[@"root"],@"category":SCCategoryCustomRule,
            @"status":[rule[@"enabled"] boolValue]?SCL(@"parity.custom_enabled"):SCL(@"parity.custom_disabled"),
            @"detail":detail,@"rule":rule,@"ruleIndex":@(i)}];
    }
    self.rows=rows;self.summary.stringValue=error?:SCL(@"parity.custom_note");
}
- (NSDictionary *)selectedCustomRuleRow{
    if(self.busy||self.customResults||![self.page isEqual:SCPageCustomRules]||!self.customValid)return nil;
    NSInteger selected=self.table.selectedRow;
    if(selected<0||selected>=(NSInteger)self.visible.count)return nil;
    NSDictionary *row=self.visible[selected];
    return [row[@"rule"] isKindOfClass:NSDictionary.class]?row:nil;
}
- (BOOL)persistCustomRules:(NSArray<NSDictionary *> *)rules{
    NSString *error=nil;
    if(!SCSaveCustomRules(rules,&error)){[self alert:SCL(@"page.custom_rules") info:error?:SCL(@"parity.operation_failed")];return NO;}
    SCTrashInvalidatePreview();[self loadPage];return YES;
}
- (NSArray<NSString *> *)commaValues:(NSString *)text{
    NSMutableArray *out=[NSMutableArray array];
    for(NSString *part in [text componentsSeparatedByString:@","]){
        NSString *value=[part stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if(value.length)[out addObject:value];
    }return out;
}
- (NSNumber *)unsignedValue:(NSString *)text{
    NSString *value=[text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(!value.length)return nil;
    NSCharacterSet *nonDigit=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    if([value rangeOfCharacterFromSet:nonDigit].location!=NSNotFound)return nil;
    uint64_t number=0;
    for(NSUInteger i=0;i<value.length;i++){
        uint64_t digit=[value characterAtIndex:i]-'0';
        if(number>(UINT64_MAX-digit)/10)return nil;
        number=number*10+digit;
    }return @(number);
}
- (void)editCustomRuleAtIndex:(NSNumber *)index existing:(NSDictionary *)old root:(NSURL *)root{
    NSAlert *a=[NSAlert new];a.messageText=index?SCL(@"parity.custom_edit"):SCL(@"parity.custom_add");
    a.informativeText=[NSString stringWithFormat:@"%@\n%@",root.path,SCL(@"parity.custom_form")];
    NSArray *labels=@[SCL(@"parity.custom_name"),SCL(@"parity.custom_includes"),SCL(@"parity.custom_excludes"),
        SCL(@"parity.custom_ext"),SCL(@"parity.custom_days"),SCL(@"parity.custom_bytes")];
    NSArray *values=@[old[@"name"]?:@"",old? [old[@"include"] componentsJoinedByString:@", "]:@"*",
        old? [old[@"exclude"] componentsJoinedByString:@", "]:@"",old? [old[@"extensions"] componentsJoinedByString:@", "]:@"",
        old?[old[@"days"] stringValue]:@"30",old?[old[@"minBytes"] stringValue]:@"0"];
    NSView *form=[[NSView alloc]initWithFrame:NSMakeRect(0,0,520,220)];NSMutableArray<NSTextField *> *fields=[NSMutableArray array];
    for(NSUInteger i=0;i<labels.count;i++){
        CGFloat y=185-i*27;NSTextField *label=Label(labels[i],12,NO);label.frame=NSMakeRect(0,y,160,22);
        NSTextField *field=[[NSTextField alloc]initWithFrame:NSMakeRect(160,y,355,23)];field.stringValue=values[i];
        field.accessibilityLabel=labels[i];[form addSubview:label];[form addSubview:field];[fields addObject:field];
    }
    NSButton *recursive=[NSButton checkboxWithTitle:SCL(@"parity.custom_recursive") target:nil action:NULL];
    recursive.frame=NSMakeRect(0,0,250,26);recursive.state=!old||[old[@"recursive"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
    NSButton *enabled=[NSButton checkboxWithTitle:SCL(@"parity.custom_enabled") target:nil action:NULL];
    enabled.frame=NSMakeRect(260,0,250,26);enabled.state=!old||[old[@"enabled"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
    [form addSubview:recursive];[form addSubview:enabled];a.accessoryView=form;
    [a addButtonWithTitle:SCL(@"ui.save")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSNumber *days=[self unsignedValue:fields[4].stringValue],*bytes=[self unsignedValue:fields[5].stringValue];
        if(!days||!bytes){[self alert:a.messageText info:SCL(@"parity.custom_form")];return;}
        NSDictionary *input=@{@"name":fields[0].stringValue,@"root":root.path,
            @"include":[self commaValues:fields[1].stringValue],@"exclude":[self commaValues:fields[2].stringValue],
            @"extensions":[self commaValues:fields[3].stringValue],@"days":days,@"minBytes":bytes,
            @"recursive":@(recursive.state==NSControlStateValueOn),@"enabled":@(enabled.state==NSControlStateValueOn)};
        NSString *error=nil;NSDictionary *rule=SCNormalizeCustomRule(input,&error);
        if(!rule){[self alert:a.messageText info:error?:SCL(@"parity.operation_failed")];return;}
        NSArray *current=SCLoadCustomRules(&error);
        if(!current||![current isEqual:self.customRules]){[self alert:a.messageText info:error?:SCL(@"parity.operation_failed")];[self loadPage];return;}
        NSMutableArray *changed=[current mutableCopy];
        if(index){NSUInteger i=index.unsignedIntegerValue;if(i>=changed.count)return;changed[i]=rule;}
        else [changed addObject:rule];
        [self persistCustomRules:changed];
    }];
}
- (void)addCustomRule:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageCustomRules]||!self.customValid||self.customResults)return;
    [self chooseDirectory:SCL(@"parity.custom_choose") initial:nil completion:^(NSURL *root){[self editCustomRuleAtIndex:nil existing:nil root:root];}];
}
- (void)editCustomRule:(id)sender{
    (void)sender;NSDictionary *row=[self selectedCustomRuleRow];if(!row)return;
    NSDictionary *rule=row[@"rule"];NSNumber *index=row[@"ruleIndex"];
    [self chooseDirectory:SCL(@"parity.custom_choose") initial:[NSURL fileURLWithPath:rule[@"root"] isDirectory:YES]
        completion:^(NSURL *root){[self editCustomRuleAtIndex:index existing:rule root:root];}];
}
- (void)removeCustomRule:(id)sender{
    (void)sender;NSDictionary *row=[self selectedCustomRuleRow];if(!row)return;
    NSArray *original=[self.customRules copy];NSUInteger index=[row[@"ruleIndex"] unsignedIntegerValue];
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.custom_remove_title");a.informativeText=SCL(@"parity.custom_remove_message");
    [a addButtonWithTitle:SCL(@"parity.remove_rule")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSArray *current=SCLoadCustomRules(NULL);if(![current isEqual:original]||index>=current.count){[self loadPage];return;}
        NSMutableArray *changed=[current mutableCopy];[changed removeObjectAtIndex:index];[self persistCustomRules:changed];
    }];
}
- (void)previewCustomRule:(id)sender{
    (void)sender;NSDictionary *row=[self selectedCustomRuleRow],*rule=row[@"rule"];
    if(![rule[@"enabled"] boolValue])return;
    [self chooseDirectory:SCL(@"parity.custom_choose") initial:[NSURL fileURLWithPath:rule[@"root"] isDirectory:YES] completion:^(NSURL *root){
        if(![root.path isEqual:rule[@"root"]]){[self alert:SCL(@"parity.custom_preview") info:SCL(@"parity.custom_scope_error")];return;}
        if(![SCLoadCustomRules(NULL) isEqual:self.customRules]){[self loadPage];return;}
        self.customResults=YES;self.activeCustomRule=rule;self.activeCustomRoot=root;
        [self startScanWithVerifiedDuplicates:NO];
    }];
}
- (void)backToCustomRules:(id)sender{(void)sender;if(!self.busy)[self loadPage];}
- (void)importCustomRules:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageCustomRules]||self.customResults||!self.customValid)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseFiles=YES;panel.canChooseDirectories=NO;
    panel.allowedFileTypes=@[@"json"];panel.allowsMultipleSelection=NO;panel.resolvesAliases=NO;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL.isFileURL)return;
        NSString *error=nil;NSData *data=nil;
        // Explicitly chosen import only. Reject nonregular, symlink, remote
        // and oversized objects; bounded nonblocking reads avoid special-file
        // stalls and the parser still validates the actual bytes.
        int fd=open(panel.URL.path.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd>=0){
            struct stat st,after;struct statfs fs;
            if(fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_size>=0&&st.st_size<=256*1024&&
                fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL)){
                NSMutableData *bytes=[NSMutableData data];uint8_t buffer[8192];BOOL complete=NO;
                while(bytes.length<=256*1024){
                    ssize_t n=read(fd,buffer,sizeof(buffer));
                    if(n<0&&errno==EINTR)continue;
                    if(n==0){complete=YES;break;}
                    if(n<0)break;[bytes appendBytes:buffer length:(NSUInteger)n];
                }
                if(complete&&bytes.length==(NSUInteger)st.st_size&&fstat(fd,&after)==0&&
                    after.st_dev==st.st_dev&&after.st_ino==st.st_ino&&after.st_size==st.st_size&&
                    after.st_mtimespec.tv_sec==st.st_mtimespec.tv_sec&&after.st_mtimespec.tv_nsec==st.st_mtimespec.tv_nsec)data=[bytes copy];
            }close(fd);
        }
        NSArray *rules=data?SCCustomRulesImportJSON(data,&error):nil;
        if(!rules){[self alert:SCL(@"parity.custom_import") info:error?:SCL(@"parity.custom_import_invalid")];return;}
        NSArray *original=[self.customRules copy];
        NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.custom_import_title");
        a.informativeText=[NSString stringWithFormat:SCL(@"parity.custom_import_message"),(unsigned long)rules.count];
        [a addButtonWithTitle:SCL(@"ui.save")];[a addButtonWithTitle:SCL(@"ui.cancel")];
        [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse confirmed){
            if(confirmed!=NSAlertFirstButtonReturn||![SCLoadCustomRules(NULL) isEqual:original])return;
            if([self persistCustomRules:rules])[self alert:SCL(@"parity.custom_import_title") info:SCL(@"parity.custom_import_done")];
        }];
    }];
}
- (void)exportCustomRules:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageCustomRules]||self.customResults||!self.customValid)return;
    NSString *error=nil;NSData *data=SCCustomRulesExportJSON(self.customRules,&error);
    if(!data){[self alert:SCL(@"parity.custom_export") info:error?:SCL(@"parity.operation_failed")];return;}
    NSSavePanel *panel=[NSSavePanel savePanel];panel.allowedFileTypes=@[@"json"];panel.nameFieldStringValue=@"SysClean-Rules.json";panel.message=SCL(@"parity.custom_export_warning");
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL.isFileURL)return;
        BOOL ok=[data writeToURL:panel.URL options:NSDataWritingWithoutOverwriting error:NULL];
        [self alert:SCL(@"parity.custom_export") info:ok?SCL(@"parity.custom_export_done"):SCL(@"parity.operation_failed")];
    }];
}
- (void)addProtection:(id)sender{
    (void)sender;NSArray *current=SCLoadProtections();if(!current){[self alert:SCL(@"ui.protection.list.unreadable") info:SCL(@"ui.damaged.protection.settings.cannot.be.overwritten")];return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.add.protection");
    a.informativeText=[NSString stringWithFormat:@"%@\n%@",SCL(@"ui.enter.an.absolute.file.or.directory.path"),SCL(@"history.parity.protection.ext_help")];
    NSTextField *input=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,470,26)];input.placeholderString=SCL(@"history.parity.protection.ext_example");a.accessoryView=input;
    [a addButtonWithTitle:SCL(@"ui.add")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *s=[input.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if([s hasPrefix:@"/"])s=s.stringByStandardizingPath;
        if(!SCValidProtection(s)||current.count>=256){[self alert:SCL(@"ui.invalid.protection.entry") info:SCL(@"ui.enter.a.valid.absolute.path.or.bundle")];return;}
        if(![current containsObject:s])SCSaveProtections([current arrayByAddingObject:s]);[self loadPage];
    }];
}
- (void)removeProtection:(id)sender{
    (void)sender;NSInteger idx=self.table.selectedRow;if(idx<0||idx>=(NSInteger)self.visible.count)return;
    NSString *value=self.visible[idx][@"protection"];NSArray *all=SCLoadProtections();if(!value||!all)return;
    NSMutableArray *p=[all mutableCopy];[p removeObject:value];SCSaveProtections(p);[self loadPage];
}
- (void)options:(id)sender{
    (void)sender;NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.analysis.parameters");
    a.informativeText=SCL(@"ui.enter.two.integers.in.mib.each.between");
    NSTextField *t=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,300,26)];t.stringValue=[NSString stringWithFormat:@"%lu,%lu",(unsigned long)self.largeMB,(unsigned long)self.dupMB];a.accessoryView=t;
    [a addButtonWithTitle:SCL(@"ui.save")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse r){
        if(r!=NSAlertFirstButtonReturn)return;NSArray *parts=[t.stringValue componentsSeparatedByString:@","];
        if(parts.count!=2){[self alert:SCL(@"ui.invalid.parameters") info:SCL(@"ui.two.integers.are.required")];return;}
        NSInteger values[2];for(int i=0;i<2;i++){NSScanner *s=[NSScanner scannerWithString:parts[i]];
            if(![s scanInteger:&values[i]]||!s.isAtEnd||values[i]<1||values[i]>102400){[self alert:SCL(@"ui.invalid.parameters") info:SCL(@"ui.enter.integers.between.1.and.102400")];return;}}
        self.largeMB=values[0];self.dupMB=values[1];
        NSUserDefaults *u=NSUserDefaults.standardUserDefaults;[u setInteger:values[0] forKey:@"SCLargeMB"];[u setInteger:values[1] forKey:@"SCDuplicateMB"];[self loadPage];
    }];
}
- (BOOL)canChangeLanguage {
    return !self.busy && self.window.attachedSheet==nil;
}
- (BOOL)changeLanguagePreference:(NSString *)preference {
    if(![self canChangeLanguage]||![SCLanguageChoices() containsObject:preference])return NO;
    if([preference isEqual:SCLanguagePreference()])return YES;
    SCTrashInvalidatePreview();[self.selection removeAllObjects];
    if(!SCSetLanguagePreference(preference))return NO;
    // Rebuild native labels, table headers, search, controls, and all settings/
    // history display from stable machine IDs. Do not reuse old-locale scan
    // snapshots or selection. No automatic new scan is triggered.
    self.rows=@[];self.visible=@[];self.diagnostics=@[];self.broadSummary=nil;

    for(NSView *v in [self.window.contentView.subviews copy])[v removeFromSuperview];
    [self setupViews];
    if(![Pages() containsObject:self.page])self.page=SCPageOverview;
    [self refreshNavigation];
    [self loadPage];
    // Locale rebuild replaces the content tree; request redraw and layout
    // for both isolated panes before the next native display.
    self.rightPane.needsDisplay=YES;self.sidebar.needsDisplay=YES;
    [self.window.contentView setNeedsLayout:YES];[self.window.contentView layoutSubtreeIfNeeded];
    [self.window displayIfNeeded];
    if(![self.page isEqual:SCPageHistory])self.details.string=SCL(@"language.results_reset");
    return YES;
}
- (void)languageChoice:(NSPopUpButton *)sender {
    NSString *choice=sender.selectedItem.representedObject;
    if([self changeLanguagePreference:choice])return;
    for(NSMenuItem *item in sender.itemArray)if([item.representedObject isEqual:SCLanguagePreference()])[sender selectItem:item];
    [self alert:SCL(@"common.language") info:SCL(@"language.unavailable")];
}
- (void)windowWillClose:(NSNotification *)n{(void)n;[self.token cancel];}
@end
