#import "SCLocalization.h"
#import "SCLanguage.h"
#import "SCStorageWindowController.h"
#import "SCScanEngine.h"
#import "SCMetadataAnalyzer.h"
#import "SCVolumeUsageView.h"
#import "SCVolumeUsage.h"
#import "SCVolumeSnapshots.h"
#import "SCDeveloperInventory.h"
#import "SCDeveloperResources.h"
#import "SCMigrationPlan.h"
#import "SCMigrationCopyPanel.h"
#import "SCCustomRules.h"
#import "SCInspection.h"
#import "SCPackageInventory.h"
#import "SCUserAppActionController.h"
#import "SCManagementInspector.h"
#import "SCSystemStorageDiagnostics.h"
#import "SCExtraDiagnostics.h"
#import "SCExtraDiagnosticsPanel.h"
#import "SCStorage.h"
#import "SCPreferencesOperations.h"
#import "SCTrashPlan.h"
#import <sys/mount.h>
#import <QuartzCore/QuartzCore.h>
#import <stdint.h>
#import <math.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>

static NSArray<NSString *> *Pages(void){
    return @[SCPageOverview,SCPageCleanup,SCPageSpace,SCPageLarge,SCPageDuplicates,SCPageApplications,SCPageStartup,SCPageSystem,SCPageHistory,SCPageSettings,SCPageDeveloper,SCPageMigration,SCPageCustomRules];
}
static BOOL BroadPage(NSString *p){return [@[SCPageSpace,SCPageLarge,SCPageDuplicates] containsObject:p?:@""];}
static BOOL ReviewPage(NSString *p){return [@[SCPageCleanup,SCPageLarge,SCPageDuplicates,SCPageCustomRules,SCPageDeveloper] containsObject:p?:@""];}
static NSString *SizeText(NSNumber *num){
    return SCFormatBytes(num);
}
static NSString *SignedSize(NSNumber *number){
    long long d=number.longLongValue;uint64_t n=d<0?(uint64_t)(-(d+1))+1:(uint64_t)d;
    return [NSString stringWithFormat:@"%@%@",d<0?@"−":@"+",SizeText(@(n))];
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
// Isolate natural toolbar widths from window minimum-size calculation.
// A wide localized row remains fully accessible using native horizontal
// scrolling, instead of forcing the window wider or detaching actions.
@interface SCToolbarScroll : NSScrollView
@property(nonatomic,strong) NSStackView *row;
- (void)refreshRow;
@end
@implementation SCToolbarScroll
- (NSSize)intrinsicContentSize{return NSMakeSize(NSViewNoIntrinsicMetric,NSViewNoIntrinsicMetric);}
- (instancetype)initWithRow:(NSStackView *)row {
    if((self=[super initWithFrame:NSZeroRect])){
        self.row=row;self.borderType=NSNoBorder;self.drawsBackground=NO;
        self.hasHorizontalScroller=YES;self.hasVerticalScroller=NO;
        self.autohidesScrollers=YES;self.scrollerStyle=NSScrollerStyleOverlay;
        row.translatesAutoresizingMaskIntoConstraints=YES;row.autoresizingMask=NSViewNotSizable;
        self.documentView=row;
    }return self;
}
- (void)refreshRow {
    self.hidden=self.row.hidden;
    if(self.hidden)return;
    [self.row layoutSubtreeIfNeeded];
    NSSize fitting=self.row.fittingSize;
    CGFloat width=MAX(1,ceil(fitting.width));
    CGFloat height=MAX(1,ceil(fitting.height));
    [self.row setFrame:NSMakeRect(0,0,width,height)];
    [self.row layoutSubtreeIfNeeded];
    [self.contentView scrollToPoint:NSZeroPoint];[self reflectScrolledClipView:self.contentView];
}
@end

static NSScrollView *Scroll(NSView *doc,BOOL horizontal){
    NSScrollView *s=[NSScrollView new];s.documentView=doc;s.hasVerticalScroller=YES;s.hasHorizontalScroller=horizontal;
    s.autohidesScrollers=YES;s.borderType=NSBezelBorder;s.drawsBackground=YES;s.backgroundColor=NSColor.controlBackgroundColor;return s;
}
@interface SCStorageWindowController ()
@property(nonatomic,strong) NSView *sidebar;
@property(nonatomic,strong) NSView *rightPane;
@property(nonatomic,copy) NSArray<SCToolbarScroll *> *toolbarScrolls;
@property(nonatomic,strong) NSView *toolbarContainer;
@property(nonatomic,strong) NSScrollView *tableScroll;
@property(nonatomic,strong) NSScrollView *detailScroll;
- (void)layoutRightPane;
@property(nonatomic,copy) NSArray<SCNavigationButton *> *navigationButtons;
@property(nonatomic,strong) NSTableView *table;
@property(nonatomic,strong) NSTextField *heading;
@property(nonatomic,strong) NSTextField *summary;
@property(nonatomic,strong) SCVolumeUsageView *volumeUsage;
@property(nonatomic) CGFloat volumeUsageHeight;
@property(nonatomic) CGFloat volumeUsageGap;
@property(nonatomic,strong) SCObservedUsageView *observedUsage;
@property(nonatomic) CGFloat observedHeight;
@property(nonatomic) CGFloat observedGap;
@property(nonatomic,strong) NSSearchField *search;
@property(nonatomic,strong) NSButton *scan;
@property(nonatomic,strong) NSButton *cancel;
@property(nonatomic,strong) NSButton *locate;
@property(nonatomic,strong) NSButton *preview;
@property(nonatomic,strong) NSButton *trash;
@property(nonatomic,strong) NSButton *add;
@property(nonatomic,strong) NSButton *remove;
@property(nonatomic,strong) NSButton *options;
@property(nonatomic,strong) NSButton *preferencesOperations;
@property(nonatomic,strong) NSButton *protectSelectedPath;
@property(nonatomic,strong) NSButton *developerCacheScan;
@property(nonatomic) BOOL developerCacheMode;
@property(nonatomic,strong) NSButton *scopeButton;
@property(nonatomic,strong) NSButton *volumeButton;
@property(nonatomic,strong) NSButton *accessButton;
@property(nonatomic,strong) NSButton *verifyDuplicates;
@property(nonatomic,strong) NSButton *saveSnapshot;
@property(nonatomic,strong) NSButton *compareSnapshot;
@property(nonatomic,strong) NSButton *migrationSourceButton;
@property(nonatomic,strong) NSButton *migrationDestinationButton;
@property(nonatomic,strong) NSButton *migrationGuideButton;
@property(nonatomic,strong) NSButton *migrationCopyButton;
@property(nonatomic,strong) NSButton *osGuideButton;
@property(nonatomic,strong) NSButton *extraDiagnosticsButton;
@property(nonatomic,strong) NSButton *customAdd;
@property(nonatomic,strong) NSButton *customEdit;
@property(nonatomic,strong) NSButton *customRemove;
@property(nonatomic,strong) NSButton *customImport;
@property(nonatomic,strong) NSButton *customExport;
@property(nonatomic,strong) NSButton *customBack;
@property(nonatomic,strong) NSButton *historyExport;
@property(nonatomic,strong) NSButton *historyPrune;
@property(nonatomic,strong) NSButton *historyClear;
@property(nonatomic,strong) NSButton *historyAcknowledge;
@property(nonatomic,strong) NSPopUpButton *historyPeriod;
@property(nonatomic,strong) NSStackView *scopeToolbar;
@property(nonatomic,strong) NSStackView *extraToolbar;
@property(nonatomic,copy) NSDictionary *spaceSnapshot;
@property(nonatomic,copy) NSArray<NSString *> *spaceParts;
@property(nonatomic,copy) NSDictionary *spaceBranch;
@property(nonatomic,strong) NSButton *spaceOpen;
@property(nonatomic,strong) NSButton *spaceUp;
@property(nonatomic,strong) NSButton *spaceTrend;
@property(nonatomic,strong) NSButton *spaceDetails;
@property(nonatomic,strong) NSPopUpButton *spaceBreadcrumb;
@property(nonatomic,strong) NSStackView *spaceNavigationToolbar;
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
@implementation SCStorageWindowController
- (instancetype)init {
    NSWindow *w=[[NSWindow alloc]initWithContentRect:NSMakeRect(0,0,1080,700)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    if((self=[super initWithWindow:w])){
        w.title=@"SysClean Mac";w.contentMinSize=NSMakeSize(900,560);w.delegate=self;
        w.opaque=YES;w.backgroundColor=NSColor.windowBackgroundColor;
        w.contentView=[[NSView alloc] initWithFrame:w.contentView.bounds];
        w.contentView.wantsLayer=YES;w.contentView.layer.masksToBounds=YES;
        self.page=SCPageOverview;self.selection=[NSMutableSet set];self.rows=@[];self.visible=@[];self.diagnostics=@[];
        NSInteger l=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCLargeMB"];
        NSInteger d=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCDuplicateMB"];
        self.largeMB=l>=1&&l<=102400?l:100;self.dupMB=d>=1&&d<=102400?d:1;
        [self setupViews];[self refreshNavigation];
        [self loadPage];[w center];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refreshLanguage:) name:SCLanguageDidChangeNotification object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refreshProtections:) name:SCProtectionDidChangeNotification object:nil];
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
    self.preferencesOperations=Button(SCL(@"prefs.title"),self,@selector(showPreferencesOperations:));
    self.protectSelectedPath=Button(SCL(@"prefs.protect_path"),self,@selector(protectSelectedPath:));
    self.developerCacheScan=Button(SCL(@"cache.expanded.scan"),self,@selector(scanDeveloperCaches:));
    __weak SCStorageWindowController *weakSelf=self;
    self.observedUsage.directorySelected=^(NSArray<NSString *> *parts){[weakSelf drillSpaceFolder:parts];};
    self.volumeUsage.recordsRefreshed=^(NSArray<NSDictionary *> *records,BOOL partial){
        SCStorageWindowController *owner=weakSelf;if([owner.page isEqual:SCPageOverview])[owner setOverviewRecords:records partial:partial];
    };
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
    self.spaceTrend=Button(SCL(@"space.trend.action"),self,@selector(showSpaceTrend:));
    self.spaceDetails=Button(SCL(@"space.details.action"),self,@selector(showSpaceDetails:));
    self.spaceOpen=Button(SCL(@"space.tree.open"),self,@selector(openSpaceFolder:));
    self.spaceUp=Button(SCL(@"space.tree.up"),self,@selector(upSpaceFolder:));
    self.spaceBreadcrumb=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    self.spaceBreadcrumb.target=self;self.spaceBreadcrumb.action=@selector(spaceBreadcrumbChanged:);
    self.spaceBreadcrumb.accessibilityLabel=SCL(@"space.tree.breadcrumb");
    self.spaceBreadcrumb.cell.lineBreakMode=NSLineBreakByTruncatingMiddle;
    [self.spaceBreadcrumb.widthAnchor constraintLessThanOrEqualToConstant:400].active=YES;
    self.migrationSourceButton=Button(SCL(@"parity.choose_source"),self,@selector(chooseMigrationSource:));
    self.migrationDestinationButton=Button(SCL(@"parity.choose_destination"),self,@selector(chooseMigrationDestination:));
    self.migrationGuideButton=Button(SCL(@"parity.show_guide"),self,@selector(showMigrationGuide:));
    self.migrationCopyButton=Button(SCL(@"migration.copy.panel_start"),self,@selector(showMigrationCopy:));
    self.osGuideButton=Button(SCL(@"parity.manage_in_macos"),self,@selector(showOSGuidance:));
    self.extraDiagnosticsButton=Button(SCL(@"extra.title"),self,@selector(showExtraDiagnostics:));
    self.customAdd=Button(SCL(@"parity.custom_add"),self,@selector(addCustomRule:));
    self.customEdit=Button(SCL(@"parity.custom_edit"),self,@selector(editCustomRule:));
    self.customRemove=Button(SCL(@"parity.custom_remove"),self,@selector(removeCustomRule:));
    self.customImport=Button(SCL(@"parity.custom_import"),self,@selector(importCustomRules:));
    self.customExport=Button(SCL(@"parity.custom_export"),self,@selector(exportCustomRules:));
    self.customBack=Button(SCL(@"parity.custom_back"),self,@selector(backToCustomRules:));
    self.historyExport=Button(SCL(@"parity.export_history"),self,@selector(exportHistory:));
    self.historyPrune=Button(SCL(@"parity.prune_history"),self,@selector(pruneHistory:));
    self.historyClear=Button(SCL(@"parity.clear_history"),self,@selector(clearHistory:));
    self.historyAcknowledge=Button(SCL(@"journal.review_action"),self,@selector(acknowledgeHistory:));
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
    NSStackView *primary=[NSStackView stackViewWithViews:@[self.scan,self.cancel,self.locate,self.preview,self.add,self.remove,self.options,self.osGuideButton,self.extraDiagnosticsButton,self.customBack,self.protectSelectedPath,self.developerCacheScan,self.spinner]];
    self.scopeToolbar=[NSStackView stackViewWithViews:@[self.scopeButton,self.volumeButton,self.accessButton,self.verifyDuplicates,self.migrationSourceButton,self.migrationDestinationButton,self.migrationGuideButton,self.migrationCopyButton,self.languageLabel,self.languagePopup,self.historyPeriod]];
    self.extraToolbar=[NSStackView stackViewWithViews:@[self.saveSnapshot,self.compareSnapshot,self.spaceTrend,self.spaceDetails,self.customAdd,self.customEdit,self.customRemove,self.customImport,self.customExport,self.historyExport,self.historyPrune,self.historyClear,self.historyAcknowledge,self.preferencesOperations]];
    self.spaceNavigationToolbar=[NSStackView stackViewWithViews:@[self.spaceUp,self.spaceBreadcrumb,self.spaceOpen]];
    for(NSStackView *row in @[primary,self.scopeToolbar,self.extraToolbar,self.spaceNavigationToolbar]){
        row.detachesHiddenViews=YES;row.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        row.spacing=5;row.alignment=NSLayoutAttributeCenterY;
        row.distribution=NSStackViewDistributionGravityAreas;
    }
    NSMutableArray<SCToolbarScroll *> *toolbarScrolls=[NSMutableArray array];
    for(NSStackView *row in @[primary,self.scopeToolbar,self.spaceNavigationToolbar,self.extraToolbar]){
        SCToolbarScroll *clip=[[SCToolbarScroll alloc] initWithRow:row];
        [toolbarScrolls addObject:clip];
    }
    self.toolbarScrolls=[toolbarScrolls copy];
    self.toolbarContainer=[[NSView alloc]initWithFrame:NSZeroRect];
    for(SCToolbarScroll *clip in self.toolbarScrolls){
        clip.translatesAutoresizingMaskIntoConstraints=YES;
        [self.toolbarContainer addSubview:clip];
    }
    self.table=[NSTableView new];self.table.backgroundColor=NSColor.controlBackgroundColor;self.table.delegate=self;self.table.dataSource=self;self.table.rowHeight=28;
    self.table.target=self;self.table.doubleAction=@selector(tableDoubleClicked:);self.table.usesAlternatingRowBackgroundColors=YES;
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
    self.tableScroll=scroll;self.detailScroll=detailScroll;
    NSArray *views=@[self.heading,self.summary,self.volumeUsage,self.observedUsage,self.toolbarContainer,self.search,scroll,detailScroll];
    // Size the outer page from its actual pane bounds. Only native controls'
    // internal layout is driven by Auto Layout. In particular, a scroll view's
    // full document (wide tables/localized actions) cannot increase the
    // content-window's minimum width. The scrollable documents retain their
    // natural size and are not truncated to make the window fit.
    for(NSView *v in views){v.translatesAutoresizingMaskIntoConstraints=YES;[right addSubview:v];}
    self.volumeUsageHeight=0;self.volumeUsageGap=0;self.observedHeight=0;self.observedGap=0;
    [self layoutRightPane];
}
- (void)layoutRightPane{
    if(!self.rightPane||!self.tableScroll||!self.detailScroll)return;
    NSRect bounds=self.rightPane.bounds;
    CGFloat width=MAX(0,NSWidth(bounds)-30),height=NSHeight(bounds);
    BOOL compact=height<=600;
    __block CGFloat top=height-16;
    void (^place)(NSView *,CGFloat,CGFloat)=^(NSView *v,CGFloat h,CGFloat gap){
        top-=gap+h;v.frame=NSMakeRect(15,top,width,h);
    };
    place(self.heading,28,0);
    // Single-line compact summaries must not reserve a second line that
    // would otherwise take away a visible result row. Keep wrapped text
    // up to the same two-line limit as the full-size layout.
    CGFloat summaryHeight=34;
    if(compact){
        NSSize measured=[self.summary.cell cellSizeForBounds:NSMakeRect(0,0,width,34)];
        summaryHeight=MIN(34,MAX(18,ceil(measured.height)));
    }
    place(self.summary,summaryHeight,compact?6:8);
    CGFloat volumeHeight=self.volumeUsageHeight;
    if(compact&&volumeHeight>120)volumeHeight=120;
    place(self.volumeUsage,volumeHeight,self.volumeUsageGap);
    CGFloat observed=self.observedHeight;
    if(compact&&observed>120)observed=120;
    place(self.observedUsage,observed,self.observedGap);
    NSUInteger rows=0;
    for(SCToolbarScroll *clip in self.toolbarScrolls)if(!clip.hidden)rows++;
    CGFloat rowHeight=compact?28:32;
    CGFloat toolbarHeight=rows?rowHeight*rows+3*(rows-1):0;
    place(self.toolbarContainer,toolbarHeight,10);
    CGFloat toolY=toolbarHeight;
    for(SCToolbarScroll *clip in self.toolbarScrolls){
        if(clip.hidden){clip.frame=NSZeroRect;continue;}
        toolY-=rowHeight;clip.frame=NSMakeRect(0,toolY,width,rowHeight);toolY-=3;
    }
    place(self.search,24,8);
    // Retain a scrollable detail pane even in compact mode. The chart and
    // controls keep their useful sizes; the table occupies remaining space.
    CGFloat detailHeight=compact?40:118;
    CGFloat listTop=top-8,listBottom=14+detailHeight+8;
    self.tableScroll.frame=NSMakeRect(15,listBottom,width,MAX(0,listTop-listBottom));
    self.detailScroll.frame=NSMakeRect(15,14,width,detailHeight);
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
- (BOOL)openPageIdentifier:(NSString *)identifier {
    NSUInteger idx=[Pages() indexOfObject:identifier];
    if(idx==NSNotFound||self.busy||self.window.attachedSheet)return NO;
    return [self selectPageAtIndex:idx];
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
    if([self.page isEqual:SCPageDeveloper]&&!self.developerCacheMode)return NO;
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
    BOOL developer=[self.page isEqual:SCPageDeveloper];
    BOOL customList=custom&&!self.customResults,review=ReviewPage(self.page)&&!customList&&(!dup||self.verifiedScan)&&(!developer||self.developerCacheMode);
    BOOL app=[self.page isEqual:SCPageApplications],startup=[self.page isEqual:SCPageStartup],system=[self.page isEqual:SCPageSystem];
    BOOL selected=self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.visible.count;
    self.scan.hidden=settings||history||(custom&&self.customResults);
    self.scan.title=developer?SCL(@"cache.expanded.inventory"):(overview?SCL(@"ui.refresh"):(customList?SCL(@"parity.custom_preview"):SCL(@"ui.scan")));
    self.developerCacheScan.hidden=!developer;self.developerCacheScan.enabled=!self.busy;
    self.scan.enabled=!self.busy&&(!broad||self.broadRoot!=nil)&&
        (!migration||(self.migrationSource&&self.migrationDestination))&&
        (!customList||(self.customValid&&selected&&[self.visible[self.table.selectedRow][@"rule"][@"enabled"] boolValue]));
    self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||overview||history||migration||customList||[self.page isEqual:SCPageDeveloper];
    self.locate.enabled=!self.busy&&selected;
    self.preview.hidden=!review;self.preview.title=SCL(@"parity.review_trash");
    self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;self.trash.hidden=YES;
    self.add.hidden=!settings;self.remove.hidden=!settings;self.options.hidden=!settings;
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&selected&&self.visible[self.table.selectedRow][@"protection"]!=nil;self.options.enabled=!self.busy;
    self.preferencesOperations.hidden=!settings;self.preferencesOperations.enabled=!self.busy;
    self.protectSelectedPath.hidden=!(broad||review||app||startup);
    self.protectSelectedPath.enabled=!self.busy&&selected&&[self.visible[self.table.selectedRow][@"path"] hasPrefix:@"/"];
    self.scopeButton.hidden=!(broad||cleanup);self.volumeButton.hidden=!broad;self.accessButton.hidden=!broad;
    self.scopeButton.title=cleanup?SCBilingual(@"选择文件或目录…",@"Choose File or Folder…"):SCL(@"ui.scope.choose");
    self.scopeButton.enabled=!self.busy;self.volumeButton.enabled=!self.busy;self.accessButton.enabled=!self.busy;
    self.verifyDuplicates.hidden=!dup;self.verifyDuplicates.enabled=!self.busy&&self.broadRoot!=nil;
    self.saveSnapshot.hidden=!space;self.compareSnapshot.hidden=!space;self.spaceTrend.hidden=!space;
    self.spaceDetails.hidden=!space;self.spaceDetails.enabled=!self.busy&&self.spaceBranch!=nil;
    BOOL completeSnapshot=self.spaceSnapshot!=nil&&![self.spaceSnapshot[@"partial"] boolValue]&&[self.spaceSnapshot[@"hasBirthTime"] boolValue];
    self.saveSnapshot.enabled=!self.busy&&self.spaceSnapshot!=nil;
    self.compareSnapshot.enabled=!self.busy&&completeSnapshot;self.spaceTrend.enabled=!self.busy&&completeSnapshot;
    self.spaceNavigationToolbar.hidden=!space||self.spaceBranch==nil;
    self.spaceBreadcrumb.enabled=!self.busy&&self.spaceBranch!=nil;
    self.spaceUp.enabled=!self.busy&&self.spaceParts.count>0;
    self.spaceOpen.enabled=!self.busy&&space&&self.spaceBranch&&selected&&[self.visible[self.table.selectedRow][@"category"] isEqual:SCCategoryDirectory];
    self.migrationSourceButton.hidden=!migration;self.migrationDestinationButton.hidden=!migration;self.migrationGuideButton.hidden=!migration;
    self.migrationSourceButton.enabled=!self.busy;self.migrationDestinationButton.enabled=!self.busy;self.migrationGuideButton.enabled=!self.busy&&self.migrationGuide.count>0;
    self.migrationCopyButton.hidden=!migration;self.migrationCopyButton.enabled=!self.busy&&self.migrationSource!=nil&&self.migrationDestination!=nil;
    BOOL resourceSelected=developer&&!self.developerCacheMode&&selected&&[self.visible[self.table.selectedRow][@"resourceKind"] length];
    self.osGuideButton.hidden=!(app||startup||system||resourceSelected);self.osGuideButton.enabled=!self.busy;
    self.osGuideButton.title=resourceSelected?(self.visible[self.table.selectedRow][@"actionLabel"]?:SCL(@"parity.manage_in_macos")):SCL(@"parity.manage_in_macos");
    self.extraDiagnosticsButton.hidden=!system;self.extraDiagnosticsButton.enabled=!self.busy;
    self.languagePopup.hidden=!settings;self.languageLabel.hidden=!settings;self.languagePopup.enabled=!self.busy;
    self.customAdd.hidden=!customList;self.customEdit.hidden=!customList;self.customRemove.hidden=!customList;
    self.customImport.hidden=!customList;self.customExport.hidden=!customList;self.customBack.hidden=!(custom&&self.customResults);
    self.customAdd.enabled=!self.busy&&self.customValid;self.customEdit.enabled=!self.busy&&self.customValid&&selected;
    self.customRemove.enabled=!self.busy&&self.customValid&&selected;self.customImport.enabled=!self.busy&&self.customValid;
    self.customExport.enabled=!self.busy&&self.customValid&&self.customRules.count>0;self.customBack.enabled=!self.busy;
    self.historyPeriod.hidden=!history;self.historyExport.hidden=!history;self.historyPrune.hidden=!history;self.historyClear.hidden=!history;
    self.historyPeriod.enabled=self.historyValid;self.historyExport.enabled=self.historyValid&&self.filteredHistory.count>0;
    BOOL unresolved=NO;for(NSDictionary *r in self.historyRecords)if(SCTrashJournalNeedsReview(r)){unresolved=YES;break;}
    self.historyPrune.enabled=self.historyValid&&self.historyRecords.count>0;self.historyClear.enabled=self.historyValid&&self.historyRecords.count>0&&!unresolved;
    self.historyAcknowledge.hidden=!history;
    self.historyAcknowledge.enabled=!self.busy&&self.historyValid&&selected&&
        SCTrashJournalNeedsReview(self.visible[self.table.selectedRow][@"journalRecord"]);
    self.scopeToolbar.hidden=!(broad||migration||settings||history);
    self.extraToolbar.hidden=!(space||customList||history||settings);
    for(SCToolbarScroll *clip in self.toolbarScrolls)[clip refreshRow];
    [self.table tableColumnWithIdentifier:@"pick"].hidden=!review;
    if(self.busy)self.summary.stringValue=SCL(@"ui.reading.in.the.background.cancel.at.any");
    else if(cleanup&&self.rows.count)self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.observed.lu.skips.errors.lu.selected.lu"),
        (unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,
        self.partial?SCL(@"parity.partial_readonly"):SCL(@"parity.preview_ready")];
    [self layoutRightPane];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.visible.count){
        NSDictionary *r=self.visible[idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
         r[@"name"]?:@"",r[@"path"]?:@"",r[@"detail"]?:@"",r[@"status"]?:@""];
    }else {
        NSString *base=SCL(@"ui.read.only.tool.unknown.areas.are.not");
        if([self.page isEqual:SCPageDeveloper])base=SCL(self.developerCacheMode?@"cache.expanded.mode_note":@"parity.developer_note");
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
    self.verifiedScan=NO;[self resetSpaceView];self.developerCacheMode=NO;self.customResults=NO;self.activeCustomRule=nil;self.activeCustomRoot=nil;
    self.migrationGuide=nil;
    self.heading.stringValue=SCPageLabel(self.page);self.search.stringValue=@"";[self updateSearchPrompt];
    BOOL overview=[self.page isEqual:SCPageOverview];
    BOOL showUsage=overview||[self.page isEqual:SCPageLarge];
    [self.table tableColumnWithIdentifier:@"bytes"].title=SCL(overview?@"volume.overview.total":@"ui.logical.size");
    [self.table tableColumnWithIdentifier:@"allocated"].title=SCL(overview?@"volume.overview.available":@"ui.allocated.size");
    self.volumeUsage.hidden=!showUsage;self.volumeUsageHeight=showUsage?126:0;
    self.volumeUsageGap=showUsage?8:0;
    [self hideObservedUsage];
#ifndef SC_I18N_TESTING
    if(showUsage&&!overview)[self.volumeUsage refreshForScopePath:self.broadRoot.path];
#endif
    self.summary.stringValue=SCL(@"ui.click.scan.to.inspect.the.permitted.scope");
    if([self.page isEqual:SCPageSettings]){
        NSArray *p=SCLoadSavedProtections();NSMutableArray *rows=[NSMutableArray array];
        for(NSString *s in p){[rows addObject:@{@"name":s,@"path":[s hasPrefix:@"/"]?s:@"",
            @"category":SCCategoryProtection,@"status":SCL(@"ui.protected"), @"detail":SCL(@"ui.protection.takes.precedence.protected.paths.and.intersecting"),@"protection":s}];}
        for(NSString *s in SCSessionIgnoredPaths()){
            [rows addObject:@{@"name":s,@"path":s,@"category":SCCategoryProtection,@"status":SCL(@"prefs.ignore_session"),@"detail":SCL(@"prefs.path_added")}];
        }
        if(!p)self.summary.stringValue=SCL(@"ui.protection.settings.are.damaged.scanning.stopped.restore");
        else self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.user.protections.lu.large.files.lu.mib"),(unsigned long)p.count,(unsigned long)self.largeMB,(unsigned long)self.dupMB];
        self.rows=rows;
    }else if([self.page isEqual:SCPageHistory]){
        NSString *error=nil;self.historyRecords=SCReadHistory(&error);self.historyValid=self.historyRecords!=nil&&!error;
        self.filteredHistory=self.historyRecords?:@[];
        NSUInteger unresolved=0;
        for(NSDictionary *record in self.historyRecords)if(SCTrashJournalNeedsReview(record))unresolved++;
        self.summary.stringValue=error?error:(unresolved?[NSString stringWithFormat:SCL(@"journal.overview_warning"),(unsigned long)unresolved]:
            SCL(@"ui.ordinary.scans.save.only.a.summary.confirmed"));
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
        self.summary.stringValue=SCL(@"volume.overview.note");
        [self showOverview];
    }
    [self filter:nil];[self updateControls];
}
- (void)setOverviewRecords:(NSArray<NSDictionary *> *)records partial:(BOOL)partial{
    self.rows=SCVolumeOverviewRows(records);
    if(!self.rows.count)self.rows=@[@{@"name":SCL(@"volume.no_mounts"),@"status":SCL(@"ui.unknown"),@"detail":SCL(@"volume.no_capacity")}];
    self.summary.stringValue=partial?SCL(@"volume.overview.partial_note"):SCL(@"volume.overview.note");
#ifndef SC_I18N_TESTING
        // Read only the private history, not the source/Trash paths. Missing
        // evidence must never be shown as a successful or safe prior move.
        NSString *error=nil;NSArray *unresolved=SCTrashJournalUnresolved(&error);
        if(error||!unresolved){
            self.summary.stringValue=SCL(@"journal.overview_unknown");
        }else if(unresolved.count){
            self.summary.stringValue=[NSString stringWithFormat:SCL(@"journal.overview_warning"),(unsigned long)unresolved.count];
        }
#endif
    [self filter:nil];
}
- (void)showOverview{
#ifndef SC_I18N_TESTING
    [self.volumeUsage refreshForScopePath:@"/"];
#else
    // Screenshot/test fixture supplies explicit synthetic volume records.
    [self setOverviewRecords:@[] partial:YES];
#endif
}
- (void)chooseScope:(id)sender {
    (void)sender;
    BOOL cleanup=[self.page isEqual:SCPageCleanup];if(self.busy||(!BroadPage(self.page)&&!cleanup))return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=cleanup;
    panel.allowsMultipleSelection=NO;panel.canCreateDirectories=NO;panel.resolvesAliases=NO;
    panel.showsHiddenFiles=YES;panel.title=cleanup?SCBilingual(@"选择文件或目录",@"Choose File or Folder"):SCL(@"ui.scope.select_title");
    panel.prompt=SCL(@"ui.scope.select_prompt");panel.message=cleanup?SCBilingual(@"选择本地普通文件或目录，不依赖缓存规则。",@"Choose an ordinary local file or folder, without a cache rule."):SCL(@"ui.scope.select_message");
    panel.directoryURL=self.broadRoot?:[NSURL fileURLWithPath:@"/" isDirectory:YES];
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK)return;
        NSURL *url=panel.URL;
        if(!url.isFileURL||!url.path.length){[self alert:SCL(@"ui.scope.invalid") info:SCL(@"ui.scope.invalid_message")];return;}
        if(!cleanup){self.broadRoot=[url copy];[self loadPage];return;}
        NSNumber *isDirectory=nil;
        if(![url getResourceValue:&isDirectory forKey:NSURLIsDirectoryKey error:NULL]||!isDirectory.boolValue){
            [self startScanWithVerifiedDuplicates:NO manualItem:url wholeItem:YES];return;
        }
        NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"复核方式",@"Review scope");
        a.informativeText=SCBilingual(@"整目录需要复核每个后代，含受保护或不可读取内容即阻止移动。扫描目录内容则可独立选择普通文件。",@"Whole-folder review checks every descendant and blocks moving when contents are protected or unreadable. Scanning contents allows independent selection of ordinary files.");
        [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
        [a addButtonWithTitle:SCBilingual(@"扫描单个文件",@"Scan individual files")];
        [a addButtonWithTitle:SCBilingual(@"复核整目录",@"Review whole folder")];
        [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse answer){
            if(answer==NSAlertSecondButtonReturn)[self startScanWithVerifiedDuplicates:NO manualItem:url wholeItem:NO];
            if(answer==NSAlertThirdButtonReturn)[self startScanWithVerifiedDuplicates:NO manualItem:url wholeItem:YES];
        }];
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
    if([self.page isEqual:SCPageDeveloper])self.developerCacheMode=NO;
    [self startScanWithVerifiedDuplicates:NO];
}
- (void)scanDeveloperCaches:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageDeveloper])return;
    self.developerCacheMode=YES;[self startScanWithVerifiedDuplicates:NO];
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
    [self startScanWithVerifiedDuplicates:verify manualItem:nil wholeItem:NO];
}
- (void)startScanWithVerifiedDuplicates:(BOOL)verify manualItem:(NSURL *)item wholeItem:(BOOL)wholeItem {
    if(self.busy||(![self.page isEqual:SCPageCleanup]&&item))return;
    if([self.page isEqual:SCPageOverview]){[self loadPage];return;}
    NSString *page=self.page;BOOL broad=BroadPage(page);
    BOOL migration=[page isEqual:SCPageMigration],developer=[page isEqual:SCPageDeveloper],custom=[page isEqual:SCPageCustomRules]&&self.customResults;
    BOOL developerCache=developer&&self.developerCacheMode;
    NSURL *migrationSource=self.migrationSource,*migrationDestination=self.migrationDestination;
    NSDictionary *rule=self.activeCustomRule;NSURL *customRoot=self.activeCustomRoot;
    if(migration&&(!migrationSource||!migrationDestination))return;
    if(custom&&(!rule||!customRoot))return;
    self.verifiedScan=verify&&[page isEqual:SCPageDuplicates];[self resetSpaceView];self.migrationGuide=nil;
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
                }else if(developer){result=developerCache?SCAnalyze(page,token,p,large,dup,issue):SCDeveloperInventory(token,issue);}
                else if(migration){migrationPlan=SCMigrationPlan(migrationSource,migrationDestination,token,issue);result=migrationPlan[@"rows"];}
                else if(custom){rulePlan=SCPreviewCustomRule(rule,customRoot,token,p,issue);result=rulePlan[@"rows"];
                    if(!rulePlan||[rulePlan[@"partial"] boolValue])incomplete=YES;}
                else if([@[SCPageApplications,SCPageStartup,SCPageSystem] containsObject:page]){
                    result=SCInspect(page,token,p,issue);
                    if([page isEqual:SCPageApplications]&&!token.isCancelled)
                        result=[(result?:@[]) arrayByAddingObjectsFromArray:SCInspectPackageInventory(token,p)];
                    if([page isEqual:SCPageSystem]&&!token.isCancelled)
                        result=[[(result?:@[]) arrayByAddingObjectsFromArray:SCInspectManagement(token)] arrayByAddingObjectsFromArray:SCSystemStorageDiagnostics(token)];
                }
                else if([page isEqual:SCPageCleanup])result=item?(wholeItem?SCAnalyzeItem(item,token,p,issue):
                    SCAnalyzeDirectory(item,page,token,p,large,dup,issue)):SCAnalyze(page,token,p,large,dup,issue);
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
                BOOL stale=!broad&&!migration&&(!developer||developerCache)&&![SCLoadProtections() isEqual:p];
                self.partial=cancelled||token.isCancelled||stale||incomplete;
                self.rows=stale?@[]:finished;self.diagnostics=notes;self.issueCount=count;
                if(broad){
                    self.broadSummary=metadata;
                    if([page isEqual:SCPageSpace]){
                        self.spaceSnapshot=(!cancelled&&!token.isCancelled)?SCVolumeSnapshotFromReport(metadata?:@{}):nil;
                        // A cancellation or partial observation is still useful
                        // read-only; do not save/compare it as a complete baseline.
                        [self displaySpaceBranch:@[]];
                    }else if([page isEqual:SCPageLarge]&&[metadata[@"categoryLogicalBytes"] isKindOfClass:NSDictionary.class]){
                        [self showObservedCategories:metadata];
                    }
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.scope.summary"),
                        cancelled||token.isCancelled?SCL(@"ui.canceled.partial.results"):(self.partial?SCL(@"ui.scope.finish_partial"):SCL(@"ui.scope.finish_complete")),
                        scope.path?:@"",(unsigned long)observed,(unsigned long)[metadata[@"visited"] unsignedIntegerValue],
                        (unsigned long)count,SizeText(metadata[@"logicalBytes"]),SizeText(metadata[@"allocatedBytes"])];
                    if([page isEqual:SCPageSpace]&&self.spaceBranch){
                        self.summary.stringValue=[self spaceBranchSummary:self.spaceBranch];
                    }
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
    if(!p||!path.length||
        !(SCScanRowCanReveal(r,p)||SCInspectionRowCanReveal(r,p))){
        [self alert:SCL(@"ui.could.not.reveal.safely") info:SCL(@"ui.the.path.may.have.changed.be.protected")];return;
    }
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)alert:(NSString *)title info:(NSString *)info{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info;[a addButtonWithTitle:SCL(@"ui.ok")];[a beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)preview:(id)sender{
    (void)sender;if(self.busy||self.partial||!self.selection.count||!ReviewPage(self.page)||([self.page isEqual:SCPageDeveloper]&&!self.developerCacheMode))return;
    if([self.page isEqual:SCPageCustomRules]&&![SCLoadCustomRules(NULL) isEqual:self.customRules]){
        SCTrashInvalidatePreview();[self loadPage];[self alert:SCL(@"parity.custom_preview") info:SCL(@"parity.rules_changed")];return;
    }
    NSArray *p=SCLoadProtections();if(!p){[self alert:SCL(@"ui.invalid.protection.list") info:SCL(@"ui.preview.stopped")];return;}
    NSArray *snapshot=[self.rows copy];NSSet *selected=[self.selection copy];
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            BOOL metadata=NO;
            for (NSDictionary *row in snapshot) if ([selected containsObject:row[@"id"]] &&
                [row[@"metadataOnly"] isEqual:@YES]) {metadata=YES;break;}
            NSArray *reviewRows=metadata?SCObserveMetadataSelection(snapshot,selected,p,token):snapshot;
            NSDictionary *plan=SCTrashPreviewWithToken(reviewRows?:@[],selected,p,NO,token);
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
    if(!valid.count&&!skipped.count){SCTrashInvalidatePreview();[self alert:SCL(@"ui.no.previewable.items") info:plan[@"detail"]?:SCL(@"ui.selected.items.may.have.changed.scan.again")];return;}
    uint64_t allocated=0;NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *r in valid){
        uint64_t m=[r[@"allocated"] unsignedLongLongValue];allocated=UINT64_MAX-allocated<m?UINT64_MAX:allocated+m;
        if(lines.count<300){
            NSString *path=r[@"path"]?:r[@"name"]?:@"";
            [lines addObject:[r[@"directory"] boolValue]?[NSString stringWithFormat:@"%@\n%@",path,r[@"detail"]?:@""]:path];
        }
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
    [a addButtonWithTitle:SCL(@"ui.close")];if(canMove)[a addButtonWithTitle:SCL(@"parity.move_button")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(canMove&&response==NSAlertSecondButtonReturn)[self confirmPlan:plan];else SCTrashInvalidatePreview();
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
                if([r[@"journalHandled"] boolValue]){
                    if(![r[@"journalPersisted"] boolValue])recorded=NO;
                }else if(recorded&&!SCAppendHistory(entry,NULL))recorded=NO;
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
    self.observedUsage.hidden=YES;self.observedHeight=0;self.observedGap=0;[self layoutRightPane];
}
- (void)showObservedCategories:(NSDictionary *)report{
    [self.observedUsage showCategoryReport:report];self.observedUsage.hidden=NO;
    self.observedHeight=90;self.observedGap=6;[self layoutRightPane];
}
- (void)showSpaceUsage:(NSDictionary *)snapshot{
    [self.observedUsage showSpaceSnapshot:snapshot];self.observedUsage.hidden=NO;
    self.observedHeight=150;self.observedGap=6;[self layoutRightPane];
}
- (void)resetSpaceView{
    self.spaceSnapshot=nil;self.spaceBranch=nil;self.spaceParts=@[];
    [self.spaceBreadcrumb removeAllItems];
}
- (NSString *)spaceBranchSummary:(NSDictionary *)branch{
    NSString *summary=[NSString stringWithFormat:SCL(@"space.tree.summary"),branch[@"path"]?:@"",
        SizeText(branch[@"logicalBytes"]),SizeText(branch[@"allocatedBytes"]),branch[@"fileCount"]?:@0];
    summary=[summary stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"space.tree.coverage"),branch[@"visited"]?:@0,branch[@"skipped"]?:@0]];
    if([branch[@"partial"] boolValue])summary=[summary stringByAppendingFormat:@" · %@",SCL(@"space.tree.incomplete")];
    NSUInteger omitted=[branch[@"omitted"] unsignedIntegerValue];
    if(omitted)summary=[summary stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"space.tree.omitted"),(unsigned long)omitted]];
    if(![branch[@"relativeComponents"] count]&&
       ([self.broadSummary[@"treeOmittedRows"] unsignedIntegerValue]||[self.broadSummary[@"treeOmittedBranches"] unsignedIntegerValue]))
        summary=[summary stringByAppendingFormat:@" · %@",SCL(@"space.tree.display_limited")];
    return summary;
}
- (BOOL)displaySpaceBranch:(NSArray<NSString *> *)parts{
    if(self.busy||![self.page isEqual:SCPageSpace])return NO;
    NSDictionary *branch=SCMetadataSpaceBranch(self.broadSummary,parts);
    if(!branch)return NO;
    self.spaceBranch=branch;self.spaceParts=[parts copy];self.rows=branch[@"rows"]?:@[];
    self.search.stringValue=@"";
    [self.spaceBreadcrumb removeAllItems];
    NSString *base=self.broadSummary[@"scope"]?:@"";
    for(NSUInteger i=0;i<=parts.count;i++){
        NSArray *prefix=[parts subarrayWithRange:NSMakeRange(0,i)];
        NSString *path=base;
        for(NSString *piece in prefix)path=[path stringByAppendingPathComponent:piece];
        NSMenuItem *item=[[NSMenuItem alloc]initWithTitle:path action:NULL keyEquivalent:@""];
        item.representedObject=prefix;[self.spaceBreadcrumb.menu addItem:item];
    }
    [self.spaceBreadcrumb selectItemAtIndex:self.spaceBreadcrumb.numberOfItems-1];
    self.spaceBreadcrumb.toolTip=branch[@"path"];
    [self.observedUsage showSpaceBranch:branch];self.observedUsage.hidden=NO;
    self.observedHeight=150;self.observedGap=6;[self layoutRightPane];
    self.summary.stringValue=[self spaceBranchSummary:branch];
    [self filter:nil];return YES;
}
- (void)drillSpaceFolder:(NSArray<NSString *> *)parts{
    if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceBranch)return;
    // Drill only into a displayed child directory from this immutable report.
    // No user-typed path, outside-scope traversal or new scan is involved.
    for(NSDictionary *row in self.spaceBranch[@"rows"]){
        if([row[@"category"] isEqual:SCCategoryDirectory]&&[row[@"relativeComponents"] isEqual:parts]){
            if(![self displaySpaceBranch:parts])[self alert:SCL(@"space.tree.open") info:SCL(@"space.tree.branch_unavailable")];
            return;
        }
    }
}
- (void)openSpaceFolder:(id)sender{
    (void)sender;NSInteger idx=self.table.selectedRow;
    if(idx<0||idx>=(NSInteger)self.visible.count)return;
    NSDictionary *row=self.visible[idx];
    if([row[@"category"] isEqual:SCCategoryDirectory])[self drillSpaceFolder:row[@"relativeComponents"]];
}
- (void)upSpaceFolder:(id)sender{
    (void)sender;if(self.busy||!self.spaceParts.count)return;
    [self displaySpaceBranch:[self.spaceParts subarrayWithRange:NSMakeRange(0,self.spaceParts.count-1)]];
}
- (void)spaceBreadcrumbChanged:(NSPopUpButton *)sender{
    if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceBranch)return;
    NSArray *parts=sender.selectedItem.representedObject;
    if(![parts isKindOfClass:NSArray.class]||parts.count>self.spaceParts.count)return;
    if(![parts isEqual:[self.spaceParts subarrayWithRange:NSMakeRange(0,parts.count)]])return;
    [self displaySpaceBranch:parts];
}
- (void)tableDoubleClicked:(id)sender{
    NSInteger idx=self.table.selectedRow;
    if([self.page isEqual:SCPageSpace]&&idx>=0&&idx<(NSInteger)self.visible.count&&
       [self.visible[idx][@"category"] isEqual:SCCategoryDirectory]){[self openSpaceFolder:sender];return;}
    [self reveal:sender];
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
- (void)showMigrationCopy:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageMigration]||!self.migrationSource||!self.migrationDestination)return;
    SCShowMigrationCopyPanel(self.window,self.migrationSource,self.migrationDestination);
}
- (void)showMigrationGuide:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageMigration]||!self.migrationGuide.count)return;
    [self showTextSheet:SCL(@"parity.migration_guide") info:[NSString stringWithFormat:SCL(@"parity.migration_setup"),self.migrationSource.path?:SCL(@"parity.unknown_value"),self.migrationDestination.path?:SCL(@"parity.unknown_value")] text:[self.migrationGuide componentsJoinedByString:@"\n\n"]];
}
- (void)showExtraDiagnostics:(id)sender{
    (void)sender;if(!self.busy&&[self.page isEqual:SCPageSystem])SCShowExtraDiagnostics(self.window);
}
- (void)showOSGuidance:(id)sender{
    (void)sender;if(self.busy)return;
    if(self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.visible.count){
        NSDictionary *selected=self.visible[self.table.selectedRow];NSString *page=[self.page copy];
        if([page isEqual:SCPageDeveloper]&&SCDeveloperResourceManage(self.window,selected,^{if(!self.busy&&[self.page isEqual:page])[self startScanWithVerifiedDuplicates:NO];}))return;
        if(SCShowUserAppAction(self.window,selected,page,^BOOL{
            NSInteger i=self.table.selectedRow;return !self.busy&&[self.page isEqual:page]&&i>=0&&i<(NSInteger)self.visible.count&&self.visible[i]==selected;
        },^{if(!self.busy&&[self.page isEqual:page])[self loadPage];}))return;
    }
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
- (void)presentSpaceComparison:(NSDictionary *)baseline current:(NSDictionary *)current selection:(NSDictionary *)selection{
    NSDictionary *result=SCCompareVolumeSnapshots(baseline,current);
    NSMutableArray *lines=[NSMutableArray array];
    NSString *info=result[@"reason"]?:SCL(@"parity.compare_message");
    if([result[@"comparable"] boolValue]){
        NSString *span=[NSString stringWithFormat:SCL(@"space.compare.dates"),SCVolumeSnapshotDateLabel(baseline[@"timestamp"]),
            SCVolumeSnapshotDateLabel(current[@"timestamp"])];
        if(selection){
            span=[span stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"space.compare.span"),
                [selection[@"actualSpanSeconds"] doubleValue]/86400.0,[selection[@"targetOffsetSeconds"] doubleValue]/86400.0]];
        }
        info=[NSString stringWithFormat:@"%@\n%@",info,span];
        [lines addObject:[NSString stringWithFormat:SCL(@"parity.compare_line"),SCL(@"parity.total_logical"),SignedSize(result[@"deltaBytes"])]];
    }
    for(NSDictionary *row in result[@"rows"]){
        NSString *line=[NSString stringWithFormat:SCL(@"parity.compare_line"),row[@"name"]?:@"",SignedSize(row[@"deltaBytes"])];
        if([row[@"hotspot"] boolValue])line=[line stringByAppendingFormat:@" · %@",SCL(@"space.compare.hotspot")];
        [lines addObject:line];
    }
    if([result[@"comparable"] boolValue]){
        [lines addObjectsFromArray:@[@"",SCL(@"space.deep.heading")]];
        if(![result[@"deepBothRecorded"] boolValue])[lines addObject:SCL(@"space.deep.legacy")];
        else{
            [lines addObject:[NSString stringWithFormat:SCL(@"space.deep.coverage"),result[@"deepComparedBranches"],result[@"deepUnmatchedBranches"],result[@"deepOmittedBefore"],result[@"deepOmittedAfter"]]];
            [lines addObject:SCL(@"space.deep.note")];
            if([result[@"deepOmittedChanges"] unsignedIntegerValue])[lines addObject:[NSString stringWithFormat:SCL(@"space.deep.omitted"),result[@"deepOmittedChanges"]]];
            for(NSDictionary *row in result[@"deepRows"]){
                NSString *line=[NSString stringWithFormat:SCL(@"parity.compare_line"),row[@"name"],SignedSize(row[@"deltaBytes"])];
                if([row[@"hotspot"] boolValue])line=[line stringByAppendingFormat:@" · %@",SCL(@"space.compare.hotspot")];
                [lines addObject:line];
            }
            if(![result[@"deepRows"] count])[lines addObject:SCL(@"space.deep.no_changes")];
        }
    }
    [self showTextSheet:SCL(@"parity.compare_results") info:info text:[lines componentsJoinedByString:@"\n"]];
}
- (void)compareSpaceSnapshot:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceSnapshot)return;
    NSDictionary *current=self.spaceSnapshot;NSString *error=nil;NSArray *saved=SCLoadVolumeSnapshots(&error);
    NSArray *eligible=SCVolumeEligibleBaselines(saved?:@[],current);
    if(!eligible.count){[self alert:SCL(@"parity.compare_title") info:error?:SCL(@"space.compare.no_baseline")];return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.compare_title");a.informativeText=SCL(@"space.compare.choose");
    NSPopUpButton *picker=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(0,0,540,30) pullsDown:NO];
    NSArray *labels=@[SCL(@"space.compare.prior"),SCL(@"space.compare.days7"),SCL(@"space.compare.days30")];
    NSArray *days=@[@0,@7,@30];
    for(NSUInteger i=0;i<days.count;i++){
        NSDictionary *selection=SCVolumeChooseBaseline(eligible,current,[days[i] unsignedIntegerValue]);
        if(!selection)continue;
        NSString *title=[NSString stringWithFormat:@"%@ · %@",labels[i],SCVolumeSnapshotDateLabel(selection[@"baseline"][@"timestamp"])];
        NSMenuItem *item=[[NSMenuItem alloc]initWithTitle:title action:NULL keyEquivalent:@""];
        item.representedObject=selection;[picker.menu addItem:item];
    }
    [picker.menu addItem:[NSMenuItem separatorItem]];
    for(NSDictionary *snapshot in eligible){
        NSString *title=[NSString stringWithFormat:SCL(@"space.compare.custom"),SCVolumeSnapshotDateLabel(snapshot[@"timestamp"])];
        NSMenuItem *item=[[NSMenuItem alloc]initWithTitle:title action:NULL keyEquivalent:@""];
        item.representedObject=@{@"baseline":snapshot};[picker.menu addItem:item];
    }
    [picker selectItemAtIndex:0];a.accessoryView=picker;
    [a addButtonWithTitle:SCL(@"parity.compare_action")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn||self.spaceSnapshot!=current)return;
        NSDictionary *selection=picker.selectedItem.representedObject;
        if(selection[@"baseline"])[self presentSpaceComparison:selection[@"baseline"] current:current
            selection:selection[@"actualSpanSeconds"]?selection:nil];
    }];
}
- (void)showSpaceDetails:(id)sender{
    (void)sender;
    if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceBranch)return;
    [self showTextSheet:SCL(@"space.details.title") info:self.spaceBranch[@"path"] text:SCMetadataSpaceDetailsText(self.spaceBranch)];
}
- (void)showSpaceTrend:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceSnapshot)return;
    NSString *error=nil;NSArray *saved=SCLoadVolumeSnapshots(&error);
    NSDictionary *trend=SCVolumeTrend(saved?:@[],self.spaceSnapshot);NSArray *points=trend[@"points"];
    if(![trend[@"available"] boolValue]){[self alert:SCL(@"space.trend.action") info:error?:SCL(@"space.compare.no_baseline")];return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"space.trend.action");
    a.informativeText=[NSString stringWithFormat:SCL(@"space.trend.summary"),(unsigned long)points.count,
        [trend[@"spanSeconds"] doubleValue]/86400.0,SignedSize(trend[@"deltaBytes"]),SignedSize(trend[@"averageBytesPerDay"])];
    NSView *container=[[NSView alloc]initWithFrame:NSMakeRect(0,0,580,340)];
    SCVolumeTrendView *graph=[[SCVolumeTrendView alloc]initWithFrame:NSMakeRect(0,130,580,210) trend:trend];
    [container addSubview:graph];
    NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *point in points)[lines addObject:[NSString stringWithFormat:@"%@ · %@",SCVolumeSnapshotDateLabel(point[@"timestamp"]),SizeText(point[@"logicalBytes"])]];
    NSTextView *list=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,560,110)];list.editable=NO;
    list.string=[lines componentsJoinedByString:@"\n"];list.font=[NSFont systemFontOfSize:12];
    NSScrollView *sc=Scroll(list,NO);sc.frame=NSMakeRect(0,0,580,120);[container addSubview:sc];
    a.accessoryView=container;[a addButtonWithTitle:SCL(@"ui.close")];
    [a beginSheetModalForWindow:self.window completionHandler:nil];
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
        if([entry[@"page"] isEqual:@"page.trash_restore"]&&[entry[@"review"] isKindOfClass:NSDictionary.class]&&[entry[@"review"][@"destination"] isKindOfClass:NSString.class])
            detail=[detail stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"journal.restore_destination"),entry[@"review"][@"destination"]]];
        if([entry[@"page"] isEqual:@"page.trash_delete"]&&[entry[@"review"] isKindOfClass:NSDictionary.class]&&[entry[@"review"][@"plannedCount"] isKindOfClass:NSNumber.class])
            detail=[detail stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"journal.deletion_count"),entry[@"review"][@"plannedCount"]]];
        BOOL pending=SCTrashJournalNeedsReview(entry);
        if(pending)detail=[detail stringByAppendingFormat:@"\n%@",SCL(@"journal.review_note")];
        NSMutableDictionary *row=[@{@"name":name,@"category":SCCategoryHistory,
            @"status":pending?SCHistoryResultLabel(entry):time,
            @"path":[entry[@"path"] isKindOfClass:NSString.class]?entry[@"path"]:@"",
            @"detail":pending?[NSString stringWithFormat:@"%@ · %@",time,detail]:detail,
            @"bytes":entry[@"movedBytes"]?:@0} mutableCopy];
        if(pending)row[@"journalRecord"]=entry;
        [rows addObject:[row copy]];
    }return rows;
}
- (void)acknowledgeHistory:(id)sender{
    (void)sender;
    NSInteger selected=self.table.selectedRow;
    if(self.busy||![self.page isEqual:SCPageHistory]||!self.historyValid||selected<0||selected>=(NSInteger)self.visible.count)return;
    NSDictionary *record=self.visible[selected][@"journalRecord"];
    if(!SCTrashJournalNeedsReview(record))return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"journal.review_action");
    NSString *reviewPath=record[@"path"]?:@"";
    if([record[@"page"] isEqual:@"page.trash_restore"]&&[record[@"review"][@"destination"] isKindOfClass:NSString.class])
        reviewPath=[reviewPath stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"journal.restore_destination"),record[@"review"][@"destination"]]];
    a.informativeText=[NSString stringWithFormat:SCL(@"journal.review_confirm"),reviewPath];
    [a addButtonWithTitle:SCL(@"journal.acknowledge")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *error=nil;
        BOOL ok=SCTrashJournalAcknowledge(record[@"journalID"],record[@"outcome"],&error);
        [self loadPage];[self alert:SCL(@"journal.review_action") info:ok?SCL(@"journal.reviewed"):(error?:SCL(@"journal.review_changed"))];
    }];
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
- (void)showPreferencesOperations:(id)sender{
    (void)sender;if(!self.busy&&[self.page isEqual:SCPageSettings])SCShowPreferencesOperations(self.window, ^{[self loadPage];});
}
- (void)protectSelectedPath:(id)sender{
    (void)sender;if(self.busy)return;NSInteger i=self.table.selectedRow;
    if(i<0||i>=(NSInteger)self.visible.count)return;
    NSString *path=self.visible[i][@"path"];
    if([path hasPrefix:@"/"])SCShowPathProtectionOperations(self.window,path,^{[self loadPage];});
}
- (void)addProtection:(id)sender{
    (void)sender;NSArray *current=SCLoadSavedProtections();if(!current){[self alert:SCL(@"ui.protection.list.unreadable") info:SCL(@"ui.damaged.protection.settings.cannot.be.overwritten")];return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.add.protection");
    a.informativeText=[NSString stringWithFormat:@"%@\n%@",SCL(@"ui.enter.an.absolute.file.or.directory.path"),SCL(@"history.parity.protection.ext_help")];
    NSTextField *input=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,470,26)];input.placeholderString=SCL(@"history.parity.protection.ext_example");a.accessoryView=input;
    [a addButtonWithTitle:SCL(@"ui.add")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *s=[input.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if([s hasPrefix:@"/"])s=s.stringByStandardizingPath;
        if(!SCValidProtection(s)||current.count>=256){[self alert:SCL(@"ui.invalid.protection.entry") info:SCL(@"ui.enter.a.valid.absolute.path.or.bundle")];return;}
        if(![current isEqual:SCLoadSavedProtections()]||(![current containsObject:s]&&!SCSaveProtections([current arrayByAddingObject:s]))){
            [self alert:SCL(@"ui.invalid.protection.entry") info:SCL(@"prefs.invalid")];return;
        }
        [self loadPage];
    }];
}
- (void)removeProtection:(id)sender{
    (void)sender;NSInteger idx=self.table.selectedRow;if(idx<0||idx>=(NSInteger)self.visible.count)return;
    NSString *value=self.visible[idx][@"protection"];NSArray *all=SCLoadSavedProtections();if(!value||!all)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.remove.protection");a.informativeText=SCL(@"prefs.remove_warning");
    [a addButtonWithTitle:SCL(@"ui.remove.protection")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSMutableArray *p=[all mutableCopy];[p removeObject:value];
        if(![all isEqual:SCLoadSavedProtections()]||!SCSaveProtections(p)){
            [self alert:SCL(@"ui.invalid.protection.entry") info:SCL(@"prefs.invalid")];return;
        }
        [self loadPage];
    }];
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
    if(![self canChangeLanguage]||!SCLanguageCanChangeAcrossWindows()||![SCLanguageChoices() containsObject:preference])return NO;
    if([preference isEqual:SCLanguagePreference()])return YES;
    return SCSetLanguagePreference(preference);
}
- (void)refreshProtections:(NSNotification *)notification {
    (void)notification;
    SCTrashInvalidatePreview();[self.selection removeAllObjects];
    if(self.busy){[self.token cancel];return;}
    [self loadPage];
}
- (void)refreshLanguage:(NSNotification *)notification {
    (void)notification;
    SCTrashInvalidatePreview();[self.selection removeAllObjects];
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
}
- (void)languageChoice:(NSPopUpButton *)sender {
    NSString *choice=sender.selectedItem.representedObject;
    if([self changeLanguagePreference:choice])return;
    for(NSMenuItem *item in sender.itemArray)if([item.representedObject isEqual:SCLanguagePreference()])[sender selectItem:item];
    [self alert:SCL(@"common.language") info:SCL(@"language.unavailable")];
}
- (void)windowDidResize:(NSNotification *)notification {
    (void)notification;[self layoutRightPane];
}
- (void)dealloc{[NSNotificationCenter.defaultCenter removeObserver:self];}
- (void)windowWillClose:(NSNotification *)n{(void)n;[self.token cancel];}
@end
