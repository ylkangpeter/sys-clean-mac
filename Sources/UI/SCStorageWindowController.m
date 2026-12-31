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
#import "SCAdaptiveOutlineView.h"
#import "SCThresholdSettingsView.h"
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
@property(nonatomic,strong) SCAdaptiveOutlineView *table;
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
@property(nonatomic,strong) NSStackView *ruleEditor;
@property(nonatomic,copy) NSArray<NSTextField *> *ruleFields;
@property(nonatomic,strong) NSButton *ruleRecursive;
@property(nonatomic,strong) NSButton *ruleEnabled;
@property(nonatomic,strong) NSTextField *ruleRootLabel;
@property(nonatomic,strong) NSTextField *ruleFeedback;
@property(nonatomic,strong) NSTextView *rulePreviewDetails;
@property(nonatomic,strong) NSNumber *rulePreviewMatched;
@property(nonatomic,strong) NSNumber *rulePreviewReviewable;
@property(nonatomic,copy) NSArray *rulePreviewRows;
@property(nonatomic,copy) NSURL *ruleRootInitial;
@property(nonatomic) BOOL embedded;
@property(nonatomic) NSUInteger growthGeneration;
@property(nonatomic,strong) NSButton *ruleSave;
@property(nonatomic,copy) NSURL *ruleRoot;
@property(nonatomic,copy) NSNumber *ruleEditIndex;
@property(nonatomic,copy) NSDictionary *previewedRule;
@property(nonatomic,copy) NSArray *previewedProtections;
@property(nonatomic,copy) NSArray *editorOriginalRules;
@property(nonatomic) BOOL editingRule;
@property(nonatomic) NSUInteger pageLoadGeneration;
@property(nonatomic) NSUInteger searchGeneration;
@property(nonatomic,strong) SCThresholdSettingsView *thresholdSettings;
@property(nonatomic,strong) NSPopUpButton *protectionType;
@property(nonatomic,strong) NSTextField *protectionInput;
@property(nonatomic,strong) NSButton *protectionBrowse;
@property(nonatomic,strong) NSTextField *protectionFeedback;
@property(nonatomic,strong) NSStackView *migrationSteps;
@property(nonatomic,copy) NSArray<NSTextField *> *migrationStepLabels;
@property(nonatomic,strong) NSSegmentedControl *spaceTabs;
@property(nonatomic,strong) NSView *growthPane;
@property(nonatomic,strong) NSPopUpButton *growthBaseline;
@property(nonatomic,strong) NSTextField *growthPercent;
@property(nonatomic,strong) NSTextField *growthMinimum;
@property(nonatomic,strong) NSScrollView *growthScroll;
@property(nonatomic,strong) NSTextView *growthList;
@property(nonatomic,strong) NSTextField *growthSummary;
@property(nonatomic,strong) SCVolumeTrendView *growthGraph;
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
- (NSWindow *)presentationWindow { return self.rightPane.window ?: self.window; }
- (NSView *)embeddedContentForWindow:(NSWindow *)window {
    (void)window;self.embedded=YES;
    [self.rightPane removeFromSuperview];
    return self.rightPane;
}
- (void)layoutEmbeddedContent { [self layoutRightPane]; }
- (void)updateMigrationStepLabels {
    NSArray *titles=@[SCBilingual(@"1  选择源目录",@"1  Choose source"),SCBilingual(@"2  选择目标目录",@"2  Choose destination"),SCBilingual(@"3  空间与安全预检",@"3  Space and safety checks"),SCBilingual(@"4  创建并核验副本",@"4  Create and verify copy")];
    for(NSUInteger i=0;i<self.migrationStepLabels.count;i++)self.migrationStepLabels[i].stringValue=titles[i];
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
    self.ruleRootLabel=Label(SCL(@"parity.custom_choose"),12,NO);
    NSButton *ruleBrowse=Button(SCBilingual(@"选择目录…",@"Choose folder…"),self,@selector(chooseRuleRoot:));
    NSArray *ruleLabels=@[SCL(@"parity.custom_name"),SCL(@"parity.custom_includes"),SCL(@"parity.custom_excludes"),SCL(@"parity.custom_ext"),SCL(@"parity.custom_days"),SCL(@"parity.custom_bytes")];
    NSMutableArray *ruleFields=[NSMutableArray array];NSMutableArray *editorViews=[NSMutableArray arrayWithObjects:self.ruleRootLabel,ruleBrowse,nil];
    for(NSString *label in ruleLabels){
        NSTextField *field=[NSTextField new];field.placeholderString=label;field.accessibilityLabel=label;
        [ruleFields addObject:field];[editorViews addObject:field];
    }
    self.ruleFields=[ruleFields copy];
    self.ruleRecursive=[NSButton checkboxWithTitle:SCL(@"parity.custom_recursive") target:nil action:NULL];
    self.ruleEnabled=[NSButton checkboxWithTitle:SCL(@"parity.custom_enabled") target:nil action:NULL];
    NSButton *rulePreview=Button(SCBilingual(@"先预览匹配结果",@"Preview matches"),self,@selector(previewRuleEditor:));
    self.ruleSave=Button(SCBilingual(@"核对后保存",@"Save after review"),self,@selector(saveRuleEditor:));
    NSButton *ruleCancel=Button(SCL(@"ui.cancel"),self,@selector(cancelRuleEditor:));
    self.ruleFeedback=[NSTextField wrappingLabelWithString:@""];self.ruleFeedback.font=[NSFont systemFontOfSize:11];
    self.rulePreviewDetails=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,240,90)];self.rulePreviewDetails.editable=NO;
    NSScrollView *ruleResults=Scroll(self.rulePreviewDetails,NO);[ruleResults.widthAnchor constraintEqualToConstant:240].active=YES;
    [ruleResults.heightAnchor constraintEqualToConstant:90].active=YES;
    [editorViews addObjectsFromArray:@[self.ruleRecursive,self.ruleEnabled,rulePreview,self.ruleSave,ruleCancel,self.ruleFeedback,ruleResults]];
    self.ruleEditor=[NSStackView stackViewWithViews:editorViews];self.ruleEditor.orientation=NSUserInterfaceLayoutOrientationVertical;
    self.ruleEditor.alignment=NSLayoutAttributeLeading;self.ruleEditor.spacing=4;self.ruleSave.enabled=NO;
    for(NSTextField *field in self.ruleFields)[field.widthAnchor constraintEqualToConstant:240].active=YES;
    self.protectionType=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    [self.protectionType addItemsWithTitles:@[SCBilingual(@"文件或目录",@"File or folder"),@"Bundle ID",SCBilingual(@"扩展名或规则",@"Extension or rule")]];
    self.protectionInput=[NSTextField new];self.protectionInput.placeholderString=SCL(@"history.parity.protection.ext_example");
    self.protectionBrowse=Button(SCBilingual(@"浏览…",@"Browse…"),self,@selector(browseProtection:));
    self.protectionFeedback=Label(@"",11,NO);self.protectionFeedback.textColor=NSColor.secondaryLabelColor;
    self.thresholdSettings=[[SCThresholdSettingsView alloc]initWithFrame:NSZeroRect];
    [self.thresholdSettings setLargeMiB:(NSInteger)self.largeMB duplicateMiB:(NSInteger)self.dupMB];
    __weak SCStorageWindowController *settingsOwner=self;
    self.thresholdSettings.valuesSaved=^(NSInteger large,NSInteger duplicate){settingsOwner.largeMB=(NSUInteger)large;settingsOwner.dupMB=(NSUInteger)duplicate;};
    NSMutableArray *stepLabels=[NSMutableArray array];NSMutableArray *stepCards=[NSMutableArray array];
    for(NSUInteger i=0;i<4;i++){
        NSTextField *label=[NSTextField wrappingLabelWithString:@""];label.font=[NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
        NSBox *card=[NSBox new];card.boxType=NSBoxCustom;card.titlePosition=NSNoTitle;
        card.borderWidth=1;card.borderColor=NSColor.separatorColor;card.fillColor=NSColor.controlBackgroundColor;card.cornerRadius=7;
        card.contentViewMargins=NSMakeSize(8,4);label.translatesAutoresizingMaskIntoConstraints=NO;
        [card.contentView addSubview:label];
        [NSLayoutConstraint activateConstraints:@[[label.leadingAnchor constraintEqualToAnchor:card.contentView.leadingAnchor],
            [label.trailingAnchor constraintEqualToAnchor:card.contentView.trailingAnchor],
            [label.centerYAnchor constraintEqualToAnchor:card.contentView.centerYAnchor]]];
        [stepLabels addObject:label];[stepCards addObject:card];
    }
    self.migrationStepLabels=[stepLabels copy];self.migrationSteps=[NSStackView stackViewWithViews:stepCards];
    self.migrationSteps.orientation=NSUserInterfaceLayoutOrientationHorizontal;self.migrationSteps.distribution=NSStackViewDistributionFillEqually;self.migrationSteps.spacing=8;
    [self updateMigrationStepLabels];
    self.spaceTabs=[[NSSegmentedControl alloc]initWithFrame:NSZeroRect];
    self.spaceTabs.segmentCount=3;[self.spaceTabs setLabel:SCBilingual(@"明细",@"Details") forSegment:0];
    [self.spaceTabs setLabel:SCBilingual(@"矩形图",@"Treemap") forSegment:1];
    [self.spaceTabs setLabel:SCBilingual(@"异常增长",@"Growth") forSegment:2];
    self.spaceTabs.selectedSegment=0;self.spaceTabs.target=self;self.spaceTabs.action=@selector(spaceTabChanged:);
    self.growthPane=[[NSView alloc]initWithFrame:NSZeroRect];
    self.growthBaseline=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    self.growthBaseline.target=self;self.growthBaseline.action=@selector(growthControlsChanged:);
    self.growthBaseline.accessibilityLabel=SCBilingual(@"基线快照",@"Baseline snapshot");
    self.growthPercent=[NSTextField textFieldWithString:@"50"];
    self.growthPercent.placeholderString=SCBilingual(@"增幅 %",@"Growth %");self.growthPercent.toolTip=self.growthPercent.placeholderString;
    self.growthMinimum=[NSTextField textFieldWithString:@"256"];
    self.growthMinimum.placeholderString=SCBilingual(@"最小增量 MiB",@"Minimum increase MiB");self.growthMinimum.toolTip=self.growthMinimum.placeholderString;
    self.growthPercent.target=self;self.growthPercent.action=@selector(growthControlsChanged:);
    self.growthMinimum.target=self;self.growthMinimum.action=@selector(growthControlsChanged:);
    self.growthList=[[NSTextView alloc]initWithFrame:NSZeroRect];self.growthList.editable=NO;
    self.growthList.font=[NSFont systemFontOfSize:12];self.growthScroll=Scroll(self.growthList,NO);
    self.growthSummary=Label(@"",12,NO);self.growthSummary.maximumNumberOfLines=3;self.growthSummary.cell.wraps=YES;
    for(NSView *view in @[self.growthBaseline,self.growthPercent,self.growthMinimum,self.growthScroll,self.growthSummary])[self.growthPane addSubview:view];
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
    NSStackView *primary=[NSStackView stackViewWithViews:@[self.scan,self.cancel,self.locate,self.preview,self.remove,self.options,self.osGuideButton,self.extraDiagnosticsButton,self.customBack,self.protectSelectedPath,self.developerCacheScan,self.spinner]];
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
    self.table=[SCAdaptiveOutlineView new];self.table.backgroundColor=NSColor.controlBackgroundColor;self.table.delegate=self;self.table.dataSource=self;self.table.rowHeight=28;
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
    self.table.outlineTableColumn=[self.table tableColumnWithIdentifier:@"name"];
    NSScrollView *scroll=Scroll(self.table,YES);
    self.details=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,100,80)];self.details.editable=NO;
    self.details.font=[NSFont systemFontOfSize:12];self.details.backgroundColor=NSColor.textBackgroundColor;self.details.textColor=NSColor.textColor;self.details.textContainerInset=NSMakeSize(8,8);
    self.details.autoresizingMask=NSViewWidthSizable;self.details.horizontallyResizable=NO;self.details.verticallyResizable=YES;
    NSScrollView *detailScroll=Scroll(self.details,NO);
    self.tableScroll=scroll;self.detailScroll=detailScroll;
    NSArray *views=@[self.heading,self.summary,self.volumeUsage,self.observedUsage,self.toolbarContainer,self.search,scroll,detailScroll,self.spaceTabs,self.growthPane,self.thresholdSettings,self.migrationSteps,self.protectionType,self.protectionInput,self.protectionBrowse,self.protectionFeedback,self.add,self.ruleEditor];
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
    BOOL space=[self.page isEqual:SCPageSpace];
    self.spaceTabs.hidden=!space;
    if(space)place(self.spaceTabs,26,6);
    BOOL settings=[self.page isEqual:SCPageSettings],migration=[self.page isEqual:SCPageMigration];
    self.thresholdSettings.hidden=!settings||self.embedded;self.migrationSteps.hidden=!migration;
    self.protectionType.hidden=!settings;self.protectionInput.hidden=!settings;self.protectionBrowse.hidden=!settings;
    self.protectionFeedback.hidden=!settings;self.add.hidden=!settings;
    if(settings){
        if(!self.embedded)place(self.thresholdSettings,compact?88:132,6);
        top-=32;CGFloat typeWidth=MIN(150,width*0.22),buttonWidth=110,browseWidth=85;
        self.protectionType.frame=NSMakeRect(15,top,typeWidth,26);
        self.protectionInput.frame=NSMakeRect(21+typeWidth,top,MAX(40,width-typeWidth-buttonWidth-browseWidth-18),24);
        self.protectionBrowse.frame=NSMakeRect(15+width-buttonWidth-browseWidth,top,browseWidth,26);
        self.add.frame=NSMakeRect(15+width-buttonWidth,top,buttonWidth,26);
        place(self.protectionFeedback,18,2);
    }
    if(migration)place(self.migrationSteps,compact?42:50,6);
    CGFloat volumeHeight=self.volumeUsageHeight;
    if(compact&&volumeHeight>120)volumeHeight=120;
    place(self.volumeUsage,volumeHeight,self.volumeUsageGap);
    CGFloat observed=space?0:self.observedHeight;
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
    BOOL editRule=[self.page isEqual:SCPageCustomRules]&&self.editingRule&&!self.customResults;
    self.ruleEditor.hidden=!editRule;
    if(editRule){CGFloat editorWidth=MIN(270,MAX(0,width*0.42));
        self.tableScroll.frame=NSMakeRect(15,listBottom,MAX(0,width-editorWidth-12),MAX(0,listTop-listBottom));
        self.ruleEditor.frame=NSMakeRect(15+width-editorWidth,14,editorWidth,MAX(0,listTop-14));
        self.detailScroll.frame=NSMakeRect(15,14,MAX(0,width-editorWidth-12),detailHeight);
    }
    BOOL map=space&&self.spaceTabs.selectedSegment==1;
    BOOL growth=space&&self.spaceTabs.selectedSegment==2;
    self.tableScroll.hidden=map||growth;self.detailScroll.hidden=map||growth;
    self.search.hidden=map||growth;
    self.growthPane.hidden=!growth;
    if(space)self.observedUsage.hidden=!map||self.spaceBranch==nil;
    if(map){self.observedUsage.frame=NSMakeRect(15,14,width,MAX(0,top-22));}
    if(growth){
        self.growthPane.frame=NSMakeRect(15,14,width,MAX(0,top-22));
        CGFloat h=self.growthPane.bounds.size.height;
        CGFloat pickerWidth=MAX(100,MIN(280,width-240));
        self.growthBaseline.frame=NSMakeRect(0,MAX(0,h-28),pickerWidth,26);
        self.growthPercent.frame=NSMakeRect(pickerWidth+8,MAX(0,h-28),90,24);
        self.growthMinimum.frame=NSMakeRect(pickerWidth+106,MAX(0,h-28),110,24);
        CGFloat split=floor(width*0.64),body=MAX(0,h-40);
        self.growthScroll.frame=NSMakeRect(0,0,MAX(0,split-8),body);
        self.growthSummary.frame=NSMakeRect(split,MAX(0,body-70),MAX(0,width-split),68);
        self.growthGraph.frame=NSMakeRect(split,0,MAX(0,width-split),MAX(0,body-76));
    }
}
- (void)spaceTabChanged:(id)sender {
    (void)sender;
    if(self.spaceTabs.selectedSegment==2)[self populateGrowthBaselines];
    [self layoutRightPane];
}
- (void)populateGrowthBaselines {
    NSUInteger generation=++self.growthGeneration;NSDictionary *snapshot=self.spaceSnapshot;
    [self.growthBaseline removeAllItems];
    if(!snapshot){self.growthList.string=SCL(@"space.compare.no_baseline");[self.growthGraph removeFromSuperview];self.growthGraph=nil;self.growthSummary.stringValue=@"";return;}
    self.growthList.string=SCL(@"ui.reading.in.the.background.cancel.at.any");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSString *error=nil;NSArray *saved=SCLoadVolumeSnapshots(&error);
        NSArray *eligible=SCVolumeEligibleBaselines(saved?:@[],snapshot);
        NSDictionary *trend=SCVolumeTrend(saved?:@[],snapshot);
        dispatch_async(dispatch_get_main_queue(),^{
            if(self.growthGeneration!=generation||self.spaceSnapshot!=snapshot||![self.page isEqual:SCPageSpace]||self.spaceTabs.selectedSegment!=2)return;
            [self displayGrowthBaselines:eligible trend:trend error:error];
        });
    });
}
- (void)displayGrowthBaselines:(NSArray *)eligible trend:(NSDictionary *)trend error:(NSString *)error {
    NSArray *labels=@[SCL(@"space.compare.prior"),SCL(@"space.compare.days7"),SCL(@"space.compare.days30")];
    NSArray *days=@[@0,@7,@30];
    for(NSUInteger i=0;i<days.count;i++){
        NSDictionary *choice=SCVolumeChooseBaseline(eligible,self.spaceSnapshot,[days[i] unsignedIntegerValue]);
        if(!choice)continue;
        [self.growthBaseline addItemWithTitle:labels[i]];self.growthBaseline.lastItem.representedObject=choice[@"baseline"];self.growthBaseline.lastItem.tag=(NSInteger)i+1;
    }
    for(NSDictionary *snapshot in eligible){
        [self.growthBaseline addItemWithTitle:[NSString stringWithFormat:SCL(@"space.compare.custom"),SCVolumeSnapshotDateLabel(snapshot[@"timestamp"])]];
        self.growthBaseline.lastItem.representedObject=snapshot;
    }
    [self.growthGraph removeFromSuperview];self.growthGraph=nil;
    if([trend[@"available"] boolValue]){
        self.growthGraph=[[SCVolumeTrendView alloc]initWithFrame:NSZeroRect trend:trend];[self.growthPane addSubview:self.growthGraph];
        self.growthSummary.stringValue=[NSString stringWithFormat:SCL(@"space.trend.summary"),(unsigned long)[trend[@"points"] count],
            [trend[@"spanSeconds"] doubleValue]/86400.0,SignedSize(trend[@"deltaBytes"]),SignedSize(trend[@"averageBytesPerDay"])];
    }else self.growthSummary.stringValue=error?:SCL(@"space.compare.no_baseline");
    [self growthControlsChanged:nil];
 }
- (void)growthControlsChanged:(id)sender {
    (void)sender;NSDictionary *baseline=self.growthBaseline.selectedItem.representedObject;
    if(!baseline||!self.spaceSnapshot){self.growthList.string=SCL(@"space.compare.no_baseline");return;}
    NSDictionary *comparison=SCCompareVolumeSnapshots(baseline,self.spaceSnapshot);
    if(![comparison[@"comparable"] boolValue]){self.growthList.string=comparison[@"reason"]?:SCL(@"space.compare.no_baseline");return;}
    double percent=MAX(0,self.growthPercent.doubleValue),minimum=MAX(0,self.growthMinimum.doubleValue)*1024.0*1024.0;
    NSMutableArray *lines=[NSMutableArray array];
    NSArray *growthRows=[(comparison[@"rows"]?:@[]) arrayByAddingObjectsFromArray:(comparison[@"deepRows"]?:@[])];
    for(NSDictionary *row in growthRows){
        long long delta=[row[@"deltaBytes"] longLongValue];double old=[row[@"oldBytes"] doubleValue];
        if(delta<=0||(double)delta<minimum||(old>0&&(double)delta*100.0/old<percent))continue;
        [lines addObject:[NSString stringWithFormat:@"%@  ·  %@",row[@"name"]?:@"",SignedSize(row[@"deltaBytes"])]];
    }
    self.growthList.string=lines.count?[lines componentsJoinedByString:@"\n"]:SCBilingual(@"没有达到阈值的增长项",@"No growth meets the thresholds");
    [self layoutRightPane];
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
    if(idx==NSNotFound||self.busy||[self presentationWindow].attachedSheet)return NO;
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
#include "SCStorageWindowController+ResultsAndSelection.inc"
#include "SCStorageWindowController+PageLoading.inc"
#include "SCStorageWindowController+ScanAndTrash.inc"
#include "SCStorageWindowController+SpaceNavigation.inc"
#include "SCStorageWindowController+MigrationAndDiagnostics.inc"
#include "SCStorageWindowController+SpaceSnapshots.inc"

#include "SCStorageWindowController+History.inc"

#include "SCStorageWindowController+CustomRules.inc"
#include "SCStorageWindowController+Preferences.inc"
- (void)windowDidResize:(NSNotification *)notification {
    (void)notification;[self layoutRightPane];
}
- (void)dealloc{[NSNotificationCenter.defaultCenter removeObserver:self];}
- (void)windowWillClose:(NSNotification *)n{(void)n;[self.token cancel];}
@end
