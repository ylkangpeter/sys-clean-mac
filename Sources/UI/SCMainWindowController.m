#import "SCLocalization.h"
#import "SCProtectionMatch.h"
#import <Quartz/Quartz.h>
#import "SCMainWindowController.h"
#import "SCStorageWindowController.h"
#import "SCThresholdSettingsView.h"
#import "SCVolumeUsageView.h"
#import "SCVolumeUsage.h"
#import "SCAdaptiveOutlineView.h"
#import "SCScanEngine.h"
#import "SCInspection.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import "SCLanguage.h"
#import "SCRules.h"
#import "SCSnapshots.h"
#import "SCMigration.h"
#import "SCManagement.h"
#import "SCIndex.h"
#import "SCDeveloper.h"
#import "SCSpecial.h"
#import "SCApple.h"
#import "SCTrashManager.h"
#import <sys/stat.h>

#import <sys/mount.h>
#import <stdint.h>
#include <limits.h>

static NSArray *Pages(void){
    return @[@"概览",@"系统清理",@"空间分析",@"Apple 生态",@"应用管理",@"启动项",@"开发工具",@"系统工具",@"废纸篓",@"历史记录",@"设置"];
}
static NSArray *NavigationGroups(void){
    return @[
        @{ @"title":SCBilingual(@"概览与清理",@"Overview & Cleanup"), @"items":@[@"概览",@"系统清理",@"大文件",@"重复文件"] },
        @{ @"title":SCBilingual(@"空间与分析",@"Space & Analysis"), @"items":@[@"空间分析",@"全盘索引",@"空间迁移",@"外接磁盘"] },
        @{ @"title":SCBilingual(@"应用与系统",@"Apps & System"), @"items":@[@"应用管理",@"启动项",@"开发工具",@"Apple 生态",@"系统工具"] },
        @{ @"title":SCBilingual(@"安全与管理",@"Safety & Management"), @"items":@[@"rules",@"废纸篓",@"历史记录",@"设置"] }
    ];
}
static NSArray *Sections(NSString *page){
    for(NSArray *group in @[
        @[@"系统清理",@"安装包",@"浏览器缓存",@"更新残留",@"崩溃报告",@"隐藏文件"],
        @[@"空间分析",@"全盘索引",@"系统数据",@"大文件",@"重复文件",@"相似照片",@"下载管理",@"历史文件",@"外接磁盘",@"空间迁移"],
        @[@"Apple 生态",@"iCloud",@"邮件附件",@"信息附件",@"照片图库",@"媒体资源"],@[@"开发工具",@"开发环境"],@[@"系统工具",@"系统检查",@"权限中心"]])
        if([group containsObject:page])return group;
    return @[page];
}
static BOOL ApplePage(NSString *page){
    return [@[@"Apple 生态",@"iCloud",@"邮件附件",@"信息附件",@"照片图库",@"媒体资源",@"系统工具",@"权限中心",@"外接磁盘"] containsObject:page];
}
static BOOL SpecialCleanup(NSString *page){
    return [SCSpecialPages() containsObject:page]&&![page isEqual:@"系统数据"]&&![page isEqual:@"相似照片"];
}
static BOOL InventoryPage(NSString *page){
    return ApplePage(page)||[@[@"全盘索引",@"开发环境",@"系统数据",@"废纸篓"] containsObject:page];
}
static NSString *SizeText(NSNumber *num){
    if(![num isKindOfClass:NSNumber.class])return @"—";
    if(num.unsignedLongLongValue==0)return @"0 B";
    return [NSByteCountFormatter stringFromByteCount:(long long)MIN(num.unsignedLongLongValue,(uint64_t)LLONG_MAX) countStyle:NSByteCountFormatterCountStyleFile];
}
static NSString *DisplayText(NSString *value){
    if(![value isKindOfClass:NSString.class])return @"";
    NSString *result=SCText(value);
    if(SCEnglish() && [result hasPrefix:@"[不完整]"])return [@"[Incomplete]" stringByAppendingString:[result substringFromIndex:5]];
    if(SCEnglish() && [result hasPrefix:@"[覆盖受限]"])return [@"[Limited coverage]" stringByAppendingString:[result substringFromIndex:6]];
    return result;
}
static NSString *DateText(id obj){
    if(![obj isKindOfClass:NSDate.class])return @"—";
    return [NSDateFormatter localizedStringFromDate:obj dateStyle:NSDateFormatterShortStyle timeStyle:NSDateFormatterShortStyle];
}
static NSButton *Button(NSString *title,id target,SEL action){
    NSButton *b=[NSButton buttonWithTitle:SCText(title) target:target action:action];
    b.bezelStyle=NSBezelStyleRounded; return b;
}
static NSTextField *Label(NSString *s,CGFloat size,BOOL bold){
    NSTextField *t=[NSTextField labelWithString:s];
    t.font=bold?[NSFont boldSystemFontOfSize:size]:[NSFont systemFontOfSize:size];
    t.lineBreakMode=NSLineBreakByTruncatingTail;return t;
}
static NSTableColumn *Column(NSString *idn,NSString *title,CGFloat width){
    NSTableColumn *c=[[NSTableColumn alloc]initWithIdentifier:idn];
    c.title=SCText(title);c.width=width;c.minWidth=45;return c;
}
static NSScrollView *Scroll(NSView *doc,BOOL horizontal){
    NSScrollView *s=[NSScrollView new];s.documentView=doc;s.hasVerticalScroller=YES;s.hasHorizontalScroller=horizontal;
    s.autohidesScrollers=YES;s.borderType=NSBezelBorder;return s;
}
// Draw a real native background into the root view, not only the window
// surface. This also makes the primary view deterministic in dark/light
// mode and in native view-cache accessibility/screenshot verification.
@interface SCPrimaryBackdrop : NSView
@end
@implementation SCPrimaryBackdrop
- (BOOL)isOpaque{return YES;}
- (void)drawRect:(NSRect)dirty{[NSColor.windowBackgroundColor setFill];NSRectFill(dirty);}
- (void)viewDidChangeEffectiveAppearance{[super viewDidChangeEffectiveAppearance];self.needsDisplay=YES;}
@end

@interface SCMainResultNode : NSObject
@property(nonatomic,copy) NSDictionary *row;
@property(nonatomic,strong) NSMutableArray<SCMainResultNode *> *children;
@end
@implementation SCMainResultNode
@end

@interface SCMainWindowController ()
@property(nonatomic,strong) id keyMonitor;
@property(nonatomic,strong) NSTableView *sidebar;
@property(nonatomic,strong) NSVisualEffectView *sidebarBackground;
@property(nonatomic,strong) NSScrollView *sidebarScroll;
@property(nonatomic,strong) NSView *mainPane;
@property(nonatomic,strong) NSView *embeddedPane;
@property(nonatomic,strong) NSView *embeddedContentView;
@property(nonatomic,strong) NSSegmentedControl *rulesTabs;
@property(nonatomic,strong) NSBox *sidebarSeparator;
@property(nonatomic,strong) NSButton *sidebarToggle;
@property(nonatomic,strong) NSMutableIndexSet *collapsedGroups;
@property(nonatomic) BOOL sidebarCollapsed;
@property(nonatomic) BOOL sidebarManuallyToggled;
@property(nonatomic) BOOL updatingNavigation;
@property(nonatomic,strong) SCStorageWindowController *embeddedStorage;
@property(nonatomic,strong) SCThresholdSettingsView *thresholdView;
@property(nonatomic,strong) NSView *overviewPanel;
@property(nonatomic,strong) SCVolumeUsageView *overviewUsage;
@property(nonatomic,copy) NSArray<NSButton *> *overviewButtons;
@property(nonatomic,copy) NSArray<NSTextField *> *overviewMetrics;
@property(nonatomic,copy) NSArray *overviewMetricValues;
@property(nonatomic,strong) NSNumber *overviewAvailableBytes;
@property(nonatomic,strong) NSOutlineView *table;
@property(nonatomic,strong) SCObservedUsageView *cleanupUsage;
@property(nonatomic,strong) NSLayoutConstraint *cleanupUsageHeight;
@property(nonatomic,strong) NSStackView *batchBar;
@property(nonatomic,strong) NSTextField *batchSummary;
@property(nonatomic,strong) NSButton *clearSelectionButton;
@property(nonatomic,copy) NSArray<SCMainResultNode *> *resultRoots;
@property(nonatomic,strong) NSTextField *heading;
@property(nonatomic,strong) NSTextField *summary;
@property(nonatomic,strong) NSSearchField *search;
@property(nonatomic,strong) NSButton *scan;
@property(nonatomic,strong) NSButton *cancel;
@property(nonatomic,strong) NSButton *chooseDirectory;
@property(nonatomic,strong) NSButton *locate;
@property(nonatomic,strong) NSButton *preview;
@property(nonatomic,strong) NSButton *add;
@property(nonatomic,strong) NSButton *remove;
@property(nonatomic,strong) NSButton *options;
@property(nonatomic,strong) NSButton *tools;
@property(nonatomic,strong) NSPopUpButton *section;
@property(nonatomic,strong) NSButton *next;
@property(nonatomic,strong) NSButton *previous;
@property(nonatomic) NSUInteger offset;
@property(nonatomic) BOOL indexReady;
@property(nonatomic) SCIndexScanStatus indexStatus;
@property(nonatomic) NSUInteger indexCount;
@property(nonatomic) NSUInteger request;
@property(nonatomic) NSUInteger searchGeneration;
@property(nonatomic,strong) NSPopUpButton *language;
@property(nonatomic,copy) NSString *scope;
@property(nonatomic,copy) NSDictionary *customRule;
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
@property(nonatomic) BOOL limited;
@property(nonatomic) NSUInteger issueCount;
@property(nonatomic) NSUInteger largeMB;
@property(nonatomic) NSUInteger dupMB;
@end
@implementation SCMainWindowController
- (instancetype)init {
    NSWindow *w=[[NSWindow alloc]initWithContentRect:NSMakeRect(0,0,1180,760)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    if((self=[super initWithWindow:w])){
        w.title=@"SysClean Mac";w.minSize=NSMakeSize(980,560);w.delegate=self;
        w.opaque=YES;w.backgroundColor=NSColor.windowBackgroundColor;
        w.contentView=[[SCPrimaryBackdrop alloc]initWithFrame:w.contentView.bounds];
        self.collapsedGroups=[NSMutableIndexSet indexSet];self.page=@"概览";self.selection=[NSMutableSet set];self.rows=@[];self.visible=@[];self.diagnostics=@[];
        NSInteger l=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCLargeMB"];
        NSInteger d=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCDuplicateMB"];
        self.largeMB=l>=1&&l<=102400?l:100;self.dupMB=d>=1&&d<=102400?d:1;
        [self setupViews];[self selectNavigationPage:self.page];
        [self loadPage];[w center];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refreshLanguage:) name:SCLanguageDidChangeNotification object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refreshProtections:) name:SCProtectionDidChangeNotification object:nil];
        __weak typeof(self) weak=self;
        self.keyMonitor=[NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskKeyDown handler:^NSEvent *(NSEvent *event){
            return [weak handleFileKey:event]?nil:event;
        }];
    }return self;
}
- (BOOL)handleFileKey:(NSEvent *)event{
    if(self.busy||self.window.attachedSheet||event.window!=self.window)return NO;
    NSString *key=event.charactersIgnoringModifiers.lowercaseString;
    NSUInteger modifiers=event.modifierFlags&(NSEventModifierFlagCommand|NSEventModifierFlagControl|NSEventModifierFlagOption|NSEventModifierFlagShift);
    if(modifiers==NSEventModifierFlagCommand){
        if([key isEqual:@"f"]&&self.search.enabled&&!self.search.hidden){[self.window makeFirstResponder:self.search];return YES;}
        if([key isEqual:@"r"]&&!self.scan.hidden&&self.scan.enabled){[self startScan:nil];return YES;}
        if([key isEqual:@"o"]&&!self.chooseDirectory.hidden&&self.chooseDirectory.enabled){[self chooseDirectory:nil];return YES;}
    }
    if(self.window.firstResponder!=self.table)return NO;
    NSInteger index=self.table.selectedRow;
    if(modifiers==NSEventModifierFlagCommand&&event.keyCode==51&&self.preview.enabled){[self preview:nil];return YES;}
    if(index<0||index>=(NSInteger)self.table.numberOfRows)return NO;
    NSDictionary *row=[self resultAtRow:index];
    if(!row)return NO;
    if([key isEqual:@"c"]&&(modifiers==NSEventModifierFlagCommand||modifiers==(NSEventModifierFlagCommand|NSEventModifierFlagOption))){
        NSString *value=row[(modifiers&NSEventModifierFlagOption)?@"path":@"name"];
        if(value.length){[NSPasteboard.generalPasteboard clearContents];[NSPasteboard.generalPasteboard setString:value forType:NSPasteboardTypeString];}
        return YES;
    }
    if(modifiers==0&&[key isEqual:@" "]){
        NSArray *policy=SCLoadProtections();
        if(!policy)return YES;
        NSMutableArray *items=[NSMutableArray arrayWithObject:row];
        if([self.page isEqual:@"相似照片"]||row[@"duplicateGroup"]){
            for(NSDictionary *other in self.rows){
                if(other==row)continue;
                if(row[@"duplicateGroup"]?[other[@"duplicateGroup"] isEqual:row[@"duplicateGroup"]]:[other[@"category"] isEqual:row[@"category"]]){
                    [items addObject:other];break;
                }
            }
        }
        NSView *content=[[NSView alloc]initWithFrame:NSMakeRect(0,0,items.count==1?580:820,420)];
        CGFloat width=content.frame.size.width/items.count;
        NSInteger column=0;
        for(NSDictionary *item in items){
            NSDictionary *original=item[@"originalObservation"]?:item;
            if(!([self.page isEqual:@"全盘索引"]?SCIndexRowCanReveal(original):(original[@"identity"]&&SCScanRowCanReveal(original,policy)))){NSBeep();return YES;}
            NSURL *url=[NSURL fileURLWithPath:original[@"path"]];
            NSNumber *cloud=nil;
            if(![url getResourceValue:&cloud forKey:NSURLIsUbiquitousItemKey error:NULL]||cloud.boolValue){NSBeep();return YES;}
            QLPreviewView *view=[[QLPreviewView alloc]initWithFrame:NSMakeRect(width*column,30,width-6,390) style:QLPreviewViewStyleNormal];
            if(!view){NSBeep();return YES;}
            view.previewItem=url;[content addSubview:view];
            NSTextField *label=Label(url.lastPathComponent,12,NO);label.toolTip=url.path;
            label.frame=NSMakeRect(width*column,2,width-6,24);[content addSubview:label];column++;
        }
        NSAlert *alert=[NSAlert new];alert.messageText=SCBilingual(@"快速预览",@"Quick Look");
        alert.accessoryView=content;[alert addButtonWithTitle:SCBilingual(@"关闭",@"Close")];
        [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse answer){
            (void)answer;for(NSView *v in content.subviews)if([v isKindOfClass:QLPreviewView.class])[(QLPreviewView *)v close];
        }];
        return YES;
    }
    return NO;
}
- (void)dealloc{[NSNotificationCenter.defaultCenter removeObserver:self];if(_keyMonitor)[NSEvent removeMonitor:_keyMonitor];}
- (void)setupViews{
    NSView *root=self.window.contentView;
    CGFloat navWidth=208;
    self.sidebarBackground=[[NSVisualEffectView alloc]initWithFrame:NSMakeRect(0,0,navWidth,root.bounds.size.height)];
    self.sidebarBackground.material=NSVisualEffectMaterialSidebar;
    self.sidebarBackground.blendingMode=NSVisualEffectBlendingModeBehindWindow;
    self.sidebarBackground.autoresizingMask=NSViewHeightSizable;
    [root addSubview:self.sidebarBackground];
    self.sidebarToggle=[NSButton buttonWithTitle:@"☰" target:self action:@selector(toggleSidebar:)];
    self.sidebarToggle.bezelStyle=NSBezelStyleTexturedRounded;
    self.sidebarToggle.accessibilityLabel=SCBilingual(@"折叠侧栏",@"Toggle sidebar");
    [self.sidebarBackground addSubview:self.sidebarToggle];
    self.sidebar=[NSTableView new];self.sidebar.headerView=nil;self.sidebar.rowHeight=31;
    self.sidebar.backgroundColor=NSColor.clearColor;
    self.sidebar.delegate=self;self.sidebar.dataSource=self;[self.sidebar addTableColumn:Column(@"nav",@"",190)];
    self.sidebarScroll=Scroll(self.sidebar,NO);self.sidebarScroll.borderType=NSNoBorder;
    self.sidebarScroll.drawsBackground=NO;[self.sidebarBackground addSubview:self.sidebarScroll];
    self.sidebarSeparator=[[NSBox alloc]initWithFrame:NSZeroRect];
    self.sidebarSeparator.boxType=NSBoxSeparator;[root addSubview:self.sidebarSeparator];
    NSView *right=[[NSView alloc]initWithFrame:NSMakeRect(navWidth+1,0,MAX(0,root.bounds.size.width-navWidth-1),root.bounds.size.height)];
    right.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;[root addSubview:right];self.mainPane=right;
    self.heading=Label(@"概览",23,YES);self.summary=Label(@"",13,NO);self.summary.textColor=NSColor.secondaryLabelColor;
    self.scan=Button(@"扫描",self,@selector(startScan:));self.cancel=Button(@"取消",self,@selector(cancel:));
    self.locate=Button(@"Finder 定位",self,@selector(reveal:));self.preview=Button(@"预览并清理…",self,@selector(preview:));
    self.chooseDirectory=Button(@"选择目录…",self,@selector(chooseDirectory:));
    self.add=Button(@"添加保护",self,@selector(addProtection:));self.remove=Button(@"删除保护",self,@selector(removeProtection:));
    self.options=Button(@"分析阈值",nil,NULL);
    self.tools=Button(@"",self,@selector(openTools:));
    self.language=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    [self.language addItemsWithTitles:@[@"系统 / System",@"简体中文",@"English"]];
    NSString *choice=SCLanguagePreference();
    [self.language selectItemAtIndex:[choice isEqual:SCLanguageChinese]?1:([choice isEqual:@"en"]?2:0)];
    self.language.target=self;self.language.action=@selector(changeLanguage:);
    [self.sidebarBackground addSubview:self.language];
    self.search=[NSSearchField new];self.search.placeholderString=SCBilingual(@"筛选名称、路径、类型、状态、大小",@"Search name, path, type, status or size");
    self.search.delegate=self;self.search.target=self;self.search.action=@selector(filter:);
    self.spinner=[NSProgressIndicator new];self.spinner.style=NSProgressIndicatorStyleSpinning;self.spinner.controlSize=NSControlSizeSmall;
    self.spinner.displayedWhenStopped=NO;
    self.section=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    self.section.target=self;self.section.action=@selector(changeSection:);
    self.next=Button(@"→",self,@selector(changeIndexPage:));self.previous=Button(@"←",self,@selector(changeIndexPage:));
    NSStackView *primary=[NSStackView stackViewWithViews:@[self.section,self.scan,self.previous,self.next,self.chooseDirectory,self.cancel,self.locate]];
    NSStackView *secondary=[NSStackView stackViewWithViews:@[self.add,self.remove,self.options,self.tools,self.spinner]];
    for(NSStackView *row in @[primary,secondary]){
        row.orientation=NSUserInterfaceLayoutOrientationHorizontal;row.spacing=5;row.alignment=NSLayoutAttributeCenterY;
        row.detachesHiddenViews=YES;
    }
    self.sidebarCollapsed=NSWidth(self.window.frame)<1200;[self layoutSidebar];
    NSStackView *toolbar=[NSStackView stackViewWithViews:@[primary,secondary]];
    toolbar.orientation=NSUserInterfaceLayoutOrientationVertical;toolbar.spacing=4;toolbar.alignment=NSLayoutAttributeLeading;
    self.search.accessibilityLabel=SCBilingual(@"筛选结果",@"Filter results");
    self.sidebar.accessibilityLabel=SCBilingual(@"页面导航",@"Page navigation");
    self.section.accessibilityLabel=SCBilingual(@"页面分类",@"Page section");
    self.previous.accessibilityLabel=SCBilingual(@"上一页",@"Previous page");
    self.next.accessibilityLabel=SCBilingual(@"下一页",@"Next page");
    self.language.accessibilityLabel=SCBilingual(@"语言",@"Language");
    self.table=[SCAdaptiveOutlineView new];self.table.indentationPerLevel=20;self.table.delegate=self;self.table.dataSource=self;self.table.rowHeight=28;
    self.table.accessibilityLabel=SCBilingual(@"结果",@"Results");
    self.table.target=self;self.table.doubleAction=@selector(reveal:);self.table.usesAlternatingRowBackgroundColors=YES;
    self.table.allowsColumnReordering=NO;self.table.allowsMultipleSelection=NO;self.table.columnAutoresizingStyle=NSTableViewNoColumnAutoresizing;
    NSTableColumn *pick=Column(@"pick",@"选",46);
    NSButtonCell *checkbox=[[NSButtonCell alloc]init];[checkbox setButtonType:NSButtonTypeSwitch];checkbox.title=@"";
    pick.dataCell=checkbox;pick.editable=YES;[self.table addTableColumn:pick];
    for(NSArray *c in @[@[@"name",@"名称",@210],@[@"category",@"类型",@110],@[@"bytes",@"逻辑大小",@110],@[@"allocated",@"分配估算",@108],@[@"modified",@"修改时间",@145],@[@"risk",@"风险",@74],@[@"status",@"状态",@155],@[@"path",@"路径",@350]]){
        NSTableColumn *col=Column(c[0],c[1],[c[2] doubleValue]);col.editable=NO;
        col.sortDescriptorPrototype=[NSSortDescriptor sortDescriptorWithKey:c[0] ascending:YES selector:@selector(compare:)];
        [self.table addTableColumn:col];
    }
    self.table.outlineTableColumn=[self.table tableColumnWithIdentifier:@"name"];
    NSScrollView *scroll=Scroll(self.table,YES);
    self.details=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,100,80)];self.details.editable=NO;
    self.details.accessibilityLabel=SCBilingual(@"所选项目详情",@"Selected item details");
    self.details.font=[NSFont systemFontOfSize:12];self.details.textContainerInset=NSMakeSize(8,8);
    self.details.autoresizingMask=NSViewWidthSizable;self.details.horizontallyResizable=NO;self.details.verticallyResizable=YES;
    NSScrollView *detailScroll=Scroll(self.details,NO);
    self.cleanupUsage=[SCObservedUsageView new];
    self.batchSummary=[NSTextField labelWithString:@""];
    self.clearSelectionButton=[NSButton buttonWithTitle:SCBilingual(@"清除选择",@"Clear selection") target:self action:@selector(clearResultSelection:)];
    self.preview.title=SCBilingual(@"预览并移入废纸篓…",@"Preview and Move to Trash…");
    self.batchBar=[NSStackView stackViewWithViews:@[self.batchSummary,self.clearSelectionButton,self.preview]];
    self.batchBar.orientation=NSUserInterfaceLayoutOrientationHorizontal;self.batchBar.spacing=8;
    NSArray *views=@[self.heading,self.summary,toolbar,self.search,self.cleanupUsage,scroll,self.batchBar,detailScroll];
    for(NSView *v in views){v.translatesAutoresizingMaskIntoConstraints=NO;[right addSubview:v];
        [NSLayoutConstraint activateConstraints:@[[v.leadingAnchor constraintEqualToAnchor:right.leadingAnchor constant:15],
            [v.trailingAnchor constraintEqualToAnchor:right.trailingAnchor constant:-15]]];}
    self.overviewPanel=[[NSView alloc]initWithFrame:NSZeroRect];self.overviewPanel.translatesAutoresizingMaskIntoConstraints=NO;
    self.overviewUsage=[[SCVolumeUsageView alloc]initWithFrame:NSZeroRect];self.overviewUsage.translatesAutoresizingMaskIntoConstraints=NO;
    [self.overviewPanel addSubview:self.overviewUsage];
    NSMutableArray *quickButtons=[NSMutableArray array];
    NSArray *quickTitles=@[SCBilingual(@"智能清理",@"Smart Cleanup"),SCBilingual(@"空间管理",@"Space Management"),SCBilingual(@"重复文件",@"Duplicate Files"),SCBilingual(@"白名单与规则",@"Allowlist & Rules")];
    for(NSUInteger i=0;i<quickTitles.count;i++){
        NSButton *button=[NSButton buttonWithTitle:quickTitles[i] target:self action:@selector(openOverviewDestination:)];
        button.tag=(NSInteger)i;button.bezelStyle=NSBezelStyleRounded;[quickButtons addObject:button];
    }
    self.overviewButtons=quickButtons;
    NSStackView *quick=[NSStackView stackViewWithViews:quickButtons];quick.orientation=NSUserInterfaceLayoutOrientationHorizontal;
    quick.spacing=8;quick.distribution=NSStackViewDistributionFillEqually;quick.translatesAutoresizingMaskIntoConstraints=NO;
    [self.overviewPanel addSubview:quick];
    NSMutableArray *metrics=[NSMutableArray array],*cards=[NSMutableArray array];
    for(NSUInteger i=0;i<3;i++){
        NSTextField *label=[NSTextField wrappingLabelWithString:@"—"];
        label.font=[NSFont systemFontOfSize:13 weight:NSFontWeightMedium];
        label.textColor=NSColor.secondaryLabelColor;label.translatesAutoresizingMaskIntoConstraints=NO;
        NSBox *card=[[NSBox alloc]initWithFrame:NSZeroRect];card.boxType=NSBoxCustom;
        card.titlePosition=NSNoTitle;card.borderWidth=1;card.borderColor=NSColor.separatorColor;
        card.fillColor=NSColor.controlBackgroundColor;card.cornerRadius=8;
        [card addSubview:label];
        [NSLayoutConstraint activateConstraints:@[
            [label.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:12],
            [label.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-12],
            [label.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
            [card.heightAnchor constraintEqualToConstant:56]
        ]];
        [metrics addObject:label];[cards addObject:card];
    }
    self.overviewMetrics=metrics;
    NSStackView *metricStack=[NSStackView stackViewWithViews:cards];metricStack.orientation=NSUserInterfaceLayoutOrientationHorizontal;
    metricStack.spacing=12;metricStack.distribution=NSStackViewDistributionFillEqually;metricStack.translatesAutoresizingMaskIntoConstraints=NO;
    [self.overviewPanel addSubview:metricStack];[right addSubview:self.overviewPanel];
    [NSLayoutConstraint activateConstraints:@[
        [self.overviewPanel.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor],
        [self.overviewPanel.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor],
        [self.overviewPanel.topAnchor constraintEqualToAnchor:scroll.topAnchor],
        [self.overviewPanel.bottomAnchor constraintEqualToAnchor:detailScroll.bottomAnchor],
        [self.overviewUsage.leadingAnchor constraintEqualToAnchor:self.overviewPanel.leadingAnchor],
        [self.overviewUsage.trailingAnchor constraintEqualToAnchor:self.overviewPanel.trailingAnchor],
        [self.overviewUsage.topAnchor constraintEqualToAnchor:self.overviewPanel.topAnchor],
        [self.overviewUsage.heightAnchor constraintEqualToConstant:160],
        [metricStack.topAnchor constraintEqualToAnchor:self.overviewUsage.bottomAnchor constant:16],
        [metricStack.leadingAnchor constraintEqualToAnchor:self.overviewPanel.leadingAnchor],
        [metricStack.trailingAnchor constraintEqualToAnchor:self.overviewPanel.trailingAnchor],
        [quick.topAnchor constraintEqualToAnchor:metricStack.bottomAnchor constant:16],
        [quick.leadingAnchor constraintEqualToAnchor:self.overviewPanel.leadingAnchor],
        [quick.trailingAnchor constraintEqualToAnchor:self.overviewPanel.trailingAnchor]
    ]];
    self.thresholdView=[[SCThresholdSettingsView alloc]initWithFrame:NSZeroRect];
    self.thresholdView.translatesAutoresizingMaskIntoConstraints=NO;self.thresholdView.hidden=YES;
    [self.thresholdView setLargeMiB:(NSInteger)self.largeMB duplicateMiB:(NSInteger)self.dupMB];
    __weak typeof(self) weakSelf=self;
    self.thresholdView.valuesSaved=^(NSInteger large,NSInteger duplicate){weakSelf.largeMB=(NSUInteger)large;weakSelf.dupMB=(NSUInteger)duplicate;};
    [right addSubview:self.thresholdView];
    [NSLayoutConstraint activateConstraints:@[
        [self.thresholdView.leadingAnchor constraintEqualToAnchor:detailScroll.leadingAnchor],
        [self.thresholdView.trailingAnchor constraintEqualToAnchor:detailScroll.trailingAnchor],
        [self.thresholdView.topAnchor constraintEqualToAnchor:detailScroll.topAnchor],
        [self.thresholdView.bottomAnchor constraintEqualToAnchor:detailScroll.bottomAnchor],
        [self.heading.topAnchor constraintEqualToAnchor:right.topAnchor constant:16],
        [self.summary.topAnchor constraintEqualToAnchor:self.heading.bottomAnchor constant:8],
        [toolbar.topAnchor constraintEqualToAnchor:self.summary.bottomAnchor constant:10],
        [self.search.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor constant:8],
        [self.cleanupUsage.topAnchor constraintEqualToAnchor:self.search.bottomAnchor constant:4],
        [scroll.topAnchor constraintEqualToAnchor:self.cleanupUsage.bottomAnchor constant:4],
        [self.batchBar.topAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:4],
        [self.batchBar.heightAnchor constraintEqualToConstant:30],
        [detailScroll.topAnchor constraintEqualToAnchor:self.batchBar.bottomAnchor constant:4],
        [detailScroll.heightAnchor constraintEqualToConstant:76],
        [detailScroll.bottomAnchor constraintEqualToAnchor:right.bottomAnchor constant:-14]
    ]];
    self.cleanupUsageHeight=[self.cleanupUsage.heightAnchor constraintEqualToConstant:0];self.cleanupUsageHeight.active=YES;
}
- (void)layoutSidebar {
    NSRect bounds=self.window.contentView.bounds;
    CGFloat width=self.sidebarCollapsed?64:208;
    self.sidebarBackground.frame=NSMakeRect(0,0,width,NSHeight(bounds));
    self.sidebarToggle.frame=NSMakeRect(12,NSHeight(bounds)-42,40,28);
    self.language.frame=NSMakeRect(8,12,width-16,26);
    NSArray *languageTitles=self.sidebarCollapsed?@[SCBilingual(@"自动",@"自动"),SCBilingual(@"中",@"中"),@"EN"]:@[SCBilingual(@"系统 / System",@"系统 / System"),SCBilingual(@"简体中文",@"简体中文"),@"English"];
    for(NSUInteger i=0;i<languageTitles.count&&i<(NSUInteger)self.language.numberOfItems;i++)[self.language itemAtIndex:(NSInteger)i].title=languageTitles[i];
    self.sidebarScroll.frame=NSMakeRect(0,48,width,MAX(0,NSHeight(bounds)-96));
    [self.sidebar.tableColumns.firstObject setWidth:width];
    self.sidebarSeparator.frame=NSMakeRect(width,0,1,NSHeight(bounds));
    NSRect pane=NSMakeRect(width+1,0,MAX(0,NSWidth(bounds)-width-1),NSHeight(bounds));
    self.mainPane.frame=pane;
    if(self.embeddedPane){
        self.embeddedPane.frame=pane;
        CGFloat top=self.rulesTabs.hidden?0:40;
        self.embeddedContentView.frame=NSMakeRect(0,0,NSWidth(pane),MAX(0,NSHeight(pane)-top));
        self.rulesTabs.frame=NSMakeRect(15,NSHeight(pane)-35,280,26);
        [self.embeddedStorage layoutEmbeddedContent];
    }
}
- (void)toggleSidebar:(id)sender {
    (void)sender;self.sidebarManuallyToggled=YES;self.sidebarCollapsed=!self.sidebarCollapsed;
    [self layoutSidebar];[self.sidebar reloadData];
}
- (void)windowDidResize:(NSNotification *)notification {
    (void)notification;
    if(!self.sidebarManuallyToggled)self.sidebarCollapsed=NSWidth(self.window.frame)<1200;
    [self layoutSidebar];[self.sidebar reloadData];
}
- (BOOL)openNavigationPage:(NSString *)page {
    if(self.busy||self.window.attachedSheet)return NO;
    NSString *identifier=[page isEqual:@"空间分析"]?SCPageSpace:([page isEqual:@"空间迁移"]?SCPageMigration:([page isEqual:@"rules"]?SCPageCustomRules:nil));
    if(identifier){
        if(!self.embeddedStorage){
            self.embeddedStorage=[SCStorageWindowController new];
            self.embeddedPane=[[NSView alloc]initWithFrame:NSZeroRect];
            self.embeddedPane.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
            self.embeddedContentView=[self.embeddedStorage embeddedContentForWindow:self.window];
            self.embeddedContentView.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
            [self.embeddedPane addSubview:self.embeddedContentView];
            self.rulesTabs=[[NSSegmentedControl alloc]initWithFrame:NSZeroRect];self.rulesTabs.segmentCount=2;
            [self.rulesTabs setLabel:SCBilingual(@"保护白名单",@"Protection allowlist") forSegment:0];
            [self.rulesTabs setLabel:SCBilingual(@"自定义规则",@"Custom rules") forSegment:1];
            self.rulesTabs.target=self;self.rulesTabs.action=@selector(changeRulesTab:);
            [self.embeddedPane addSubview:self.rulesTabs];[self.window.contentView addSubview:self.embeddedPane];
        }
        BOOL rules=[page isEqual:@"rules"];
        self.rulesTabs.hidden=!rules;
        if(rules){self.rulesTabs.selectedSegment=0;identifier=SCPageSettings;}
        if(![self.embeddedStorage openPageIdentifier:identifier])return NO;
        self.mainPane.hidden=YES;self.embeddedPane.hidden=NO;[self layoutSidebar];
    }else{
        if(self.embeddedPane&&!self.embeddedPane.hidden&&![self.embeddedStorage canChangeLanguage])return NO;
        self.embeddedPane.hidden=YES;self.mainPane.hidden=NO;
        if(![self.page isEqual:page]){self.page=page;[self loadPage];}
    }
    return YES;
}
- (void)changeRulesTab:(id)sender {
    (void)sender;
    NSString *identifier=self.rulesTabs.selectedSegment==0?SCPageSettings:SCPageCustomRules;
    if(![self.embeddedStorage openPageIdentifier:identifier]){
        self.rulesTabs.selectedSegment=self.rulesTabs.selectedSegment==0?1:0;NSBeep();
    }
}
- (BOOL)openPageIdentifier:(NSString *)identifier {
    NSString *page=[identifier isEqual:SCPageSpace]?@"空间分析":([identifier isEqual:SCPageMigration]?@"空间迁移":([identifier isEqual:SCPageCustomRules]?@"rules":nil));
    if(!page||![self openNavigationPage:page])return NO;
    [self selectNavigationPage:page];
    if([identifier isEqual:SCPageCustomRules]){self.rulesTabs.selectedSegment=1;[self changeRulesTab:nil];}
    return YES;
}
- (NSArray<NSDictionary *> *)navigationRows {
    NSMutableArray *rows=[NSMutableArray array];
    NSArray *groups=NavigationGroups();
    for(NSUInteger i=0;i<groups.count;i++){
        [rows addObject:@{@"group":@(i),@"title":groups[i][@"title"]}];
        if(![self.collapsedGroups containsIndex:i])for(NSString *page in groups[i][@"items"])
            [rows addObject:@{@"group":@(i),@"page":page}];
    }
    return rows;
}
- (void)selectNavigationPage:(NSString *)page {
    NSArray *groups=NavigationGroups();
    for(NSUInteger i=0;i<groups.count;i++)if([groups[i][@"items"] containsObject:page]){
        [self.collapsedGroups removeIndex:i];break;
    }
    self.updatingNavigation=YES;[self.sidebar reloadData];NSArray *rows=[self navigationRows];
    for(NSUInteger i=0;i<rows.count;i++)if([rows[i][@"page"] isEqual:page]){
        [self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO];break;
    }
    self.updatingNavigation=NO;
}
- (NSDictionary *)resultAtRow:(NSInteger)row {
    if(row<0||row>=self.table.numberOfRows)return nil;
    SCMainResultNode *node=[self.table itemAtRow:row];
    return node.children.count?nil:node.row;
}
- (NSTableRowView *)outlineView:(NSOutlineView *)outline rowViewForItem:(id)item {
    SCOutlineRowView *view=[SCOutlineRowView new];
    view.hierarchyLevel=[outline levelForItem:item];view.hierarchyIndent=outline.indentationPerLevel;
    NSInteger column=[outline columnWithIdentifier:@"name"];
    view.hierarchyOrigin=column>=0?NSMinX([outline rectOfColumn:column]):0;
    return view;
}
- (NSInteger)outlineView:(NSOutlineView *)outline numberOfChildrenOfItem:(id)item {
    (void)outline;return (NSInteger)(item?[(SCMainResultNode *)item children].count:self.resultRoots.count);
}
- (id)outlineView:(NSOutlineView *)outline child:(NSInteger)index ofItem:(id)item {
    (void)outline;NSArray *items=item?[(SCMainResultNode *)item children]:self.resultRoots;
    return index>=0&&(NSUInteger)index<items.count?items[(NSUInteger)index]:nil;
}
- (BOOL)outlineView:(NSOutlineView *)outline isItemExpandable:(id)item {
    (void)outline;return [(SCMainResultNode *)item children].count>0;
}
- (BOOL)outlineView:(NSOutlineView *)outline shouldSelectItem:(id)item {
    (void)outline;return ![(SCMainResultNode *)item children].count;
}
- (NSView *)outlineView:(NSOutlineView *)outline viewForTableColumn:(NSTableColumn *)column item:(id)item {
    return [self tableView:outline viewForTableColumn:column row:[outline rowForItem:item]];
}
- (void)rebuildResultTree {
    NSMutableArray *roots=[NSMutableArray array];NSMutableDictionary *groups=[NSMutableDictionary dictionary];
    BOOL duplicates=[self.page isEqual:@"重复文件"]||[self.page isEqual:@"相似照片"];
    BOOL grouped=duplicates||[self.page isEqual:@"系统清理"]||SpecialCleanup(self.page)||[self.page isEqual:@"开发工具"]||[self.page isEqual:@"开发环境"];
    for(NSDictionary *row in self.visible){
        NSString *key=[self.page isEqual:@"相似照片"]?row[@"category"]:(duplicates?row[@"duplicateGroup"]:row[@"category"]);
        if(!grouped||![key isKindOfClass:NSString.class]||!key.length)key=nil;
        SCMainResultNode *leaf=[SCMainResultNode new];leaf.row=row;
        if(!key){[roots addObject:leaf];continue;}
        SCMainResultNode *group=groups[key];
        if(!group){group=[SCMainResultNode new];group.children=[NSMutableArray array];groups[key]=group;[roots addObject:group];}
        [group.children addObject:leaf];
    }
    for(SCMainResultNode *group in groups.allValues){
        uint64_t total=0;for(SCMainResultNode *child in group.children){uint64_t n=[child.row[@"bytes"] unsignedLongLongValue];total=UINT64_MAX-total<n?UINT64_MAX:total+n;}
        NSDictionary *first=group.children.firstObject.row;
        NSString *name=duplicates?(first[@"duplicateGroup"]?:first[@"category"]):first[@"category"];
        group.row=@{@"name":name?:@"—",@"bytes":@(total),@"count":@(group.children.count),@"scGroup":@YES};
    }
    self.resultRoots=roots;[self.table reloadData];
    for(SCMainResultNode *node in roots)if(node.children.count)[self.table expandItem:node];
}
- (BOOL)tableView:(NSTableView *)tv shouldSelectRow:(NSInteger)row {
    if(tv!=self.sidebar)return YES;
    NSArray *rows=[self navigationRows];if(row<0||(NSUInteger)row>=rows.count)return NO;
    NSDictionary *entry=rows[(NSUInteger)row];
    if(!entry[@"page"]){
        NSUInteger group=[entry[@"group"] unsignedIntegerValue];
        NSString *selectedPage=nil;NSInteger previous=self.sidebar.selectedRow;
        if(previous>=0&&(NSUInteger)previous<rows.count)selectedPage=rows[(NSUInteger)previous][@"page"];
        self.updatingNavigation=YES;
        if([self.collapsedGroups containsIndex:group])[self.collapsedGroups removeIndex:group];else [self.collapsedGroups addIndex:group];
        [self.sidebar deselectAll:nil];[self.sidebar reloadData];
        NSArray *updated=[self navigationRows];
        for(NSUInteger i=0;i<updated.count;i++)if(selectedPage&&[updated[i][@"page"] isEqual:selectedPage]){
            [self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO];break;
        }
        self.updatingNavigation=NO;return NO;
    }
    return !self.busy&&(!self.embeddedPane||self.embeddedPane.hidden||[self.embeddedStorage canChangeLanguage]);
}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tv{return tv==self.sidebar?(NSInteger)[self navigationRows].count:(NSInteger)self.visible.count;}
- (id)tableView:(NSTableView *)tv objectValueForTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.sidebar){
        NSArray *rows=[self navigationRows];if(row<0||(NSUInteger)row>=rows.count)return @"";
        NSDictionary *entry=rows[(NSUInteger)row];NSString *key=entry[@"page"];
        if(!key)return [NSString stringWithFormat:@"%@ %@",[self.collapsedGroups containsIndex:[entry[@"group"] unsignedIntegerValue]]?@"▸":@"▾",self.sidebarCollapsed?@"":entry[@"title"]];
        NSString *label=[key isEqual:@"rules"]?SCBilingual(@"白名单与规则",@"Allowlist & Rules"):
            SCText(@{@"系统清理":SCBilingual(@"智能清理",@"Smart Cleanup"),@"空间分析":SCBilingual(@"空间管理",@"Space Management"),@"启动项":SCBilingual(@"启动与后台",@"Startup & Background")}[key]?:key);
        NSArray *icons=@[@"◉",@"✦",@"▣",@"◈",@"▤",@"▧",@"⇢",@"▣",@"▦",@"◷",@"⌘",@"☁",@"⚙",@"◇",@"▱",@"◷",@"⚙"];
        NSUInteger item=0;for(NSDictionary *group in NavigationGroups())for(NSString *page in group[@"items"]){if([page isEqual:key])goto foundIcon;item++;}
foundIcon:
        return self.sidebarCollapsed?icons[MIN(item,icons.count-1)]:[NSString stringWithFormat:@"    %@  %@",icons[MIN(item,icons.count-1)],label];
    }
    NSDictionary *r=[(SCMainResultNode *)[self.table itemAtRow:row] row];NSString *k=col.identifier;
    if([r[@"scGroup"] boolValue]&&[k isEqual:@"name"])return [NSString stringWithFormat:@"%@ (%@)",SCText(r[@"name"]),r[@"count"]];
    if([r[@"scGroup"] boolValue]&&[k isEqual:@"pick"]){
        SCMainResultNode *node=[self.table itemAtRow:row];NSUInteger eligible=0,selected=0;
        for(SCMainResultNode *child in node.children)if([child.row[@"preview"] boolValue]&&[child.row[@"id"] isKindOfClass:NSString.class]){eligible++;if([self.selection containsObject:child.row[@"id"]])selected++;}
        return @(eligible&&selected>0);
    }
    if([k isEqual:@"category"]&&[r[k] hasPrefix:@"category."])return SCRowCategoryLabel(r);
    if([k isEqual:@"pick"])return @([self.selection containsObject:r[@"id"]?:@""]);
    if([k isEqual:@"bytes"]||[k isEqual:@"allocated"])return SizeText(r[k]);
    if([k isEqual:@"modified"])return DateText(r[k]);
    if([k isEqual:@"path"]||([k isEqual:@"name"]&&[r[@"path"] length]&&![self.page isEqual:@"历史记录"]))return r[k]?:@"—";
    return SCText(r[k]?:@"—");
}
- (NSView *)tableView:(NSTableView *)tv viewForTableColumn:(NSTableColumn *)column row:(NSInteger)row {
    if(!column||row<0)return nil;
    BOOL sidebar=tv==self.sidebar;
    if(!sidebar&&(NSUInteger)row>=(NSUInteger)self.table.numberOfRows)return nil;
    NSString *identifier=[NSString stringWithFormat:@"%@.%@",sidebar?@"navigation":@"result",column.identifier];
    NSTableCellView *cell=[tv makeViewWithIdentifier:identifier owner:self];
    BOOL pick=!sidebar&&[column.identifier isEqual:@"pick"];
    BOOL badge=!sidebar&&([column.identifier isEqual:@"risk"]||[column.identifier isEqual:@"status"]);
    if(!cell){
        cell=[[NSTableCellView alloc]initWithFrame:NSMakeRect(0,0,column.width,tv.rowHeight)];cell.identifier=identifier;
        if(pick){
            NSButton *button=[NSButton checkboxWithTitle:@"" target:self action:@selector(resultCheckboxChanged:)];
            button.frame=NSMakeRect(10,3,22,tv.rowHeight-6);button.autoresizingMask=NSViewMaxXMargin;
            [cell addSubview:button];
        }else{
            if(badge){
                NSBox *box=[[NSBox alloc]initWithFrame:NSInsetRect(cell.bounds,2,4)];
                box.identifier=@"badge";box.boxType=NSBoxCustom;box.borderWidth=0;box.cornerRadius=9;
                box.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;[cell addSubview:box];
            }
            if(sidebar){
                NSImageView *icon=[[NSImageView alloc]initWithFrame:NSMakeRect(7,5,18,18)];
                icon.identifier=@"navigationIcon";icon.imageScaling=NSImageScaleProportionallyDown;[cell addSubview:icon];
            }
            NSTextField *label=[NSTextField labelWithString:@""];
            label.frame=NSInsetRect(cell.bounds,badge?8:4,4);label.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
            label.lineBreakMode=NSLineBreakByTruncatingTail;label.maximumNumberOfLines=1;
            [cell addSubview:label];cell.textField=label;
        }
    }
    id value=[self tableView:tv objectValueForTableColumn:column row:row];
    if(pick){
        NSButton *button=(NSButton *)cell.subviews.firstObject;
        button.state=[value boolValue]?NSControlStateValueOn:NSControlStateValueOff;
        button.enabled=[self tableView:tv shouldEditTableColumn:column row:row];
    }else{
        cell.textField.stringValue=[value isKindOfClass:NSString.class]?value:@"";
        cell.textField.toolTip=cell.textField.stringValue;
        cell.textField.textColor=NSColor.labelColor;
        cell.textField.font=[NSFont systemFontOfSize:12];
        if(sidebar){
            NSArray *rows=[self navigationRows];
            NSDictionary *entry=(NSUInteger)row<rows.count?rows[(NSUInteger)row]:nil;
            NSString *page=entry[@"page"];
            NSImageView *icon=nil;
            for(NSView *subview in cell.subviews)if([subview.identifier isEqual:@"navigationIcon"]){icon=(NSImageView *)subview;break;}
            icon.hidden=YES;cell.textField.frame=NSInsetRect(cell.bounds,4,4);
            if(!page){
                cell.textField.textColor=NSColor.secondaryLabelColor;cell.textField.font=[NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
            }else if(@available(macOS 11.0,*)){
                NSDictionary *symbols=@{@"概览":@"house",@"系统清理":@"sparkles",@"大文件":@"doc.zipper",@"重复文件":@"doc.on.doc",@"空间分析":@"chart.pie",@"全盘索引":@"magnifyingglass",@"空间迁移":@"externaldrive",@"应用管理":@"app",@"启动项":@"power",@"开发工具":@"hammer",@"Apple 生态":@"icloud",@"系统工具":@"gearshape",@"rules":@"shield",@"废纸篓":@"trash",@"历史记录":@"clock",@"设置":@"gear"};
                NSString *symbol=symbols[page]?:@"folder";
                NSString *label=[page isEqual:@"rules"]?SCBilingual(@"白名单与规则",@"Allowlist & Rules"):
                    SCText(@{@"系统清理":@"智能清理",@"空间分析":@"空间管理",@"启动项":@"启动与后台"}[page]?:page);
                icon.image=[NSImage imageWithSystemSymbolName:symbol accessibilityDescription:label];icon.hidden=icon.image==nil;
                if(!icon.hidden){
                    cell.textField.stringValue=self.sidebarCollapsed?@"":label;
                    cell.textField.frame=NSMakeRect(31,4,MAX(0,NSWidth(cell.bounds)-35),NSHeight(cell.bounds)-8);
                }
            }
        }else if(badge){
            NSString *text=cell.textField.stringValue.lowercaseString;
            NSColor *color=NSColor.secondaryLabelColor;
            if([text containsString:SCBilingual(@"高",@"high")]||[text containsString:SCBilingual(@"受保护",@"protected")]||[text containsString:SCBilingual(@"已保护",@"protected")])color=NSColor.systemRedColor;
            else if([text containsString:SCBilingual(@"中",@"medium")]||[text containsString:SCBilingual(@"核对",@"review")])color=NSColor.systemOrangeColor;
            else if([text containsString:SCBilingual(@"低",@"low")])color=NSColor.systemGreenColor;
            NSBox *box=(NSBox *)cell.subviews.firstObject;box.hidden=!text.length||[text isEqual:@"—"];
            box.fillColor=[color colorWithAlphaComponent:0.16];
            cell.textField.textColor=box.hidden?NSColor.secondaryLabelColor:color;
        }
    }
    return cell;
}
- (void)resultCheckboxChanged:(NSButton *)sender {
    NSInteger row=[self.table rowForView:sender];
    NSTableColumn *column=[self.table tableColumnWithIdentifier:@"pick"];
    if(row<0||(NSUInteger)row>=(NSUInteger)self.table.numberOfRows||!column)return;
    SCMainResultNode *node=[self.table itemAtRow:row];
    if(node.children.count){
        if(self.busy||self.partial||![self cleanupPage])return;
        BOOL select=sender.state==NSControlStateValueOn;
        for(SCMainResultNode *child in node.children){
            NSDictionary *candidate=child.row;NSString *identifier=candidate[@"id"];
            if(![identifier isKindOfClass:NSString.class]||!identifier.length||![candidate[@"preview"] boolValue])continue;
            if(!select){[self.selection removeObject:identifier];continue;}
            if([self.selection containsObject:identifier])continue;
            NSString *group=candidate[@"duplicateGroup"];
            if([group isKindOfClass:NSString.class]&&group.length){
                NSUInteger members=0,chosen=0;
                for(NSDictionary *other in self.rows)if([other[@"duplicateGroup"] isEqual:group]){members++;if([self.selection containsObject:other[@"id"]?:@""])chosen++;}
                if(members<2||chosen+1>=members)continue;
            }
            [self.selection addObject:identifier];
        }
        SCTrashInvalidatePreview();[self.table reloadData];[self updateControls];return;
    }
    [self tableView:self.table setObjectValue:@(sender.state==NSControlStateValueOn) forTableColumn:column row:row];
}
- (BOOL)cleanupPage{return SpecialCleanup(self.page)||[@[@"系统清理",@"大文件",@"重复文件",@"开发工具"] containsObject:self.page];}
- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.table&&[col.identifier isEqual:@"pick"]) [cell setEnabled:!self.busy&&[self cleanupPage]&&[[self resultAtRow:row][@"preview"] boolValue]&&!self.partial];
}
- (BOOL)tableView:(NSTableView *)tv shouldEditTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv!=self.table||![col.identifier isEqual:@"pick"]||self.busy||![self cleanupPage]||self.partial)return NO;
    SCMainResultNode *node=[self.table itemAtRow:row];
    if(node.children.count){for(SCMainResultNode *child in node.children)if([child.row[@"preview"] boolValue])return YES;return NO;}
    return [node.row[@"preview"] boolValue];
}
- (void)tableView:(NSTableView *)tv setObjectValue:(id)value forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(![self tableView:tv shouldEditTableColumn:col row:row])return;
    NSString *i=[self resultAtRow:row][@"id"];if(!i)return;
    NSDictionary *chosen=[self resultAtRow:row];
    NSString *group=chosen[@"duplicateGroup"];
    if([value boolValue]&&[group isKindOfClass:NSString.class]&&group.length){
        NSUInteger members=0,selected=0;
        for(NSDictionary *r in self.rows)if([r[@"duplicateGroup"] isEqual:group]){
            members++;if([self.selection containsObject:r[@"id"]?:@""])selected++;
        }
        if(members<2||selected+1>=members){
            [self.table reloadData];
            [self alert:SCBilingual(@"每组须保留一个文件",@"Keep one file in each group") info:SCBilingual(@"重复文件每组至少保留一个文件。请取消选择组内的其他文件后再选择此项。",@"Keep at least one file in each duplicate group. Deselect another file in this group before selecting this one.")];
            return;
        }
    }
    SCTrashInvalidatePreview();
    if([value boolValue])[self.selection addObject:i];else[self.selection removeObject:i];[self updateControls];
}
- (void)tableViewSelectionDidChange:(NSNotification *)n{
    if(n.object==self.sidebar){
        if(self.updatingNavigation)return;
        NSInteger selected=self.sidebar.selectedRow;NSArray *rows=[self navigationRows];
        if(selected>=0&&(NSUInteger)selected<rows.count&&!self.busy){
            NSString *page=rows[(NSUInteger)selected][@"page"];
            if(page)[self openNavigationPage:page];
        }
    }else [self updateDetails];
}
- (void)tableView:(NSTableView *)tv sortDescriptorsDidChange:(NSArray<NSSortDescriptor *> *)old{
    (void)old;if(tv==self.table)[self filter:nil];
}
- (void)outlineViewSelectionDidChange:(NSNotification *)n {
    if(n.object==self.table)[self updateDetails];
}
- (void)outlineView:(NSOutlineView *)outline sortDescriptorsDidChange:(NSArray<NSSortDescriptor *> *)old {
    (void)old;if(outline==self.table)[self filter:nil];
}
- (void)openShortcut:(NSString *)page{
    if(self.busy||self.window.attachedSheet){NSBeep();return;}
    NSUInteger index=[Pages() indexOfObject:Sections(page).firstObject];
    if(index==NSNotFound)return;
    NSAlert *alert=[NSAlert new];
    alert.messageText=SCBilingual(@"允许运行快捷扫描？",@"Allow shortcut to start a scan?");
    alert.informativeText=[NSString stringWithFormat:SCBilingual(@"外部快捷指令请求扫描 %@。仅执行本机只读分析，不清理文件。",@"An external shortcut requested a %@ scan. It will perform local read-only analysis, not cleanup."),SCText(page)];
    [alert addButtonWithTitle:SCText(@"取消")];
    [alert addButtonWithTitle:SCText(@"扫描")];
    if([alert runModal]!=NSAlertSecondButtonReturn)return;
    [self selectNavigationPage:Sections(page).firstObject];
    self.page=page;[self loadPage];[self startScan:nil];
}
- (void)changeSection:(id)sender{
    (void)sender;if(self.busy)return;
    self.page=Sections(self.page)[self.section.indexOfSelectedItem];[self loadPage];
}
- (void)changeIndexPage:(id)sender{
    if(self.busy||!self.indexReady)return;
    if(sender==self.next){if(self.offset+200>=self.indexCount)return;self.offset+=200;}
    else if(sender==self.previous)self.offset=self.offset>=200?self.offset-200:0;
    else self.offset=0;
    NSUInteger request=++self.request,offset=self.offset;
    NSString *query=self.search.stringValue;
    SCIndexScanStatus expected=self.indexStatus;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        NSDictionary *view=SCIndexQuery(expected,offset,query);
        dispatch_async(dispatch_get_main_queue(),^{
            if(request!=self.request||self.busy||![self.page isEqual:@"全盘索引"])return;
            if(!view){
                self.indexReady=NO;self.partial=YES;SCIndexScanStatus failed=self.indexStatus;failed.completion=SCIndexCompletionFailed;self.indexStatus=failed;
                self.indexCount=self.offset=0;self.rows=@[];
                self.summary.stringValue=SCBilingual(@"索引查询失败、已清除或范围已改变；请重新扫描。",@"Index query failed, was cleared, or its scope changed. Scan again.");
                [self filter:nil];return;
            }
            NSUInteger count=[view[@"count"] unsignedIntegerValue];NSArray *page=view[@"rows"];NSDictionary *summary=view[@"summary"];
            self.indexCount=count;self.rows=page;
            self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"索引 %lu 项 · 第 %lu 页 · 只读 · 跳过/错误 %lu",@"%lu indexed · page %lu · read only · %lu skipped/errors"),(unsigned long)count,(unsigned long)(offset/200+1),(unsigned long)self.issueCount];
            if(self.indexStatus.excluded)self.summary.stringValue=[self.summary.stringValue stringByAppendingFormat:SCBilingual(@" · 范围排除 %lu",@" · %lu scope exclusions"),(unsigned long)self.indexStatus.excluded];
            if(self.indexStatus.unavailable)self.summary.stringValue=[self.summary.stringValue stringByAppendingFormat:SCBilingual(@" · 不完整：%lu 个不可读取",@" · Incomplete: %lu unavailable"),(unsigned long)self.indexStatus.unavailable];
            if(summary[@"uniqueFiles"])self.summary.stringValue=[self.summary.stringValue stringByAppendingFormat:SCBilingual(@" · 去重 %@ 项 · %@",@" · %@ unique · %@"),summary[@"uniqueFiles"],SizeText(summary[@"bytes"])];
            [self filter:nil];
        });
    });
}
- (void)controlTextDidChange:(NSNotification *)n{
    if(n.object!=self.search)return;
    NSUInteger generation=++self.searchGeneration;
    if([self.page isEqual:@"全盘索引"]&&self.indexReady&&!self.busy)self.request++;
    NSString *page=[self.page copy];
    __weak typeof(self) weakSelf=self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.15*NSEC_PER_SEC)),dispatch_get_main_queue(),^{
        typeof(self) strongSelf=weakSelf;
        if(!strongSelf||generation!=strongSelf.searchGeneration||![strongSelf.page isEqual:page])return;
        if([strongSelf.page isEqual:@"全盘索引"]&&strongSelf.indexReady)[strongSelf changeIndexPage:nil];
        else [strongSelf filter:nil];
    });
}
- (void)filter:(id)sender{
    (void)sender; NSString *term=[self.page isEqual:@"全盘索引"]?@"":self.search.stringValue;
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in self.rows){
        if(!term.length){[out addObject:r];continue;}
        NSMutableArray *vals=[NSMutableArray array];
        for(NSString *key in @[@"name",@"category",@"status",@"risk",@"detail",@"path"])if([r[key] isKindOfClass:NSString.class]){[vals addObject:r[key]];if(![key isEqual:@"name"]&&![key isEqual:@"path"])[vals addObject:DisplayText(r[key])];}
        [vals addObject:SizeText(r[@"bytes"])];
        if([[vals componentsJoinedByString:@" "] localizedCaseInsensitiveContainsString:term])[out addObject:r];
    }
    NSArray<NSSortDescriptor *> *sort=self.table.sortDescriptors;
    if(sort.count){
        NSString *key=[sort.firstObject key];BOOL asc=sort.firstObject.ascending;
        [out sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
            id x=a[key],y=b[key];if(x==NSNull.null)x=nil;if(y==NSNull.null)y=nil;NSComparisonResult r=NSOrderedSame;
            if(!x&&y)r=NSOrderedAscending;else if(x&&!y)r=NSOrderedDescending;
            else if(x&&y&&[x respondsToSelector:@selector(compare:)])r=(NSComparisonResult)[x compare:y];
            if(!asc)r=(NSComparisonResult)-r;return r;
        }];
    }
    self.visible=[out copy];[self rebuildResultTree];[self.table deselectAll:nil];[self updateDetails];
    if([self.page isEqual:@"系统清理"]){
        NSArray *keys=@[@"images",@"video",@"audio",@"documents",@"apps",@"archive",@"other"];
        NSArray *extensions=@[@[@"jpg",@"jpeg",@"png",@"heic",@"gif"],@[@"mov",@"mp4",@"m4v"],@[@"mp3",@"m4a",@"wav"],@[@"pdf",@"doc",@"docx",@"txt"],@[@"app"],@[@"zip",@"dmg",@"pkg",@"tar",@"gz"]];
        NSMutableDictionary *sizes=[NSMutableDictionary dictionary];uint64_t total=0;
        for(NSDictionary *row in self.rows){
            NSString *ext=[row[@"path"] pathExtension].lowercaseString;NSUInteger category=6;
            for(NSUInteger i=0;i<extensions.count;i++)if([extensions[i] containsObject:ext?:@""]){category=i;break;}
            uint64_t bytes=[row[@"bytes"] unsignedLongLongValue],previous=[sizes[keys[category]] unsignedLongLongValue];
            sizes[keys[category]]=@(UINT64_MAX-previous<bytes?UINT64_MAX:previous+bytes);
            total=UINT64_MAX-total<bytes?UINT64_MAX:total+bytes;
        }
        [self.cleanupUsage showCategoryReport:@{@"categoryLogicalBytes":sizes,@"logicalBytes":@(total),@"scope":self.scope?:@"",@"partial":@(self.partial)}];
    }
}
- (void)clearResultSelection:(id)sender {
    (void)sender;if(self.busy)return;
    [self.selection removeAllObjects];SCTrashInvalidatePreview();[self.table reloadData];[self updateControls];
}
- (void)updateControls{
    BOOL cleanup=[self cleanupPage],settings=[self.page isEqual:@"设置"];
    BOOL showUsage=[self.page isEqual:@"系统清理"]&&self.rows.count>0;
    self.cleanupUsage.hidden=!showUsage;self.cleanupUsageHeight.constant=showUsage?100:0;
    self.batchBar.hidden=!cleanup;self.clearSelectionButton.enabled=!self.busy&&self.selection.count>0;
    uint64_t selectedBytes=0;
    for(NSDictionary *entry in self.rows)if([self.selection containsObject:entry[@"id"]?:@""]){
        uint64_t bytes=[entry[@"bytes"] unsignedLongLongValue];selectedBytes=UINT64_MAX-selectedBytes<bytes?UINT64_MAX:selectedBytes+bytes;
    }
    self.batchSummary.stringValue=[NSString stringWithFormat:SCBilingual(@"已选 %lu 项 · 预计释放 %@",@"%lu selected · Estimated release %@"),(unsigned long)self.selection.count,SizeText(@(selectedBytes))];
    BOOL migration=[self.page isEqual:@"空间迁移"];
    BOOL indexPage=[self.page isEqual:@"全盘索引"];
    self.section.enabled=!self.busy;
    self.next.hidden=self.previous.hidden=!indexPage;
    self.next.enabled=indexPage&&!self.busy&&self.indexReady&&self.offset+200<self.indexCount;
    self.previous.enabled=indexPage&&!self.busy&&self.indexReady&&self.offset>=200;
    self.scan.title=[self.page isEqual:@"概览"]?SCBilingual(@"快速扫描",@"Quick scan"):SCText(@"扫描");
    BOOL management=ApplePage(self.page)||[self.page isEqual:@"应用管理"]||[self.page isEqual:@"启动项"];
    NSString *tool=@{@"历史记录":@"历史工具…",@"空间分析":@"快照与矩形图…",@"系统清理":@"自定义规则…",
        @"应用管理":@"管理所选…",@"启动项":@"管理所选…",@"空间迁移":@"迁移与回滚…"}[self.page];
    if(ApplePage(self.page))tool=@"管理所选…";
    if([self.page isEqual:@"废纸篓"])tool=SCBilingual(@"恢复与清空…",@"Restore and empty…");
    if([self.page isEqual:@"概览"])tool=SCBilingual(@"全面扫描",@"Full scan");
    if([self.page isEqual:@"全盘索引"]&&self.table.selectedRow>=0)
        tool=SCBilingual(@"在系统清理中复核…",@"Review in Cleanup…");
    if(settings)tool=SCBilingual(@"偏好设置…",@"Preferences…");
    if([self.page isEqual:@"开发环境"]&&self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.table.numberOfRows)
        tool=[self resultAtRow:self.table.selectedRow][@"actionLabel"];
    if(ApplePage(self.page)&&(self.table.selectedRow<0||self.table.selectedRow>=(NSInteger)self.table.numberOfRows||![self resultAtRow:self.table.selectedRow][@"appleAction"]))tool=nil;
    self.tools.hidden=!tool;self.tools.title=SCText(tool?:@"");
    self.tools.enabled=!self.busy&&(!management||self.table.selectedRow>=0);
    self.language.hidden=NO;self.language.enabled=!self.busy;
    self.scan.hidden=settings||migration||[self.page isEqual:@"历史记录"];
    self.scan.enabled=!self.busy;self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||migration||[self.page isEqual:@"概览"]||[self.page isEqual:@"历史记录"];
    NSInteger index=self.table.selectedRow;
    NSDictionary *row=index>=0&&index<(NSInteger)self.table.numberOfRows?[self resultAtRow:index]:nil;
    if(management&&[row[@"readOnlyObservation"] boolValue])self.tools.enabled=NO;
    self.locate.enabled=!self.busy&&(row[@"identity"]||row[@"inspectionInode"]||(InventoryPage(self.page)&&[row[@"path"] length]));
    self.preview.hidden=!cleanup;self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;
    self.chooseDirectory.hidden=!([@[@"系统清理",@"空间分析",@"大文件",@"重复文件",@"全盘索引",@"开发环境"] containsObject:self.page]||[SCSpecialPages() containsObject:self.page]);self.chooseDirectory.enabled=!self.busy;
    self.chooseDirectory.title=[self.page isEqual:@"系统清理"]?SCBilingual(@"选择文件或目录…",@"Choose File or Folder…"):SCText(@"选择目录…");
    self.thresholdView.hidden=!settings;self.add.hidden=YES;self.remove.hidden=YES;self.options.hidden=YES;
    self.overviewPanel.hidden=![self.page isEqual:@"概览"];
    self.search.hidden=[self.page isEqual:@"概览"];
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&self.table.selectedRow>=0;
    self.options.enabled=!self.busy;[self.table tableColumnWithIdentifier:@"pick"].hidden=!cleanup;
    [(SCAdaptiveOutlineView *)self.table sc_fitColumnsToViewport];
    if(self.busy)self.summary.stringValue=SCBilingual(@"正在处理… 可取消；已完成的移动不会撤销。",@"Working… You can cancel; completed moves will not be undone.");
    else if(cleanup && self.rows.count)self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"观察 %lu 项 · 跳过/错误 %lu · 已选 %lu · %@",@"%lu items observed · %lu skipped/errors · %lu selected · %@"),(unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,self.partial?SCBilingual(@"结果不完整，请重新扫描",@"Incomplete results; scan again"):(self.limited?SCBilingual(@"覆盖受限，可缩小范围重扫",@"Limited coverage; scan a smaller scope"):SCBilingual(@"勾选可清理项目后预览",@"Select eligible items to preview"))];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.table.numberOfRows){
        NSDictionary *r=[self resultAtRow:idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
         ([r[@"path"] length]&&![self.page isEqual:@"历史记录"])?(r[@"name"]?:@""):DisplayText(r[@"name"]),r[@"path"]?:@"",DisplayText(r[@"detail"]),DisplayText(r[@"status"])];
    }else {
        NSString *base=SCBilingual(@"选择一行查看详情。仅可勾选支持清理的项目；统计、受保护及不支持的项目不能清理。",@"Select a row for details. Only eligible items can be selected for cleanup; statistics, protected and unsupported items cannot be cleaned.");
        if(self.diagnostics.count){NSMutableArray *notes=[NSMutableArray array];for(NSString *note in self.diagnostics)[notes addObject:DisplayText(note)];base=[NSString stringWithFormat:SCBilingual(@"%@\n跳过及错误（最多展示 300 条）：\n%@",@"%@\nSkipped items and errors (up to 300):\n%@"),base,[notes componentsJoinedByString:@"\n"]];}
        self.details.string=base;
    }
    [self updateControls];
}
- (void)loadPage{
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.diagnostics=@[];self.issueCount=0;self.partial=NO;self.limited=NO;
    self.request++;self.indexReady=NO;self.indexCount=self.offset=0;
    self.indexStatus=(SCIndexScanStatus){.completion=SCIndexCompletionFailed};
    NSArray *sections=Sections(self.page);[self.section removeAllItems];
    for(NSString *section in sections)[self.section addItemWithTitle:SCText(section)];
    [self.section selectItemAtIndex:[sections indexOfObject:self.page]];self.section.hidden=sections.count==1;
    self.scope=@"default";self.customRule=nil;self.heading.stringValue=SCText(self.page);self.search.stringValue=@"";
    self.summary.stringValue=SCBilingual(@"点击扫描查看当前范围。",@"Click Scan to inspect the current scope.");
    if([@[@"系统清理",@"空间分析",@"大文件",@"重复文件"] containsObject:self.page])
        self.summary.stringValue=[self.page isEqual:@"重复文件"]?SCBilingual(@"扫描默认范围或选择本地卷上的目录。重复比对会读取文件内容，每组须保留一个文件。",@"Scan the default scope or choose a folder on a local volume. Duplicate comparison reads file contents; keep one file in each group."):([self.page isEqual:@"系统清理"]?SCBilingual(@"扫描用户和共享缓存、日志及临时文件，或选择目录扫描其中的普通文件。",@"Scan user and shared caches, logs and temporary files, or choose a folder to scan its ordinary files."):SCBilingual(@"扫描默认范围，或选择本地卷上的目录。",@"Scan the default scope or choose a folder on a local volume."));
    if([self.page isEqual:@"全盘索引"])self.summary.stringValue=SCBilingual(@"扫描内置卷或指定目录，按大小分页查看。索引仅供查看。",@"Scan internal storage or choose a folder. The paged index is read only.");
    if([self.page isEqual:@"历史文件"])self.summary.stringValue=SCBilingual(@"列出至少 90 天未修改的文件。修改时间不代表上次使用时间。",@"Files unchanged for 90 days. Modification time is not last use.");
    if([self.page isEqual:@"相似照片"])self.summary.stringValue=SCBilingual(@"按缩略图比较本地图片，选中后按空格并排预览。",@"Compare local thumbnails. Press Space on a row for a side-by-side preview.");
    if([self.page isEqual:@"开发工具"])self.summary.stringValue=SCBilingual(@"扫描开发工具缓存。仅手动勾选已核对的文件。",@"Scan developer caches. Review each file before selecting it.");
    if([self.page isEqual:@"空间迁移"]){
        self.summary.stringValue=SCBilingual(@"可选择普通文件、文件夹或预设目录，核对迁移和回滚记录。",@"Choose Migrate or restore to review source, destination and pending work.");
        NSMutableArray *locations=[NSMutableArray array];NSString *home=SCCurrentHome();
        if(home)for(NSString *folder in @[@"Downloads",@".npm/_cacache",@"Library/Caches/pip"]){
            [locations addObject:@{@"name":folder,@"path":[home stringByAppendingPathComponent:folder],
                @"category":SCBilingual(@"迁移位置",@"Migration location"),@"status":SCBilingual(@"按需迁移",@"On demand"),
                @"detail":SCBilingual(@"迁移前请关闭相关应用并确认目标空间充足。",@"Close the app using this directory and check free space before migration.")}];
        }
        self.rows=locations;
    }else if([self.page isEqual:@"设置"]||[self.page isEqual:@"历史记录"]||[self.page isEqual:@"概览"]){
        NSString *page=[self.page copy];NSUInteger request=self.request;
        NSUInteger large=self.largeMB,duplicate=self.dupMB;
        self.summary.stringValue=SCBilingual(@"正在载入…",@"Loading…");
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            NSMutableArray *rows=[NSMutableArray array];NSString *summary=nil;NSArray *volumes=nil;BOOL partialVolumes=NO;
            NSArray *protectionsForOverview=nil,*unresolvedForOverview=nil;NSString *journalError=nil;
            if([page isEqual:@"设置"]){
                NSArray *protections=SCLoadSavedProtections();
                for(NSString *item in protections)[rows addObject:@{@"name":item,@"path":[item hasPrefix:@"/"]?item:@"",@"category":@"用户保护",@"status":@"保护",@"detail":SCBilingual(@"受保护项目可以查看和定位，但不能清理。",@"Protected items can be viewed and located, but cannot be cleaned."),@"protection":item}];
                summary=protections?[NSString stringWithFormat:SCBilingual(@"用户保护 %lu 项 · 大文件 ≥ %lu MiB · 重复文件 ≥ %lu MiB",@"%lu user protections · Large files ≥ %lu MiB · Duplicates ≥ %lu MiB"),(unsigned long)protections.count,(unsigned long)large,(unsigned long)duplicate]:SCBilingual(@"保护设置损坏；停止扫描。请在有效备份中恢复。",@"Protection settings are damaged; scanning has stopped. Restore them from a valid backup.");
            }else if([page isEqual:@"历史记录"]){
                NSString *error=nil;NSArray *entries=SCReadHistory(&error);
                for(NSDictionary *entry in entries){
                    NSString *name=[entry[@"page"] isKindOfClass:NSString.class]?entry[@"page"]:@"未知";
                    NSString *time=[entry[@"timestamp"] isKindOfClass:NSString.class]?entry[@"timestamp"]:@"";
                    [rows addObject:@{@"name":name,@"category":entry[@"result"]?SCBilingual(@"操作结果",@"Action result"):@"扫描摘要",@"status":[NSString stringWithFormat:@"%@ %@%@",time,DisplayText(entry[@"result"]),[entry[@"partial"] isEqual:@YES]?SCBilingual(@"（不完整）",@" (incomplete)"):@""],@"path":[entry[@"path"] isKindOfClass:NSString.class]?entry[@"path"]:@"",@"detail":[NSString stringWithFormat:SCBilingual(@"数量：%@，跳过/错误：%@，取消：%@，不完整：%@，结果：%@，已移动逻辑大小：%@\n%@",@"Count: %@, skipped/errors: %@, cancelled: %@, incomplete: %@, result: %@, logical bytes moved: %@\n%@"),entry[@"count"]?:@0,entry[@"issues"]?:@0,entry[@"cancelled"]?:@NO,entry[@"partial"]?:@NO,DisplayText(entry[@"result"]?:@"扫描"),SizeText(entry[@"movedBytes"]),DisplayText(entry[@"detail"])]}];
                }
                summary=error?DisplayText(error):SCBilingual(@"普通扫描仅保存摘要；确认清理后记录逐项结果，均仅本机保存。",@"Ordinary scans save summaries only; confirmed cleanup records each result. All history is stored locally.");
            }else{
                [rows addObjectsFromArray:[self overviewRows]];
                volumes=SCMountedLocalVolumeUsage(&partialVolumes);
                protectionsForOverview=SCLoadSavedProtections();unresolvedForOverview=SCTrashJournalUnresolved(&journalError);
                summary=SCBilingual(@"当前账户内置卷容量。清理和空间分析可另选本地卷上的目录。",@"Internal volume capacity for the current account. Cleanup and disk usage can also scan a folder on a local volume.");
            }
            dispatch_async(dispatch_get_main_queue(),^{
                if(request!=self.request||![self.page isEqual:page])return;
                self.rows=rows;self.summary.stringValue=summary;
                if([page isEqual:@"概览"]){
                    [self.overviewUsage setVolumeRecords:volumes?:@[] preferredPath:nil partial:partialVolumes];
                    uint64_t available=0;BOOL known=NO;
                    for(NSDictionary *volume in volumes){NSNumber *value=volume[@"available"];if(![value isKindOfClass:NSNumber.class])continue;known=YES;uint64_t bytes=value.unsignedLongLongValue;available=UINT64_MAX-available<bytes?UINT64_MAX:available+bytes;}
                    self.overviewAvailableBytes=known?@(available):nil;
                    self.overviewMetricValues=@[@(volumes.count),protectionsForOverview?@(protectionsForOverview.count):NSNull.null,(journalError||!unresolvedForOverview)?NSNull.null:@(unresolvedForOverview.count)];
                    [self refreshOverviewMetrics];
                }
                [self filter:nil];[self updateControls];
            });
        });
    }
    [self filter:nil];[self updateControls];
}
- (void)refreshOverviewMetrics{
    if(self.overviewMetricValues.count!=3)return;
    NSArray *values=self.overviewMetricValues;
    self.overviewMetrics[0].stringValue=[NSString stringWithFormat:SCBilingual(@"挂载卷：%lu · 可用：%@",@"Mounted volumes: %lu · Available: %@"),(unsigned long)[values[0] unsignedIntegerValue],self.overviewAvailableBytes?SizeText(self.overviewAvailableBytes):@"—"];
    self.overviewMetrics[1].stringValue=values[1]==NSNull.null?SCBilingual(@"保护规则：无法读取",@"Protection rules: unavailable"):[NSString stringWithFormat:SCBilingual(@"保护规则：%lu",@"Protection rules: %lu"),(unsigned long)[values[1] unsignedIntegerValue]];
    self.overviewMetrics[2].stringValue=values[2]==NSNull.null?SCBilingual(@"历史提醒：无法读取",@"History reminders: unavailable"):[NSString stringWithFormat:SCBilingual(@"待核实历史：%lu",@"History reminders: %lu"),(unsigned long)[values[2] unsignedIntegerValue]];
}
- (void)openOverviewDestination:(NSButton *)sender {
    NSArray *pages=@[@"系统清理",@"空间分析",@"重复文件",@"rules"];
    if(sender.tag<0||(NSUInteger)sender.tag>=pages.count)return;
    NSString *page=pages[(NSUInteger)sender.tag];
    if([self openNavigationPage:page])[self selectNavigationPage:page];
}
- (NSArray *)overviewRows{
    NSArray *rows=nil;
    NSString *home=SCCurrentHome();struct statfs s;
    NSNumber *internal=nil;
    if(home&&[[NSURL fileURLWithPath:home] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]&&internal.boolValue&&statfs(home.fileSystemRepresentation,&s)==0&&(s.f_flags&MNT_LOCAL)){
        uint64_t unit=s.f_bsize,total=s.f_blocks,free=s.f_bavail;
        if(unit&&total<=UINT64_MAX/unit&&free<=UINT64_MAX/unit)rows=@[
          @{@"name":@"卷总容量",@"bytes":@(unit*total),@"category":@"容量",@"status":@"统计",@"detail":SCBilingual(@"系统提供的卷容量，不代表已扫描范围。",@"Volume capacity reported by the system; it does not represent the scanned scope.")},
          @{@"name":@"卷可用空间",@"bytes":@(unit*free),@"category":@"容量",@"status":@"统计",@"detail":SCBilingual(@"当前可用空间估计。",@"Estimated space currently available.")}];
    }
    if(!rows.count)rows=@[@{@"name":@"内置卷容量",@"status":@"未知",@"detail":SCBilingual(@"无法验证当前用户内置卷。",@"Could not verify the current user’s internal volume.")}];
    return rows;
}
- (BOOL)canChangeLanguage {return !self.busy&&!self.window.attachedSheet&&(!self.embeddedPane||self.embeddedPane.hidden||[self.embeddedStorage canChangeLanguage]);}
- (void)changeLanguage:(id)sender {
    (void)sender;
    if(![self canChangeLanguage]||!SCLanguageCanChangeAcrossWindows()){
        NSString *choice=SCLanguagePreference();
        [self.language selectItemAtIndex:[choice isEqual:SCLanguageChinese]?1:([choice isEqual:SCLanguageEnglish]?2:0)];
        [self alert:SCL(@"common.language") info:SCL(@"language.unavailable")];return;
    }
    NSInteger index=self.language.indexOfSelectedItem;
    if(index<0||index>2)return;
    SCSetLanguage(@[@"system",@"zh",@"en"][index]);
}
- (void)refreshProtections:(NSNotification *)notification {
    (void)notification;
    SCTrashInvalidatePreview();[self.selection removeAllObjects];
    if(self.busy){[self.token cancel];return;}
    [self loadPage];
}
- (void)refreshLanguage:(NSNotification *)notification {
    (void)notification;
    NSString *choice=SCLanguagePreference();
    [self.language selectItemAtIndex:[choice isEqual:SCLanguageChinese]?1:([choice isEqual:SCLanguageEnglish]?2:0)];
    NSArray *buttons=@[self.scan,self.chooseDirectory,self.cancel,self.locate,self.preview,self.add,self.remove,self.options];
    NSArray *titles=@[@"扫描",@"选择目录…",@"取消",@"Finder 定位",@"预览并清理…",@"添加保护",@"删除保护",@"分析阈值"];
    for(NSUInteger i=0;i<buttons.count;i++)[buttons[i] setTitle:SCText(titles[i])];
    self.preview.title=SCBilingual(@"预览并移入废纸篓…",@"Preview and Move to Trash…");
    self.clearSelectionButton.title=SCBilingual(@"清除选择",@"Clear selection");
    NSDictionary *labels=@{@"pick":@"选",@"name":@"名称",@"category":@"类型",@"bytes":@"逻辑大小",@"allocated":@"分配估算",
        @"modified":@"修改时间",@"risk":@"风险",@"status":@"状态",@"path":@"路径"};
    for(NSTableColumn *c in self.table.tableColumns)c.title=SCText(labels[c.identifier]);
    self.search.placeholderString=SCBilingual(@"筛选名称、路径、类型、状态、大小",@"Search name, path, type, status or size");
    self.search.accessibilityLabel=SCBilingual(@"筛选结果",@"Filter results");
    self.sidebar.accessibilityLabel=SCBilingual(@"页面导航",@"Page navigation");
    self.section.accessibilityLabel=SCBilingual(@"页面分类",@"Page section");
    self.previous.accessibilityLabel=SCBilingual(@"上一页",@"Previous page");
    self.next.accessibilityLabel=SCBilingual(@"下一页",@"Next page");
    self.language.accessibilityLabel=SCBilingual(@"语言",@"Language");
    self.table.accessibilityLabel=SCBilingual(@"结果",@"Results");
    self.details.accessibilityLabel=SCBilingual(@"所选项目详情",@"Selected item details");
    [self.thresholdView updateLanguage];[self layoutSidebar];[self refreshOverviewMetrics];
    NSArray *quickTitles=@[SCBilingual(@"智能清理",@"Smart Cleanup"),SCBilingual(@"空间管理",@"Space Management"),SCBilingual(@"重复文件",@"Duplicate Files"),SCBilingual(@"白名单与规则",@"Allowlist & Rules")];
    for(NSUInteger i=0;i<self.overviewButtons.count;i++)self.overviewButtons[i].title=quickTitles[i];
    [self.rulesTabs setLabel:SCBilingual(@"保护白名单",@"Protection allowlist") forSegment:0];
    [self.rulesTabs setLabel:SCBilingual(@"自定义规则",@"Custom rules") forSegment:1];
    self.heading.stringValue=SCText(self.page);
    NSArray *sections=Sections(self.page);NSInteger selected=self.section.indexOfSelectedItem;
    for(NSUInteger i=0;i<sections.count&&i<(NSUInteger)self.section.numberOfItems;i++)[self.section itemAtIndex:(NSInteger)i].title=SCText(sections[i]);
    if(selected>=0&&selected<self.section.numberOfItems)[self.section selectItemAtIndex:selected];
    [self.sidebar reloadData];[self.table reloadData];[self updateDetails];
}
- (void)clearIndex:(id)sender{
    (void)sender;
    if(self.busy||self.window.attachedSheet){NSBeep();return;}
    NSAlert *alert=[NSAlert new];
    alert.messageText=SCBilingual(@"清除本地文件索引？",@"Clear the local file index?");
    alert.informativeText=SCBilingual(@"清除已保存的路径、大小和修改时间。原文件、空间快照及操作历史均保留。下次索引会重新遍历。",@"Remove indexed paths, sizes and modification dates. Files, snapshots and history are preserved. The next scan will rebuild the index.");
    [alert addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [alert addButtonWithTitle:SCBilingual(@"清除索引",@"Clear Index")];
    if([alert runModal]!=NSAlertSecondButtonReturn)return;
    self.request++;self.busy=YES;[self updateControls];self.cancel.hidden=YES;
    [self.spinner startAnimation:nil];
    self.summary.stringValue=SCBilingual(@"正在清除本地索引…",@"Clearing local index…");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        BOOL ok=SCIndexClear();
        dispatch_async(dispatch_get_main_queue(),^{
            self.busy=NO;[self.spinner stopAnimation:nil];
            if(ok&&[self.page isEqual:@"全盘索引"])[self loadPage];
            [self updateControls];
            self.summary.stringValue=ok?SCBilingual(@"已清除本地文件索引。",@"Local file index cleared."):SCBilingual(@"清除失败，请检查存储权限。",@"Could not clear index. Check storage permissions.");
        });
    });
}
- (void)openTools:(id)sender {
    (void)sender;if(self.busy)return;
    if([self.page isEqual:@"概览"]){
        [self selectNavigationPage:@"全盘索引"];
        self.page=@"全盘索引";[self loadPage];[self startScan:nil];
    }else if([self.page isEqual:@"全盘索引"]){
        NSInteger i=self.table.selectedRow;
        if(i<0||i>=(NSInteger)self.table.numberOfRows)return;
        NSDictionary *snapshot=[self resultAtRow:i];
        [self selectNavigationPage:@"系统清理"];
        self.page=@"系统清理";[self loadPage];
        [self startScanDirectory:nil indexedFile:snapshot];
    }else if([self.page isEqual:@"设置"]){
        SCShowPreferences(self.window,^{[self loadPage];});
    }else if([self.page isEqual:@"废纸篓"]){
        SCShowTrashManager(self.window,^{if(!self.busy&&[self.page isEqual:@"废纸篓"])[self startScan:nil];});
    }else if([self.page isEqual:@"开发环境"]){
        NSInteger idx=self.table.selectedRow;
        if(idx>=0&&idx<(NSInteger)self.table.numberOfRows)SCDeveloperManage(self.window,[self resultAtRow:idx],^{[self startScan:nil];});
    }else if(ApplePage(self.page)){
        NSInteger idx=self.table.selectedRow;
        if(idx>=0&&idx<(NSInteger)self.table.numberOfRows)SCAppleManage(self.window,[self resultAtRow:idx],^{[self startScan:nil];});
    }else if([self.page isEqual:@"空间分析"]){
        [self openPageIdentifier:SCPageSpace];
    }else if([self.page isEqual:@"系统清理"]){
        [self openPageIdentifier:SCPageCustomRules];
    }else if([self.page isEqual:@"历史记录"]){
        SCShowHistoryTools(self.window,^{[self loadPage];});
    }else if([self.page isEqual:@"空间迁移"]){
        [self openPageIdentifier:SCPageMigration];
    }else if([self.page isEqual:@"应用管理"]||[self.page isEqual:@"启动项"]){
        NSInteger idx=self.table.selectedRow;
        if(idx<0||idx>=(NSInteger)self.table.numberOfRows)return;
        NSString *page=[self.page copy];NSDictionary *row=[self resultAtRow:idx];
        SCManageSelectionWithCurrent(self.window,page,self.rows,row,^BOOL{
            NSInteger current=self.table.selectedRow;
            return !self.busy&&[self.page isEqual:page]&&current>=0&&current<(NSInteger)self.table.numberOfRows&&[self resultAtRow:current]==row;
        },^{[self startScan:nil];});
    }
}
- (void)chooseDirectory:(id)sender{
    (void)sender;if(self.busy)return;
    BOOL cleanup=[self.page isEqual:@"系统清理"];
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=cleanup;panel.allowsMultipleSelection=NO;
    panel.resolvesAliases=NO;panel.canCreateDirectories=NO;
    panel.message=cleanup?SCBilingual(@"选择本地普通文件或目录。可复核整目录，也可扫描其中的单个文件。",@"Choose an ordinary local file or folder. Review the entire folder, or scan its individual files."):
        ([self.page isEqual:@"重复文件"]?SCBilingual(@"选择本地卷上的文件夹。重复文件分析会读取文件内容进行比较，每组须保留一个文件。",@"Choose a folder on a local volume. Duplicate analysis reads file contents for comparison; keep one file in each group."):SCBilingual(@"选择本地卷上的文件夹。系统清理将扫描其中的普通文件，请仔细检查后再选择。",@"Choose a folder on a local volume. Cleanup scans its ordinary files; review them carefully before selecting."));
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL)return;
        NSURL *url=panel.URL;
        if(!cleanup){[self startScanDirectory:url];return;}
        NSNumber *isDirectory=nil;
        if(![url getResourceValue:&isDirectory forKey:NSURLIsDirectoryKey error:NULL]||!isDirectory.boolValue){
            [self startScanDirectory:nil indexedFile:nil manualItem:url];return;
        }
        NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"复核方式",@"Review scope");
        a.informativeText=SCBilingual(@"整目录需要复核每个后代，含受保护或不可读取内容即阻止移动。扫描目录内容则可独立选择普通文件。",@"Whole-folder review checks every descendant and blocks moving when contents are protected or unreadable. Scanning contents allows independent selection of ordinary files.");
        [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
        [a addButtonWithTitle:SCBilingual(@"扫描单个文件",@"Scan individual files")];
        [a addButtonWithTitle:SCBilingual(@"复核整目录",@"Review whole folder")];
        [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse answer){
            if(answer==NSAlertSecondButtonReturn)[self startScanDirectory:url];
            if(answer==NSAlertThirdButtonReturn)[self startScanDirectory:nil indexedFile:nil manualItem:url];
        }];
    }];
}
- (void)startScan:(id)sender{(void)sender;[self startScanDirectory:nil];}
- (void)startScanDirectory:(NSURL *)directory{[self startScanDirectory:directory indexedFile:nil];}
- (void)startScanDirectory:(NSURL *)directory indexedFile:(NSDictionary *)snapshot{
    [self startScanDirectory:directory indexedFile:snapshot manualItem:nil];
}
- (void)startScanDirectory:(NSURL *)directory indexedFile:(NSDictionary *)snapshot manualItem:(NSURL *)item{
    if(self.busy)return;
    if([self.page isEqual:@"重复文件"]){
        NSAlert *consent=[NSAlert new];
        consent.messageText=SCBilingual(@"允许精确比对文件内容？",@"Allow exact file content comparison?");
        consent.informativeText=SCBilingual(@"仅对符合资格的同大小候选读取字节，计算 SHA-256 并核对内容。不显示或上传原文，不移动文件。",@"Only eligible same-size candidates are read to calculate SHA-256 and compare bytes. File contents are not displayed or uploaded, and files are not moved.");
        [consent addButtonWithTitle:SCText(@"取消")];
        [consent addButtonWithTitle:SCBilingual(@"允许比对",@"Allow comparison")];
        if([consent runModal]!=NSAlertSecondButtonReturn)return;
    }
    if([self.page isEqual:@"概览"]){
        [self selectNavigationPage:@"系统清理"];
        self.page=@"系统清理";[self loadPage];
    }
    self.request++;
    NSArray *p=SCLoadProtections();
    if(!p){
        SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.partial=YES;
        self.indexReady=NO;self.indexCount=self.offset=0;self.indexStatus=(SCIndexScanStatus){.completion=SCIndexCompletionFailed};
        self.summary.stringValue=SCBilingual(@"保护名单读取失败，扫描已停止。",@"Could not read the protection list; scanning stopped.");[self filter:nil];return;
    }
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.diagnostics=@[];self.issueCount=0;self.partial=NO;self.limited=NO;self.busy=YES;
    self.request++;self.indexReady=NO;self.indexCount=self.offset=0;
    self.indexStatus=(SCIndexScanStatus){.completion=SCIndexCompletionFailed};
    self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    self.taskID=NSUUID.UUID.UUIDString;NSString *taskID=self.taskID,*page=self.page;
    NSDictionary *rule=self.customRule;
    BOOL indexTask=[page isEqual:@"全盘索引"]&&!snapshot&&!item&&!rule;
    self.scope=snapshot[@"path"]?:item.path?:directory.path?:@"default";
    self.heading.stringValue=rule?[NSString stringWithFormat:@"%@ · %@",SCText(page),rule[@"name"]]:SCText(page);
    NSUInteger large=self.largeMB,dup=self.dupMB;
    [self.spinner startAnimation:nil];[self filter:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSMutableArray *issues=[NSMutableArray array];__block NSUInteger issueCount=0;__block BOOL incomplete=NO,limited=NO;
            void (^issue)(NSString *)=^(NSString *s){++issueCount;
                if(indexTask){if(issues.count<300&&s)[issues addObject:s];return;}
                if(SCIsIncompleteIssue(s))incomplete=YES;if([s hasPrefix:@"[覆盖受限]"]){
                    if(!limited)[issues insertObject:s atIndex:0];limited=YES;
                    if(issues.count>300)[issues removeLastObject];
                }else if(issues.count<300&&s)[issues addObject:s];};
            NSArray *result=nil;SCIndexScanStatus indexStatus={.completion=SCIndexCompletionFailed};
            @try {
                if(snapshot){
                    result=@[];
                    if(SCIndexRowCanReveal(snapshot)){
                        NSArray *observations=SCAnalyzeFile([NSURL fileURLWithPath:snapshot[@"path"]],token,p,issue);
                        for(NSDictionary *candidate in observations){
                            SCFileIdentity *identity=candidate[@"identity"];
                            if([candidate[@"path"] isEqual:snapshot[@"path"]]&&
                               (!identity||(identity.deviceID==[snapshot[@"indexDevice"] unsignedIntValue]&&
                                identity.inode==[snapshot[@"indexInode"] unsignedLongLongValue]))&&SCIndexRowCanReveal(snapshot)){
                                result=@[candidate];break;
                            }
                        }
                    }
                    if(!result.count&&!token.cancelled)issue(SCBilingual(@"[不完整] 文件已变化或不在可复核范围，请重新索引或在 Finder 中查看。",@"[不完整] File changed or unavailable for review. Reindex or inspect in Finder."));
                }else if(item){
                    result=SCAnalyzeItem(item,token,p,issue);
                }else if(rule){
                    NSArray *files=SCAnalyzeRule(directory,[rule[@"recursive"] boolValue],token,p,issue);
                    NSMutableArray *matched=[NSMutableArray array];
                    for(NSDictionary *file in files)@autoreleasepool{
                        if(token.isCancelled)break;
                        if(SCRuleMatches(rule,file))[matched addObject:file];
                    }
                    result=matched;
                }else if(indexTask)result=SCIndexScanWithStatus(directory?:[NSURL fileURLWithPath:@"/" isDirectory:YES],token,p,&indexStatus,issue);
                else if(ApplePage(page))result=SCAppleInspect(page,token,p,issue);
                else if([page isEqual:@"废纸篓"])result=SCTrashInventory(token,p,issue);
                else if([page isEqual:@"开发环境"])result=SCDeveloperInspect(directory,token,p,issue);
                else if([SCSpecialPages() containsObject:page])result=SCSpecialScan(page,directory,token,p,issue);
                else if(directory)result=SCAnalyzeDirectory(directory,page,token,p,large,dup,issue);
                else if([@[@"应用管理",@"启动项",@"系统检查"] containsObject:page])result=SCInspect(page,token,p,issue);
                else result=SCAnalyze(page,token,p,large,dup,issue);
            }@catch(NSException *e){(void)e;indexStatus.completion=SCIndexCompletionFailed;issue(SCBilingual(@"[不完整] 内部任务异常；本次结果未发布。",@"[不完整] An internal task failed; results were not published."));result=@[];}
            if(!result)result=@[];
            if(indexTask){
                incomplete=indexStatus.completion==SCIndexCompletionFailed||indexStatus.completion==SCIndexCompletionPartial;
                limited=indexStatus.completion==SCIndexCompletionLimited||indexStatus.excluded>0;
            }
            BOOL cancelled=token.isCancelled||(indexTask&&indexStatus.completion==SCIndexCompletionCancelled);
            BOOL committedIndex=indexTask&&SCIndexStatusCanBrowse(indexStatus);
            NSUInteger observedCount=committedIndex?indexStatus.totalIndexed:result.count;
            // Store summary only. No absolute paths, metadata identities, content or secrets.
            NSDictionary *history=@{@"page":page,@"timestamp":DateText(NSDate.date),@"count":@(observedCount),@"issues":@(issueCount),@"cancelled":@(cancelled),@"partial":@(cancelled||incomplete||limited)};
            NSString *historyError=nil;
            if(!SCAppendHistory(history,&historyError)&&historyError)issue(historyError);
            NSArray *finished=[result copy],*notes=[issues copy];NSUInteger count=issueCount;
            dispatch_async(dispatch_get_main_queue(),^{
                if(![self.taskID isEqual:taskID])return;
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];
                BOOL stale=![SCLoadProtections() isEqual:p];
                self.partial=cancelled||token.isCancelled||stale||incomplete;self.limited=limited;
                self.indexReady=committedIndex&&!stale&&!cancelled&&!token.isCancelled;
                if(indexTask)self.indexStatus=indexStatus;
                // User cancellation, invalid protections and stale tasks can never make a preview.
                self.rows=(stale||(indexTask&&!self.indexReady))?@[]:finished;self.diagnostics=notes;self.issueCount=count;
                NSString *stateLabel=nil;
                if(stale)stateLabel=SCBilingual(@"保护已变化，结果丢弃",@"Protections changed; results discarded");
                else if(cancelled||token.isCancelled)stateLabel=SCBilingual(@"已取消（部分结果）",@"Cancelled (partial results)");
                else if(indexTask&&indexStatus.completion==SCIndexCompletionFailed)stateLabel=SCBilingual(@"索引失败，本次结果未发布",@"Index failed; no new results published");
                else if(incomplete)stateLabel=SCBilingual(@"不完整（部分结果）",@"Incomplete (partial results)");
                else if(limited)stateLabel=SCBilingual(@"覆盖受限",@"Limited coverage");
                else stateLabel=count?SCBilingual(@"完成（含跳过）",@"Complete (some skipped)"):SCBilingual(@"完成",@"Complete");
                self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"%@ · %lu 项 · 跳过/错误 %lu · %@",@"%@ · %lu items · %lu skipped/errors · %@"),
                   stateLabel,(unsigned long)self.rows.count,(unsigned long)count,snapshot?snapshot[@"path"]:item?item.path:directory?directory.path:SCBilingual(@"默认范围",@"Default scope")];
                [self filter:nil];
                if(self.indexReady)[self changeIndexPage:nil];
            });
        }
    });
}
- (void)cancel:(id)sender{(void)sender;SCTrashInvalidatePreview();[self.token cancel];self.summary.stringValue=SCBilingual(@"正在取消… 当前系统调用可能尚未结束。",@"Cancelling… The current system call may still be running.");}
- (void)reveal:(id)sender{
    (void)sender;if(self.busy)return;NSInteger row=self.table.selectedRow;
    if(row<0||row>=(NSInteger)self.table.numberOfRows)return;NSDictionary *r=[self resultAtRow:row];
    NSString *path=r[@"path"];NSArray *p=SCLoadProtections();
    if(!p||!path.length||
        !([self.page isEqual:@"全盘索引"]?SCIndexRowCanReveal(r):(SCScanRowCanReveal(r[@"originalObservation"]?:r,p)||SCInspectionRowCanReveal(r,p)||(InventoryPage(self.page)&&path.isAbsolutePath&&[NSFileManager.defaultManager fileExistsAtPath:path])))){
        [self alert:SCBilingual(@"无法安全定位",@"Cannot safely reveal item") info:SCBilingual(@"路径可能已变化，或该行仅是统计/诊断。请重新扫描。",@"The path may have changed, or the row may contain only statistics or diagnostics. Scan again.")];return;
    }
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)alert:(NSString *)title info:(NSString *)info{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info;[a addButtonWithTitle:SCBilingual(@"确定",@"OK")];[a beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)preview:(id)sender{
    (void)sender;if(self.busy||self.partial||!self.selection.count)return;
    NSArray *p=SCLoadProtections();if(!p){[self alert:SCBilingual(@"保护名单无效",@"Invalid protection list") info:SCBilingual(@"预览已停止。",@"Preview stopped.")];return;}
    NSSet *selected=[self.selection copy];
    NSArray *snapshot=[self.rows copy];
    BOOL partial=self.partial;
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSDictionary *plan=SCTrashPreviewWithToken(snapshot,selected,p,partial,token);
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self updateControls];
                if(token.isCancelled||![SCLoadProtections() isEqual:p]){SCTrashInvalidatePreview();self.rows=@[];self.partial=YES;[self.selection removeAllObjects];self.summary.stringValue=token.isCancelled?SCBilingual(@"预览已取消，请重新扫描。",@"Preview cancelled. Scan again."):SCBilingual(@"保护设置已变化，请重新扫描。",@"Protections changed. Scan again.");[self filter:nil];return;}
                [self presentPlan:plan];
            });
        }
    });
}
- (void)presentPlan:(NSDictionary *)plan{
    NSArray *valid=plan[@"targets"]?:@[],*skipped=plan[@"skipped"]?:@[];
    NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *r in valid)[lines addObject:[NSString stringWithFormat:SCBilingual(@"%@ — 风险：%@\n%@",@"%@ — Risk: %@\n%@"),r[@"path"]?:r[@"name"]?:@"",DisplayText(r[@"risk"]?:@"未知"),DisplayText(r[@"detail"])]];
    for(NSDictionary *r in skipped)[lines addObject:[NSString stringWithFormat:SCBilingual(@"跳过：%@ — %@",@"Skipped: %@ — %@"),r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?DisplayText(r[@"detail"]):SCBilingual(@"安全检查未通过",@"Safety check failed")]];
    BOOL canExecute=[plan[@"canExecute"] boolValue];
    NSAlert *a=[NSAlert new];a.messageText=canExecute?SCBilingual(@"确认移入废纸篓",@"Confirm move to Trash"):SCBilingual(@"无法清理所选项目",@"Cannot clean selected items");
    a.informativeText=[NSString stringWithFormat:SCBilingual(@"所选 %@ 项，可移动 %lu 项，跳过 %lu 项；逻辑大小 %@。\n%@%@",@"%@ selected, %lu movable, %lu skipped; logical size %@.\n%@%@"),plan[@"selectedCount"]?:@0,(unsigned long)valid.count,(unsigned long)skipped.count,SizeText(plan[@"bytes"]),DisplayText(plan[@"detail"]),canExecute?SCBilingual(@"\n所选文件可能包含个人数据或仍在使用的文件；请逐项核对路径和风险。确认后将移入废纸篓，取消为默认选项。",@"\nSelected files may contain personal data or still be in use. Check each path and risk. Confirmation moves them to Trash; Cancel is the default."):SCBilingual(@"\n请查看跳过原因并重新扫描。",@"\nReview the reasons for skipped items and scan again.")];
    NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,180)];t.editable=NO;t.string=[lines componentsJoinedByString:@"\n"];
    NSScrollView *sc=Scroll(t,YES);sc.frame=NSMakeRect(0,0,600,180);a.accessoryView=sc;
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];if(canExecute)[a addButtonWithTitle:SCBilingual(@"移入废纸篓",@"Move to Trash")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(canExecute&&response==NSAlertSecondButtonReturn)[self confirmPlan:plan];else SCTrashInvalidatePreview();
    }];
}
- (void)confirmPlan:(NSDictionary *)plan {
    NSArray *protection=SCLoadProtections();
    if(!protection){SCTrashInvalidatePreview();[self alert:SCBilingual(@"保护名单无效",@"Invalid protection list") info:SCBilingual(@"清理已停止。",@"Cleanup stopped.")];return;}
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSArray *outcomes=SCTrashPerformPreview(plan,protection,token);
            NSMutableArray *lines=[NSMutableArray array];BOOL recorded=YES;uint64_t movedBytes=0;NSUInteger moved=0;
            for(NSDictionary *r in outcomes){
                NSString *code=r[@"outcome"]?:@"unknown";
                if([code isEqual:@"moved"]){moved++;uint64_t n=[r[@"movedBytes"] unsignedLongLongValue];movedBytes=UINT64_MAX-movedBytes<n?UINT64_MAX:movedBytes+n;}
                [lines addObject:[NSString stringWithFormat:@"%@：%@\n%@",DisplayText(r[@"status"]?:code),r[@"path"]?:r[@"name"]?:@"",DisplayText(r[@"detail"])]];
                NSDictionary *entry=@{@"page":@"清理",@"timestamp":DateText(NSDate.date),@"planID":plan[@"planID"]?:@"",@"path":r[@"path"]?:@"",@"outcome":code,@"result":r[@"status"]?:code,@"detail":r[@"detail"]?:@"",@"movedBytes":r[@"movedBytes"]?:@0,@"count":@1,@"issues":@(![code isEqual:@"moved"]||![r[@"recoveryRecorded"] boolValue]),@"cancelled":@(token.isCancelled)};
                if([r[@"journalHandled"] boolValue]){
                    if(![r[@"journalPersisted"] boolValue])recorded=NO;
                }else if(!SCAppendHistory(entry,NULL))recorded=NO;
            }
            NSString *report=[NSString stringWithFormat:SCBilingual(@"已移入废纸篓 %lu 项，逻辑大小 %@。这不是已释放空间。%@%@\n%@",@"Moved %lu items to Trash, logical size %@. This is not freed space.%@%@\n%@"),(unsigned long)moved,SizeText(@(movedBytes)),token.isCancelled?SCBilingual(@" 已取消，已完成的移动不会撤销。",@" Cancelled; completed moves are not undone."):@"",recorded?SCBilingual(@" 逐项结果已保存到本机历史。",@" Individual results were saved to local history."):SCBilingual(@" 历史保存不完整。",@" History was not fully saved."),[lines componentsJoinedByString:@"\n"]];
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self.selection removeAllObjects];self.rows=@[];self.partial=YES;self.diagnostics=@[];self.summary.stringValue=SCBilingual(@"清理已结束，请重新扫描以获取当前结果。",@"Cleanup finished. Scan again for current results.");[self filter:nil];
                NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"清理结果",@"Cleanup results");a.informativeText=SCBilingual(@"已处理的项目及状态如下。",@"Processed items and their status are listed below.");
                NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,220)];t.editable=NO;t.string=report;
                NSScrollView *sc=Scroll(t,YES);sc.frame=NSMakeRect(0,0,600,220);a.accessoryView=sc;[a addButtonWithTitle:SCBilingual(@"关闭",@"Close")];[a beginSheetModalForWindow:self.window completionHandler:nil];
            });
        }
    });
}
- (void)addProtection:(id)sender{
    (void)sender;NSArray *current=SCLoadSavedProtections();if(!current){[self alert:SCBilingual(@"保护名单不可读取",@"Cannot read protection list") info:SCBilingual(@"不能覆盖损坏的保护设置。",@"Damaged protection settings cannot be overwritten.")];return;}
    NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"添加保护",@"Add protection");
    a.informativeText=SCBilingual(@"输入目录或文件路径、name:*.backup、ext:pdf、bundle:应用ID、rule:规则ID，或 volume:/Volumes/磁盘名称。",@"Enter a path, name:*.backup, ext:pdf, bundle:app ID, rule:rule ID or volume:/Volumes/Drive.");
    NSTextField *input=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,470,26)];input.placeholderString=SCBilingual(@"例如 bundle:com.example.app",@"For example, bundle:com.example.app");a.accessoryView=input;
    [a addButtonWithTitle:SCBilingual(@"添加",@"Add")];[a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *s=[input.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if([s hasPrefix:@"ext:"])s=s.lowercaseString;
        if([s hasPrefix:@"volume:/"]){
            NSString *path=[s substringFromIndex:7];
            s=[NSFileManager.defaultManager fileExistsAtPath:path]?(SCVolumeToken(path)?:@""):@"";
        }
        if([s hasPrefix:@"/"])s=s.stringByStandardizingPath;
        if(!SCValidProtection(s)||current.count>=256){[self alert:SCBilingual(@"无效保护项",@"Invalid protection") info:SCBilingual(@"请输入有效绝对路径或 name:/volume:/ext:/bundle:/rule: 标识，最多256项。",@"Enter a valid absolute path or name:/volume:/ext:/bundle:/rule: identifier; the limit is 256 items.")];return;}
        if(![SCLoadSavedProtections() isEqual:current]){[self loadPage];[self alert:SCBilingual(@"保护设置已变化",@"Protections changed") info:SCBilingual(@"请核对当前列表后重新添加。",@"Review the current list and add the item again.")];return;}
        if(![current containsObject:s]&&!SCSaveProtections([current arrayByAddingObject:s])){[self alert:SCBilingual(@"保存失败",@"Save failed") info:SCBilingual(@"保护设置未保存，请重试。",@"Protection settings were not saved. Try again.")];return;}[self loadPage];
    }];
}
- (void)removeProtection:(id)sender{
    (void)sender;NSInteger idx=self.table.selectedRow;if(idx<0||idx>=(NSInteger)self.table.numberOfRows)return;
    NSString *value=[self resultAtRow:idx][@"protection"];NSArray *all=SCLoadSavedProtections();if(!value||!all)return;
    NSMutableArray *p=[all mutableCopy];[p removeObject:value];if(!SCSaveProtections(p)){[self alert:SCBilingual(@"保存失败",@"Save failed") info:SCBilingual(@"保护设置未保存，请重试。",@"Protection settings were not saved. Try again.")];return;}[self loadPage];
}
- (void)windowWillClose:(NSNotification *)n{(void)n;[self.token cancel];}
@end
