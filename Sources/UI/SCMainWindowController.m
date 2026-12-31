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
#include "SCMainWindowController+ResultsAndSelection.inc"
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
#include "SCMainWindowController+ToolsAndDirectoryPicker.inc"
#include "SCMainWindowController+ScanAndTrash.inc"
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
