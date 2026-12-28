#import "SCLocalization.h"
#import "SCProtectionMatch.h"
#import <Quartz/Quartz.h>
#import "SCMainWindowController.h"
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

@interface SCMainWindowController ()
@property(nonatomic,strong) id keyMonitor;
@property(nonatomic,strong) NSTableView *sidebar;
@property(nonatomic,strong) NSTableView *table;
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
        self.page=@"概览";self.selection=[NSMutableSet set];self.rows=@[];self.visible=@[];self.diagnostics=@[];
        NSInteger l=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCLargeMB"];
        NSInteger d=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCDuplicateMB"];
        self.largeMB=l>=1&&l<=102400?l:100;self.dupMB=d>=1&&d<=102400?d:1;
        [self setupViews];[self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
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
    if(index<0||index>=(NSInteger)self.visible.count)return NO;
    NSDictionary *row=self.visible[index];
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
    // Keep the sidebar at a predictable width. The prior split view
    // redistributed the available space when AppKit resized the window,
    // resulting in a half-width empty sidebar and clipped table columns.
    const CGFloat navWidth=198;
    self.sidebar=[NSTableView new];self.sidebar.headerView=nil;self.sidebar.rowHeight=31;
    self.sidebar.delegate=self;self.sidebar.dataSource=self;[self.sidebar addTableColumn:Column(@"nav",@"",190)];
    NSScrollView *nav=Scroll(self.sidebar,NO);nav.frame=NSMakeRect(0,0,navWidth,root.bounds.size.height);
    nav.autoresizingMask=NSViewHeightSizable|NSViewMaxXMargin;[root addSubview:nav];
    NSBox *separator=[[NSBox alloc]initWithFrame:NSMakeRect(navWidth,0,1,root.bounds.size.height)];
    separator.boxType=NSBoxSeparator;separator.autoresizingMask=NSViewHeightSizable|NSViewMaxXMargin;[root addSubview:separator];
    NSView *right=[[NSView alloc]initWithFrame:NSMakeRect(navWidth+1,0,MAX(0,root.bounds.size.width-navWidth-1),root.bounds.size.height)];
    right.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;[root addSubview:right];
    self.heading=Label(@"概览",23,YES);self.summary=Label(@"",13,NO);self.summary.textColor=NSColor.secondaryLabelColor;
    self.scan=Button(@"扫描",self,@selector(startScan:));self.cancel=Button(@"取消",self,@selector(cancel:));
    self.locate=Button(@"Finder 定位",self,@selector(reveal:));self.preview=Button(@"预览并清理…",self,@selector(preview:));
    self.chooseDirectory=Button(@"选择目录…",self,@selector(chooseDirectory:));
    self.add=Button(@"添加保护",self,@selector(addProtection:));self.remove=Button(@"删除保护",self,@selector(removeProtection:));
    self.options=Button(@"分析阈值",self,@selector(options:));
    self.tools=Button(@"",self,@selector(openTools:));
    self.language=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    [self.language addItemsWithTitles:@[@"系统 / System",@"简体中文",@"English"]];
    NSString *choice=SCLanguagePreference();
    [self.language selectItemAtIndex:[choice isEqual:SCLanguageChinese]?1:([choice isEqual:@"en"]?2:0)];
    self.language.target=self;self.language.action=@selector(changeLanguage:);
    self.search=[NSSearchField new];self.search.placeholderString=SCBilingual(@"筛选名称、路径、类型、状态、大小",@"Search name, path, type, status or size");
    self.search.delegate=self;self.search.target=self;self.search.action=@selector(filter:);
    self.spinner=[NSProgressIndicator new];self.spinner.style=NSProgressIndicatorStyleSpinning;self.spinner.controlSize=NSControlSizeSmall;
    self.spinner.displayedWhenStopped=NO;
    self.section=[[NSPopUpButton alloc]initWithFrame:NSZeroRect pullsDown:NO];
    self.section.target=self;self.section.action=@selector(changeSection:);
    self.next=Button(@"→",self,@selector(changeIndexPage:));self.previous=Button(@"←",self,@selector(changeIndexPage:));
    NSStackView *primary=[NSStackView stackViewWithViews:@[self.section,self.scan,self.previous,self.next,self.chooseDirectory,self.cancel,self.locate,self.preview]];
    NSStackView *secondary=[NSStackView stackViewWithViews:@[self.add,self.remove,self.options,self.tools,self.language,self.spinner]];
    for(NSStackView *row in @[primary,secondary]){
        row.orientation=NSUserInterfaceLayoutOrientationHorizontal;row.spacing=5;row.alignment=NSLayoutAttributeCenterY;
        row.detachesHiddenViews=YES;
    }
    NSStackView *toolbar=[NSStackView stackViewWithViews:@[primary,secondary]];
    toolbar.orientation=NSUserInterfaceLayoutOrientationVertical;toolbar.spacing=4;toolbar.alignment=NSLayoutAttributeLeading;
    self.search.accessibilityLabel=SCBilingual(@"筛选结果",@"Filter results");
    self.sidebar.accessibilityLabel=SCBilingual(@"页面导航",@"Page navigation");
    self.section.accessibilityLabel=SCBilingual(@"页面分类",@"Page section");
    self.previous.accessibilityLabel=SCBilingual(@"上一页",@"Previous page");
    self.next.accessibilityLabel=SCBilingual(@"下一页",@"Next page");
    self.language.accessibilityLabel=SCBilingual(@"语言",@"Language");
    self.table=[NSTableView new];self.table.delegate=self;self.table.dataSource=self;self.table.rowHeight=28;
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
    NSScrollView *scroll=Scroll(self.table,YES);
    self.details=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,100,80)];self.details.editable=NO;
    self.details.accessibilityLabel=SCBilingual(@"所选项目详情",@"Selected item details");
    self.details.font=[NSFont systemFontOfSize:12];self.details.textContainerInset=NSMakeSize(8,8);
    self.details.autoresizingMask=NSViewWidthSizable;self.details.horizontallyResizable=NO;self.details.verticallyResizable=YES;
    NSScrollView *detailScroll=Scroll(self.details,NO);
    NSArray *views=@[self.heading,self.summary,toolbar,self.search,scroll,detailScroll];
    for(NSView *v in views){v.translatesAutoresizingMaskIntoConstraints=NO;[right addSubview:v];
        [NSLayoutConstraint activateConstraints:@[[v.leadingAnchor constraintEqualToAnchor:right.leadingAnchor constant:15],
            [v.trailingAnchor constraintEqualToAnchor:right.trailingAnchor constant:-15]]];}
    [NSLayoutConstraint activateConstraints:@[
        [self.heading.topAnchor constraintEqualToAnchor:right.topAnchor constant:16],
        [self.summary.topAnchor constraintEqualToAnchor:self.heading.bottomAnchor constant:8],
        [toolbar.topAnchor constraintEqualToAnchor:self.summary.bottomAnchor constant:10],
        [self.search.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor constant:8],
        [scroll.topAnchor constraintEqualToAnchor:self.search.bottomAnchor constant:8],
        [detailScroll.topAnchor constraintEqualToAnchor:scroll.bottomAnchor constant:8],
        [detailScroll.heightAnchor constraintEqualToConstant:118],
        [detailScroll.bottomAnchor constraintEqualToAnchor:right.bottomAnchor constant:-14]
    ]];
}
- (BOOL)tableView:(NSTableView *)tv shouldSelectRow:(NSInteger)row {
    (void)row;return tv!=self.sidebar || !self.busy;
}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tv{return tv==self.sidebar?(NSInteger)Pages().count:(NSInteger)self.visible.count;}
- (id)tableView:(NSTableView *)tv objectValueForTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.sidebar){
        NSString *key=Pages()[row];
        return SCText(@{@"系统清理":@"智能清理",@"空间分析":@"空间管理",@"启动项":@"启动与后台"}[key]?:key);
    }
    NSDictionary *r=self.visible[row];NSString *k=col.identifier;
    if([k isEqual:@"category"]&&[r[k] hasPrefix:@"category."])return SCRowCategoryLabel(r);
    if([k isEqual:@"pick"])return @([self.selection containsObject:r[@"id"]?:@""]);
    if([k isEqual:@"bytes"]||[k isEqual:@"allocated"])return SizeText(r[k]);
    if([k isEqual:@"modified"])return DateText(r[k]);
    if([k isEqual:@"path"]||([k isEqual:@"name"]&&[r[@"path"] length]&&![self.page isEqual:@"历史记录"]))return r[k]?:@"—";
    return SCText(r[k]?:@"—");
}
- (BOOL)cleanupPage{return SpecialCleanup(self.page)||[@[@"系统清理",@"大文件",@"重复文件",@"开发工具"] containsObject:self.page];}
- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.table&&[col.identifier isEqual:@"pick"]) [cell setEnabled:!self.busy&&[self cleanupPage]&&[self.visible[row][@"preview"] boolValue]&&!self.partial];
}
- (BOOL)tableView:(NSTableView *)tv shouldEditTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    return tv==self.table&&[col.identifier isEqual:@"pick"]&&!self.busy&&[self cleanupPage]&&[self.visible[row][@"preview"] boolValue]&&!self.partial;
}
- (void)tableView:(NSTableView *)tv setObjectValue:(id)value forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(![self tableView:tv shouldEditTableColumn:col row:row])return;
    NSString *i=self.visible[row][@"id"];if(!i)return;
    NSDictionary *chosen=self.visible[row];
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
        NSInteger selected=self.sidebar.selectedRow;
        if(selected>=0 && selected<(NSInteger)Pages().count && !self.busy){
            NSString *page=Pages()[selected];if(![page isEqual:self.page]){self.page=page;[self loadPage];}
        }
    }else [self updateDetails];
}
- (void)tableView:(NSTableView *)tv sortDescriptorsDidChange:(NSArray<NSSortDescriptor *> *)old{
    (void)old;if(tv==self.table)[self filter:nil];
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
    [self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:index] byExtendingSelection:NO];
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
    if([self.page isEqual:@"全盘索引"]&&self.indexReady)[self changeIndexPage:nil];else [self filter:nil];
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
    self.visible=[out copy];[self.table reloadData];[self.table deselectAll:nil];[self updateDetails];
}
- (void)updateControls{
    BOOL cleanup=[self cleanupPage],settings=[self.page isEqual:@"设置"];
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
    if([self.page isEqual:@"开发环境"]&&self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.visible.count)
        tool=self.visible[self.table.selectedRow][@"actionLabel"];
    if(ApplePage(self.page)&&(self.table.selectedRow<0||self.table.selectedRow>=(NSInteger)self.visible.count||!self.visible[self.table.selectedRow][@"appleAction"]))tool=nil;
    self.tools.hidden=!tool;self.tools.title=SCText(tool?:@"");
    self.tools.enabled=!self.busy&&(!management||self.table.selectedRow>=0);
    self.language.hidden=!settings;self.language.enabled=!self.busy;
    self.scan.hidden=settings||migration||[self.page isEqual:@"历史记录"];
    self.scan.enabled=!self.busy;self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||migration||[self.page isEqual:@"概览"]||[self.page isEqual:@"历史记录"];
    NSInteger index=self.table.selectedRow;
    NSDictionary *row=index>=0&&index<(NSInteger)self.visible.count?self.visible[index]:nil;
    if(management&&[row[@"readOnlyObservation"] boolValue])self.tools.enabled=NO;
    self.locate.enabled=!self.busy&&(row[@"identity"]||row[@"inspectionInode"]||(InventoryPage(self.page)&&[row[@"path"] length]));
    self.preview.hidden=!cleanup;self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;
    self.chooseDirectory.hidden=!([@[@"系统清理",@"空间分析",@"大文件",@"重复文件",@"全盘索引",@"开发环境"] containsObject:self.page]||[SCSpecialPages() containsObject:self.page]);self.chooseDirectory.enabled=!self.busy;
    self.chooseDirectory.title=[self.page isEqual:@"系统清理"]?SCBilingual(@"选择文件或目录…",@"Choose File or Folder…"):SCText(@"选择目录…");
    self.add.hidden=!settings;self.remove.hidden=!settings;self.options.hidden=!settings;
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&self.table.selectedRow>=0;
    self.options.enabled=!self.busy;[self.table tableColumnWithIdentifier:@"pick"].hidden=!cleanup;
    if(self.busy)self.summary.stringValue=SCBilingual(@"正在处理… 可取消；已完成的移动不会撤销。",@"Working… You can cancel; completed moves will not be undone.");
    else if(cleanup && self.rows.count)self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"观察 %lu 项 · 跳过/错误 %lu · 已选 %lu · %@",@"%lu items observed · %lu skipped/errors · %lu selected · %@"),(unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,self.partial?SCBilingual(@"结果不完整，请重新扫描",@"Incomplete results; scan again"):(self.limited?SCBilingual(@"覆盖受限，可缩小范围重扫",@"Limited coverage; scan a smaller scope"):SCBilingual(@"勾选可清理项目后预览",@"Select eligible items to preview"))];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.visible.count){
        NSDictionary *r=self.visible[idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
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
    }else if([self.page isEqual:@"设置"]){
        NSArray *p=SCLoadSavedProtections();NSMutableArray *rows=[NSMutableArray array];
        for(NSString *s in p){[rows addObject:@{@"name":s,@"path":[s hasPrefix:@"/"]?s:@"",
            @"category":@"用户保护",@"status":@"保护", @"detail":SCBilingual(@"受保护项目可以查看和定位，但不能清理。",@"Protected items can be viewed and located, but cannot be cleaned."),@"protection":s}];}
        if(!p)self.summary.stringValue=SCBilingual(@"保护设置损坏；停止扫描。请在有效备份中恢复。",@"Protection settings are damaged; scanning has stopped. Restore them from a valid backup.");
        else self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"用户保护 %lu 项 · 大文件 ≥ %lu MiB · 重复文件 ≥ %lu MiB",@"%lu user protections · Large files ≥ %lu MiB · Duplicates ≥ %lu MiB"),(unsigned long)p.count,(unsigned long)self.largeMB,(unsigned long)self.dupMB];
        self.rows=rows;
    }else if([self.page isEqual:@"历史记录"]){
        NSString *error=nil;NSArray *entries=SCReadHistory(&error);NSMutableArray *rows=[NSMutableArray array];
        for(NSDictionary *e in entries){NSString *name=[e[@"page"] isKindOfClass:NSString.class]?e[@"page"]:@"未知";
            NSString *time=[e[@"timestamp"] isKindOfClass:NSString.class]?e[@"timestamp"]:@"";
            [rows addObject:@{@"name":name,@"category":e[@"result"]?SCBilingual(@"操作结果",@"Action result"):@"扫描摘要",@"status":[NSString stringWithFormat:@"%@ %@%@",time,DisplayText(e[@"result"]),[e[@"partial"] isEqual:@YES]?SCBilingual(@"（不完整）",@" (incomplete)"):@""],@"path":[e[@"path"] isKindOfClass:NSString.class]?e[@"path"]:@"",@"detail":[NSString stringWithFormat:SCBilingual(@"数量：%@，跳过/错误：%@，取消：%@，不完整：%@，结果：%@，已移动逻辑大小：%@\n%@",@"Count: %@, skipped/errors: %@, cancelled: %@, incomplete: %@, result: %@, logical bytes moved: %@\n%@"),e[@"count"]?:@0,e[@"issues"]?:@0,e[@"cancelled"]?:@NO,e[@"partial"]?:@NO,DisplayText(e[@"result"]?:@"扫描"),SizeText(e[@"movedBytes"]),DisplayText(e[@"detail"])]}];}
        self.rows=rows;self.summary.stringValue=error?DisplayText(error):SCBilingual(@"普通扫描仅保存摘要；确认清理后记录逐项结果，均仅本机保存。",@"Ordinary scans save summaries only; confirmed cleanup records each result. All history is stored locally.");
    }else if([self.page isEqual:@"概览"]){
        self.summary.stringValue=SCBilingual(@"当前账户内置卷容量。清理和空间分析可另选本地卷上的目录。",@"Internal volume capacity for the current account. Cleanup and disk usage can also scan a folder on a local volume.");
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
          @{@"name":@"卷总容量",@"bytes":@(unit*total),@"category":@"容量",@"status":@"统计",@"detail":SCBilingual(@"系统提供的卷容量，不代表已扫描范围。",@"Volume capacity reported by the system; it does not represent the scanned scope.")},
          @{@"name":@"卷可用空间",@"bytes":@(unit*free),@"category":@"容量",@"status":@"统计",@"detail":SCBilingual(@"当前可用空间估计。",@"Estimated space currently available.")}];
    }
    if(!self.rows.count)self.rows=@[@{@"name":@"内置卷容量",@"status":@"未知",@"detail":SCBilingual(@"无法验证当前用户内置卷。",@"Could not verify the current user’s internal volume.")}];
}
- (BOOL)canChangeLanguage {return !self.busy&&!self.window.attachedSheet;}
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
    [self.sidebar reloadData];[self loadPage];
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
        [self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:2] byExtendingSelection:NO];
        self.page=@"全盘索引";[self loadPage];[self startScan:nil];
    }else if([self.page isEqual:@"全盘索引"]){
        NSInteger i=self.table.selectedRow;
        if(i<0||i>=(NSInteger)self.visible.count)return;
        NSDictionary *snapshot=self.visible[i];
        [self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:[Pages() indexOfObject:@"系统清理"]] byExtendingSelection:NO];
        self.page=@"系统清理";[self loadPage];
        [self startScanDirectory:nil indexedFile:snapshot];
    }else if([self.page isEqual:@"设置"]){
        SCShowPreferences(self.window,^{[self loadPage];});
    }else if([self.page isEqual:@"废纸篓"]){
        SCShowTrashManager(self.window,^{if(!self.busy&&[self.page isEqual:@"废纸篓"])[self startScan:nil];});
    }else if([self.page isEqual:@"开发环境"]){
        NSInteger idx=self.table.selectedRow;
        if(idx>=0&&idx<(NSInteger)self.visible.count)SCDeveloperManage(self.window,self.visible[idx],^{[self startScan:nil];});
    }else if(ApplePage(self.page)){
        NSInteger idx=self.table.selectedRow;
        if(idx>=0&&idx<(NSInteger)self.visible.count)SCAppleManage(self.window,self.visible[idx],^{[self startScan:nil];});
    }else if([self.page isEqual:@"空间分析"]){
        NSAlert *alert=[NSAlert new];
        alert.messageText=SCBilingual(@"选择空间快照入口",@"Choose space snapshot workflow");
        alert.informativeText=SCBilingual(@"推荐使用磁盘分析中的根及卷身份核验快照。原有历史只含路径及大小，不能与身份核验快照混合比较；仍可查看旧记录与当前旧格式分析。",@"Use Disk Analysis for identity-bound root and volume snapshots. Existing legacy records contain only paths and sizes and cannot be compared with identity-bound snapshots. You can still review legacy records and the current legacy scan.");
        [alert addButtonWithTitle:SCText(@"取消")];
        [alert addButtonWithTitle:SCBilingual(@"磁盘分析快照",@"Disk Analysis snapshots")];
        [alert addButtonWithTitle:SCBilingual(@"旧格式快照",@"Legacy snapshots")];
        NSModalResponse response=[alert runModal];
        if(response==NSAlertSecondButtonReturn)[NSApp sendAction:@selector(showSpaceAnalysis:) to:NSApp.delegate from:self];
        else if(response==NSAlertThirdButtonReturn)SCShowSnapshots(self.window,self.rows,self.scope,!self.partial&&!self.limited&&self.rows.count>0);
    }else if([self.page isEqual:@"系统清理"]){
        NSAlert *alert=[NSAlert new];
        alert.messageText=SCBilingual(@"选择自定义规则入口",@"Choose custom rule workflow");
        alert.informativeText=SCBilingual(@"推荐使用带明确根目录与过滤条件的规则。旧格式规则仍可查看、导入和预览，两种格式分别保存，不会自动转换清理范围。",@"Use rules with an explicit root and bounded filters. Legacy rules remain available for review, import and preview; formats are saved separately and never silently broaden a cleanup scope.");
        [alert addButtonWithTitle:SCText(@"取消")];
        [alert addButtonWithTitle:SCBilingual(@"严格规则",@"Scoped rules")];
        [alert addButtonWithTitle:SCBilingual(@"旧格式规则",@"Legacy rules")];
        NSModalResponse response=[alert runModal];
        if(response==NSAlertSecondButtonReturn)[NSApp sendAction:@selector(showStrictRules:) to:NSApp.delegate from:self];
        else if(response==NSAlertThirdButtonReturn)SCShowRules(self.window,^(NSURL *directory,NSDictionary *rule){
            self.customRule=rule;[self startScanDirectory:directory];self.customRule=nil;
        });
    }else if([self.page isEqual:@"历史记录"]){
        SCShowHistoryTools(self.window,^{[self loadPage];});
    }else if([self.page isEqual:@"空间迁移"]){
        NSAlert *alert=[NSAlert new];
        alert.messageText=SCBilingual(@"选择空间迁移入口",@"Choose migration workflow");
        alert.informativeText=SCBilingual(@"推荐先创建并核验独立副本，原位置保持不变。已有重定向任务的恢复，或明确需要切换原路径时，使用重定向与恢复入口。两个入口的记录不能互相执行。",@"Create and verify a separate copy first, leaving the source unchanged. Use redirect and restore for existing redirection records or when explicitly switching the source path. The two entry points cannot execute each other's records.");
        [alert addButtonWithTitle:SCText(@"取消")];
        [alert addButtonWithTitle:SCBilingual(@"核验独立副本",@"Verified copy")];
        [alert addButtonWithTitle:SCBilingual(@"重定向及恢复",@"Redirect and restore")];
        NSModalResponse response=[alert runModal];
        if(response==NSAlertSecondButtonReturn)[NSApp sendAction:@selector(showVerifiedMigration:) to:NSApp.delegate from:self];
        else if(response==NSAlertThirdButtonReturn)SCShowMigration(self.window,^{[self loadPage];});
    }else if([self.page isEqual:@"应用管理"]||[self.page isEqual:@"启动项"]){
        NSInteger idx=self.table.selectedRow;
        if(idx<0||idx>=(NSInteger)self.visible.count)return;
        NSString *page=[self.page copy];NSDictionary *row=self.visible[idx];
        SCManageSelectionWithCurrent(self.window,page,self.rows,row,^BOOL{
            NSInteger current=self.table.selectedRow;
            return !self.busy&&[self.page isEqual:page]&&current>=0&&current<(NSInteger)self.visible.count&&self.visible[current]==row;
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
        [self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:1] byExtendingSelection:NO];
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
    if(row<0||row>=(NSInteger)self.visible.count)return;NSDictionary *r=self.visible[row];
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
    (void)sender;NSInteger idx=self.table.selectedRow;if(idx<0||idx>=(NSInteger)self.visible.count)return;
    NSString *value=self.visible[idx][@"protection"];NSArray *all=SCLoadSavedProtections();if(!value||!all)return;
    NSMutableArray *p=[all mutableCopy];[p removeObject:value];if(!SCSaveProtections(p)){[self alert:SCBilingual(@"保存失败",@"Save failed") info:SCBilingual(@"保护设置未保存，请重试。",@"Protection settings were not saved. Try again.")];return;}[self loadPage];
}
- (void)options:(id)sender{
    (void)sender;NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"分析参数",@"Analysis thresholds");
    a.informativeText=SCBilingual(@"输入两个整数（MiB），范围 1–102400，以逗号分隔：大文件阈值,重复文件阈值。清理前请核对所选文件。",@"Enter two integers in MiB, from 1 to 102400, separated by a comma: large-file threshold, duplicate-file threshold. Review selected files before cleanup.");
    NSTextField *t=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,300,26)];t.stringValue=[NSString stringWithFormat:@"%lu,%lu",(unsigned long)self.largeMB,(unsigned long)self.dupMB];a.accessoryView=t;
    [a addButtonWithTitle:SCBilingual(@"保存",@"Save")];[a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse r){
        if(r!=NSAlertFirstButtonReturn)return;NSArray *parts=[t.stringValue componentsSeparatedByString:@","];
        if(parts.count!=2){[self alert:SCBilingual(@"参数无效",@"Invalid thresholds") info:SCBilingual(@"需要两个整数。",@"Enter two integers.")];return;}
        NSInteger values[2];for(int i=0;i<2;i++){NSScanner *s=[NSScanner scannerWithString:parts[i]];
            if(![s scanInteger:&values[i]]||!s.isAtEnd||values[i]<1||values[i]>102400){[self alert:SCBilingual(@"参数无效",@"Invalid thresholds") info:SCBilingual(@"请输入 1–102400 的整数。",@"Enter integers from 1 to 102400.")];return;}}
        self.largeMB=values[0];self.dupMB=values[1];
        NSUserDefaults *u=NSUserDefaults.standardUserDefaults;[u setInteger:values[0] forKey:@"SCLargeMB"];[u setInteger:values[1] forKey:@"SCDuplicateMB"];[self loadPage];
    }];
}
- (void)windowWillClose:(NSNotification *)n{(void)n;[self.token cancel];}
@end
