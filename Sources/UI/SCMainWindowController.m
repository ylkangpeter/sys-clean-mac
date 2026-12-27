#import "SCMainWindowController.h"
#import "SCScanEngine.h"
#import "SCInspection.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import <sys/mount.h>
#import <stdint.h>
#include <limits.h>

static NSArray<NSString *> *Pages(void){
    return @[@"概览",@"系统清理",@"空间分析",@"大文件",@"重复文件",@"应用管理",@"启动项",@"系统检查",@"历史记录",@"设置"];
}
static NSString *SizeText(NSNumber *num){
    if(!num)return @"—";
    return [NSByteCountFormatter stringFromByteCount:(long long)MIN(num.unsignedLongLongValue,(uint64_t)LLONG_MAX) countStyle:NSByteCountFormatterCountStyleFile];
}
static NSString *DateText(id obj){
    if(![obj isKindOfClass:NSDate.class])return @"—";
    return [NSDateFormatter localizedStringFromDate:obj dateStyle:NSDateFormatterShortStyle timeStyle:NSDateFormatterShortStyle];
}
static NSButton *Button(NSString *title,id target,SEL action){
    NSButton *b=[NSButton buttonWithTitle:title target:target action:action];
    b.bezelStyle=NSBezelStyleRounded; return b;
}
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
    s.autohidesScrollers=YES;s.borderType=NSBezelBorder;return s;
}
@interface SCMainWindowController ()
@property(nonatomic,strong) NSTableView *sidebar;
@property(nonatomic,strong) NSTableView *table;
@property(nonatomic,strong) NSTextField *heading;
@property(nonatomic,strong) NSTextField *summary;
@property(nonatomic,strong) NSSearchField *search;
@property(nonatomic,strong) NSButton *scan;
@property(nonatomic,strong) NSButton *cancel;
@property(nonatomic,strong) NSButton *locate;
@property(nonatomic,strong) NSButton *preview;
@property(nonatomic,strong) NSButton *trash;
@property(nonatomic,strong) NSButton *add;
@property(nonatomic,strong) NSButton *remove;
@property(nonatomic,strong) NSButton *options;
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
        w.title=@"SysClean Mac";w.minSize=NSMakeSize(860,560);w.delegate=self;
        self.page=@"概览";self.selection=[NSMutableSet set];self.rows=@[];self.visible=@[];self.diagnostics=@[];
        NSInteger l=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCLargeMB"];
        NSInteger d=[[NSUserDefaults standardUserDefaults] integerForKey:@"SCDuplicateMB"];
        self.largeMB=l>=1&&l<=102400?l:100;self.dupMB=d>=1&&d<=102400?d:1;
        [self setupViews];[self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
        [self loadPage];[w center];
    }return self;
}
- (void)setupViews{
    NSView *root=self.window.contentView;
    NSSplitView *split=[NSSplitView new];split.vertical=YES;split.dividerStyle=NSSplitViewDividerStyleThin;
    split.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;split.frame=root.bounds;[root addSubview:split];
    self.sidebar=[NSTableView new];self.sidebar.headerView=nil;self.sidebar.rowHeight=31;
    self.sidebar.delegate=self;self.sidebar.dataSource=self;[self.sidebar addTableColumn:Column(@"nav",@"",150)];
    NSScrollView *nav=Scroll(self.sidebar,NO);nav.frame=NSMakeRect(0,0,178,root.bounds.size.height);
    [split addSubview:nav];
    NSView *right=[[NSView alloc]initWithFrame:NSMakeRect(179,0,root.bounds.size.width-179,root.bounds.size.height)];[split addSubview:right];
    [split setPosition:178 ofDividerAtIndex:0];
    self.heading=Label(@"概览",23,YES);self.summary=Label(@"",13,NO);self.summary.textColor=NSColor.secondaryLabelColor;
    self.scan=Button(@"扫描",self,@selector(startScan:));self.cancel=Button(@"取消",self,@selector(cancel:));
    self.locate=Button(@"Finder 定位",self,@selector(reveal:));self.preview=Button(@"预览已选",self,@selector(preview:));
    self.trash=Button(@"移入废纸篓（未启用）",self,NULL);self.trash.enabled=NO;
    self.add=Button(@"添加保护",self,@selector(addProtection:));self.remove=Button(@"删除保护",self,@selector(removeProtection:));
    self.options=Button(@"分析阈值",self,@selector(options:));
    self.search=[NSSearchField new];self.search.placeholderString=@"筛选名称、路径、类型、状态、大小";
    self.search.delegate=self;self.search.target=self;self.search.action=@selector(filter:);
    self.spinner=[NSProgressIndicator new];self.spinner.style=NSProgressIndicatorStyleSpinning;self.spinner.controlSize=NSControlSizeSmall;
    self.spinner.displayedWhenStopped=NO;
    NSStackView *toolbar=[NSStackView stackViewWithViews:@[self.scan,self.cancel,self.locate,self.preview,self.trash,self.add,self.remove,self.options,self.spinner]];
    toolbar.orientation=NSUserInterfaceLayoutOrientationHorizontal;toolbar.spacing=5;toolbar.alignment=NSLayoutAttributeCenterY;
    self.table=[NSTableView new];self.table.delegate=self;self.table.dataSource=self;self.table.rowHeight=28;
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
    if(tv==self.sidebar)return Pages()[row];
    NSDictionary *r=self.visible[row];NSString *k=col.identifier;
    if([k isEqual:@"pick"])return @([self.selection containsObject:r[@"id"]?:@""]);
    if([k isEqual:@"bytes"]||[k isEqual:@"allocated"])return SizeText(r[k]);
    if([k isEqual:@"modified"])return DateText(r[k]);
    return r[k]?:@"—";
}
- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.table&&[col.identifier isEqual:@"pick"]) [cell setEnabled:!self.busy&&[self.page isEqual:@"系统清理"]&&[self.visible[row][@"preview"] boolValue]&&!self.partial];
}
- (BOOL)tableView:(NSTableView *)tv shouldEditTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    return tv==self.table&&[col.identifier isEqual:@"pick"]&&!self.busy&&[self.page isEqual:@"系统清理"]&&[self.visible[row][@"preview"] boolValue]&&!self.partial;
}
- (void)tableView:(NSTableView *)tv setObjectValue:(id)value forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(![self tableView:tv shouldEditTableColumn:col row:row])return;
    NSString *i=self.visible[row][@"id"];if(!i)return;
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
- (void)controlTextDidChange:(NSNotification *)n{if(n.object==self.search)[self filter:nil];}
- (void)filter:(id)sender{
    (void)sender; NSString *term=self.search.stringValue;
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in self.rows){
        NSMutableArray *vals=[NSMutableArray array];
        for(NSString *key in @[@"name",@"category",@"status",@"risk",@"detail",@"path"])if([r[key] isKindOfClass:NSString.class])[vals addObject:r[key]];
        [vals addObject:SizeText(r[@"bytes"])];
        if(!term.length||[[vals componentsJoinedByString:@" "] localizedCaseInsensitiveContainsString:term])[out addObject:r];
    }
    NSArray<NSSortDescriptor *> *sort=self.table.sortDescriptors;
    if(sort.count){
        NSString *key=[sort.firstObject key];BOOL asc=sort.firstObject.ascending;
        [out sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
            id x=a[key],y=b[key];NSComparisonResult r=NSOrderedSame;
            if(!x&&y)r=NSOrderedAscending;else if(x&&!y)r=NSOrderedDescending;
            else if(x&&y&&[x respondsToSelector:@selector(compare:)])r=(NSComparisonResult)[x compare:y];
            if(!asc)r=(NSComparisonResult)-r;return r;
        }];
    }
    self.visible=[out copy];[self.table reloadData];[self.table deselectAll:nil];[self updateDetails];
}
- (void)updateControls{
    BOOL cleanup=[self.page isEqual:@"系统清理"],settings=[self.page isEqual:@"设置"];
    self.scan.hidden=settings||[self.page isEqual:@"历史记录"];
    self.scan.enabled=!self.busy;self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||[self.page isEqual:@"概览"]||[self.page isEqual:@"历史记录"];
    self.locate.enabled=!self.busy&&self.table.selectedRow>=0;
    self.preview.hidden=!cleanup;self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;
    self.trash.hidden=!cleanup;self.trash.enabled=NO;
    self.add.hidden=!settings;self.remove.hidden=!settings;self.options.hidden=!settings;
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&self.table.selectedRow>=0;
    self.options.enabled=!self.busy;[self.table tableColumnWithIdentifier:@"pick"].hidden=!cleanup;
    if(self.busy)self.summary.stringValue=@"正在后台读取… 可取消；不会修改任何扫描文件。";
    else if(cleanup && self.rows.count)self.summary.stringValue=[NSString stringWithFormat:@"观察 %lu 项 · 跳过/错误 %lu · 已选 %lu · %@",(unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,self.partial?@"结果不完整，禁止预览":@"只读预览，清理禁用"];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.visible.count){
        NSDictionary *r=self.visible[idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
         r[@"name"]?:@"",r[@"path"]?:@"",r[@"detail"]?:@"",r[@"status"]?:@""];
    }else {
        NSString *base=@"只读工具。未知范围不进入；任何观察均不构成删除授权。";
        if(self.diagnostics.count)base=[NSString stringWithFormat:@"%@\n跳过及错误（最多展示 300 条）：\n%@",base,[self.diagnostics componentsJoinedByString:@"\n"]];
        self.details.string=base;
    }
    [self updateControls];
}
- (void)loadPage{
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.diagnostics=@[];self.issueCount=0;self.partial=NO;
    self.heading.stringValue=self.page;self.search.stringValue=@"";
    self.summary.stringValue=@"点击扫描获取当前允许范围；不自动扫描。";
    if([self.page isEqual:@"设置"]){
        NSArray *p=SCLoadProtections();NSMutableArray *rows=[NSMutableArray array];
        for(NSString *s in p){[rows addObject:@{@"name":s,@"path":[s hasPrefix:@"/"]?s:@"",
            @"category":@"用户保护",@"status":@"保护", @"detail":@"保护优先：路径及交叉规则不得成为扫描/预览对象。",@"protection":s}];}
        if(!p)self.summary.stringValue=@"保护设置损坏；停止扫描。请在有效备份中恢复。";
        else self.summary.stringValue=[NSString stringWithFormat:@"用户保护 %lu 项 · 大文件 ≥ %lu MiB · 重复文件 ≥ %lu MiB",(unsigned long)p.count,(unsigned long)self.largeMB,(unsigned long)self.dupMB];
        self.rows=rows;
    }else if([self.page isEqual:@"历史记录"]){
        NSString *error=nil;NSArray *entries=SCReadHistory(&error);NSMutableArray *rows=[NSMutableArray array];
        for(NSDictionary *e in entries){NSString *name=[e[@"page"] isKindOfClass:NSString.class]?e[@"page"]:@"未知";
            NSString *time=[e[@"timestamp"] isKindOfClass:NSString.class]?e[@"timestamp"]:@"";
            [rows addObject:@{@"name":name,@"category":@"扫描摘要",@"status":time,@"path":[e[@"path"] isKindOfClass:NSString.class]?e[@"path"]:@"",@"detail":[NSString stringWithFormat:@"数量：%@，跳过/错误：%@，取消：%@，结果：%@",e[@"count"]?:@0,e[@"issues"]?:@0,e[@"cancelled"]?:@NO,e[@"result"]?:@"扫描"]}];}
        self.rows=rows;self.summary.stringValue=error?:@"普通扫描仅保存摘要；确认过的清理条件复核记录逐项结果，均仅本机保存。";
    }else if([self.page isEqual:@"概览"]){
        self.summary.stringValue=@"当前账户内置卷容量；点击刷新。文件分析仅覆盖固定登记缓存和日志目录。";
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
          @{@"name":@"卷总容量",@"bytes":@(unit*total),@"category":@"容量",@"status":@"只读",@"detail":@"系统提供的卷容量，不代表已扫描范围。"},
          @{@"name":@"卷可用空间",@"bytes":@(unit*free),@"category":@"容量",@"status":@"只读",@"detail":@"当前可用空间估计。"}];
    }
    if(!self.rows.count)self.rows=@[@{@"name":@"内置卷容量",@"status":@"未知",@"detail":@"无法验证当前用户内置卷。"}];
}
- (void)startScan:(id)sender{
    (void)sender;if(self.busy)return;
    if([self.page isEqual:@"概览"]){[self loadPage];return;}
    NSArray *p=SCLoadProtections();
    if(!p){self.summary.stringValue=@"保护名单读取失败；扫描已停止。";return;}
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.diagnostics=@[];self.issueCount=0;self.partial=NO;self.busy=YES;
    self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    self.taskID=NSUUID.UUID.UUIDString;NSString *taskID=self.taskID,*page=self.page;
    NSUInteger large=self.largeMB,dup=self.dupMB;
    [self.spinner startAnimation:nil];[self filter:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSMutableArray *issues=[NSMutableArray array];__block NSUInteger issueCount=0;__block BOOL incomplete=NO;
            void (^issue)(NSString *)=^(NSString *s){++issueCount;if([s hasPrefix:@"[不完整]"])incomplete=YES;if(issues.count<300&&s)[issues addObject:s];};
            NSArray *result=nil;
            @try {
                if([@[@"应用管理",@"启动项",@"系统检查"] containsObject:page])result=SCInspect(page,token,p,issue);
                else result=SCAnalyze(page,token,p,large,dup,issue);
            }@catch(NSException *e){(void)e;issue(@"[不完整] 内部任务异常；本次结果未发布。");result=@[];}
            if(!result)result=@[];
            BOOL cancelled=token.isCancelled;
            // Store summary only. No absolute paths, metadata identities, content or secrets.
            NSDictionary *history=@{@"page":page,@"timestamp":DateText(NSDate.date),@"count":@(result.count),@"issues":@(issueCount),@"cancelled":@(cancelled)};
            NSString *historyError=nil;
            if(!SCAppendHistory(history,&historyError)&&historyError)issue(historyError);
            NSArray *finished=[result copy],*notes=[issues copy];NSUInteger count=issueCount;
            dispatch_async(dispatch_get_main_queue(),^{
                if(![self.taskID isEqual:taskID])return;
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];
                BOOL stale=![SCLoadProtections() isEqual:p];
                self.partial=cancelled||token.isCancelled||stale||incomplete;
                // User cancellation, invalid protections and stale tasks can never make a preview.
                self.rows=stale?@[]:finished;self.diagnostics=notes;self.issueCount=count;
                self.summary.stringValue=[NSString stringWithFormat:@"%@ · %lu 项 · 跳过/错误 %lu · 仅已登记范围",
                   stale?@"保护已变化，结果丢弃":(cancelled||token.isCancelled?@"已取消（部分结果）":(count?@"完成（含跳过）":@"完成")),
                   (unsigned long)self.rows.count,(unsigned long)count];
                [self filter:nil];
            });
        }
    });
}
- (void)cancel:(id)sender{(void)sender;SCTrashInvalidatePreview();[self.token cancel];self.summary.stringValue=@"正在取消… 当前系统调用可能尚未结束。";}
- (void)reveal:(id)sender{
    (void)sender;if(self.busy)return;NSInteger row=self.table.selectedRow;
    if(row<0||row>=(NSInteger)self.visible.count)return;NSDictionary *r=self.visible[row];
    NSString *path=r[@"path"];NSArray *p=SCLoadProtections();
    if(!p||!path.length||SCPathIsProtected(path,p)||
        !(SCScanRowCanReveal(r,p)||SCInspectionRowCanReveal(r,p))){
        [self alert:@"无法安全定位" info:@"路径可能已变化、受保护，或该行仅是统计/诊断。请重新扫描；不会访问不明路径。"];return;
    }
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)alert:(NSString *)title info:(NSString *)info{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info;[a addButtonWithTitle:@"确定"];[a beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)preview:(id)sender{
    (void)sender;if(self.busy||self.partial||!self.selection.count)return;
    NSArray *p=SCLoadProtections();if(!p){[self alert:@"保护名单无效" info:@"预览已停止。"];return;}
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
    if(!valid.count){SCTrashInvalidatePreview();[self alert:@"没有可预览项目" info:plan[@"detail"]?:@"所选项目已变化，请重新扫描。"];return;}
    uint64_t allocated=0;NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *r in valid){
        uint64_t m=[r[@"allocated"] unsignedLongLongValue];allocated=UINT64_MAX-allocated<m?UINT64_MAX:allocated+m;
        if(lines.count<300)[lines addObject:r[@"path"]?:r[@"name"]?:@""];
    }
    for(NSDictionary *r in skipped)if(lines.count<300)[lines addObject:[NSString stringWithFormat:@"跳过：%@ — %@",r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?:@"安全检查未通过"]];
    if(valid.count+skipped.count>300)[lines addObject:@"（展示上限 300 项，其余已纳入合计。）"];
    NSAlert *a=[NSAlert new];a.messageText=@"清理预览与执行条件";
    a.informativeText=[NSString stringWithFormat:@"复核后 %lu 项（选中 %@）；逻辑大小 %@，分配估算 %@。\n%@\n系统废纸篓执行尚未通过独立安全验收。此操作只重新验证、记录结果，不移动文件。",
        (unsigned long)valid.count,plan[@"selectedCount"]?:@0,SizeText(plan[@"bytes"]),SizeText(@(allocated)),plan[@"detail"]?:@""];
    NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,180)];t.editable=NO;t.string=[lines componentsJoinedByString:@"\n"];
    NSScrollView *s=Scroll(t,YES);s.frame=NSMakeRect(0,0,600,180);a.accessoryView=s;
    [a addButtonWithTitle:@"复核执行条件（不移动）"];[a addButtonWithTitle:@"关闭"];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn)[self confirmPlan:plan];else SCTrashInvalidatePreview();
    }];
}
- (void)confirmPlan:(NSDictionary *)plan {
    NSArray *protection=SCLoadProtections();
    if(!protection){SCTrashInvalidatePreview();[self alert:@"保护名单无效" info:@"执行条件复核停止。"];return;}
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSArray *outcomes=SCTrashPerformPreview(plan,protection,token);
            NSMutableArray *lines=[NSMutableArray array];__block BOOL recorded=YES;
            for(NSDictionary *r in outcomes){
                if(lines.count<100)[lines addObject:[NSString stringWithFormat:@"%@：%@\n%@",r[@"status"]?:@"未知",r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?:@""]];
                // Only explicit confirmed review outcomes are saved, never a file's contents.
                NSDictionary *entry=@{@"page":@"清理条件复核",@"timestamp":DateText(NSDate.date),
                  @"planID":plan[@"planID"]?:@"",@"path":r[@"path"]?:@"",@"outcome":r[@"outcome"]?:@"unknown",
                  @"result":r[@"status"]?:@"未知",@"movedBytes":@0,@"count":@1,@"issues":@0,@"cancelled":@(token.isCancelled)};
                if(recorded&&!SCAppendHistory(entry,NULL))recorded=NO;
            }
            if(outcomes.count>100)[lines addObject:@"（结果展示上限 100 项；其余见本机历史，如存储失败可能不完整。）"];
            NSString *report=[NSString stringWithFormat:@"文件移动：0；释放空间：0。%@\n%@",recorded?@"结果记录在本机历史。":@"历史保存不完整。",[lines componentsJoinedByString:@"\n"]];
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self.selection removeAllObjects];[self.table reloadData];[self updateControls];
                NSAlert *reportAlert=[NSAlert new];reportAlert.messageText=@"执行条件复核结果（无文件移动）";
                reportAlert.informativeText=@"不会移动或删除任何文件。";
                NSTextView *text=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,560,220)];text.editable=NO;text.string=report;
                NSScrollView *sc=Scroll(text,YES);sc.frame=NSMakeRect(0,0,560,220);reportAlert.accessoryView=sc;
                [reportAlert addButtonWithTitle:@"关闭"];[reportAlert beginSheetModalForWindow:self.window completionHandler:nil];
            });
        }
    });
}
- (void)addProtection:(id)sender{
    (void)sender;NSArray *current=SCLoadProtections();if(!current){[self alert:@"保护名单不可读取" info:@"不能覆盖损坏的保护设置。"];return;}
    NSAlert *a=[NSAlert new];a.messageText=@"添加保护";
    a.informativeText=@"输入绝对文件/目录路径、bundle:应用ID 或 rule:规则ID。系统内置保护不可删除。";
    NSTextField *input=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,470,26)];input.placeholderString=@"例如 bundle:com.example.app";a.accessoryView=input;
    [a addButtonWithTitle:@"添加"];[a addButtonWithTitle:@"取消"];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *s=[input.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if([s hasPrefix:@"/"])s=s.stringByStandardizingPath;
        if(!SCValidProtection(s)||current.count>=256){[self alert:@"无效保护项" info:@"请输入有效绝对路径或 bundle:/rule: 标识，最多256项。"];return;}
        if(![current containsObject:s])SCSaveProtections([current arrayByAddingObject:s]);[self loadPage];
    }];
}
- (void)removeProtection:(id)sender{
    (void)sender;NSInteger idx=self.table.selectedRow;if(idx<0||idx>=(NSInteger)self.visible.count)return;
    NSString *value=self.visible[idx][@"protection"];NSArray *all=SCLoadProtections();if(!value||!all)return;
    NSMutableArray *p=[all mutableCopy];[p removeObject:value];SCSaveProtections(p);[self loadPage];
}
- (void)options:(id)sender{
    (void)sender;NSAlert *a=[NSAlert new];a.messageText=@"分析参数";
    a.informativeText=@"输入两个整数（MiB），范围 1–102400，以逗号分隔：大文件阈值,重复文件阈值。阈值不增加清理权限。";
    NSTextField *t=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,300,26)];t.stringValue=[NSString stringWithFormat:@"%lu,%lu",(unsigned long)self.largeMB,(unsigned long)self.dupMB];a.accessoryView=t;
    [a addButtonWithTitle:@"保存"];[a addButtonWithTitle:@"取消"];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse r){
        if(r!=NSAlertFirstButtonReturn)return;NSArray *parts=[t.stringValue componentsSeparatedByString:@","];
        if(parts.count!=2){[self alert:@"参数无效" info:@"需要两个整数。"];return;}
        NSInteger values[2];for(int i=0;i<2;i++){NSScanner *s=[NSScanner scannerWithString:parts[i]];
            if(![s scanInteger:&values[i]]||!s.isAtEnd||values[i]<1||values[i]>102400){[self alert:@"参数无效" info:@"请输入 1–102400 的整数。"];return;}}
        self.largeMB=values[0];self.dupMB=values[1];
        NSUserDefaults *u=NSUserDefaults.standardUserDefaults;[u setInteger:values[0] forKey:@"SCLargeMB"];[u setInteger:values[1] forKey:@"SCDuplicateMB"];[self loadPage];
    }];
}
- (void)windowWillClose:(NSNotification *)n{(void)n;[self.token cancel];}
@end
