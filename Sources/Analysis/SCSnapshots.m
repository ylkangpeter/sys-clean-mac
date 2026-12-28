#import "SCSnapshots.h"
#import "SCLanguage.h"
#include <limits.h>

// The scan engine reports direct ordinary-file totals per directory, not recursive
// directory totals. Sum each direct observation exactly once up the hierarchy.
static NSString *const SCStoreKey=@"SCSpaceSnapshotsV1";
static uint64_t SCAdd(uint64_t a,uint64_t b){return UINT64_MAX-a<b?UINT64_MAX:a+b;}
static NSString *SCSize(uint64_t n){return [NSByteCountFormatter stringFromByteCount:(long long)MIN(n,(uint64_t)LLONG_MAX) countStyle:NSByteCountFormatterCountStyleFile];}
static NSString *SCChange(uint64_t now,uint64_t before){
    if(now==before)return @"0";
    return [NSString stringWithFormat:@"%@%@",now>before?@"+":@"−",SCSize(now>before?now-before:before-now)];
}
static NSArray *SCCleanRows(id rows){
    if(![rows isKindOfClass:NSArray.class])return @[];
    NSMutableDictionary *by=[NSMutableDictionary dictionary];
    for(id r in rows){
        if(![r isKindOfClass:NSDictionary.class])continue;
        id p=r[@"path"],n=r[@"bytes"];
        if(![p isKindOfClass:NSString.class]||![p hasPrefix:@"/"]||![p isEqual:[p stringByStandardizingPath]]||
           ![n isKindOfClass:NSNumber.class]||[n doubleValue]<0||[by objectForKey:p])continue;
        by[p]=@{ @"path":p, @"bytes":@([n unsignedLongLongValue]) };
    }
    return [by.allValues sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return [a[@"path"] compare:b[@"path"]];}];
}
NSArray *SCReadSnapshots(NSString *scope){
    id all=[NSUserDefaults.standardUserDefaults objectForKey:SCStoreKey];
    if(![all isKindOfClass:NSDictionary.class])return @[];
    id saved=all[scope];if(![saved isKindOfClass:NSArray.class])return @[];
    NSMutableArray *out=[NSMutableArray array];
    for(id s in saved)if([s isKindOfClass:NSDictionary.class]&&[s[@"date"] isKindOfClass:NSDate.class]&&[s[@"rows"] isKindOfClass:NSArray.class])
        [out addObject:@{ @"date":s[@"date"], @"rows":SCCleanRows(s[@"rows"]) }];
    [out sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return [a[@"date"] compare:b[@"date"]];}];
    return out;
}
static BOOL SCSaveSnapshot(NSString *scope,NSDictionary *snapshot){
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    id old=[defaults objectForKey:SCStoreKey];
    // Older path-only records lack stable volume/root identity. Preserve
    // them independently; never overwrite damaged records or claim that
    // they are comparable with the identity-bound snapshot store.
    if(old&&![old isKindOfClass:NSDictionary.class])return NO;
    if(old[scope]&&![old[scope] isKindOfClass:NSArray.class])return NO;
    if(!scope.length||scope.length>4096||![snapshot[@"date"] isKindOfClass:NSDate.class]||
       ![snapshot[@"rows"] isKindOfClass:NSArray.class]||[snapshot[@"rows"] count]>500000)return NO;
    NSMutableDictionary *all=old?[old mutableCopy]:[NSMutableDictionary dictionary];
    NSMutableArray *list=[SCReadSnapshots(scope) mutableCopy];
    if(old[scope]&&list.count!=[old[scope] count])return NO;[list addObject:snapshot];
    // Bound history to keep preferences from growing without limit.
    while(list.count>30)[list removeObjectAtIndex:0];all[scope]=list;
    [defaults setObject:all forKey:SCStoreKey];return [defaults synchronize];
}
@interface SCSnapshotNode : NSObject
@property(nonatomic,copy) NSString *path;
@property(nonatomic) uint64_t size;
@property(nonatomic) uint64_t previous;
@property(nonatomic,strong) NSMutableDictionary<NSString *,SCSnapshotNode *> *children;
@property(nonatomic) BOOL direct;
@end
@implementation SCSnapshotNode
@end
static SCSnapshotNode *SCNode(NSString *path){SCSnapshotNode *n=[SCSnapshotNode new];n.path=path;n.children=[NSMutableDictionary dictionary];return n;}
static void SCInsert(SCSnapshotNode *root,NSArray *rows,BOOL previous){
    for(NSDictionary *r in rows){
        NSString *path=r[@"path"];uint64_t size=[r[@"bytes"] unsignedLongLongValue];
        SCSnapshotNode *node=root;
        if(previous)node.previous=SCAdd(node.previous,size);else node.size=SCAdd(node.size,size);
        NSString *built=@"/";
        for(NSString *part in [path pathComponents]){
            if([part isEqual:@"/"])continue;
            built=[built stringByAppendingPathComponent:part];
            SCSnapshotNode *child=node.children[part];if(!child){child=SCNode(built);node.children[part]=child;}
            node=child;if(previous)node.previous=SCAdd(node.previous,size);else node.size=SCAdd(node.size,size);
        }
    }
}
static NSArray<SCSnapshotNode *> *SCChildren(SCSnapshotNode *node){
    NSMutableArray *items=[node.children.allValues mutableCopy];
    uint64_t childSize=0,childPrevious=0;
    for(SCSnapshotNode *child in items){childSize=SCAdd(childSize,child.size);childPrevious=SCAdd(childPrevious,child.previous);}
    uint64_t own=node.size>=childSize?node.size-childSize:0, old=node.previous>=childPrevious?node.previous-childPrevious:0;
    if(own||old){SCSnapshotNode *direct=SCNode(node.path);direct.direct=YES;direct.size=own;direct.previous=old;[items addObject:direct];}
    return [items sortedArrayUsingComparator:^NSComparisonResult(SCSnapshotNode *a,SCSnapshotNode *b){
        uint64_t x=MAX(a.size,a.previous),y=MAX(b.size,b.previous);if(x!=y)return x>y?NSOrderedAscending:NSOrderedDescending;return [a.path compare:b.path];}];
}
// Most recent observation no later than the cutoff; never silently choose a newer one.
static NSDictionary *SCBaseline(NSArray *history,NSDate *current,NSInteger days){
    NSDate *cutoff=[current dateByAddingTimeInterval:-(NSTimeInterval)days*86400];NSDictionary *found=nil;
    for(NSDictionary *s in history)if([s[@"date"] compare:cutoff]!=NSOrderedDescending)found=s;
    return found;
}
BOOL SCStoreSnapshotRows(NSString *scope,NSArray *rows){
    NSArray *clean=SCCleanRows(rows);
    return scope.length&&clean.count&&SCSaveSnapshot(scope,@{@"date":NSDate.date,@"rows":clean});
}
NSArray *SCSnapshotChanges(NSArray *history,NSInteger days){
    if(history.count<2||days<0)return nil;
    NSDictionary *now=history.lastObject;
    NSDictionary *base=SCBaseline([history subarrayWithRange:NSMakeRange(0,history.count-1)],now[@"date"],days);
    if(!base)return nil;
    NSMutableDictionary *byPath=[NSMutableDictionary dictionary];
    for(NSDictionary *snapshot in @[base,now])for(NSDictionary *entry in snapshot[@"rows"]){
        NSString *path=entry[@"path"];
        if(!byPath[path])byPath[path]=[NSMutableDictionary dictionaryWithDictionary:@{@"path":path,@"bytes":@0,@"previousBytes":@0}];
        byPath[path][snapshot==base?@"previousBytes":@"bytes"]=entry[@"bytes"];
    }
    NSMutableArray *changes=[NSMutableArray array];
    for(NSMutableDictionary *row in byPath.allValues){
        if([row[@"bytes"] isEqual:row[@"previousBytes"]])continue;
        row[@"detail"]=SCChange([row[@"bytes"] unsignedLongLongValue],[row[@"previousBytes"] unsignedLongLongValue]);
        [changes addObject:row];
    }
    return [changes sortedArrayUsingDescriptors:@[[NSSortDescriptor sortDescriptorWithKey:@"path" ascending:YES]]];
}
@interface SCTreemap : NSView
@property(nonatomic,strong) NSArray<SCSnapshotNode *> *nodes;
@property(nonatomic,copy) void (^selected)(SCSnapshotNode *);
@property(nonatomic,strong) NSMutableArray<NSValue *> *rects;
@end
@implementation SCTreemap
- (BOOL)isFlipped{return YES;}
- (void)drawRect:(NSRect)dirty {
    (void)dirty;[[NSColor controlBackgroundColor] setFill];NSRectFill(self.bounds);
    self.rects=[NSMutableArray array]; long double total=0;
    for(SCSnapshotNode *n in self.nodes)total+=(long double)n.size;
    NSRect remaining=NSInsetRect(self.bounds,2,2);long double left=total;
    for(NSUInteger i=0;i<self.nodes.count;i++){
        SCSnapshotNode *n=self.nodes[i];NSRect r=NSZeroRect;
        if(n.size&&left>0&&remaining.size.width>0&&remaining.size.height>0){
            CGFloat ratio=(CGFloat)((long double)n.size/left);
            if(remaining.size.width>=remaining.size.height){r=remaining;r.size.width*=ratio;remaining.origin.x+=r.size.width;remaining.size.width-=r.size.width;}
            else {r=remaining;r.size.height*=ratio;remaining.origin.y+=r.size.height;remaining.size.height-=r.size.height;}
            left-=n.size;
            [[NSColor colorWithCalibratedHue:(CGFloat)((i*37)%100)/100.0 saturation:0.48 brightness:0.76 alpha:1] setFill];NSRectFill(NSInsetRect(r,1,1));
            if(r.size.width>65&&r.size.height>35){
                NSString *label=[NSString stringWithFormat:@"%@\n%@",n.direct?SCBilingual(@"此文件夹中的文件",@"Files in this folder"):(n.path.lastPathComponent?:@"/"),SCSize(n.size)];
                [label drawInRect:NSInsetRect(r,5,4) withAttributes:@{NSFontAttributeName:[NSFont systemFontOfSize:11],NSForegroundColorAttributeName:NSColor.whiteColor}];
            }
        }
        [self.rects addObject:[NSValue valueWithRect:r]];
    }
}
- (void)mouseDown:(NSEvent *)event {NSPoint p=[self convertPoint:event.locationInWindow fromView:nil];for(NSUInteger i=0;i<MIN(self.rects.count,self.nodes.count);i++)if(NSPointInRect(p,self.rects[i].rectValue)){if(self.selected)self.selected(self.nodes[i]);break;}}
@end
@interface SCSnapshotController : NSWindowController <NSTableViewDataSource,NSTableViewDelegate,NSWindowDelegate>
@property(nonatomic,copy) NSString *scope;
@property(nonatomic,strong) NSArray *history;
@property(nonatomic,strong) NSDictionary *current;
@property(nonatomic,strong) NSDictionary *baseline;
@property(nonatomic,strong) NSDictionary *liveSnapshot;
@property(nonatomic) BOOL incomplete;
@property(nonatomic) BOOL canSave;
@property(nonatomic,strong) SCSnapshotNode *root;
@property(nonatomic,strong) SCSnapshotNode *node;
@property(nonatomic,strong) NSArray<SCSnapshotNode *> *children;
@property(nonatomic,strong) NSPopUpButton *currentMenu;
@property(nonatomic,strong) NSPopUpButton *baselineMenu;
@property(nonatomic,strong) NSPopUpButton *customMenu;
@property(nonatomic,strong) NSTextField *summary;
@property(nonatomic,strong) NSTextField *pathLabel;
@property(nonatomic,strong) NSButton *saveButton;
@property(nonatomic,strong) NSButton *upButton;
@property(nonatomic,strong) NSTableView *table;
@property(nonatomic,strong) SCTreemap *map;
@property(nonatomic,strong) NSDateFormatter *formatter;
@end
@implementation SCSnapshotController
- (instancetype)initWithRows:(NSArray *)rows scope:(NSString *)scope complete:(BOOL)complete {
    NSWindow *w=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,900,650) styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskResizable backing:NSBackingStoreBuffered defer:NO];
    if((self=[super initWithWindow:w])){
        self.scope=scope;self.history=SCReadSnapshots(scope);self.canSave=complete&&rows.count>0;
        if(rows.count){self.current=@{@"date":NSDate.date,@"rows":SCCleanRows(rows),@"live":@YES};self.liveSnapshot=self.current;self.incomplete=!complete;}
        else self.current=self.history.lastObject;
        self.formatter=[NSDateFormatter new];self.formatter.dateStyle=NSDateFormatterMediumStyle;self.formatter.timeStyle=NSDateFormatterMediumStyle;
        w.delegate=self;w.title=SCBilingual(@"旧格式空间快照（路径比较）",@"Legacy space snapshots (path comparison)");w.minSize=NSMakeSize(890,500);[self build];[self refreshMenus];[self rebuild];
    }return self;
}
- (NSTextField *)label:(NSRect)frame {NSTextField *v=[NSTextField labelWithString:@""];v.frame=frame;return v;}
- (void)build {
    NSView *v=self.window.contentView;CGFloat width=v.bounds.size.width,height=v.bounds.size.height;
    self.currentMenu=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(16,height-42,220,26) pullsDown:NO];self.currentMenu.target=self;self.currentMenu.action=@selector(currentChanged:);self.currentMenu.autoresizingMask=NSViewMinYMargin;[v addSubview:self.currentMenu];
    self.baselineMenu=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(245,height-42,175,26) pullsDown:NO];[self.baselineMenu addItemsWithTitles:@[SCBilingual(@"对比：最近",@"Compare: latest"),SCBilingual(@"对比：24 小时前",@"Compare: 24 hours"),SCBilingual(@"对比：7 天前",@"Compare: 7 days"),SCBilingual(@"对比：30 天前",@"Compare: 30 days"),SCBilingual(@"对比：90 天前",@"Compare: 90 days"),SCBilingual(@"对比：自选",@"Compare: custom")]];self.baselineMenu.target=self;self.baselineMenu.action=@selector(baselineChanged:);self.baselineMenu.autoresizingMask=NSViewMinYMargin;[v addSubview:self.baselineMenu];
    self.customMenu=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(426,height-42,190,26) pullsDown:NO];self.customMenu.target=self;self.customMenu.action=@selector(baselineChanged:);self.customMenu.autoresizingMask=NSViewMinYMargin;[v addSubview:self.customMenu];
    self.saveButton=[NSButton buttonWithTitle:SCBilingual(@"保存当前扫描",@"Save current scan") target:self action:@selector(save:)];self.saveButton.frame=NSMakeRect(width-170,height-42,155,26);self.saveButton.autoresizingMask=NSViewMinXMargin|NSViewMinYMargin;[v addSubview:self.saveButton];
    NSButton *done=[NSButton buttonWithTitle:SCBilingual(@"关闭",@"Close") target:self action:@selector(closeSheet:)];
    done.frame=NSMakeRect(width-265,height-42,90,26);done.autoresizingMask=NSViewMinXMargin|NSViewMinYMargin;done.keyEquivalent=@"\033";[v addSubview:done];
    self.summary=[self label:NSMakeRect(16,height-72,width-32,24)];self.summary.autoresizingMask=NSViewWidthSizable|NSViewMinYMargin;[v addSubview:self.summary];
    self.upButton=[NSButton buttonWithTitle:SCBilingual(@"向上",@"Up") target:self action:@selector(up:)];self.upButton.frame=NSMakeRect(16,height-106,65,26);self.upButton.autoresizingMask=NSViewMinYMargin;[v addSubview:self.upButton];
    self.pathLabel=[self label:NSMakeRect(90,height-103,width-106,22)];self.pathLabel.lineBreakMode=NSLineBreakByTruncatingMiddle;self.pathLabel.autoresizingMask=NSViewWidthSizable|NSViewMinYMargin;[v addSubview:self.pathLabel];
    self.map=[[SCTreemap alloc] initWithFrame:NSMakeRect(16,235,width-32,height-350)];self.map.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;__weak typeof(self) weakSelf=self;self.map.selected=^(SCSnapshotNode *n){[weakSelf enter:n];};[v addSubview:self.map];
    NSScrollView *scroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(16,16,width-32,208)];scroll.autoresizingMask=NSViewWidthSizable|NSViewMaxYMargin;scroll.hasVerticalScroller=YES;scroll.borderType=NSBezelBorder;
    self.table=[[NSTableView alloc] initWithFrame:scroll.bounds];self.table.delegate=self;self.table.dataSource=self;self.table.target=self;self.table.doubleAction=@selector(openSelected:);
    NSArray *titles=@[SCBilingual(@"文件夹（双击打开）",@"Folder (double-click to open)"),SCBilingual(@"大小",@"Size"),SCBilingual(@"变化",@"Change")];NSArray *keys=@[@"name",@"size",@"change"];
    for(NSUInteger i=0;i<keys.count;i++){NSTableColumn *c=[[NSTableColumn alloc] initWithIdentifier:keys[i]];c.title=titles[i];c.width=i==0?480:150;[self.table addTableColumn:c];}
    scroll.documentView=self.table;[v addSubview:scroll];
}
- (void)closeSheet:(id)sender {(void)sender;[self.window.sheetParent endSheet:self.window];}
- (void)refreshMenus {
    [self.currentMenu removeAllItems];if(self.liveSnapshot)[self.currentMenu addItemWithTitle:SCBilingual(@"当前扫描",@"Current scan")];
    for(NSDictionary *s in [self.history reverseObjectEnumerator])[self.currentMenu addItemWithTitle:[NSString stringWithFormat:@"%@ (%lu)",[self.formatter stringFromDate:s[@"date"]],(unsigned long)[self.history indexOfObjectIdenticalTo:s]+1]];
    if(!self.currentMenu.numberOfItems)[self.currentMenu addItemWithTitle:SCBilingual(@"无快照",@"No snapshots")];
    [self.customMenu removeAllItems];for(NSDictionary *s in [self.history reverseObjectEnumerator])[self.customMenu addItemWithTitle:[NSString stringWithFormat:@"%@ (%lu)",[self.formatter stringFromDate:s[@"date"]],(unsigned long)[self.history indexOfObjectIdenticalTo:s]+1]];
    self.saveButton.enabled=self.canSave;
}
- (NSArray *)eligible {NSMutableArray *a=[NSMutableArray array];for(NSDictionary *s in self.history)if(s!=self.current&&[s[@"date"] compare:self.current[@"date"]]==NSOrderedAscending)[a addObject:s];return a;}
- (void)chooseBaseline {
    NSArray *eligible=self.current?[self eligible]:@[];NSInteger mode=self.baselineMenu.indexOfSelectedItem;
    self.customMenu.hidden=mode!=5;self.customMenu.enabled=self.history.count>0;
    if(mode==0)self.baseline=eligible.lastObject;
    else if(mode>0&&mode<5)self.baseline=SCBaseline(eligible,self.current[@"date"],[@[@0,@1,@7,@30,@90][mode] integerValue]);
    else {NSInteger i=self.customMenu.indexOfSelectedItem;NSDictionary *s=(i>=0&&(NSUInteger)i<self.history.count)?self.history[self.history.count-1-(NSUInteger)i]:nil;self.baseline=[eligible containsObject:s]?s:nil;}
}
- (void)rebuild {
    [self chooseBaseline];self.root=SCNode(@"/");SCInsert(self.root,self.current[@"rows"]?:@[],NO);SCInsert(self.root,self.baseline[@"rows"]?:@[],YES);self.node=self.root;[self refreshNode];
    NSString *date=self.baseline?[self.formatter stringFromDate:self.baseline[@"date"]]:SCBilingual(@"无可用基准",@"No baseline available");
    self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"范围：%@  ·  基准：%@  ·  已观察文件%@",@"Scope: %@  ·  Baseline: %@  ·  Observed files%@"),self.scope,date,(self.current==self.liveSnapshot&&self.incomplete)?SCBilingual(@"（扫描不完整）",@" (incomplete scan)"):@""];
}
- (void)refreshNode {
    self.children=SCChildren(self.node);self.pathLabel.stringValue=[NSString stringWithFormat:@"%@   %@   %@",self.node.path,SCSize(self.node.size),self.baseline?SCChange(self.node.size,self.node.previous):@"—"];
    self.upButton.enabled=self.node!=self.root;self.map.nodes=self.children;self.map.needsDisplay=YES;[self.table reloadData];
}
- (void)enter:(SCSnapshotNode *)n {if(n&&!n.direct){self.node=n;[self refreshNode];}}
- (void)up:(id)sender {(void)sender;if(self.node==self.root)return;NSString *parent=self.node.path.stringByDeletingLastPathComponent;SCSnapshotNode *n=self.root;for(NSString *part in parent.pathComponents){if([part isEqual:@"/"])continue;n=n.children[part];if(!n)break;}self.node=n?:self.root;[self refreshNode];}
- (void)currentChanged:(id)sender {(void)sender;NSInteger i=self.currentMenu.indexOfSelectedItem;BOOL live=self.currentMenu.numberOfItems>(NSInteger)self.history.count;if(live&&i==0){self.current=self.liveSnapshot;}else{NSInteger idx=i-(live?1:0);if(idx>=0&&(NSUInteger)idx<self.history.count)self.current=self.history[self.history.count-1-(NSUInteger)idx];}[self rebuild];}
- (void)baselineChanged:(id)sender {(void)sender;[self rebuild];}
- (void)save:(id)sender {(void)sender;if(!self.canSave)return;NSDictionary *live=self.liveSnapshot;if(!live)return;NSDictionary *snapshot=@{@"date":NSDate.date,@"rows":live[@"rows"]};if(!SCSaveSnapshot(self.scope,snapshot)){NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"无法保存快照",@"Could not save snapshot");[a beginSheetModalForWindow:self.window completionHandler:nil];return;}self.history=SCReadSnapshots(self.scope);self.canSave=NO;self.current=live;[self refreshMenus];[self rebuild];}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {(void)tableView;return (NSInteger)self.children.count;}
- (id)tableView:(NSTableView *)tableView objectValueForTableColumn:(NSTableColumn *)column row:(NSInteger)row {(void)tableView;if(row<0||(NSUInteger)row>=self.children.count)return @"";SCSnapshotNode *n=self.children[(NSUInteger)row];if([column.identifier isEqual:@"name"])return n.direct?SCBilingual(@"此文件夹中的文件",@"Files in this folder"):n.path.lastPathComponent;if([column.identifier isEqual:@"size"])return SCSize(n.size);return self.baseline?SCChange(n.size,n.previous):@"—";}
- (BOOL)windowShouldClose:(NSWindow *)window {if(window.sheetParent){[window.sheetParent endSheet:window];return NO;}return YES;}
- (void)openSelected:(id)sender {(void)sender;NSInteger r=self.table.clickedRow;if(r>=0&&(NSUInteger)r<self.children.count)[self enter:self.children[(NSUInteger)r]];}
@end

void SCShowSnapshots(NSWindow *parent,NSArray<NSDictionary *> *rows,NSString *scope,BOOL complete){
    SCSnapshotController *c=[[SCSnapshotController alloc] initWithRows:rows?:@[] scope:scope?:@"" complete:complete];
    // The sheet completion retains the controller for the lifetime of the window.
    [parent beginSheet:c.window completionHandler:^(__unused NSModalResponse response){(void)c;}];
}
