#import "SCLocalization.h"
#import "SCMainWindowController.h"
#import "SCScanEngine.h"
#import "SCMetadataAnalyzer.h"
#import "SCInspection.h"
#import "SCManagementInspector.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import <sys/mount.h>
#import <stdint.h>
#include <limits.h>

static NSArray<NSString *> *Pages(void){
    return @[SCPageOverview,SCPageCleanup,SCPageSpace,SCPageLarge,SCPageDuplicates,SCPageApplications,SCPageStartup,SCPageSystem,SCPageHistory,SCPageSettings];
}
static BOOL BroadPage(NSString *p){return [@[SCPageSpace,SCPageLarge,SCPageDuplicates] containsObject:p?:@""];}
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
// Explicit opaque native background fixes clipped/transparent panels and
// adopts the current appearance; no layer colors are frozen across themes.
@interface SCBackgroundView : NSView
@end
@implementation SCBackgroundView
- (BOOL)isOpaque { return YES; }
- (void)drawRect:(NSRect)rect {
    [NSColor.windowBackgroundColor setFill];NSRectFill(rect);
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
    NSRect labelRect=NSMakeRect(10,floor((self.bounds.size.height-size.height)/2),MAX(0,self.bounds.size.width-20),size.height);
    [label drawWithRect:labelRect options:NSStringDrawingTruncatesLastVisibleLine attributes:attributes];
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
@property(nonatomic,copy) NSArray<SCNavigationButton *> *navigationButtons;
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
@property(nonatomic,strong) NSButton *scopeButton;
@property(nonatomic,strong) NSButton *volumeButton;
@property(nonatomic,strong) NSButton *accessButton;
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
        w.contentView=[[SCBackgroundView alloc] initWithFrame:w.contentView.bounds];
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
    // Fixed-width navigation uses real native NSButtons with explicit row
    // frames/constraints, independent of the size or contents of the data table.
    self.sidebar=[SCNavigationBackground new];self.sidebar.translatesAutoresizingMaskIntoConstraints=NO;
    [root addSubview:self.sidebar];
    NSView *right=[SCBackgroundView new];right.translatesAutoresizingMaskIntoConstraints=NO;[root addSubview:right];
    [NSLayoutConstraint activateConstraints:@[
        [self.sidebar.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [self.sidebar.topAnchor constraintEqualToAnchor:root.topAnchor],
        [self.sidebar.bottomAnchor constraintEqualToAnchor:root.bottomAnchor],
        [self.sidebar.widthAnchor constraintEqualToConstant:208],
        [right.leadingAnchor constraintEqualToAnchor:self.sidebar.trailingAnchor],
        [right.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [right.topAnchor constraintEqualToAnchor:root.topAnchor],
        [right.bottomAnchor constraintEqualToAnchor:root.bottomAnchor]
    ]];
    NSMutableArray<SCNavigationButton *> *navButtons=[NSMutableArray array];
    NSArray<NSString *> *pages=Pages();
    for(NSUInteger i=0;i<pages.count;i++){
        SCNavigationButton *button=[[SCNavigationButton alloc]initWithFrame:NSMakeRect(10,0,188,32)];
        button.translatesAutoresizingMaskIntoConstraints=NO;button.bordered=NO;
        button.alignment=NSTextAlignmentLeft;button.font=[NSFont systemFontOfSize:14];
        [button setButtonType:NSButtonTypeMomentaryChange];
        button.title=SCPageLabel(pages[i]);button.tag=(NSInteger)i;
        button.target=self;button.action=@selector(navigationClicked:);
        button.accessibilityLabel=button.title;
        button.pageSelected=[self.page isEqual:pages[i]];
        [self.sidebar addSubview:button];[navButtons addObject:button];
        [NSLayoutConstraint activateConstraints:@[
            [button.leadingAnchor constraintEqualToAnchor:self.sidebar.leadingAnchor constant:10],
            [button.trailingAnchor constraintEqualToAnchor:self.sidebar.trailingAnchor constant:-10],
            [button.topAnchor constraintEqualToAnchor:self.sidebar.topAnchor constant:14+34*i],
            [button.heightAnchor constraintEqualToConstant:32]
        ]];
    }
    self.navigationButtons=[navButtons copy];
    self.heading=Label(SCPageLabel(SCPageOverview),23,YES);self.summary=Label(@"",13,NO);self.summary.textColor=NSColor.secondaryLabelColor;
    self.summary.lineBreakMode=NSLineBreakByWordWrapping;self.summary.maximumNumberOfLines=2;
    self.summary.cell.wraps=YES;
    self.scan=Button(SCL(@"ui.scan"),self,@selector(startScan:));self.cancel=Button(SCL(@"ui.cancel"),self,@selector(cancel:));
    self.locate=Button(SCL(@"ui.reveal.in.finder"),self,@selector(reveal:));self.preview=Button(SCL(@"ui.preview.selection"),self,@selector(preview:));
    self.trash=Button(SCL(@"ui.trash.disabled"),self,NULL);self.trash.enabled=NO;
    self.add=Button(SCL(@"ui.add.protection"),self,@selector(addProtection:));self.remove=Button(SCL(@"ui.remove.protection"),self,@selector(removeProtection:));
    self.options=Button(SCL(@"ui.analysis.thresholds"),self,@selector(options:));
    self.scopeButton=Button(SCL(@"ui.scope.choose"),self,@selector(chooseScope:));
    self.volumeButton=Button(SCL(@"ui.scope.startup"),self,@selector(chooseStartupVolume:));
    self.accessButton=Button(SCL(@"ui.scope.access_help"),self,@selector(accessHelp:));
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
    NSStackView *toolbar=[NSStackView stackViewWithViews:@[self.scan,self.cancel,self.locate,self.preview,self.trash,self.add,self.remove,self.options,self.scopeButton,self.volumeButton,self.accessButton,self.languageLabel,self.languagePopup,self.spinner]];
    toolbar.detachesHiddenViews=YES;toolbar.orientation=NSUserInterfaceLayoutOrientationHorizontal;toolbar.spacing=5;toolbar.alignment=NSLayoutAttributeCenterY;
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
- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.table&&[col.identifier isEqual:@"pick"]) [cell setEnabled:!self.busy&&[self.page isEqual:SCPageCleanup]&&[self.visible[row][@"preview"] boolValue]&&!self.partial];
}
- (BOOL)tableView:(NSTableView *)tv shouldEditTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    return tv==self.table&&[col.identifier isEqual:@"pick"]&&!self.busy&&[self.page isEqual:SCPageCleanup]&&[self.visible[row][@"preview"] boolValue]&&!self.partial;
}
- (void)tableView:(NSTableView *)tv setObjectValue:(id)value forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(![self tableView:tv shouldEditTableColumn:col row:row])return;
    NSString *i=self.visible[row][@"id"];if(!i)return;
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
    self.scan.hidden=settings||[self.page isEqual:SCPageHistory];self.scan.title=[self.page isEqual:SCPageOverview]?SCL(@"ui.refresh"):SCL(@"ui.scan");
    self.scan.enabled=!self.busy&&(!broad||self.broadRoot!=nil);self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||[self.page isEqual:SCPageOverview]||[self.page isEqual:SCPageHistory];
    self.locate.enabled=!self.busy&&self.table.selectedRow>=0;
    self.preview.hidden=!cleanup;self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;
    self.trash.hidden=!cleanup;self.trash.enabled=NO;
    self.add.hidden=!settings;self.remove.hidden=!settings;self.options.hidden=!settings;
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&self.table.selectedRow>=0;
    self.options.enabled=!self.busy;self.scopeButton.hidden=!broad;self.volumeButton.hidden=!broad;self.accessButton.hidden=!broad;self.scopeButton.enabled=!self.busy;self.volumeButton.enabled=!self.busy;self.accessButton.enabled=!self.busy;self.languagePopup.hidden=!settings;self.languageLabel.hidden=!settings;self.languagePopup.enabled=!self.busy;[self.table tableColumnWithIdentifier:@"pick"].hidden=!cleanup;
    if(self.busy)self.summary.stringValue=SCL(@"ui.reading.in.the.background.cancel.at.any");
    else if(cleanup && self.rows.count)self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.observed.lu.skips.errors.lu.selected.lu"),(unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,self.partial?SCL(@"ui.incomplete.results.preview.unavailable"):SCL(@"ui.read.only.preview.cleanup.disabled")];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.visible.count){
        NSDictionary *r=self.visible[idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
         r[@"name"]?:@"",r[@"path"]?:@"",r[@"detail"]?:@"",r[@"status"]?:@""];
    }else {
        NSString *base=SCL(@"ui.read.only.tool.unknown.areas.are.not");
        if(BroadPage(self.page)){
            NSMutableArray *lines=[NSMutableArray arrayWithObject:SCL(@"ui.scope.metadata_help")];
            if(self.broadRoot.path.length)[lines addObject:[NSString stringWithFormat:SCL(@"ui.scope.selected"),self.broadRoot.path]];
            if([self.page isEqual:SCPageDuplicates])[lines addObject:SCL(@"ui.scope.suspected_help")];
            [lines addObject:SCL(@"ui.scope.protected_note")];base=[lines componentsJoinedByString:@"\n"];
        }
        if(self.diagnostics.count)base=[NSString stringWithFormat:SCL(@"ui.skips.and.errors.up.to.300.shown"),base,[self.diagnostics componentsJoinedByString:@"\n"]];
        self.details.string=base;
    }
    [self updateControls];
}
- (void)loadPage{
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.broadSummary=nil;self.diagnostics=@[];self.issueCount=0;self.partial=NO;
    self.heading.stringValue=SCPageLabel(self.page);self.search.stringValue=@"";[self updateSearchPrompt];
    self.summary.stringValue=SCL(@"ui.click.scan.to.inspect.the.permitted.scope");
    if([self.page isEqual:SCPageSettings]){
        NSArray *p=SCLoadProtections();NSMutableArray *rows=[NSMutableArray array];
        for(NSString *s in p){[rows addObject:@{@"name":s,@"path":[s hasPrefix:@"/"]?s:@"",
            @"category":SCCategoryProtection,@"status":SCL(@"ui.protected"), @"detail":SCL(@"ui.protection.takes.precedence.protected.paths.and.intersecting"),@"protection":s}];}
        if(!p)self.summary.stringValue=SCL(@"ui.protection.settings.are.damaged.scanning.stopped.restore");
        else self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.user.protections.lu.large.files.lu.mib"),(unsigned long)p.count,(unsigned long)self.largeMB,(unsigned long)self.dupMB];
        self.rows=rows;
    }else if([self.page isEqual:SCPageHistory]){
        NSString *error=nil;NSArray *entries=SCReadHistory(&error);NSMutableArray *rows=[NSMutableArray array];
        for(NSDictionary *e in entries){NSString *name=SCHistoryPageLabel(e[@"page"]);
            NSString *time=SCHistoryDateLabel(e[@"timestamp"]);
            NSString *detail=[NSString stringWithFormat:SCL(@"ui.count.skips.errors.canceled.result"),e[@"count"]?:@0,e[@"issues"]?:@0,[e[@"cancelled"] boolValue]?SCL(@"common.yes"):SCL(@"common.no"),SCHistoryResultLabel(e)];
            if([e[@"metadataOnly"] boolValue])detail=[detail stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"history.metadata_summary"),SizeText(e[@"logicalBytes"]),SizeText(e[@"allocatedBytes"])]];
            [rows addObject:@{@"name":name,@"category":SCCategoryHistory,@"status":time,@"path":[e[@"path"] isKindOfClass:NSString.class]?e[@"path"]:@"",@"detail":detail}];}
        self.rows=rows;self.summary.stringValue=error?:SCL(@"ui.ordinary.scans.save.only.a.summary.confirmed");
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
    if([self.page isEqual:SCPageOverview]){[self loadPage];return;}
    NSString *page=self.page;BOOL broad=BroadPage(page);
    NSURL *scope=[self.broadRoot copy];
    if(broad&&!scope){self.summary.stringValue=SCL(@"ui.scope.none");return;}
    // Read-only metadata analysis is not constrained by cleanup protection
    // entries. No broader row is passed to the cleanup plan or executor.
    NSArray *p=broad?@[]:SCLoadProtections();
    if(!p){self.summary.stringValue=SCL(@"ui.could.not.read.the.protection.list.scanning");return;}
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
            NSArray *result=nil;NSDictionary *metadata=nil;
            @try {
                if(broad){
                    SCMetadataMode mode=[page isEqual:SCPageSpace]?SCMetadataModeSpace:
                        ([page isEqual:SCPageLarge]?SCMetadataModeLargeFiles:SCMetadataModeSuspectedDuplicates);
                    NSUInteger minimum=mode==SCMetadataModeLargeFiles?large:(mode==SCMetadataModeSuspectedDuplicates?dup:0);
                    metadata=SCMetadataAnalyze(scope,mode,token,minimum,issue);result=metadata[@"rows"];
                    if(!metadata||[metadata[@"partial"] boolValue])incomplete=YES;
                }else if([@[SCPageApplications,SCPageStartup,SCPageSystem] containsObject:page]){
                    result=SCInspect(page,token,p,issue);
                    if([page isEqual:SCPageSystem]&&!token.isCancelled)
                        result=[(result?:@[]) arrayByAddingObjectsFromArray:SCInspectManagement(token)];
                }
                else if([page isEqual:SCPageCleanup])result=SCAnalyze(page,token,p,large,dup,issue);
            }@catch(NSException *e){(void)e;issue(SCIncompleteIssue(SCL(@"ui.internal.task.exception.results.were.not.published")));result=@[];}
            if(!result)result=@[];
            BOOL cancelled=token.isCancelled||[metadata[@"cancelled"] boolValue];
            NSUInteger observed=broad?[metadata[@"uniqueFiles"] unsignedIntegerValue]:result.count;
            NSUInteger skips=broad?MAX(issueCount,[metadata[@"skipped"] unsignedIntegerValue]):issueCount;
            // Store summary only. No absolute paths, metadata identities, content or secrets.
            NSMutableDictionary *history=[@{@"page":page,@"timestamp":SCHistoryTimestampNow(),@"count":@(observed),@"issues":@(skips),@"cancelled":@(cancelled),@"partial":@(incomplete)} mutableCopy];
            if(broad){history[@"metadataOnly"]=@YES;history[@"logicalBytes"]=metadata[@"logicalBytes"]?:@0;history[@"allocatedBytes"]=metadata[@"allocatedBytes"]?:@0;}
            NSString *historyError=nil;
            if(!SCAppendHistory(history,&historyError)&&historyError)issue(historyError);
            NSArray *finished=[result copy],*notes=[issues copy];NSUInteger count=MAX(skips,issueCount);
            dispatch_async(dispatch_get_main_queue(),^{
                if(![self.taskID isEqual:taskID])return;
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];
                BOOL stale=!broad&&![SCLoadProtections() isEqual:p];
                self.partial=cancelled||token.isCancelled||stale||incomplete;
                self.rows=stale?@[]:finished;self.diagnostics=notes;self.issueCount=count;
                if(broad){
                    self.broadSummary=metadata;
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.scope.summary"),
                        cancelled||token.isCancelled?SCL(@"ui.canceled.partial.results"):(self.partial?SCL(@"ui.scope.finish_partial"):SCL(@"ui.scope.finish_complete")),
                        scope.path?:@"",(unsigned long)observed,(unsigned long)[metadata[@"visited"] unsignedIntegerValue],
                        (unsigned long)count,SizeText(metadata[@"logicalBytes"]),SizeText(metadata[@"allocatedBytes"])];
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
    if(BroadPage(self.page)){
        if(![r[@"metadataOnly"] boolValue]||!path.length||!SCBroadRowCanReveal(r)){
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
    (void)sender;if(self.busy||self.partial||!self.selection.count)return;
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
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.cleanup.preview.and.execution.conditions");
    a.informativeText=[NSString stringWithFormat:SCL(@"ui.reviewed.lu.items.selected.logical.size.allocated"),
        (unsigned long)valid.count,plan[@"selectedCount"]?:@0,SizeText(plan[@"bytes"]),SizeText(@(allocated)),plan[@"detail"]?:@""];
    NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,180)];t.editable=NO;t.string=[lines componentsJoinedByString:@"\n"];
    NSScrollView *s=Scroll(t,YES);s.frame=NSMakeRect(0,0,600,180);a.accessoryView=s;
    [a addButtonWithTitle:SCL(@"ui.review.conditions.no.move")];[a addButtonWithTitle:SCL(@"ui.close")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn)[self confirmPlan:plan];else SCTrashInvalidatePreview();
    }];
}
- (void)confirmPlan:(NSDictionary *)plan {
    NSArray *protection=SCLoadProtections();
    if(!protection){SCTrashInvalidatePreview();[self alert:SCL(@"ui.invalid.protection.list") info:SCL(@"ui.execution.condition.review.stopped")];return;}
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSArray *outcomes=SCTrashPerformPreview(plan,protection,token);
            NSMutableArray *lines=[NSMutableArray array];__block BOOL recorded=YES;
            for(NSDictionary *r in outcomes){
                if(lines.count<100)[lines addObject:[NSString stringWithFormat:@"%@：%@\n%@",r[@"status"]?:SCL(@"ui.unknown"),r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?:@""]];
                // Only explicit confirmed review outcomes are saved, never a file's contents.
                NSDictionary *entry=@{@"page":SCPageReview,@"timestamp":SCHistoryTimestampNow(),
                  @"planID":plan[@"planID"]?:@"",@"path":r[@"path"]?:@"",@"outcome":r[@"outcome"]?:@"unknown",
                  @"result":r[@"outcome"]?:@"unknown",@"movedBytes":@0,@"count":@1,@"issues":@0,@"cancelled":@(token.isCancelled)};
                if(recorded&&!SCAppendHistory(entry,NULL))recorded=NO;
            }
            if(outcomes.count>100)[lines addObject:SCL(@"ui.showing.up.to.100.results.see.local")];
            NSString *report=[NSString stringWithFormat:SCL(@"ui.files.moved.0.space.freed.0"),recorded?SCL(@"ui.results.were.recorded.in.local.history"):SCL(@"ui.history.could.not.be.saved.completely"),[lines componentsJoinedByString:@"\n"]];
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self.selection removeAllObjects];[self.table reloadData];[self updateControls];
                NSAlert *reportAlert=[NSAlert new];reportAlert.messageText=SCL(@"ui.execution.condition.review.results.no.files.moved");
                reportAlert.informativeText=SCL(@"ui.no.files.will.be.moved.or.deleted");
                NSTextView *text=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,560,220)];text.editable=NO;text.string=report;
                NSScrollView *sc=Scroll(text,YES);sc.frame=NSMakeRect(0,0,560,220);reportAlert.accessoryView=sc;
                [reportAlert addButtonWithTitle:SCL(@"ui.close")];[reportAlert beginSheetModalForWindow:self.window completionHandler:nil];
            });
        }
    });
}
- (void)addProtection:(id)sender{
    (void)sender;NSArray *current=SCLoadProtections();if(!current){[self alert:SCL(@"ui.protection.list.unreadable") info:SCL(@"ui.damaged.protection.settings.cannot.be.overwritten")];return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.add.protection");
    a.informativeText=SCL(@"ui.enter.an.absolute.file.or.directory.path");
    NSTextField *input=[[NSTextField alloc]initWithFrame:NSMakeRect(0,0,470,26)];input.placeholderString=SCL(@"ui.for.example.bundle.com.example.app");a.accessoryView=input;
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
