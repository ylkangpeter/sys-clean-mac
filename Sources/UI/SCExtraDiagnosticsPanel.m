#import "SCExtraDiagnosticsPanel.h"
#import "SCExtraDiagnostics.h"
#import "SCLocalization.h"
#import <dispatch/dispatch.h>

@interface SCDiagnosticsPanelController:NSObject
@property(nonatomic,weak) NSWindow *parent;
@property(nonatomic,strong) NSPanel *panel;
@property(nonatomic,strong) NSButton *shortcutButton;
@property(nonatomic,strong) NSButton *usageButton;
@property(nonatomic,strong) NSButton *systemButton;
@property(nonatomic,strong) NSButton *cancelButton;
@property(nonatomic,strong) NSButton *closeButton;
@property(nonatomic,strong) NSProgressIndicator *spinner;
@property(nonatomic,strong) NSTextView *report;
@property(nonatomic,strong) SCCancellationToken *token;
@property(nonatomic) BOOL busy;
- (void)show;
@end
@implementation SCDiagnosticsPanelController
- (NSButton *)button:(NSString *)title action:(SEL)action{
    NSButton *b=[NSButton buttonWithTitle:title target:self action:action];b.bezelStyle=NSBezelStyleRounded;return b;
}
- (void)show{
    NSView *content=[[NSView alloc]initWithFrame:NSMakeRect(0,0,690,440)];
    self.panel=[[NSPanel alloc]initWithContentRect:content.bounds styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    self.panel.contentView=content;self.panel.title=SCL(@"extra.title");
    NSTextField *intro=[NSTextField wrappingLabelWithString:SCL(@"extra.intro")];intro.font=[NSFont systemFontOfSize:13];
    self.shortcutButton=[self button:SCL(@"extra.shortcuts_button") action:@selector(shortcuts:)];
    self.usageButton=[self button:SCL(@"extra.file_usage_button") action:@selector(usage:)];
    self.systemButton=[self button:SCL(@"extra.system_button") action:@selector(system:)];
    self.cancelButton=[self button:SCL(@"ui.cancel") action:@selector(cancel:)];
    self.closeButton=[self button:SCL(@"ui.close") action:@selector(close:)];
    self.spinner=[NSProgressIndicator new];self.spinner.style=NSProgressIndicatorStyleSpinning;self.spinner.controlSize=NSControlSizeSmall;self.spinner.displayedWhenStopped=NO;
    self.cancelButton.enabled=NO;
    self.report=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,650,250)];
    self.report.editable=NO;self.report.selectable=YES;self.report.verticallyResizable=YES;self.report.horizontallyResizable=NO;
    self.report.autoresizingMask=NSViewWidthSizable;self.report.textContainer.widthTracksTextView=YES;self.report.font=[NSFont systemFontOfSize:13];
    self.report.string=SCL(@"extra.ready");
    NSScrollView *scroll=[NSScrollView new];scroll.documentView=self.report;scroll.hasVerticalScroller=YES;scroll.borderType=NSBezelBorder;
    [scroll.heightAnchor constraintGreaterThanOrEqualToConstant:220].active=YES;
    NSStackView *actions=[NSStackView stackViewWithViews:@[self.shortcutButton,self.usageButton,self.systemButton]];
    actions.orientation=NSUserInterfaceLayoutOrientationHorizontal;actions.spacing=8;
    NSStackView *footer=[NSStackView stackViewWithViews:@[self.spinner,self.cancelButton,self.closeButton]];
    footer.orientation=NSUserInterfaceLayoutOrientationHorizontal;footer.spacing=8;
    NSStackView *stack=[NSStackView stackViewWithViews:@[intro,actions,scroll,footer]];
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;stack.alignment=NSLayoutAttributeLeading;stack.spacing=12;stack.translatesAutoresizingMaskIntoConstraints=NO;
    [content addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[[stack.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:18],
        [stack.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-18],
        [stack.topAnchor constraintEqualToAnchor:content.topAnchor constant:18],
        [stack.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-18],
        [intro.widthAnchor constraintEqualToAnchor:stack.widthAnchor],[scroll.widthAnchor constraintEqualToAnchor:stack.widthAnchor]]];
    [self.parent beginSheet:self.panel completionHandler:^(__unused NSModalResponse response){self.panel=nil;self.parent=nil;}];
}
- (void)setWorking:(BOOL)value{
    self.busy=value;
    self.shortcutButton.enabled=self.usageButton.enabled=self.systemButton.enabled=self.closeButton.enabled=!value;
    self.cancelButton.enabled=value;
    if(value)[self.spinner startAnimation:nil];else[self.spinner stopAnimation:nil];
}
- (void)chooseFolder:(BOOL)folder completion:(void (^)(NSURL *))completion{
    if(self.busy)return;
    NSOpenPanel *picker=NSOpenPanel.openPanel;picker.canChooseFiles=!folder;picker.canChooseDirectories=folder;
    picker.allowsMultipleSelection=NO;picker.resolvesAliases=NO;picker.canCreateDirectories=NO;picker.showsHiddenFiles=YES;
    picker.message=SCL(folder?@"extra.select_scope":@"extra.select_file");
    [picker beginSheetModalForWindow:self.panel completionHandler:^(NSModalResponse response){
        if(response==NSModalResponseOK&&picker.URL.isFileURL)completion(picker.URL);
    }];
}
- (void)run:(NSString *(^)(SCCancellationToken *))worker{
    if(self.busy)return;
    self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;[self setWorking:YES];
    self.report.string=SCL(@"extra.running");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{
        NSString *result=worker(token);
        dispatch_async(dispatch_get_main_queue(),^{
            if(self.token!=token)return;
            self.report.string=result?:SCL(@"extra.system_unknown");self.token=nil;[self setWorking:NO];
        });
    }});
}
- (void)shortcuts:(id)sender{
    (void)sender;
    [self chooseFolder:YES completion:^(NSURL *url){
        [self run:^NSString *(SCCancellationToken *token){
            NSDictionary *r=SCShortcutAudit(url,token);
            NSMutableArray<NSString *> *lines=[NSMutableArray arrayWithObject:[NSString stringWithFormat:SCL(@"extra.shortcuts_summary"),r[@"visited"],r[@"missing"],r[@"present"],r[@"unknown"],r[@"skipped"]]];
            if([r[@"partial"] boolValue])[lines addObject:SCL(@"extra.partial")];
            if([r[@"cancelled"] boolValue])[lines addObject:SCL(@"extra.cancelled")];
            [lines addObject:SCL(@"extra.shortcuts_note")];
            NSArray *rows=r[@"rows"];
            if(rows.count)[lines addObject:@""];
            NSDictionary *kinds=@{@"symlink":SCL(@"extra.kind_symlink"),@"alias":SCL(@"extra.kind_alias"),@"alias_candidate":SCL(@"extra.kind_alias_candidate")};
            NSDictionary *statuses=@{@"missing":SCL(@"extra.status_missing"),@"present":SCL(@"extra.status_present"),@"unknown":SCL(@"extra.status_unknown")};
            for(NSDictionary *row in rows){
                [lines addObject:[NSString stringWithFormat:@"%@ · %@  —  %@",kinds[row[@"kind"]]?:SCL(@"extra.kind_symlink"),statuses[row[@"status"]]?:SCL(@"extra.status_unknown"),row[@"relativePath"]?:@""]];
            }
            return [lines componentsJoinedByString:@"\n"];
        }];
    }];
}
- (void)usage:(id)sender{
    (void)sender;
    [self chooseFolder:NO completion:^(NSURL *url){
        [self run:^NSString *(SCCancellationToken *token){
            NSDictionary *r=SCFileUsage(url,token);
            NSString *status=r[@"status"];
            NSString *result=[status isEqual:@"observed"]?[NSString stringWithFormat:SCL(@"extra.file_in_use"),r[@"count"]]:
                [status isEqual:@"no_visible"]?SCL(@"extra.file_no_visible"):SCL(@"extra.system_unknown");
            return [NSString stringWithFormat:@"%@\n\n%@",result,SCL(@"extra.file_usage_note")];
        }];
    }];
}
- (void)system:(id)sender{
    (void)sender;
    [self run:^NSString *(SCCancellationToken *token){
        NSMutableArray<NSString *> *lines=[NSMutableArray arrayWithObject:SCL(@"extra.system_note")];
        for(NSDictionary *r in SCExtraSystemDiagnostics(token))
            [lines addObject:[NSString stringWithFormat:@"%@ — %@\n%@",r[@"name"],r[@"status"],r[@"detail"]]];
        if(token.isCancelled)[lines addObject:SCL(@"extra.cancelled")];
        return [lines componentsJoinedByString:@"\n\n"];
    }];
}
- (void)cancel:(id)sender{(void)sender;if(self.busy){[self.token cancel];self.cancelButton.enabled=NO;}}
- (void)close:(id)sender{(void)sender;if(!self.busy)[self.parent endSheet:self.panel];}
@end

void SCShowExtraDiagnostics(NSWindow *parent){
    if(!parent||parent.attachedSheet)return;
    SCDiagnosticsPanelController *controller=[SCDiagnosticsPanelController new];controller.parent=parent;[controller show];
}
