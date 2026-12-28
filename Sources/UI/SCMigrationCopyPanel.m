#import "SCMigrationCopyPanel.h"
#import "SCMigrationCopy.h"
#import "SCLocalization.h"
#import <dispatch/dispatch.h>

@interface SCMigrationCopyPanelController : NSObject
@property(nonatomic,strong) NSPanel *panel;
@property(nonatomic,weak) NSWindow *parent;
@property(nonatomic,strong) NSURL *source;
@property(nonatomic,strong) NSURL *destination;
@property(nonatomic,strong) NSButton *consent;
@property(nonatomic,strong) NSButton *start;
@property(nonatomic,strong) NSButton *resume;
@property(nonatomic,strong) NSButton *cancel;
@property(nonatomic,strong) NSButton *isolate;
@property(nonatomic,strong) NSButton *closeButton;
@property(nonatomic,strong) NSTextView *report;
@property(nonatomic,strong) NSProgressIndicator *spinner;
@property(nonatomic,strong) SCCancellationToken *token;
@property(nonatomic,copy) NSDictionary *result;
@property(nonatomic) BOOL busy;
- (void)show;
@end
@implementation SCMigrationCopyPanelController
- (NSButton *)button:(NSString *)label action:(SEL)action {NSButton *b=[NSButton buttonWithTitle:label target:self action:action];b.bezelStyle=NSBezelStyleRounded;return b;}
- (void)show {
    self.panel=[[NSPanel alloc]initWithContentRect:NSMakeRect(0,0,780,490) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];self.panel.title=SCL(@"migration.copy.panel_title");
    NSView *content=[[NSView alloc]initWithFrame:NSMakeRect(0,0,780,490)];self.panel.contentView=content;
    NSTextField *intro=[NSTextField wrappingLabelWithString:[NSString stringWithFormat:SCL(@"migration.copy.panel_intro"),self.source.path,self.destination.path]];intro.font=[NSFont systemFontOfSize:13];intro.selectable=YES;
    self.consent=[NSButton checkboxWithTitle:SCL(@"migration.copy.panel_consent") target:self action:@selector(consentChanged:)];self.consent.state=NSControlStateValueOff;
    self.report=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,740,220)];self.report.verticallyResizable=YES;self.report.horizontallyResizable=NO;self.report.autoresizingMask=NSViewWidthSizable;self.report.textContainer.widthTracksTextView=YES;self.report.editable=NO;self.report.selectable=YES;self.report.font=[NSFont systemFontOfSize:13];self.report.string=SCL(@"migration.copy.panel_ready");
    NSScrollView *scroll=[[NSScrollView alloc]initWithFrame:NSZeroRect];scroll.documentView=self.report;scroll.hasVerticalScroller=YES;scroll.borderType=NSBezelBorder;scroll.translatesAutoresizingMaskIntoConstraints=NO;[scroll.heightAnchor constraintGreaterThanOrEqualToConstant:150].active=YES;
    self.start=[self button:SCL(@"migration.copy.panel_start") action:@selector(runCopy:)];self.start.enabled=NO;
    self.resume=[self button:SCL(@"migration.copy.resume") action:@selector(resumeCopy:)];self.resume.enabled=NO;
    self.cancel=[self button:SCL(@"ui.cancel") action:@selector(cancelCopy:)];self.cancel.enabled=NO;
    self.isolate=[self button:SCL(@"migration.copy.panel_isolate") action:@selector(isolateCopy:)];self.isolate.enabled=NO;
    self.closeButton=[self button:SCL(@"migration.copy.panel_close") action:@selector(closePanel:)];
    self.spinner=[[NSProgressIndicator alloc]init];self.spinner.style=NSProgressIndicatorStyleSpinning;self.spinner.controlSize=NSControlSizeSmall;self.spinner.displayedWhenStopped=NO;
    NSStackView *buttons=[NSStackView stackViewWithViews:@[self.spinner,self.start,self.resume,self.cancel,self.isolate,self.closeButton]];buttons.orientation=NSUserInterfaceLayoutOrientationHorizontal;buttons.spacing=8;
    NSStackView *stack=[NSStackView stackViewWithViews:@[intro,self.consent,scroll,buttons]];stack.orientation=NSUserInterfaceLayoutOrientationVertical;stack.alignment=NSLayoutAttributeLeading;stack.spacing=12;stack.translatesAutoresizingMaskIntoConstraints=NO;[content addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[[stack.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:20],[stack.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-20],[stack.topAnchor constraintEqualToAnchor:content.topAnchor constant:18],[stack.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-18],[intro.widthAnchor constraintEqualToAnchor:stack.widthAnchor],[scroll.widthAnchor constraintEqualToAnchor:stack.widthAnchor]]];
    [self.parent beginSheet:self.panel completionHandler:^(__unused NSModalResponse response){self.panel=nil;self.parent=nil;}];
}
- (void)consentChanged:(id)sender{(void)sender;self.start.enabled=!self.busy&&!self.result&&self.consent.state==NSControlStateValueOn;self.resume.enabled=self.start.enabled;}
- (void)setBusyState:(BOOL)value {self.busy=value;self.closeButton.enabled=!value;self.cancel.enabled=value;self.consent.enabled=!value&&!self.result;self.start.enabled=!value&&!self.result&&self.consent.state==NSControlStateValueOn;self.resume.enabled=self.start.enabled;self.isolate.enabled=!value&&[self.result[@"recoveryAvailable"] boolValue];if(value)[self.spinner startAnimation:nil];else[self.spinner stopAnimation:nil];}
- (void)displayResult:(NSDictionary *)r {
    NSString *next=SCL(@"migration.copy.panel_next");
    if(r[@"metadataVerified"])next=[next stringByAppendingFormat:@"\n\n%@",SCL([r[@"metadataVerified"] boolValue]?@"migration.copy.metadata_verified":@"migration.copy.metadata_unverified")];
    if([r[@"status"] isEqual:@"verified"]){
        next=[next stringByAppendingFormat:@"\n\n%@",SCL([r[@"journalSaved"] boolValue]?@"migration.copy.receipt_ready":@"migration.copy.receipt_unavailable")];
        NSString *command=SCMigrationCacheCommand(r);
        if(command)next=[next stringByAppendingFormat:@"\n\n%@\n%@\n%@",SCL(@"migration.copy.cache_command"),command,SCL(@"migration.copy.cache_scope")];
    }
    NSString *format=SCL([r[@"resumed"] boolValue]?@"migration.copy.resume_result":@"migration.copy.panel_result");
    self.report.string=[NSString stringWithFormat:format,r[@"reason"]?:@"",r[@"createdPath"]?:@"",r[@"copiedFiles"]?:@0,r[@"verifiedFiles"]?:@0,SCFormatBytes(r[@"bytesWritten"]),next];
}
- (void)runCopy:(id)sender{(void)sender;if(self.busy||self.result||self.consent.state!=NSControlStateValueOn)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"migration.copy.panel_confirm_title");a.informativeText=[NSString stringWithFormat:SCL(@"migration.copy.panel_confirm"),self.source.path,self.destination.path];[a addButtonWithTitle:SCL(@"migration.copy.panel_start")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.panel completionHandler:^(NSModalResponse response){if(response!=NSAlertFirstButtonReturn)return;
        self.token=[SCCancellationToken new];[self setBusyState:YES];self.report.string=SCL(@"migration.copy.panel_running");
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{
            NSDictionary *r=SCMigrationExecuteCopy(self.source,self.destination,YES,self.token,^(__unused NSString *message){});
            dispatch_async(dispatch_get_main_queue(),^{self.result=r;[self displayResult:r];[self setBusyState:NO];});
        }});
    }];
}
- (void)resumeCopy:(id)sender{(void)sender;if(self.busy||self.result||self.consent.state!=NSControlStateValueOn)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"migration.copy.resume");a.informativeText=[NSString stringWithFormat:SCL(@"migration.copy.resume_confirm"),self.source.path,self.destination.path];[a addButtonWithTitle:SCL(@"migration.copy.resume")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.panel completionHandler:^(NSModalResponse response){if(response!=NSAlertFirstButtonReturn)return;
        self.token=[SCCancellationToken new];[self setBusyState:YES];self.report.string=SCL(@"migration.copy.resume_running");
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{
            NSDictionary *r=SCMigrationResumeCopy(self.source,self.destination,YES,self.token,^(__unused NSString *message){});
            dispatch_async(dispatch_get_main_queue(),^{self.result=r;[self displayResult:r];[self setBusyState:NO];});
        }});
    }];
}
- (void)cancelCopy:(id)sender{(void)sender;if(self.busy){[self.token cancel];self.cancel.enabled=NO;}}
- (void)isolateCopy:(id)sender{(void)sender;if(self.busy||![self.result[@"recoveryAvailable"] boolValue])return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"migration.copy.panel_isolate");a.informativeText=SCL(@"migration.copy.panel_isolate_confirm");[a addButtonWithTitle:SCL(@"migration.copy.panel_isolate")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:self.panel completionHandler:^(NSModalResponse response){if(response!=NSAlertFirstButtonReturn)return;NSDictionary *r=self.result;[self setBusyState:YES];self.cancel.enabled=NO;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{NSDictionary *out=SCMigrationIsolateCopy(r,YES);dispatch_async(dispatch_get_main_queue(),^{self.result=out;[self displayResult:out];[self setBusyState:NO];});}});
    }];
}
- (void)closePanel:(id)sender{(void)sender;if(!self.busy)[self.parent endSheet:self.panel];}
@end
void SCShowMigrationCopyPanel(NSWindow *parent,NSURL *source,NSURL *destination){if(!parent||!source.isFileURL||!destination.isFileURL||parent.attachedSheet)return;SCMigrationCopyPanelController *controller=[SCMigrationCopyPanelController new];controller.parent=parent;controller.source=source;controller.destination=destination;[controller show];}
