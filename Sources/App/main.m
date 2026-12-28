#import "SCStorageWindowController.h"
#import "SCCommandLine.h"
#import "SCLocalization.h"
#import <AppKit/AppKit.h>
#import "SCMainWindowController.h"
#import "SCCLI.h"
#import "SCLanguage.h"
#import "SCRules.h"
#import "SCAutomation.h"
@interface SCAppDelegate : NSObject <NSApplicationDelegate>
@property(nonatomic,copy) NSString *pending;
@property(nonatomic,strong) SCStorageWindowController *storageWindow;
@property(nonatomic,strong) SCMainWindowController *controller;
@end
@implementation SCAppDelegate
- (void)updateMenu{
    NSMenu *menu=[NSMenu new];NSMenuItem *app=[NSMenuItem new];[menu addItem:app];
    NSMenu *submenu=[NSMenu new];
    [submenu addItemWithTitle:SCBilingual(@"磁盘分析与诊断…",@"Disk Analysis & Diagnostics…") action:@selector(showStorage:) keyEquivalent:@"d"].target=self;
    [submenu addItemWithTitle:SCBilingual(@"定时扫描…",@"Schedule scan…") action:@selector(schedule:) keyEquivalent:@""].target=self;
    [submenu addItemWithTitle:SCBilingual(@"清除本地文件索引…",@"Clear Local File Index…") action:@selector(clearIndex:) keyEquivalent:@""].target=self;
    [submenu addItem:NSMenuItem.separatorItem];
    [submenu addItemWithTitle:SCBilingual(@"退出 SysClean Mac",@"Quit SysClean Mac") action:@selector(terminate:) keyEquivalent:@"q"];app.submenu=submenu;
    NSMenuItem *edit=[NSMenuItem new];[menu addItem:edit];NSMenu *ed=[[NSMenu alloc]initWithTitle:SCBilingual(@"编辑",@"Edit")];edit.submenu=ed;
    [ed addItemWithTitle:SCBilingual(@"复制",@"Copy") action:@selector(copy:) keyEquivalent:@"c"];[ed addItemWithTitle:SCBilingual(@"粘贴",@"Paste") action:@selector(paste:) keyEquivalent:@"v"];[ed addItemWithTitle:SCBilingual(@"全选",@"Select All") action:@selector(selectAll:) keyEquivalent:@"a"];
    NSApp.mainMenu=menu;
}
- (void)showStorage:(id)sender{
    if(!self.storageWindow)self.storageWindow=[SCStorageWindowController new];
    [self.storageWindow showWindow:sender];
    [self.storageWindow.window makeKeyAndOrderFront:sender];
}
- (void)showSpaceAnalysis:(id)sender{
    [self showStorage:sender];
    if(![self.storageWindow openPageIdentifier:SCPageSpace])NSBeep();
}
- (void)showStrictRules:(id)sender{
    [self showStorage:sender];
    if(![self.storageWindow openPageIdentifier:SCPageCustomRules])NSBeep();
}
- (void)showVerifiedMigration:(id)sender{
    [self showStorage:sender];
    if(![self.storageWindow openPageIdentifier:SCPageMigration])NSBeep();
}
- (void)clearIndex:(id)sender{[self.controller clearIndex:sender];}
- (void)schedule:(id)sender{(void)sender;SCConfigureSchedule();}
- (void)application:(NSApplication *)app openURLs:(NSArray<NSURL *> *)urls{
    (void)app;
    NSString *page=SCShortcutPage(urls.firstObject);
    if(!page)return;
    if(self.controller)[self.controller openShortcut:page];else self.pending=page;
}
- (void)applicationDidFinishLaunching:(NSNotification *)n{
    (void)n;SCApplyAppearance();[self updateMenu];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(languageChanged:) name:SCLanguageDidChangeNotification object:nil];
    self.controller=[SCMainWindowController new];[self.controller showWindow:nil];[NSApp activateIgnoringOtherApps:YES];
    if(self.pending)[self.controller openShortcut:self.pending];
}
- (void)languageChanged:(NSNotification *)note{(void)note;[self updateMenu];}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app{(void)app;return YES;}
@end
int main(int argc,const char *argv[]){
    @autoreleasepool {
        if(argc==2&&!strcmp(argv[1],"--scheduled-quick-scan"))return SCBackgroundScan();
        if(SCCommandLineRequested(argc,argv)){
            NSArray *all=NSProcessInfo.processInfo.arguments;
            NSArray *args=[all subarrayWithRange:NSMakeRange(1,all.count-1)];
            NSString *command=args.firstObject;
            if([command isEqual:@"--help"]&&args.count==1){
                SCCommand(args);
                return SCCommandLineRun(argc,argv);
            }
            if(![command hasPrefix:@"-"])return SCCommand(args);
            if([command isEqual:@"--scan"]||[command isEqual:@"--clean"]){
                // A remote read-only request must never fall through to a mutating parser.
                for(NSString *arg in args)if([arg hasPrefix:@"--target"]||[arg hasPrefix:@"--category="]||
                    [arg hasPrefix:@"--min-mib"]||[arg isEqual:@"--fixed-scope"]||[arg isEqual:@"--verify-content"])
                    return SCCommandLineRun(argc,argv);
                if(args.count>1&&(![args[1] hasPrefix:@"-"]||[args containsObject:@"--directory"]||
                   [args containsObject:@"--file"]||[args containsObject:@"--rule"]))return SCCommand(args);
            }
            return SCCommandLineRun(argc,argv);
        }
        NSApplication *app=NSApplication.sharedApplication;[app setActivationPolicy:NSApplicationActivationPolicyRegular];
        __attribute__((objc_precise_lifetime)) SCAppDelegate *delegate=[SCAppDelegate new];
        app.delegate=delegate;[app run];
    }return 0;
}
