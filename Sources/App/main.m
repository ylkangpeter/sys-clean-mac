#import <AppKit/AppKit.h>
#import "SCMainWindowController.h"
#import "SCCLI.h"
#import "SCLanguage.h"
#import "SCRules.h"
#import "SCAutomation.h"
@interface SCAppDelegate : NSObject <NSApplicationDelegate>
@property(nonatomic,copy) NSString *pending;
@property(nonatomic,strong) SCMainWindowController *controller;
@end
@implementation SCAppDelegate
- (void)updateMenu{
    NSMenu *menu=[NSMenu new];NSMenuItem *app=[NSMenuItem new];[menu addItem:app];
    NSMenu *submenu=[NSMenu new];
    [submenu addItemWithTitle:SCL(@"定时扫描…",@"Schedule scan…") action:@selector(schedule:) keyEquivalent:@""].target=self;
    [submenu addItemWithTitle:SCL(@"清除本地文件索引…",@"Clear Local File Index…") action:@selector(clearIndex:) keyEquivalent:@""].target=self;
    [submenu addItem:NSMenuItem.separatorItem];
    [submenu addItemWithTitle:SCL(@"退出 SysClean Mac",@"Quit SysClean Mac") action:@selector(terminate:) keyEquivalent:@"q"];app.submenu=submenu;
    NSMenuItem *edit=[NSMenuItem new];[menu addItem:edit];NSMenu *ed=[[NSMenu alloc]initWithTitle:SCL(@"编辑",@"Edit")];edit.submenu=ed;
    [ed addItemWithTitle:SCL(@"复制",@"Copy") action:@selector(copy:) keyEquivalent:@"c"];[ed addItemWithTitle:SCL(@"粘贴",@"Paste") action:@selector(paste:) keyEquivalent:@"v"];[ed addItemWithTitle:SCL(@"全选",@"Select All") action:@selector(selectAll:) keyEquivalent:@"a"];
    NSApp.mainMenu=menu;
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
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(languageChanged:) name:@"SCLanguageChanged" object:nil];
    self.controller=[SCMainWindowController new];[self.controller showWindow:nil];[NSApp activateIgnoringOtherApps:YES];
    if(self.pending)[self.controller openShortcut:self.pending];
}
- (void)languageChanged:(NSNotification *)note{(void)note;[self updateMenu];}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app{(void)app;return YES;}
@end
int main(int argc,const char *argv[]){
    @autoreleasepool {
        if(argc==2&&!strcmp(argv[1],"--scheduled-quick-scan"))return SCBackgroundScan();
        if(argc>1&&(strncmp(argv[1],"--",2)==0||argv[1][0]!='-')){
            NSArray *args=NSProcessInfo.processInfo.arguments;
            return SCCommand([args subarrayWithRange:NSMakeRange(1,args.count-1)]);
        }
        NSApplication *app=NSApplication.sharedApplication;[app setActivationPolicy:NSApplicationActivationPolicyRegular];
        __attribute__((objc_precise_lifetime)) SCAppDelegate *delegate=[SCAppDelegate new];
        app.delegate=delegate;[app run];
    }return 0;
}
