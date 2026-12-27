#import <AppKit/AppKit.h>
#import "SCMainWindowController.h"
@interface SCAppDelegate : NSObject <NSApplicationDelegate>
@property(nonatomic,strong) SCMainWindowController *controller;
@end
@implementation SCAppDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)n{
    (void)n;
    NSMenu *menu=[NSMenu new];NSMenuItem *app=[NSMenuItem new];[menu addItem:app];
    NSMenu *submenu=[NSMenu new];[submenu addItemWithTitle:@"退出 SysClean Mac" action:@selector(terminate:) keyEquivalent:@"q"];app.submenu=submenu;
    NSMenuItem *edit=[NSMenuItem new];[menu addItem:edit];NSMenu *ed=[[NSMenu alloc]initWithTitle:@"编辑"];edit.submenu=ed;
    [ed addItemWithTitle:@"复制" action:@selector(copy:) keyEquivalent:@"c"];[ed addItemWithTitle:@"粘贴" action:@selector(paste:) keyEquivalent:@"v"];[ed addItemWithTitle:@"全选" action:@selector(selectAll:) keyEquivalent:@"a"];
    NSApp.mainMenu=menu;
    self.controller=[SCMainWindowController new];[self.controller showWindow:nil];[NSApp activateIgnoringOtherApps:YES];
}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app{(void)app;return YES;}
@end
int main(void){
    @autoreleasepool {
        NSApplication *app=NSApplication.sharedApplication;[app setActivationPolicy:NSApplicationActivationPolicyRegular];
        __attribute__((objc_precise_lifetime)) SCAppDelegate *delegate=[SCAppDelegate new];
        app.delegate=delegate;[app run];
    }return 0;
}
