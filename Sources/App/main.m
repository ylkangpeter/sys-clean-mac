#import "SCLocalization.h"
#import <AppKit/AppKit.h>
#import "SCMainWindowController.h"
#import "SCCommandLine.h"
@interface SCAppDelegate : NSObject <NSApplicationDelegate>
@property(nonatomic,strong) SCMainWindowController *controller;
@end
@implementation SCAppDelegate
- (void)configureMenus {
    NSMenu *menu=[NSMenu new];NSMenuItem *app=[NSMenuItem new];[menu addItem:app];
    NSMenu *submenu=[[NSMenu alloc]initWithTitle:@"SysClean Mac"];
    [submenu addItemWithTitle:SCL(@"app.quit.sysclean.mac") action:@selector(terminate:) keyEquivalent:@"q"];app.submenu=submenu;
    NSMenuItem *edit=[NSMenuItem new];[menu addItem:edit];NSMenu *ed=[[NSMenu alloc]initWithTitle:SCL(@"app.edit")];edit.submenu=ed;
    [ed addItemWithTitle:SCL(@"app.copy") action:@selector(copy:) keyEquivalent:@"c"];
    [ed addItemWithTitle:SCL(@"app.paste") action:@selector(paste:) keyEquivalent:@"v"];
    [ed addItemWithTitle:SCL(@"app.select.all") action:@selector(selectAll:) keyEquivalent:@"a"];
    NSMenuItem *language=[NSMenuItem new];[menu addItem:language];
    NSMenu *choices=[[NSMenu alloc]initWithTitle:SCL(@"common.language")];language.submenu=choices;
    for(NSString *pref in SCLanguageChoices()){
        NSMenuItem *item=[[NSMenuItem alloc]initWithTitle:SCLanguageLabel(pref) action:@selector(chooseLanguage:) keyEquivalent:@""];
        item.target=self;item.representedObject=pref;item.state=[pref isEqual:SCLanguagePreference()]?NSControlStateValueOn:NSControlStateValueOff;
        [choices addItem:item];
    }
    NSApp.mainMenu=menu;
}
- (void)languageChanged:(NSNotification *)notification { (void)notification;[self configureMenus]; }
- (void)chooseLanguage:(NSMenuItem *)sender {
    [self.controller changeLanguagePreference:sender.representedObject];
}
- (BOOL)validateMenuItem:(NSMenuItem *)item {
    if(item.action==@selector(chooseLanguage:)){
        item.state=[item.representedObject isEqual:SCLanguagePreference()]?NSControlStateValueOn:NSControlStateValueOff;
        return [self.controller canChangeLanguage];
    }
    return YES;
}
- (void)applicationDidFinishLaunching:(NSNotification *)n{
    (void)n;
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(languageChanged:) name:SCLanguageDidChangeNotification object:nil];
    [self configureMenus];
    self.controller=[SCMainWindowController new];[self.controller showWindow:nil];[NSApp activateIgnoringOtherApps:YES];
}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app{(void)app;return YES;}
@end
int main(int argc,const char *argv[]){
    @autoreleasepool {
        if(SCCommandLineRequested(argc,argv))return SCCommandLineRun(argc,argv);
        NSApplication *app=NSApplication.sharedApplication;[app setActivationPolicy:NSApplicationActivationPolicyRegular];
        __attribute__((objc_precise_lifetime)) SCAppDelegate *delegate=[SCAppDelegate new];
        app.delegate=delegate;[app run];
    }return 0;
}
