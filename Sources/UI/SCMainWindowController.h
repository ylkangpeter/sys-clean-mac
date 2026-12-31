#import <AppKit/AppKit.h>
@interface SCMainWindowController : NSWindowController <NSTableViewDelegate,NSTableViewDataSource,NSOutlineViewDelegate,NSOutlineViewDataSource,NSSearchFieldDelegate,NSWindowDelegate>
- (BOOL)canChangeLanguage;
- (BOOL)openPageIdentifier:(NSString *)identifier;
- (void)clearIndex:(id)sender;
- (void)openShortcut:(NSString *)page;
@end
