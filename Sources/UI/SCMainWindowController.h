#import <AppKit/AppKit.h>
@interface SCMainWindowController : NSWindowController <NSTableViewDelegate,NSTableViewDataSource,NSSearchFieldDelegate,NSWindowDelegate>
- (void)clearIndex:(id)sender;
- (void)openShortcut:(NSString *)page;
@end
