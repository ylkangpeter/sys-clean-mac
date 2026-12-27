#import <AppKit/AppKit.h>
@interface SCMainWindowController : NSWindowController <NSTableViewDelegate,NSTableViewDataSource,NSSearchFieldDelegate,NSWindowDelegate>
- (BOOL)canChangeLanguage;
- (BOOL)changeLanguagePreference:(NSString *)preference;
@end
