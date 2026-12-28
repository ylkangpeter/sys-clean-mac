#import <AppKit/AppKit.h>
@interface SCStorageWindowController : NSWindowController <NSTableViewDelegate,NSTableViewDataSource,NSSearchFieldDelegate,NSWindowDelegate>
- (BOOL)openPageIdentifier:(NSString *)identifier;
- (BOOL)canChangeLanguage;
- (BOOL)changeLanguagePreference:(NSString *)preference;
@end
