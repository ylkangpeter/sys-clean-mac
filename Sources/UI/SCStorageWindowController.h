#import <AppKit/AppKit.h>
@interface SCStorageWindowController : NSWindowController <NSOutlineViewDelegate,NSOutlineViewDataSource,NSSearchFieldDelegate,NSWindowDelegate>
- (NSView *)embeddedContentForWindow:(NSWindow *)window;
- (void)layoutEmbeddedContent;
- (BOOL)openPageIdentifier:(NSString *)identifier;
- (BOOL)canChangeLanguage;
- (BOOL)changeLanguagePreference:(NSString *)preference;
@end
