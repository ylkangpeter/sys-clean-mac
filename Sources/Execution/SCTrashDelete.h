#import <AppKit/AppKit.h>
FOUNDATION_EXPORT void SCConfirmPermanentDeletion(NSWindow *parent,NSArray *rows,void (^refresh)(void));
FOUNDATION_EXPORT int SCTrashInteractive(NSArray *rows,NSArray *policy,BOOL preview);
