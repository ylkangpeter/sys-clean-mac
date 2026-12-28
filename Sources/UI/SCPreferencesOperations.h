#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
// Caller opens while idle. On confirmed change clear scans, selection and
// preview; the panel itself also invalidates issued Trash previews.
FOUNDATION_EXPORT void SCShowPreferencesOperations(NSWindow *window, dispatch_block_t changed);
FOUNDATION_EXPORT void SCShowPathProtectionOperations(NSWindow *window, NSString *path, dispatch_block_t changed);
NS_ASSUME_NONNULL_END
