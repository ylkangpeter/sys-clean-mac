#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
// Present only for the explicitly selected migration source and destination.
// The panel requires a separate, affirmative content-read/copy confirmation.
FOUNDATION_EXPORT void SCShowMigrationCopyPanel(NSWindow *parent, NSURL *source, NSURL *destination);
NS_ASSUME_NONNULL_END
