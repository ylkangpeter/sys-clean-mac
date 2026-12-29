#import <AppKit/AppKit.h>
@class SCCancellationToken;
typedef NS_ENUM(NSUInteger,SCTrashDeletionScope){
    SCTrashDeletionSelected,SCTrashDeletionFiltered,SCTrashDeletionVolume,SCTrashDeletionAll
};
// Frozen inventory only, no implicit rescan and no action. A broad scope
// requires complete coverage. Volume must be one unambiguous mounted filesystem; each root is revalidated.
FOUNDATION_EXPORT NSArray *SCTrashDeletionRows(SCTrashDeletionScope scope,NSArray *all,
    NSArray *filtered,NSArray *selected,BOOL complete);
FOUNDATION_EXPORT void SCConfirmPermanentDeletion(NSWindow *parent,NSArray *rows,
    SCTrashDeletionScope scope,void (^refresh)(void));
FOUNDATION_EXPORT int SCTrashInteractive(NSArray *rows,NSArray *policy,BOOL preview);
FOUNDATION_EXPORT int SCTrashInteractiveWithToken(NSArray *rows,NSArray *policy,BOOL preview,SCCancellationToken *token);
