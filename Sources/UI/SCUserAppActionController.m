#import "SCUserAppActionController.h"
#import "SCAppActions.h"
#import "SCInspection.h"
#import "SCStorage.h"
#import "SCLocalization.h"
#import <dispatch/dispatch.h>
static void SCActionAlert(NSWindow *window,NSString *title,NSString *detail,void (^finished)(void)){
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=detail;
    [a addButtonWithTitle:SCL(@"ui.ok")];
    [a beginSheetModalForWindow:window completionHandler:^(__unused NSModalResponse response){if(finished)finished();}];
}
BOOL SCShowUserAppAction(NSWindow *window,NSDictionary *row,NSString *page,BOOL (^isCurrent)(void),void (^refresh)(void)){
    BOOL app=[page isEqual:SCPageApplications]&&SCAppTrashCandidate(row);
    BOOL login=[page isEqual:SCPageStartup]&&[row[@"category"] isEqual:SCCategoryLogin]&&[row[@"loginTarget"] isKindOfClass:NSDictionary.class];
    if(!app&&!login)return NO;
    NSArray *protections=SCLoadProtections();if(!protections){SCActionAlert(window,SCL(@"inspection.actions.title"),SCL(@"inspection.actions.refused"),nil);return YES;}
    if(login){
        NSAlert *a=[NSAlert new];a.messageText=SCL(@"inspection.actions.login_title");
        a.informativeText=[NSString stringWithFormat:SCL(@"inspection.actions.login_confirm"),row[@"name"]?:@""];
        [a addButtonWithTitle:SCL(@"inspection.actions.login_remove")];[a addButtonWithTitle:SCL(@"ui.cancel")];
        [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
            if(response!=NSAlertFirstButtonReturn||!isCurrent())return;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                NSArray *fresh=SCLoadProtections();
                BOOL ok=fresh&&[fresh isEqual:protections]&&SCInspectionRemoveConfirmedLoginItem(row,fresh);
                dispatch_async(dispatch_get_main_queue(),^{
                    SCActionAlert(window,SCL(@"inspection.actions.login_title"),SCL(ok?@"inspection.actions.login_done":@"inspection.actions.login_uncertain"),refresh);
                });
            });
        }];
        return YES;
    }
    // Preparation is read-only. The explicit user confirmation comes only
    // after fresh checks succeed and the exact app path is shown.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        SCCancellationToken *token=[SCCancellationToken new];
        NSDictionary *preview=SCAppTrashPrepare(row,protections,token);
        dispatch_async(dispatch_get_main_queue(),^{
            if(!isCurrent())return;
            if(!preview){
                SCActionAlert(window,SCL(@"inspection.actions.title"),SCL(@"inspection.actions.refused"),nil);return;
            }
            NSAlert *a=[NSAlert new];a.messageText=SCL(@"inspection.actions.title");
            a.informativeText=[NSString stringWithFormat:SCL(@"inspection.actions.trash_confirm"),row[@"path"]];
            [a addButtonWithTitle:SCL(@"inspection.actions.trash_now")];[a addButtonWithTitle:SCL(@"ui.cancel")];
            [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
                if(response!=NSAlertFirstButtonReturn||!isCurrent())return;
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                    NSArray *fresh=SCLoadProtections();
                    NSString *outcome=fresh?SCAppTrashPerformConfirmed(preview,fresh,[SCCancellationToken new]):@"inspection.actions.refused";
                    dispatch_async(dispatch_get_main_queue(),^{SCActionAlert(window,SCL(@"inspection.actions.title"),SCL(outcome),refresh);});
                });
            }];
        });
    });
    return YES;
}
