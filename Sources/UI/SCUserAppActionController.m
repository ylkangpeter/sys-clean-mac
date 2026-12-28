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
    BOOL recovery=[page isEqual:SCPageStartup]&&[row[@"category"] isEqual:SCCategoryLogin]&&[row[@"loginRecoveryID"] isKindOfClass:NSString.class];
    if(!app&&!login&&!recovery)return NO;
    NSArray *protections=SCLoadProtections();if(!protections){SCActionAlert(window,SCL(@"inspection.actions.title"),SCL(@"inspection.actions.refused"),nil);return YES;}
    if(recovery){
        BOOL canRestore=[row[@"loginRecoveryState"] isEqual:@"removed"];
        NSAlert *a=[NSAlert new];a.messageText=SCL(@"inspection.login.recovery_title");
        a.informativeText=[NSString stringWithFormat:SCL(canRestore?@"inspection.login.restore_confirm":@"inspection.login.forget_pending_confirm"),row[@"path"]?:@""];
        if(canRestore)[a addButtonWithTitle:SCL(@"inspection.login.restore")];
        [a addButtonWithTitle:SCL(@"inspection.login.forget")];[a addButtonWithTitle:SCL(@"ui.cancel")];
        [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
            BOOL restore=canRestore&&response==NSAlertFirstButtonReturn;
            BOOL forget=response==(canRestore?NSAlertSecondButtonReturn:NSAlertFirstButtonReturn);
            if(!(restore||forget)||!isCurrent())return;
            void (^perform)(void)=^{
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                    NSArray *fresh=SCLoadProtections();
                    NSString *result=@"inspection.login.restore_refused";
                    if(fresh&&[fresh isEqual:protections]){
                        if(restore)result=SCInspectionRestoreConfirmedLoginItem(row,fresh,^{return SCLoadProtections();});
                        else result=SCInspectionForgetLoginRecoveryRecord(row,fresh)?@"inspection.login.forget_done":@"inspection.login.forget_failed";
                    }
                    dispatch_async(dispatch_get_main_queue(),^{SCActionAlert(window,SCL(@"inspection.login.recovery_title"),SCL(result),refresh);});
                });
            };
            if(restore){perform();return;}
            NSAlert *confirm=[NSAlert new];confirm.messageText=SCL(@"inspection.login.forget");
            confirm.informativeText=SCL(@"inspection.login.forget_confirm");
            [confirm addButtonWithTitle:SCL(@"inspection.login.forget")];[confirm addButtonWithTitle:SCL(@"ui.cancel")];
            [confirm beginSheetModalForWindow:window completionHandler:^(NSModalResponse r){
                if(r==NSAlertFirstButtonReturn&&isCurrent())perform();
            }];
        }];
        return YES;
    }
    if(login){
        NSAlert *a=[NSAlert new];a.messageText=SCL(@"inspection.actions.login_title");
        a.informativeText=[NSString stringWithFormat:SCL(@"inspection.actions.login_confirm"),row[@"name"]?:@""];
        [a addButtonWithTitle:SCL(@"inspection.actions.login_remove")];[a addButtonWithTitle:SCL(@"ui.cancel")];
        [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
            if(response!=NSAlertFirstButtonReturn||!isCurrent())return;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                NSArray *fresh=SCLoadProtections();
                BOOL ok=fresh&&[fresh isEqual:protections]&&SCInspectionRemoveConfirmedLoginItem(row,fresh,^{return SCLoadProtections();});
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
                NSAlert *a=[NSAlert new];a.messageText=SCL(@"inspection.actions.title");a.informativeText=SCL(@"inspection.actions.refused");
                [a addButtonWithTitle:SCL(@"inspection.actions.reveal_for_manual")];[a addButtonWithTitle:SCL(@"ui.cancel")];
                [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
                    if(response!=NSAlertFirstButtonReturn||!isCurrent())return;
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                        NSArray *fresh=SCLoadProtections();
                        BOOL allowed=fresh&&SCInspectionRowCanGuideUninstall(row,fresh);
                        dispatch_async(dispatch_get_main_queue(),^{
                            if(!isCurrent())return;
                            if(allowed)[[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:row[@"path"] isDirectory:YES]]];
                            else SCActionAlert(window,SCL(@"inspection.actions.title"),SCL(@"inspection.actions.refused"),nil);
                        });
                    });
                }];return;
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
