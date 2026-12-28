#import "SCPreferencesOperations.h"
#import "SCCustomRules.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import "SCLocalization.h"

static void Inform(NSWindow *window,NSString *message){
    NSAlert *a=[NSAlert new];a.messageText=message;[a addButtonWithTitle:SCL(@"ui.close")];
    [a beginSheetModalForWindow:window completionHandler:nil];
}
static void Export(NSWindow *window){
    NSString *error=nil;
    NSData *data=SCPreferencesBackupData(SCLoadSavedProtections(),SCLoadCustomRules(NULL),&error);
    if(!data){Inform(window,error?:SCL(@"prefs.invalid"));return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"prefs.export");a.informativeText=SCL(@"prefs.export_warning");
    [a addButtonWithTitle:SCL(@"ui.save")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSSavePanel *panel=NSSavePanel.savePanel;panel.allowedFileTypes=@[@"json"];panel.nameFieldStringValue=@"SysClean-Preferences.json";
        [panel beginSheetModalForWindow:window completionHandler:^(NSModalResponse result){
            if(result!=NSModalResponseOK)return;
            NSString *failure=nil;BOOL ok=SCExportPrivateJSON(data,panel.URL,&failure);
            Inform(window,ok?SCL(@"prefs.saved"):(failure?:SCL(@"prefs.invalid")));
        }];
    }];
}
static void Import(NSWindow *window,dispatch_block_t changed){
    NSOpenPanel *panel=NSOpenPanel.openPanel;panel.allowedFileTypes=@[@"json"];panel.canChooseDirectories=NO;
    panel.canChooseFiles=YES;panel.allowsMultipleSelection=NO;panel.resolvesAliases=NO;
    [panel beginSheetModalForWindow:window completionHandler:^(NSModalResponse result){
        if(result!=NSModalResponseOK)return;
        NSString *error=nil;
        NSData *data=SCImportPrivateJSON(panel.URL,&error);
        NSDictionary *backup=data?SCPreferencesBackupParse(data,&error):nil;
        NSArray *saved=SCLoadSavedProtections(),*rules=SCLoadCustomRules(NULL);
        NSDictionary *merged=backup?SCPreferencesBackupMerge(backup,saved,rules,&error):nil;
        if(!merged){Inform(window,error?:SCL(@"prefs.invalid"));return;}
        NSAlert *confirmation=[NSAlert new];confirmation.messageText=SCL(@"prefs.restore");
        confirmation.informativeText=[NSString stringWithFormat:SCL(@"prefs.merge_confirmation"),
            (unsigned long)[merged[@"protections"] count]-(unsigned long)saved.count,
            (unsigned long)[merged[@"rules"] count]-(unsigned long)rules.count];
        [confirmation addButtonWithTitle:SCL(@"prefs.merge")];[confirmation addButtonWithTitle:SCL(@"ui.cancel")];
        [confirmation beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
            if(response!=NSAlertFirstButtonReturn)return;
            NSString *failure=nil;
            if(SCPreferencesBackupRestore(backup,saved,rules,&failure)){if(changed)changed();Inform(window,SCL(@"prefs.restored"));}
            else Inform(window,failure?:SCL(@"prefs.invalid"));
        }];
    }];
}
void SCShowPreferencesOperations(NSWindow *window,dispatch_block_t changed){
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"prefs.title");a.informativeText=SCL(@"prefs.summary");
    NSButton *retention=[NSButton checkboxWithTitle:SCL(@"prefs.retention") target:nil action:NULL];
    retention.state=SCHistoryAutoRetentionEnabled()?NSControlStateValueOn:NSControlStateValueOff;
    retention.frame=NSMakeRect(0,0,430,30);a.accessoryView=retention;
    [a addButtonWithTitle:SCL(@"prefs.apply_retention")];
    [a addButtonWithTitle:SCL(@"prefs.export")];
    [a addButtonWithTitle:SCL(@"prefs.restore")];
    [a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn){
            BOOL enabled=retention.state==NSControlStateValueOn;
            if(enabled&&!SCHistoryAutoRetentionEnabled()){
                NSAlert *confirm=[NSAlert new];confirm.messageText=SCL(@"prefs.retention");confirm.informativeText=SCL(@"prefs.retention_warning");
                [confirm addButtonWithTitle:SCL(@"prefs.apply_retention")];[confirm addButtonWithTitle:SCL(@"ui.cancel")];
                [confirm beginSheetModalForWindow:window completionHandler:^(NSModalResponse r){
                    if(r==NSAlertFirstButtonReturn){SCSetHistoryAutoRetentionEnabled(YES);if(changed)changed();}
                }];
            }else{SCSetHistoryAutoRetentionEnabled(enabled);if(changed)changed();}
        }else if(response==NSAlertSecondButtonReturn)Export(window);
        else if(response==NSAlertThirdButtonReturn)Import(window,changed);
    }];
}
void SCShowPathProtectionOperations(NSWindow *window,NSString *path,dispatch_block_t changed){
    if(!SCValidProtection(path)||![path hasPrefix:@"/"]||[path isEqual:@"/"]){Inform(window,SCL(@"prefs.invalid"));return;}
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"prefs.protect_path");
    a.informativeText=[NSString stringWithFormat:SCL(@"prefs.path_help"),path];
    [a addButtonWithTitle:SCL(@"prefs.protect_saved")];[a addButtonWithTitle:SCL(@"prefs.ignore_session")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn&&response!=NSAlertSecondButtonReturn)return;
        if(SCAddProtectedPath(path,response==NSAlertSecondButtonReturn)){
            SCTrashInvalidatePreview();if(changed)changed();Inform(window,SCL(@"prefs.path_added"));
        }else Inform(window,SCL(@"prefs.invalid"));
    }];
}
