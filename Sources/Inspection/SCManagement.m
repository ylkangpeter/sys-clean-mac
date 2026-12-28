#import "SCLocalization.h"
#import "SCRecovery.h"
#import "SCManagement.h"
#import "SCInspection.h"
#import "SCStorage.h"
#import "SCScanEngine.h"
#import "SCTrashPlan.h"
#import "SCLanguage.h"
#import <Security/Security.h>
#include <sys/stat.h>
#include <errno.h>
#include <unistd.h>
#include <limits.h>

static void SCNotice(NSWindow *window, NSString *title, NSString *detail) {
    NSAlert *a=[NSAlert new]; a.messageText=title; a.informativeText=detail;
    [a addButtonWithTitle:SCBilingual(@"好",@"OK")]; [a beginSheetModalForWindow:window completionHandler:nil];
}
static NSString *SCTeam(NSString *path) {
    SecStaticCodeRef code=NULL;
    if(SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:path],kSecCSDefaultFlags,&code)!=errSecSuccess||!code)return nil;
    OSStatus status=SecStaticCodeCheckValidity(code,kSecCSCheckAllArchitectures|kSecCSStrictValidate,NULL);
    CFDictionaryRef info=NULL;
    if(status==errSecSuccess)status=SecCodeCopySigningInformation(code,kSecCSSigningInformation,&info);
    NSDictionary *dictionary=CFBridgingRelease(info);
    NSString *team=dictionary[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
    CFRelease(code);
    return status==errSecSuccess&&[team isKindOfClass:NSString.class]&&team.length?team:nil;
}
static BOOL SCRunning(NSDictionary *row) {
    NSString *path=row[@"path"], *bid=row[@"bundleID"];
    for(NSRunningApplication *app in NSWorkspace.sharedWorkspace.runningApplications)
        if((path.length&&[app.bundleURL.path isEqual:path])||(bid.length&&[app.bundleIdentifier isEqual:bid]))return YES;
    return NO;
}
static BOOL SCValidApp(NSDictionary *row, NSArray *protections, NSString **team) {
    if(![row[@"category"] isEqual:SCCategoryApplication]||!SCInspectionRowCanManage(row,protections))return NO;
    NSString *bid=row[@"bundleID"], *path=row[@"path"];
    struct stat st;
    if(![bid isKindOfClass:NSString.class]||!bid.length||[bid isEqual:@"未知"]||
       [bid.lowercaseString hasPrefix:@"com.apple."]||lstat(path.fileSystemRepresentation,&st)!=0||
       st.st_uid!=geteuid()||SCRunning(row))return NO;
    NSString *verified=SCTeam(path);
    if(!verified||!SCInspectionRowCanManage(row,protections)||SCRunning(row))return NO;
    if(team)*team=verified;
    return YES;
}
static BOOL SCNumericVersion(NSString *v) {
    if(![v isKindOfClass:NSString.class]||!v.length||v.length>64)return NO;
    NSArray *parts=[v componentsSeparatedByString:@"."];
    if(parts.count>8)return NO;
    // longLongValue interprets ASCII digits; accepting other Unicode decimal
    // digits could compare distinct versions as zero and remove the wrong one.
    NSCharacterSet *other=[NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet;
    for(NSString *part in parts)if(!part.length||part.length>9||[part rangeOfCharacterFromSet:other].location!=NSNotFound)return NO;
    return YES;
}
static NSComparisonResult SCCompareVersion(NSString *a,NSString *b) {
    NSArray *aa=[a componentsSeparatedByString:@"."],*bb=[b componentsSeparatedByString:@"."];
    for(NSUInteger i=0;i<MAX(aa.count,bb.count);i++){
        long long x=i<aa.count?[aa[i] longLongValue]:0,y=i<bb.count?[bb[i] longLongValue]:0;
        if(x<y)return NSOrderedAscending;if(x>y)return NSOrderedDescending;
    }return NSOrderedSame;
}
static void SCTrashRows(NSWindow *window, NSArray *rows, NSDictionary *retained, NSArray *policy, void (^refresh)(void)) {
    NSString *batch=NSUUID.UUID.UUIDString;
    NSUInteger moved=0, skipped=0, uncertain=0; NSMutableArray *errors=[NSMutableArray array];
    for(NSDictionary *row in rows){
        NSArray *current=SCLoadProtections();
        NSString *team=nil,*retainedTeam=nil;
        if(![current isEqual:policy]||!SCValidApp(row,current,&team)||(retained&&(!SCValidApp(retained,current,&retainedTeam)||![team isEqual:retainedTeam]))){skipped++;continue;}
        if(![SCLoadProtections() isEqual:policy]||!SCInspectionRowCanReveal(row,current)||SCRunning(row)){skipped++;continue;}
        NSError *error=nil; NSURL *result=nil;
        BOOL indexFailed=NO;
#ifdef SC_TRASH_TESTING
        BOOL success=NO;
#else
        BOOL success=[[NSFileManager defaultManager] trashItemAtURL:[NSURL fileURLWithPath:row[@"path"] isDirectory:YES] resultingItemURL:&result error:&error];
#endif
        if(success){
            struct stat found;
            if(lstat([row[@"path"] fileSystemRepresentation],&found)<0&&errno==ENOENT&&result.isFileURL&&lstat(result.path.fileSystemRepresentation,&found)==0&&
               (uint64_t)found.st_dev==[row[@"inspectionDevice"] unsignedLongLongValue]&&
               (uint64_t)found.st_ino==[row[@"inspectionInode"] unsignedLongLongValue]){
                moved++;
                indexFailed=!SCRecoveryRecord(row[@"path"],result.path,batch);
                if(indexFailed)[errors insertObject:SCBilingual(@"未能保存原位置，已停止后续移动。请检查 Finder 废纸篓。",@"Original location not saved. Further moves stopped. Check Trash in Finder.") atIndex:0];
            }
            else uncertain++;
        }
        else {skipped++;if(error.localizedDescription)[errors addObject:error.localizedDescription];}
        SCAppendHistory(@{@"page":@"应用管理",@"timestamp":NSDate.date.description,@"path":row[@"path"],
                          @"planID":batch,@"result":uncertain?@"unverified":(success?@"moved":@"failed"),@"count":@1,@"issues":@(!success||uncertain||indexFailed)},NULL);
        if(uncertain||indexFailed){skipped=rows.count-moved-uncertain;break;}
    }
    dispatch_async(dispatch_get_main_queue(),^{
    if(refresh)refresh();
    NSString *detail=[NSString stringWithFormat:SCBilingual(@"已移到废纸篓：%lu；跳过或失败：%lu；结果未核验：%lu。%@",@"Moved to Trash: %lu; skipped or failed: %lu; result unverified: %lu. %@"),(unsigned long)moved,(unsigned long)skipped,(unsigned long)uncertain,errors.firstObject?:@""];
    SCNotice(window,SCBilingual(@"应用操作完成",@"Application action complete"),detail);
    });
}
static void SCConfirmApps(NSWindow *window, NSArray *candidates, NSDictionary *retained, NSArray *policy, NSString *heading, void (^refresh)(void)) {
    if(!candidates.count){SCNotice(window,SCBilingual(@"没有可操作的应用",@"No eligible applications"),SCBilingual(@"项目可能受到保护、正在运行、签名无法验证或已变化。",@"The items may be protected, running, unsigned, or changed."));return;}
    NSMutableArray *paths=[NSMutableArray array];for(NSDictionary *r in candidates)[paths addObject:r[@"path"]];
    NSAlert *a=[NSAlert new];a.messageText=heading;
    a.informativeText=[NSString stringWithFormat:SCBilingual(@"将以下应用移到废纸篓，可通过 Finder 恢复。应用关联数据不会移除。\n\n%@",@"Move these applications to Trash. They can be restored in Finder. Associated data is not removed.\n\n%@"),[paths componentsJoinedByString:@"\n"]];
    if(retained)a.informativeText=[a.informativeText stringByAppendingFormat:SCBilingual(@"\n\n保留：%@（版本 %@）",@"\n\nKeep: %@ (version %@)"),retained[@"path"],retained[@"version"]];
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[a addButtonWithTitle:SCBilingual(@"移到废纸篓",@"Move to Trash")];
    [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){if(response!=NSAlertSecondButtonReturn)return;
        NSAlert *wait=[NSAlert new];wait.messageText=SCBilingual(@"正在复核并移动应用…",@"Verifying and moving applications…");
        [wait addButtonWithTitle:SCBilingual(@"请稍候",@"Please wait")].enabled=NO;
        [wait beginSheetModalForWindow:window completionHandler:nil];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            SCTrashRows(window,candidates,retained,policy,^{[window endSheet:wait.window];if(refresh)refresh();});
        });}];
}
static void SCReviewAppData(NSWindow *window,NSDictionary *app,NSArray *policy,void (^refresh)(void)) {
    NSString *bid=app[@"bundleID"], *home=SCCurrentHome();
    if(!home || ![bid isKindOfClass:NSString.class] || !bid.length || [bid isEqual:@"."] || [bid isEqual:@".."] || [bid containsString:@"/"] || ![SCLoadProtections() isEqual:policy])return;
    NSMutableArray *directories=[NSMutableArray array];
    for(NSString *root in @[@"Library/Caches",@"Library/Logs"]) {
        NSString *path=[[home stringByAppendingPathComponent:root] stringByAppendingPathComponent:bid];
        struct stat st;
        if(lstat(path.fileSystemRepresentation,&st)==0 && S_ISDIR(st.st_mode) && st.st_uid==geteuid()) [directories addObject:path];
    }
    if(!directories.count){SCNotice(window,SCBilingual(@"没有关联缓存或日志",@"No associated caches or logs"),SCBilingual(@"未找到名称与 Bundle ID 完全匹配的目录。",@"No directory exactly matching the Bundle ID was found."));return;}
    NSAlert *wait=[NSAlert new]; wait.messageText=SCBilingual(@"正在检查关联缓存和日志…",@"Inspecting associated cache and logs…");
    [wait addButtonWithTitle:SCBilingual(@"请稍候",@"Please wait")].enabled=NO;
    [wait beginSheetModalForWindow:window completionHandler:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        __block BOOL partial=NO; NSMutableArray *issues=[NSMutableArray array];
        NSMutableArray *scan=[NSMutableArray array];
        for(NSString *path in directories) [scan addObjectsFromArray:SCAnalyzeDirectory([NSURL fileURLWithPath:path isDirectory:YES],@"系统清理",[SCCancellationToken new],policy,1,1,^(NSString *message){ partial=YES; if(issues.count<3)[issues addObject:message]; })];
        NSMutableSet *ids=[NSMutableSet set]; NSMutableArray *paths=[NSMutableArray array]; unsigned long long bytes=0;
        for(NSDictionary *row in scan) if([row[@"preview"] boolValue] && [row[@"id"] isKindOfClass:NSString.class]) {
            [ids addObject:row[@"id"]]; [paths addObject:row[@"path"]];
            unsigned long long n=[row[@"bytes"] unsignedLongLongValue]; bytes=ULLONG_MAX-bytes<n?ULLONG_MAX:bytes+n;
        }
        BOOL valid=SCValidApp(app,policy,NULL)&&[SCLoadProtections() isEqual:policy];
        dispatch_async(dispatch_get_main_queue(),^{
            [window endSheet:wait.window];
            if(!valid || partial || !ids.count || ids.count>100) {
                SCNotice(window,SCBilingual(@"无法建立关联清理预览",@"Cannot prepare associated cleanup"),partial?(issues.firstObject?:@""):(ids.count>100?SCBilingual(@"候选项超过 100 个，请使用系统清理逐项复核。",@"More than 100 candidates; review them individually in System Cleanup."):SCBilingual(@"无可操作项目，或应用身份已变化。",@"No eligible items, or the application identity changed.")));return;
            }
            NSAlert *review=[NSAlert new];review.messageText=SCBilingual(@"复核关联缓存和日志",@"Review associated cache and logs");
            review.informativeText=[NSString stringWithFormat:SCBilingual(@"名称与 Bundle ID 完全匹配，但可能包含仍需使用的数据。将单独复核以下 %lu 个文件，共 %llu 字节：\n\n%@",@"The directory name matches the Bundle ID, but may contain data still in use. Review these %lu files (%llu bytes) separately:\n\n%@"),(unsigned long)ids.count,bytes,[paths componentsJoinedByString:@"\n"]];
            [review addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[review addButtonWithTitle:SCBilingual(@"创建清理预览",@"Create cleanup preview")];
            [review beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
                if(response!=NSAlertSecondButtonReturn)return;
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                    NSDictionary *plan=SCTrashPreview(scan,ids,policy,NO);
                    BOOL ready=[plan[@"ready"] boolValue]&&SCValidApp(app,policy,NULL)&&[SCLoadProtections() isEqual:policy];
                    dispatch_async(dispatch_get_main_queue(),^{
                        if(!ready){SCTrashInvalidatePreview();SCNotice(window,SCBilingual(@"预览不可执行",@"Preview cannot execute"),plan[@"detail"]?:@"");return;}
                        NSAlert *confirm=[NSAlert new];confirm.messageText=SCBilingual(@"确认移动关联缓存和日志？",@"Move associated cache and log files to Trash?");
                        confirm.informativeText=[NSString stringWithFormat:SCBilingual(@"将以上复核的 %lu 个文件移到废纸篓。应用本身不会在此步骤卸载。",@"Move the %lu reviewed files to Trash. This step does not uninstall the application."),(unsigned long)ids.count];
                        [confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[confirm addButtonWithTitle:SCBilingual(@"移到废纸篓",@"Move to Trash")];
                        [confirm beginSheetModalForWindow:window completionHandler:^(NSModalResponse answer){
                            if(answer!=NSAlertSecondButtonReturn){SCTrashInvalidatePreview();return;}
                            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                                BOOL validNow=SCValidApp(app,policy,NULL)&&[SCLoadProtections() isEqual:policy];
                                NSArray *out=validNow?SCTrashPerformPreview(plan,SCLoadProtections(),[SCCancellationToken new]):@[];
                                if(!validNow)SCTrashInvalidatePreview();
                                dispatch_async(dispatch_get_main_queue(),^{if(refresh)refresh();SCNotice(window,SCBilingual(@"关联缓存和日志操作完成",@"Associated cache and logs action complete"),[NSString stringWithFormat:SCBilingual(@"结果：%lu 项。请查看历史记录获取详情。",@"Results: %lu items. See History for details."),(unsigned long)out.count]);});
                            });
                        }];
                    });
                });
            }];
        });
    });
}
static void SCAppMenu(NSWindow *window,NSArray *rows,NSDictionary *selected,NSArray *policy,void (^refresh)(void)) {
    NSAlert *wait=[NSAlert new];wait.messageText=SCBilingual(@"正在核验应用…",@"Verifying applications…");
    [wait addButtonWithTitle:SCBilingual(@"请稍候",@"Please wait")].enabled=NO;
    [wait beginSheetModalForWindow:window completionHandler:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
    NSString *team=nil;
    if(!SCValidApp(selected,policy,&team)){dispatch_async(dispatch_get_main_queue(),^{
        [window endSheet:wait.window];SCNotice(window,SCBilingual(@"无法管理此应用",@"Cannot manage this application"),SCBilingual(@"只允许已验证签名、属于当前用户且未运行的应用。请检查保护设置并重新扫描。",@"Only verified, current-user-owned applications that are not running are eligible. Check protections and rescan."));});return;}
    NSString *version=selected[@"version"],*bid=selected[@"bundleID"];
    NSMutableArray *group=[NSMutableArray array]; BOOL ambiguous=NO; NSUInteger sameBundleCount=0;
    for(NSDictionary *r in rows) if([r[@"category"] isEqual:SCCategoryApplication] && [r[@"bundleID"] isEqual:bid]) sameBundleCount++;
    if(SCNumericVersion(version))for(NSDictionary *r in rows){
        if(![r[@"category"] isEqual:SCCategoryApplication]||![r[@"bundleID"] isEqual:bid])continue;
        if(!SCNumericVersion(r[@"version"])){ambiguous=YES;continue;}
        [group addObject:r];
    }
    NSDictionary *newest=nil; BOOL tied=NO;
    for(NSDictionary *r in group){if(!newest||SCCompareVersion(r[@"version"],newest[@"version"])==NSOrderedDescending){newest=r;tied=NO;}else if(SCCompareVersion(r[@"version"],newest[@"version"])==NSOrderedSame)tied=YES;}
    NSMutableArray *old=[NSMutableArray array];
    if(newest&&!tied&&!ambiguous){NSString *newTeam=nil;if(SCValidApp(newest,policy,&newTeam)&&[newTeam isEqual:team])for(NSDictionary *r in group){
        NSString *other=nil;if(r!=newest&&SCCompareVersion(r[@"version"],newest[@"version"])==NSOrderedAscending&&SCValidApp(r,policy,&other)&&[other isEqual:team])[old addObject:r];
    }}
    dispatch_async(dispatch_get_main_queue(),^{
    [window endSheet:wait.window];
    NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"管理应用",@"Manage application");a.informativeText=selected[@"path"];
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [a addButtonWithTitle:SCBilingual(@"卸载此应用",@"Uninstall this app")];
    BOOL canReview=sameBundleCount==1;
    if(old.count)[a addButtonWithTitle:SCBilingual(@"清理旧版本",@"Remove older versions")];
    if(canReview)[a addButtonWithTitle:SCBilingual(@"复核关联缓存和日志",@"Review associated cache and logs")];
    [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
        if(response==NSAlertSecondButtonReturn)SCConfirmApps(window,@[selected],nil,policy,SCBilingual(@"确认卸载应用",@"Confirm application uninstall"),refresh);
        else if(old.count&&response==NSAlertThirdButtonReturn)SCConfirmApps(window,old,newest,policy,SCBilingual(@"确认清理旧版本",@"Confirm removal of older versions"),refresh);
        else if(canReview&&response==(old.count?NSAlertThirdButtonReturn+1:NSAlertThirdButtonReturn))SCReviewAppData(window,selected,policy,refresh);
    }];
    });
    });
}
static void SCOpenLoginSettings(void) {
    NSString *url;
    if(NSProcessInfo.processInfo.operatingSystemVersion.majorVersion>=13)url=@"x-apple.systempreferences:com.apple.LoginItems-Settings.extension";
    else url=@"x-apple.systempreferences:com.apple.preference.users";
    [NSWorkspace.sharedWorkspace openURL:[NSURL URLWithString:url]];
}
static BOOL SCValidLabel(NSString *label) {
    if(![label isKindOfClass:NSString.class]||!label.length||label.length>200)return NO;
    NSCharacterSet *allowed=[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"];
    return [label rangeOfCharacterFromSet:allowed.invertedSet].location==NSNotFound&&
        [[NSCharacterSet alphanumericCharacterSet] characterIsMember:[label characterAtIndex:0]];
}
static BOOL SCValidAgent(NSDictionary *agent, NSArray *rows, NSArray *policy) {
    if(![agent[@"category"] isEqual:SCCategoryLaunchAgent]||!SCValidLabel(agent[@"bundleID"])||
       !SCInspectionRowCanManage(agent,policy))return NO;
    NSString *path=agent[@"path"], *target=agent[@"targetPath"], *bid=agent[@"targetBundle"];
    struct stat st;
    if(lstat(path.fileSystemRepresentation,&st)!=0||st.st_uid!=geteuid()||
       ![target isKindOfClass:NSString.class]||![bid isKindOfClass:NSString.class]||
       [[agent[@"bundleID"] lowercaseString] hasPrefix:@"com.apple."])return NO;
    NSString *label=agent[@"bundleID"];
    if(![label isEqual:bid]&&![label hasPrefix:[bid stringByAppendingString:@"."]])return NO;
    // Match the resolved executable path to an inspected, signed user-owned app.
    for(NSDictionary *app in rows){
        NSString *appPath=app[@"path"];
        if(![appPath isKindOfClass:NSString.class]||![app[@"bundleID"] isEqual:bid])continue;
        NSString *prefix=[appPath stringByAppendingString:@"/Contents/MacOS/"];
        if([target hasPrefix:prefix]&&SCValidApp(app,policy,NULL))return YES;
    }
    return NO;
}
static void SCAgentChange(NSWindow *window,NSDictionary *row,NSArray *rows,NSArray *policy,BOOL enable,void (^refresh)(void)) {
    NSArray *current=SCLoadProtections();
    if(![current isEqual:policy]||!SCValidAgent(row,rows,current)){
        SCNotice(window,SCBilingual(@"启动项已变化",@"Startup item changed"),SCBilingual(@"保护设置或项目身份无法验证，请重新扫描。",@"The protections or item identity could not be verified. Rescan and try again."));return;
    }
    NSString *service=[NSString stringWithFormat:@"gui/%u/%@",(unsigned)getuid(),row[@"bundleID"]];
    NSTask *task=[NSTask new];task.launchPath=@"/bin/launchctl";task.arguments=@[enable?@"enable":@"disable",service];
    NSPipe *pipe=[NSPipe pipe];task.standardOutput=pipe;task.standardError=pipe;
    @try {[task launch];} @catch(NSException *exception) {
        SCNotice(window,SCBilingual(@"启动项操作失败",@"Startup action failed"),exception.reason?:@"");return;
    }
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0),^{
        [[pipe fileHandleForReading] readDataToEndOfFile];[task waitUntilExit];int status=task.terminationStatus;
        SCAppendHistory(@{@"page":@"启动项",@"timestamp":NSDate.date.description,@"path":row[@"path"],
                          @"result":status?@"failed":(enable?@"enabled":@"disabled"),@"count":@1,@"issues":@(status!=0)},NULL);
        dispatch_async(dispatch_get_main_queue(),^{
            if(refresh)refresh();
            SCNotice(window,status==0?SCBilingual(@"设置已更新",@"Setting updated"):SCBilingual(@"启动项操作失败",@"Startup action failed"),
                status==0?SCBilingual(@"此设置影响后续加载；当前已运行的进程不会被终止。可再次选择相反操作恢复。",@"This affects future loads; currently running processes are not stopped. Choose the opposite action to restore it."):[NSString stringWithFormat:SCBilingual(@"launchctl 返回 %d。",@"launchctl returned %d."),status]);
        });
    });
}
static void SCAgentMenu(NSWindow *parent,NSDictionary *selected,NSArray *rows,NSArray *policy,void (^refresh)(void)) {
    NSArray *snapshot=[rows copy];
    NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"管理启动项",@"Manage startup item");
    a.informativeText=[NSString stringWithFormat:SCBilingual(@"%@\n选择更改后须再次确认。启动状态未知；更改不会终止运行中的进程。",@"%@\nConfirm the change on the next screen. Current state is unknown; running processes are not stopped."),selected[@"path"]];
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[a addButtonWithTitle:SCBilingual(@"禁用",@"Disable")];[a addButtonWithTitle:SCBilingual(@"启用",@"Enable")];
    [a beginSheetModalForWindow:parent completionHandler:^(NSModalResponse response){
        if(response!=NSAlertSecondButtonReturn&&response!=NSAlertThirdButtonReturn)return;
        BOOL enable=response==NSAlertThirdButtonReturn;
        NSAlert *confirm=[NSAlert new];confirm.messageText=enable?SCBilingual(@"确认启用启动项？",@"Enable this startup item?"):SCBilingual(@"确认禁用启动项？",@"Disable this startup item?");
        confirm.informativeText=selected[@"path"];
        [confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[confirm addButtonWithTitle:SCBilingual(@"确认",@"Confirm")];
        [confirm beginSheetModalForWindow:parent completionHandler:^(NSModalResponse result){if(result==NSAlertSecondButtonReturn)SCAgentChange(parent,selected,snapshot,policy,enable,refresh);}];
    }];
}
void SCManageSelection(NSWindow *parent,NSString *page,NSArray *rows,NSDictionary *selected,void (^refresh)(void)) {
    if(!parent||![selected isKindOfClass:NSDictionary.class])return;
    NSArray *policy=SCLoadProtections();
    if(!policy){SCNotice(parent,SCBilingual(@"保护设置不可用",@"Protections unavailable"),SCBilingual(@"未执行任何操作。",@"No action was taken."));return;}
    if([page isEqual:@"应用管理"]){SCAppMenu(parent,rows,selected,policy,refresh);return;}
    if(![page isEqual:@"启动项"])return;
    if([selected[@"category"] isEqual:SCCategoryLogin]||[selected[@"category"] isEqual:SCCategoryScope]){SCOpenLoginSettings();return;}
    // Snapshot applications off the main queue: inspection captures running
    // application state on main and must never synchronously wait there.
    NSArray *initialRows=[rows copy];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0),^{
        SCCancellationToken *token=[SCCancellationToken new];
        NSArray *apps=SCInspect(@"应用管理",token,policy,^(NSString *message){(void)message;});
        NSArray *all=[initialRows arrayByAddingObjectsFromArray:apps];
        dispatch_async(dispatch_get_main_queue(),^{
            if(![SCLoadProtections() isEqual:policy]||!SCValidAgent(selected,all,policy)){
                SCNotice(parent,SCBilingual(@"无法管理此启动项",@"Cannot manage this startup item"),SCBilingual(@"项目、目标应用或签名无法验证，或应用正在运行。",@"The item, target application, or signature could not be verified, or the application is running."));return;
            }
            SCAgentMenu(parent,selected,all,policy,refresh);
        });
    });
}
