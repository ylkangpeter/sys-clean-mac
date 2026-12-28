#import "SCLocalization.h"
#import "SCAppActions.h"
#import "SCManagementInspector.h"
#import "SCManagementSafety.h"
#import "../UI/SCUserAppActionController.h"
#import <dispatch/dispatch.h>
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
    __block BOOL running=YES;
    void (^check)(void)=^{
        NSArray *apps=NSWorkspace.sharedWorkspace.runningApplications;
        if(!apps.count)return; // observation unavailable; do not assume stopped
        running=NO;
        for(NSRunningApplication *app in apps)
            if((path.length&&[app.bundleURL.path isEqual:path])||(bid.length&&[app.bundleIdentifier isEqual:bid])){running=YES;break;}
    };
    if(NSThread.isMainThread)check();else dispatch_sync(dispatch_get_main_queue(),check);
    return running;
}
static BOOL SCFreshManagementPolicy(NSArray *policy,SCCancellationToken *token) {
    return policy&&[SCLoadProtections() isEqual:policy]&&!token.cancelled&&SCManagementAllowsOrdinaryMigration(token)&&[SCLoadProtections() isEqual:policy];
}
static BOOL SCValidApp(NSDictionary *row, NSArray *protections, NSString **team) {
    NSString *home=SCCurrentHome(),*path=row[@"path"],*bid=row[@"bundleID"];
    if(!home||!SCAppTrashCandidate(row)||![path isKindOfClass:NSString.class]||
       ![path.stringByDeletingLastPathComponent isEqual:[home stringByAppendingPathComponent:@"Applications"]]||
       !SCInspectionRowCanManage(row,protections))return NO;
    struct stat st;
    if(![bid isKindOfClass:NSString.class]||!bid.length||[bid isEqual:@"未知"]||
       [bid.lowercaseString hasPrefix:@"com.apple."]||lstat(path.fileSystemRepresentation,&st)!=0||
       st.st_uid!=geteuid()||SCRunning(row))return NO;
    NSString *verified=SCTeam(path);
    if(!verified||!SCInspectionRowCanManage(row,protections)||SCRunning(row))return NO;
    if(team)*team=verified;
    return YES;
}
static BOOL SCFreshAssociation(NSDictionary *app,NSArray *policy,SCCancellationToken *token) {
    if(!SCFreshManagementPolicy(policy,token)||!SCValidApp(app,policy,NULL))return NO;
    // The former menu inferred uniqueness from stale display rows. Re-scan
    // visible app inventories; incomplete coverage or any additional install
    // blocks the associated action. Name matching is still only evidence.
    __block BOOL complete=YES;
    NSArray *fresh=SCInspect(SCPageApplications,token,policy,^(NSString *message){(void)message;complete=NO;});
    return SCManagedUniqueAssociation(app,fresh,complete&&!token.cancelled,SCCategoryApplication)&&
      SCValidApp(app,policy,NULL)&&SCFreshManagementPolicy(policy,token);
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
    NSUInteger moved=0, skipped=0, uncertain=0;NSMutableArray *errors=[NSMutableArray array];
    for(NSDictionary *row in rows){
        SCCancellationToken *token=[SCCancellationToken new];NSString *team=nil,*retainedTeam=nil;
        if(!SCFreshManagementPolicy(policy,token)||!SCValidApp(row,policy,&team)||
          (retained&&(!SCValidApp(retained,policy,&retainedTeam)||![team isEqual:retainedTeam]||
            !SCNumericVersion(row[@"version"])||!SCNumericVersion(retained[@"version"])||
            SCCompareVersion(row[@"version"],retained[@"version"])!=NSOrderedAscending))){
            skipped++;continue;
        }
        NSDictionary *preview=SCAppTrashPrepare(row,policy,token);
        if(!preview){skipped++;continue;}
        // Preserve the legacy signed-team/newest checks, but use the shared
        // one-use preview and journal as the only mutation path.
        NSString *verifiedTeam=nil,*keepTeam=nil;
        if(!SCFreshManagementPolicy(policy,token)||!SCValidApp(row,policy,&verifiedTeam)||![verifiedTeam isEqual:team]||
          (retained&&(!SCValidApp(retained,policy,&keepTeam)||![keepTeam isEqual:team]))){
            SCAppTrashInvalidatePreview();skipped++;continue;
        }
        NSString *result=SCAppTrashPerformConfirmed(preview,policy,token);
        SCManagedAppOutcome outcome=SCManagedAppClassify(result);
        if(outcome==SCManagedAppMoved){moved++;continue;}
        if(outcome==SCManagedAppRefused){skipped++;continue;}
        if(outcome==SCManagedAppMovedUnindexed)moved++;
        else if(outcome==SCManagedAppJournalBlocked)skipped++;
        else uncertain++;
        [errors addObject:SCL(result?:@"inspection.actions.uncertain")];
        // Unlogged/uncertain operational state is not a reason to retry.
        skipped=rows.count-moved-uncertain;break;
    }
    dispatch_async(dispatch_get_main_queue(),^{
        if(refresh)refresh();
        NSString *detail=[NSString stringWithFormat:SCBilingual(@"已移到废纸篓：%lu；跳过或失败：%lu；结果未核验：%lu。%@",@"Moved to Trash: %lu; skipped or failed: %lu; result unverified: %lu. %@"),(unsigned long)moved,(unsigned long)skipped,(unsigned long)uncertain,errors.firstObject?:@""];
        SCNotice(window,SCBilingual(@"应用操作完成",@"Application action complete"),detail);
    });
}
static void SCConfirmApps(NSWindow *window, NSArray *candidates, NSDictionary *retained, NSArray *policy, NSString *heading, BOOL (^isCurrent)(void), void (^refresh)(void)) {
    if(!isCurrent()||!candidates.count){SCNotice(window,SCBilingual(@"没有可操作的应用",@"No eligible applications"),SCBilingual(@"项目可能受到保护、正在运行、签名无法验证或已变化。",@"The items may be protected, running, unsigned, or changed."));return;}
    NSMutableArray *paths=[NSMutableArray array];for(NSDictionary *r in candidates)[paths addObject:r[@"path"]];
    NSAlert *a=[NSAlert new];a.messageText=heading;
    a.informativeText=[NSString stringWithFormat:SCBilingual(@"将以下应用移到废纸篓，可通过 Finder 恢复。应用关联数据不会移除。\n\n%@",@"Move these applications to Trash. They can be restored in Finder. Associated data is not removed.\n\n%@"),[paths componentsJoinedByString:@"\n"]];
    if(retained)a.informativeText=[a.informativeText stringByAppendingFormat:SCBilingual(@"\n\n保留：%@（版本 %@）",@"\n\nKeep: %@ (version %@)"),retained[@"path"],retained[@"version"]];
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[a addButtonWithTitle:SCBilingual(@"移到废纸篓",@"Move to Trash")];
    [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){if(response!=NSAlertSecondButtonReturn||!isCurrent())return;
        NSAlert *wait=[NSAlert new];wait.messageText=SCBilingual(@"正在复核并移动应用…",@"Verifying and moving applications…");
        [wait addButtonWithTitle:SCBilingual(@"请稍候",@"Please wait")].enabled=NO;
        [wait beginSheetModalForWindow:window completionHandler:nil];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            SCTrashRows(window,candidates,retained,policy,^{[window endSheet:wait.window];if(refresh)refresh();});
        });}];
}
static void SCReviewAppData(NSWindow *window,NSDictionary *app,NSArray *policy,BOOL (^isCurrent)(void),void (^refresh)(void)) {
    NSString *bid=app[@"bundleID"], *home=SCCurrentHome();
    if(!isCurrent()||!home || ![bid isKindOfClass:NSString.class] || !bid.length || [bid isEqual:@"."] || [bid isEqual:@".."] || [bid containsString:@"/"] || ![SCLoadProtections() isEqual:policy])return;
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
        SCCancellationToken *token=[SCCancellationToken new];
        if(!SCFreshAssociation(app,policy,token)){
            dispatch_async(dispatch_get_main_queue(),^{[window endSheet:wait.window];SCNotice(window,SCBilingual(@"无法建立关联清理预览",@"Cannot prepare associated cleanup"),SCBilingual(@"无法确认应用归属唯一、管理状态或当前保护；保留数据，只使用厂商正常管理入口。",@"Unique app association, management state, or current protections could not be verified; keep the data and use the vendor's normal management interface."));});return;
        }
        __block BOOL partial=NO; NSMutableArray *issues=[NSMutableArray array];
        NSMutableArray *scan=[NSMutableArray array];
        for(NSString *path in directories) [scan addObjectsFromArray:SCAnalyzeDirectory([NSURL fileURLWithPath:path isDirectory:YES],@"系统清理",token,policy,1,1,^(NSString *message){ partial=YES; if(issues.count<3)[issues addObject:message]; })];
        NSMutableSet *ids=[NSMutableSet set]; NSMutableArray *paths=[NSMutableArray array]; unsigned long long bytes=0;
        for(NSDictionary *row in scan) if([row[@"preview"] boolValue] && [row[@"id"] isKindOfClass:NSString.class]) {
            [ids addObject:row[@"id"]]; [paths addObject:row[@"path"]];
            unsigned long long n=[row[@"bytes"] unsignedLongLongValue]; bytes=ULLONG_MAX-bytes<n?ULLONG_MAX:bytes+n;
        }
        BOOL valid=SCFreshManagementPolicy(policy,token)&&SCValidApp(app,policy,NULL);
        dispatch_async(dispatch_get_main_queue(),^{
            [window endSheet:wait.window];
            if(!isCurrent()||!valid || partial || !ids.count || ids.count>100) {
                SCNotice(window,SCBilingual(@"无法建立关联清理预览",@"Cannot prepare associated cleanup"),partial?(issues.firstObject?:@""):(ids.count>100?SCBilingual(@"候选项超过 100 个，请使用系统清理逐项复核。",@"More than 100 candidates; review them individually in System Cleanup."):SCBilingual(@"无可操作项目，或应用身份已变化。",@"No eligible items, or the application identity changed.")));return;
            }
            NSAlert *review=[NSAlert new];review.messageText=SCBilingual(@"复核关联缓存和日志",@"Review associated cache and logs");
            review.informativeText=[NSString stringWithFormat:SCBilingual(@"名称与 Bundle ID 完全匹配，但可能包含仍需使用的数据。将单独复核以下 %lu 个文件，共 %llu 字节：\n\n%@",@"The directory name matches the Bundle ID, but may contain data still in use. Review these %lu files (%llu bytes) separately:\n\n%@"),(unsigned long)ids.count,bytes,[paths componentsJoinedByString:@"\n"]];
            [review addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[review addButtonWithTitle:SCBilingual(@"创建清理预览",@"Create cleanup preview")];
            [review beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
                if(response!=NSAlertSecondButtonReturn||!isCurrent())return;
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                    BOOL eligible=SCFreshAssociation(app,policy,token);
                    NSDictionary *plan=eligible?SCTrashPreview(scan,ids,policy,NO):@{};
                    BOOL ready=[plan[@"ready"] boolValue]&&SCFreshManagementPolicy(policy,token)&&SCValidApp(app,policy,NULL);
                    dispatch_async(dispatch_get_main_queue(),^{
                        if(!isCurrent()||!ready){SCTrashInvalidatePreview();SCNotice(window,SCBilingual(@"预览不可执行",@"Preview cannot execute"),plan[@"detail"]?:@"");return;}
                        NSAlert *confirm=[NSAlert new];confirm.messageText=SCBilingual(@"确认移动关联缓存和日志？",@"Move associated cache and log files to Trash?");
                        confirm.informativeText=[NSString stringWithFormat:SCBilingual(@"将以上复核的 %lu 个文件移到废纸篓。应用本身不会在此步骤卸载。",@"Move the %lu reviewed files to Trash. This step does not uninstall the application."),(unsigned long)ids.count];
                        [confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[confirm addButtonWithTitle:SCBilingual(@"移到废纸篓",@"Move to Trash")];
                        [confirm beginSheetModalForWindow:window completionHandler:^(NSModalResponse answer){
                            if(answer!=NSAlertSecondButtonReturn||!isCurrent()){SCTrashInvalidatePreview();return;}
                            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                                BOOL validNow=SCFreshAssociation(app,policy,token);
                                NSArray *out=validNow?SCTrashPerformPreview(plan,policy,token):@[];
                                if(!validNow)SCTrashInvalidatePreview();
                                dispatch_async(dispatch_get_main_queue(),^{if(refresh)refresh();
                                    SCNotice(window,validNow?SCBilingual(@"关联缓存和日志操作完成",@"Associated cache and logs action complete"):SCBilingual(@"关联操作已阻止",@"Associated operation blocked"),
                                        validNow?[NSString stringWithFormat:SCBilingual(@"结果：%lu 项。请查看历史记录获取详情。",@"Results: %lu items. See History for details."),(unsigned long)out.count]:SCBilingual(@"应用归属、管理状态或保护已变化；未执行移动。",@"App association, management state or protections changed; no move was performed."));
                                });
                            });
                        }];
                    });
                });
            }];
        });
    });
}
static void SCAppMenu(NSWindow *window,NSArray *rows,NSDictionary *selected,NSArray *policy,BOOL (^isCurrent)(void),void (^refresh)(void)) {
    NSAlert *wait=[NSAlert new];wait.messageText=SCBilingual(@"正在核验应用…",@"Verifying applications…");
    [wait addButtonWithTitle:SCBilingual(@"请稍候",@"Please wait")].enabled=NO;
    [wait beginSheetModalForWindow:window completionHandler:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
    SCCancellationToken *token=[SCCancellationToken new];NSString *team=nil;
    if(!SCFreshManagementPolicy(policy,token)||!SCValidApp(selected,policy,&team)){dispatch_async(dispatch_get_main_queue(),^{
        [window endSheet:wait.window];SCNotice(window,SCBilingual(@"无法管理此应用",@"Cannot manage this application"),SCBilingual(@"仅在管理状态明确为未注册、应用为当前用户私人应用、签名已验证且未运行时操作。否则请使用系统或厂商正式管理入口。",@"Only explicitly unmanaged, verified signed, current-user private applications that are not running are eligible. Otherwise use the official system or vendor management interface."));});return;}
    NSString *version=selected[@"version"],*bid=selected[@"bundleID"];
    NSMutableArray *group=[NSMutableArray array]; BOOL ambiguous=NO; NSUInteger sameBundleCount=0;
    for(NSDictionary *r in rows) if([r[@"category"] isEqual:SCCategoryApplication]&&[r[@"bundleID"] isKindOfClass:NSString.class]&&[r[@"bundleID"] caseInsensitiveCompare:bid]==NSOrderedSame) sameBundleCount++;
    if(SCNumericVersion(version))for(NSDictionary *r in rows){
        if(![r[@"category"] isEqual:SCCategoryApplication]||![r[@"bundleID"] isKindOfClass:NSString.class]||[r[@"bundleID"] caseInsensitiveCompare:bid]!=NSOrderedSame)continue;
        if(![r[@"bundleID"] isEqual:bid]){ambiguous=YES;continue;}
        if(!SCNumericVersion(r[@"version"])){ambiguous=YES;continue;}
        [group addObject:r];
    }
    NSDictionary *newest=nil; BOOL tied=NO;
    for(NSDictionary *r in group){if(!newest||SCCompareVersion(r[@"version"],newest[@"version"])==NSOrderedDescending){newest=r;tied=NO;}else if(SCCompareVersion(r[@"version"],newest[@"version"])==NSOrderedSame)tied=YES;}
    NSMutableArray *old=[NSMutableArray array];
    if(newest&&!tied&&!ambiguous){NSString *newTeam=nil;if(SCValidApp(newest,policy,&newTeam)&&[newTeam isEqual:team])for(NSDictionary *r in group){
        NSString *other=nil;if(r!=newest&&SCCompareVersion(r[@"version"],newest[@"version"])==NSOrderedAscending&&SCValidApp(r,policy,&other)&&[other isEqual:team]&&SCInspectionVersionRemovalAllowed(r,policy,token))[old addObject:r];
    }}
    BOOL canUninstall=SCInspectionVersionRemovalAllowed(selected,policy,token);
    dispatch_async(dispatch_get_main_queue(),^{
    [window endSheet:wait.window];if(!isCurrent())return;
    NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"管理应用",@"Manage application");a.informativeText=selected[@"path"];
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [a addButtonWithTitle:SCBilingual(@"卸载此应用",@"Uninstall this app")].enabled=canUninstall;
    BOOL canReview=sameBundleCount==1;
    if(old.count)[a addButtonWithTitle:SCBilingual(@"清理旧版本",@"Remove older versions")];
    if(canReview)[a addButtonWithTitle:SCBilingual(@"复核关联缓存和日志",@"Review associated cache and logs")];
    [a beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
        if(response==NSAlertSecondButtonReturn&&canUninstall)SCConfirmApps(window,@[selected],nil,policy,SCBilingual(@"确认卸载应用",@"Confirm application uninstall"),isCurrent,refresh);
        else if(old.count&&response==NSAlertThirdButtonReturn)SCConfirmApps(window,old,newest,policy,SCBilingual(@"确认清理旧版本",@"Confirm removal of older versions"),isCurrent,refresh);
        else if(canReview&&response==(old.count?NSAlertThirdButtonReturn+1:NSAlertThirdButtonReturn))SCReviewAppData(window,selected,policy,isCurrent,refresh);
    }];
    });
    });
}
static void SCOpenLoginSettings(NSWindow *parent) {
    NSString *url;
    if(NSProcessInfo.processInfo.operatingSystemVersion.majorVersion>=13)url=@"x-apple.systempreferences:com.apple.LoginItems-Settings.extension";
    else url=@"x-apple.systempreferences:com.apple.preference.users";
    if(![NSWorkspace.sharedWorkspace openURL:[NSURL URLWithString:url]])
        SCNotice(parent,SCBilingual(@"无法直接打开设置",@"Could not open settings"),SCBilingual(@"较新 macOS：系统设置 > 通用 > 登录项与扩展；Catalina：系统偏好设置 > 用户与群组 > 登录项。后台服务请使用所属应用或厂商正式管理入口。",@"Recent macOS: System Settings > General > Login Items & Extensions; Catalina: System Preferences > Users & Groups > Login Items. Use the owning app or vendor's official management interface for background services."));
}
void SCManageSelectionWithCurrent(NSWindow *parent,NSString *page,NSArray *rows,NSDictionary *selected,BOOL (^isCurrent)(void),void (^refresh)(void)) {
    if(!parent||![selected isKindOfClass:NSDictionary.class]||!isCurrent||!isCurrent())return;
    NSArray *policy=SCLoadProtections();
    if(!policy){SCNotice(parent,SCBilingual(@"保护设置不可用",@"Protections unavailable"),SCBilingual(@"未执行任何操作。",@"No action was taken."));return;}
    if([page isEqual:@"应用管理"]||[page isEqual:SCPageApplications]){SCAppMenu(parent,rows,selected,policy,isCurrent,refresh);return;}
    if(![page isEqual:@"启动项"]&&![page isEqual:SCPageStartup])return;
    if([selected[@"category"] isEqual:SCCategoryLogin]&&SCShowUserAppAction(parent,selected,SCPageStartup,isCurrent,refresh))return;
    // A launchctl label/override alone cannot prove which configuration
    // currently owns that job. The former enable/disable path was therefore
    // removed. Application/vendor settings and ordinary session Login Items
    // are the supported workflows; never modify launchd or enterprise policy.
    NSAlert *notice=[NSAlert new];notice.messageText=SCBilingual(@"查看启动项管理入口",@"View startup management options");
    notice.informativeText=[NSString stringWithFormat:SCBilingual(@"%@\n后台服务的配置与当前启动命名空间中的标签不能证明同一归属，因此不在此修改 launchd。请通过所属应用、厂商正式管理工具或系统登录项设置操作。",@"%@\nA background service configuration and a label in the current bootstrap namespace do not prove the same ownership. This app does not modify launchd here. Use the owning app, vendor's official management tool or system Login Items settings."),selected[@"path"]?:@""];
    [notice addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[notice addButtonWithTitle:SCBilingual(@"打开系统设置",@"Open System Settings")];
    [notice beginSheetModalForWindow:parent completionHandler:^(NSModalResponse response){if(response==NSAlertSecondButtonReturn&&isCurrent())SCOpenLoginSettings(parent);}];
}
void SCManageSelection(NSWindow *parent,NSString *page,NSArray *rows,NSDictionary *selected,void (^refresh)(void)) {
    // Compatibility entry point intentionally cannot mutate without a
    // caller-provided selection binding.
    (void)page;(void)rows;(void)selected;(void)refresh;
    if(parent)SCNotice(parent,SCBilingual(@"请刷新后重试",@"Refresh and try again"),SCBilingual(@"无法验证当前窗口和选择，未执行操作。",@"The current window and selection could not be verified. No action was taken."));
}
