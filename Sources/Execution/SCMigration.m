#import "SCRecovery.h"
#import "SCMigration.h"
#import "SCScanEngine.h"
#import "SCStorage.h"
#import "SCLanguage.h"
#import <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>

static BOOL LocalFolder(NSString *path){
    if(!path.isAbsolutePath||![path isEqual:[NSString pathWithComponents:path.pathComponents]])return NO;
    int fd=open("/",O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    for(NSString *part in path.pathComponents){
        if([part isEqual:@"/"])continue;
        if([part isEqual:@"."]||[part isEqual:@".."]||fd<0){if(fd>=0)close(fd);return NO;}
        int next=openat(fd,part.fileSystemRepresentation,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);fd=next;
    }
    struct stat st;struct statfs fs;
    BOOL ok=fd>=0&&fstat(fd,&st)==0&&st.st_uid==getuid()&&!(st.st_mode&0022)&&
        fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL)&&!(fs.f_flags&MNT_RDONLY);
    if(fd>=0)close(fd);
    return ok;
}
static BOOL Cancelled(void){
    SCCancellationToken *token=NSThread.currentThread.threadDictionary[@"SCMigrationCancel"];
    return token.cancelled;
}
// A writable local filesystem can still contain a cloud-synchronised folder.
// Check every ancestor, since the selected folder itself may not report the
// ubiquitous attribute even when its parent does.
static BOOL UnsynchronisedPath(NSString *path){
    for(NSString *part in path.pathComponents){
        NSString *name=part.lowercaseString;
        if([name isEqual:@"cloudstorage"]||[name isEqual:@"mobile documents"]||
           [name isEqual:@"dropbox"]||[name hasPrefix:@"onedrive"]||
           [name hasPrefix:@"google drive"]||[name hasSuffix:@".icloud"])return NO;
    }
    for(NSString *ancestor=path;ancestor.length>1;ancestor=ancestor.stringByDeletingLastPathComponent){
        NSNumber *ubiquitous=nil;
        if([[NSURL fileURLWithPath:ancestor] getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:NULL]&&ubiquitous.boolValue)return NO;
    }
    return YES;
}
static BOOL CustomSourceAllowed(NSString *path,NSArray *policy){
    NSString *home=SCCurrentHome();
    if(!home||!path.isAbsolutePath||![path isEqual:path.stringByStandardizingPath]||
       [path caseInsensitiveCompare:home]==NSOrderedSame||SCOriginalIsProtected(path,policy))return NO;
    NSString *homePrefix=[home stringByAppendingString:@"/"];
    if(![path.lowercaseString hasPrefix:homePrefix.lowercaseString]&&
       ![path.lowercaseString hasPrefix:@"/volumes/"])return NO;
    if(!UnsynchronisedPath(path))return NO;
    NSArray *parts=path.pathComponents;
    for(NSString *part in parts){
        if([part hasPrefix:@"."]||[part caseInsensitiveCompare:@"Library"]==NSOrderedSame||
           [part caseInsensitiveCompare:@"Applications"]==NSOrderedSame||
           [part caseInsensitiveCompare:@"System"]==NSOrderedSame)return NO;
    }
    return YES;
}
static NSData *HashFile(NSString *path,struct stat before){
    if(before.st_nlink!=1||!S_ISREG(before.st_mode))return nil;
    int fd=open(path.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return nil;
    struct stat after;
    CC_SHA256_CTX ctx; CC_SHA256_Init(&ctx);
    unsigned char buffer[65536],digest[CC_SHA256_DIGEST_LENGTH];
    off_t total=0;ssize_t n;
    do{
        if(Cancelled()){close(fd);return nil;}
        n=read(fd,buffer,sizeof buffer);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)break;
        total+=n;CC_SHA256_Update(&ctx,buffer,(CC_LONG)n);
    }while(total<=before.st_size);
    BOOL ok=n==0&&total==before.st_size&&fstat(fd,&after)==0&&after.st_dev==before.st_dev&&after.st_ino==before.st_ino&&
        after.st_ctimespec.tv_sec==before.st_ctimespec.tv_sec&&after.st_ctimespec.tv_nsec==before.st_ctimespec.tv_nsec;
    close(fd);
    if(!ok)return nil;
    CC_SHA256_Final(digest,&ctx);
    return [NSData dataWithBytes:digest length:sizeof digest];
}
// A manifest covers empty directories as well as every regular file. No
// partial manifests, links, bundles, owned-by-others files or mount crossings.
static NSDictionary *Manifest(NSString *root,NSArray *policy){
    if(Cancelled()||SCPathIsProtected(root,policy))return nil;
    struct stat base;if(lstat(root.fileSystemRepresentation,&base)!=0||base.st_uid!=getuid()||base.st_flags)return nil;
    if(S_ISREG(base.st_mode)){
        NSData *hash=HashFile(root,base);
        return hash?@{@"":hash}:nil;
    }
    if(!LocalFolder(root)||[NSWorkspace.sharedWorkspace isFilePackageAtPath:root])return nil;
    __block BOOL failed=NO;
    NSDirectoryEnumerator *enumerator=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:root isDirectory:YES]
        includingPropertiesForKeys:nil options:0 errorHandler:^BOOL(NSURL *url,NSError *error){(void)url;(void)error;failed=YES;return NO;}];
    if(!enumerator)return nil;
    NSMutableDictionary *entries=[NSMutableDictionary dictionary];
    NSString *prefix=[root stringByAppendingString:@"/"];
    for(NSURL *file in enumerator)@autoreleasepool{
        NSString *path=file.path;
        if(Cancelled()||![path hasPrefix:prefix]||SCPathIsProtected(path,policy)||entries.count>=100000)return nil;
        if([NSThread.currentThread.threadDictionary[@"SCMigrationCustom"] boolValue]&&!CustomSourceAllowed(path,policy))return nil;
        NSString *relative=[path substringFromIndex:prefix.length];
        struct stat st;
        if(lstat(path.fileSystemRepresentation,&st)!=0||st.st_uid!=getuid()||st.st_dev!=base.st_dev||st.st_flags||
           entries[relative]||(S_ISDIR(st.st_mode)&&[NSWorkspace.sharedWorkspace isFilePackageAtPath:path]))return nil;
        if(S_ISDIR(st.st_mode))entries[relative]=@"dir";
        else{
            NSData *hash=HashFile(path,st);if(!hash)return nil;
            entries[relative]=hash;
        }
    }
    struct stat end;
    if(failed||lstat(root.fileSystemRepresentation,&end)!=0||end.st_ino!=base.st_ino||end.st_dev!=base.st_dev)return nil;
    return [entries copy];
}
static BOOL MoveExclusive(NSString *from,NSString *to){
    return renamex_np(from.fileSystemRepresentation,to.fileSystemRepresentation,RENAME_EXCL)==0;
}
static BOOL MatchesLink(NSString *path,NSString *target){
    struct stat st;
    return lstat(path.fileSystemRepresentation,&st)==0&&S_ISLNK(st.st_mode)&&st.st_uid==getuid()&&
        [[NSFileManager.defaultManager destinationOfSymbolicLinkAtPath:path error:NULL] isEqual:target];
}
#ifdef SC_TRASH_TESTING
static NSDictionary *testJob;
static NSArray *testPolicy;
#define SCLoadProtections() testPolicy
static BOOL SaveJob(NSString *key,NSDictionary *job){(void)key;testJob=job;return YES;}
#else
static BOOL SaveJob(NSString *key,NSDictionary *job){
    NSUserDefaults *d=NSUserDefaults.standardUserDefaults;
    if(job)[d setObject:job forKey:key];else [d removeObjectForKey:key];
    return [d synchronize]&&(job?[[d dictionaryForKey:key] isEqual:job]:![d objectForKey:key]);
}
#endif
static BOOL Unoccupied(NSString *path){
    struct stat st;return lstat(path.fileSystemRepresentation,&st)<0&&errno==ENOENT;
}
static NSString *Transfer(NSString *source,NSString *key,NSDictionary *job,NSInteger action,NSArray *policy){
    NSString *uuid=job[@"uuid"],*dest=job[@"destination"];
    if(![uuid isKindOfClass:NSString.class]||![[NSUUID alloc]initWithUUIDString:uuid]||
       ![dest isKindOfClass:NSString.class]||![dest.lastPathComponent isEqual:[@"SysClean-" stringByAppendingString:uuid]]||
       !LocalFolder(source.stringByDeletingLastPathComponent)||!LocalFolder(dest.stringByDeletingLastPathComponent)||
       SCPathIsProtected(source,policy)||SCPathIsProtected(dest,policy)||![SCLoadProtections() isEqual:policy])
        return SCBilingual(@"路径、身份或保护设置无法确认。",@"Path, identity or protection check failed.");
    NSString *backup=[source stringByAppendingFormat:@".SysClean-%@",uuid];
    NSString *failure=SCBilingual(@"未完成。请检查访问权限、磁盘空间、受保护文件、链接或正在变化的文件。已有副本保留在原位。",@"Could not finish. Check permissions, disk space, protections, links and changing files. Existing copies were preserved.");
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *rule=[source hasSuffix:@"/.npm/_cacache"]?@"rule:dev.npm":
        [source hasSuffix:@"/Library/Caches/pip"]?@"rule:dev.pip":nil;
    NSString *legacy=[rule isEqual:@"rule:dev.pip"]?@"rule:cache":@"rule:personal";
    for(NSString *entry in policy)if((rule&&[entry caseInsensitiveCompare:rule]==NSOrderedSame)||
        [entry caseInsensitiveCompare:legacy]==NSOrderedSame)return failure;
    for(NSString *root in @[source,backup]){
        if([dest.lowercaseString hasPrefix:[root.lowercaseString stringByAppendingString:@"/"]]||
           [root.lowercaseString hasPrefix:[dest.lowercaseString stringByAppendingString:@"/"]])return failure;
    }
    if(action==0){
        if(Cancelled()||!UnsynchronisedPath(source)||!UnsynchronisedPath(dest.stringByDeletingLastPathComponent)||
           ([key hasPrefix:@"SCMigration.Custom."]&&!CustomSourceAllowed(source,policy)))return failure;
        if(!Unoccupied(backup)||!Unoccupied(dest)||SCPathIsProtected(backup,policy)||
           [dest.lowercaseString hasPrefix:[source.lowercaseString stringByAppendingString:@"/"]])return failure;
        NSThread.currentThread.threadDictionary[@"SCMigrationCustom"]=@([key hasPrefix:@"SCMigration.Custom."]);
        NSDictionary *before=Manifest(source,policy);
        [NSThread.currentThread.threadDictionary removeObjectForKey:@"SCMigrationCustom"];
        if(!before||!SaveJob(key,job))return failure;
        if(![fm copyItemAtPath:source toPath:dest error:NULL]||![before isEqual:Manifest(dest,policy)]||
           ![before isEqual:Manifest(source,policy)]||![SCLoadProtections() isEqual:policy]||
           Cancelled()||!MoveExclusive(source,backup))return failure;
        if(![before isEqual:Manifest(backup,policy)]||symlink(dest.fileSystemRepresentation,source.fileSystemRepresentation)!=0){
            MoveExclusive(backup,source);return failure;
        }
        NSMutableDictionary *active=[job mutableCopy];active[@"active"]=@YES;
        if(!SaveJob(key,active))return failure;
        return SCBilingual(@"迁移已完成。原路径指向目标，原目录作为备份保留。确认工作正常后，可在此核对并将备份移入废纸篓。",@"Migrated. The original path now links to the destination. After testing, return here to verify and trash the backup.");
    }
    if(action==1){
        // A restore interrupted after moving the link must never revert to stale backup data.
        NSString *oldLink=[source stringByAppendingFormat:@".restore-%@.link",uuid];
        if(!Unoccupied(oldLink)){
            if(!MatchesLink(oldLink,dest)||SCPathIsProtected(oldLink,policy))return failure;
            if(Unoccupied(source)){
                if(!MoveExclusive(oldLink,source))return failure;
            }else{
                NSDictionary *current=Manifest(source,policy);
                if(!current||![current isEqual:Manifest(dest,policy)]||!MatchesLink(oldLink,dest)||
                   unlink(oldLink.fileSystemRepresentation)!=0)return failure;
                SaveJob(key,nil);
                return SCBilingual(@"恢复已完成，保留目标副本。",@"Restore complete. Destination retained.");
            }
        }
        // Recover a crash between the two exclusive namespace changes.
        if(Unoccupied(source)&&[job[@"active"] isEqual:@YES]){
            if(!Manifest(dest,policy)||![SCLoadProtections() isEqual:policy]||
               symlink(dest.fileSystemRepresentation,source.fileSystemRepresentation)!=0)return failure;
        }
        if(Unoccupied(source)&&Manifest(backup,policy)&&MoveExclusive(backup,source)){
            SaveJob(key,nil);return SCBilingual(@"已恢复原目录，目标副本保留。",@"Original directory restored. Destination retained.");
        }
        if(!MatchesLink(source,dest)){
            if(Manifest(source,policy)&&[job[@"active"] isEqual:@YES]){
                NSDictionary *restored=Manifest(source,policy);
                if(!restored||![restored isEqual:Manifest(dest,policy)]||!SaveJob(key,nil))return failure;
                return SCBilingual(@"已确认恢复完成。",@"Restore verified.");
            }
            if(Manifest(source,policy)&&Unoccupied(backup)){
                SaveJob(key,nil);return SCBilingual(@"原目录未切换，已结束待处理记录。目标副本保留。",@"The original directory was not switched. Pending record cleared. Destination retained.");
            }
            return failure;
        }
        NSDictionary *now=Manifest(dest,policy);if(!now)return failure;
        NSString *staging=[source stringByAppendingFormat:@".restore-%@",NSUUID.UUID.UUIDString];
        if(SCPathIsProtected(oldLink,policy)||SCPathIsProtected(staging,policy))return failure;
        if(![fm copyItemAtPath:dest toPath:staging error:NULL]||![now isEqual:Manifest(staging,policy)]||
           ![now isEqual:Manifest(dest,policy)]||![SCLoadProtections() isEqual:policy]||
           !MatchesLink(source,dest)||Cancelled()||!MoveExclusive(source,oldLink))return failure;
        if(!MatchesLink(oldLink,dest)||!MoveExclusive(staging,source)){MoveExclusive(oldLink,source);return failure;}
        if(!MatchesLink(oldLink,dest)||unlink(oldLink.fileSystemRepresentation)!=0)return failure;
        SaveJob(key,nil);
        return SCBilingual(@"已按目标当前内容恢复原路径。目标和已有备份均保留。",@"Original path restored with current data. Destination and any backup were retained.");
    }
#ifndef SC_TRASH_TESTING
    if(action==2&&MatchesLink(source,dest)){
        struct stat before,after;
        if(lstat(backup.fileSystemRepresentation,&before)!=0||!(S_ISDIR(before.st_mode)||S_ISREG(before.st_mode)))return failure;
        NSURL *trashed=nil;
        NSDictionary *original=Manifest(backup,policy);
        if(!original||![original isEqual:Manifest(dest,policy)]||![SCLoadProtections() isEqual:policy]||
           !MatchesLink(source,dest)||lstat(backup.fileSystemRepresentation,&after)!=0||
           before.st_dev!=after.st_dev||before.st_ino!=after.st_ino)return failure;
        if(Cancelled())return failure;
        if(![fm trashItemAtURL:[NSURL fileURLWithPath:backup] resultingItemURL:&trashed error:NULL]||
           !Unoccupied(backup)||!trashed.isFileURL||lstat(trashed.path.fileSystemRepresentation,&after)!=0||
           before.st_dev!=after.st_dev||before.st_ino!=after.st_ino)
            return SCBilingual(@"无法确认备份移动结果，请核对原路径与废纸篓。",@"Backup move unverified. Check the original path and Trash.");
        if(!SCRecoveryRecord(backup,trashed.path,NSUUID.UUID.UUIDString))
            return SCBilingual(@"备份已移入废纸篓，但未能保存原位置。请在 Finder 中检查。",@"Backup moved to Trash, but its original location was not saved. Check Finder.");
        return SCBilingual(@"已将核对一致的备份移入废纸篓。",@"Verified backup moved to Trash.");
    }
#endif
    return failure;
}
@interface SCMigrationCancelTarget : NSObject
@property(nonatomic,strong) SCCancellationToken *token;
- (void)cancel:(id)sender;
@end
@implementation SCMigrationCancelTarget
- (void)cancel:(id)sender { [self.token cancel]; [sender setEnabled:NO]; }
@end
static void Message(NSString *s){NSAlert *a=[NSAlert new];a.messageText=s;[a runModal];}
void SCShowMigration(NSWindow *parent,void (^refresh)(void)){
    NSString *home=SCCurrentHome();NSArray *policy=SCLoadProtections();
    if(!home||!policy){Message(SCBilingual(@"无法核验保护设置。",@"Cannot verify protection settings."));return;}
    NSAlert *pick=[NSAlert new];
    pick.messageText=SCBilingual(@"迁移目录或恢复原位置",@"Move a directory or restore it");
    pick.informativeText=SCBilingual(@"关闭正在使用目录的应用。迁移将复制并逐文件核对内容，再用符号链接指向目标。目标磁盘必须保持连接。",@"Close apps using this folder. Migration verifies a copy of each file and redirects the original path with a symbolic link. Keep the destination disk connected.");
    NSPopUpButton *popup=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(0,0,370,28) pullsDown:NO];
    NSArray *folders=@[@"Downloads",@".npm/_cacache",@"Library/Caches/pip"];
    [popup addItemsWithTitles:folders];
    [popup addItemWithTitle:SCBilingual(@"选择其他文件或目录…",@"Choose another file or folder…")];
    [popup addItemWithTitle:SCBilingual(@"管理自选迁移记录…",@"Manage custom migrations…")];
    [popup addItemWithTitle:SCBilingual(@"应用管理选项…",@"App-managed storage options…")];
    pick.accessoryView=popup;
    [pick addButtonWithTitle:SCBilingual(@"继续",@"Continue")];[pick addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    if([pick runModal]!=NSAlertFirstButtonReturn)return;
    NSInteger choice=popup.indexOfSelectedItem;
    if(choice==5){
        Message(SCBilingual(@"对于 Xcode，请使用 Xcode 设置和 Apple 文档管理下载与模拟器；对于照片，请使用照片 App 和 Apple 的照片图库迁移指南；对于 Docker，请使用 Docker Desktop 设置中的磁盘映像位置。迁移前请退出相关应用并备份。", @"For Xcode, use Xcode settings and Apple documentation to manage downloads and simulators. For Photos, use Photos and Apple's library migration guide. For Docker, use Docker Desktop settings to change the disk image location. Quit the app and back up first."));return;
    }
    NSString *source=nil,*key=nil;
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    if(choice<3){NSString *folder=folders[choice];source=[home stringByAppendingPathComponent:folder];key=[@"SCMigration." stringByAppendingString:folder];}
    else if(choice==3){
        NSOpenPanel *picker=[NSOpenPanel openPanel];picker.canChooseDirectories=YES;picker.canChooseFiles=YES;picker.allowsMultipleSelection=NO;
        picker.message=SCBilingual(@"选择普通文件或目录。请勿选择应用管理的资料库。",@"Choose an ordinary file or folder, not an app-managed library.");
        if([picker runModal]!=NSModalResponseOK)return;
        source=picker.URL.path;
        for(NSString *existingKey in defaults.dictionaryRepresentation){
            if([existingKey hasPrefix:@"SCMigration.Custom."]&&[defaults.dictionaryRepresentation[existingKey] isKindOfClass:NSDictionary.class]&&[defaults.dictionaryRepresentation[existingKey][@"source"] isEqual:source]){key=existingKey;break;}
        }
        if(!key)key=[@"SCMigration.Custom." stringByAppendingString:NSUUID.UUID.UUIDString];
    }else{
        NSMutableArray *keys=[NSMutableArray array];
        for(NSString *candidate in defaults.dictionaryRepresentation)if([candidate hasPrefix:@"SCMigration.Custom."]&&[defaults.dictionaryRepresentation[candidate] isKindOfClass:NSDictionary.class]&&[defaults.dictionaryRepresentation[candidate][@"source"] isKindOfClass:NSString.class])[keys addObject:candidate];
        [keys sortUsingSelector:@selector(compare:)];
        if(!keys.count){Message(SCBilingual(@"没有自选迁移记录。",@"No custom migration records."));return;}
        NSAlert *records=[NSAlert new];records.messageText=SCBilingual(@"选择迁移记录",@"Choose a migration record");
        NSPopUpButton *list=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(0,0,420,28) pullsDown:NO];
        for(NSString *candidate in keys)[list addItemWithTitle:[defaults dictionaryForKey:candidate][@"source"]];
        records.accessoryView=list;[records addButtonWithTitle:SCBilingual(@"继续",@"Continue")];[records addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
        if([records runModal]!=NSAlertFirstButtonReturn)return;
        key=keys[list.indexOfSelectedItem];source=[defaults dictionaryForKey:key][@"source"];
    }
    NSDictionary *job=[defaults dictionaryForKey:key];
    NSInteger action=0;
    if(!job){
        NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=NO;
        panel.message=SCBilingual(@"选择本地目标父目录。程序会创建独立子目录。",@"Choose a local parent folder for the new destination directory.");
        if([panel runModal]!=NSModalResponseOK||!panel.URL.path.length)return;
        NSString *uuid=NSUUID.UUID.UUIDString;
        job=@{@"uuid":uuid,@"source":source,@"destination":[panel.URL.path stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:uuid]]};
    }else{
        NSAlert *pending=[NSAlert new];pending.messageText=SCBilingual(@"已有迁移记录",@"Existing migration");
        pending.informativeText=[NSString stringWithFormat:@"%@\n→ %@\n%@",source,job[@"destination"],
            SCBilingual(@"回滚会恢复目标当前内容并保留副本。只有内容一致时才允许移除旧备份。",@"Restore copies back current data. Only a verified identical backup can be moved to Trash.")];
        [pending addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[pending addButtonWithTitle:SCBilingual(@"恢复原路径",@"Restore")];
        [pending addButtonWithTitle:SCBilingual(@"核对并回收备份",@"Verify and trash backup")];
        NSModalResponse answer=[pending runModal];if(answer!=NSAlertSecondButtonReturn&&answer!=NSAlertThirdButtonReturn)return;
        action=answer==NSAlertSecondButtonReturn?1:2;
    }
    NSAlert *confirm=[NSAlert new];
    confirm.messageText=action==0?SCBilingual(@"确认迁移并切换目录？",@"Migrate and redirect this folder?"):
        action==1?SCBilingual(@"确认恢复原目录？",@"Restore this folder?"):SCBilingual(@"确认将旧备份移入废纸篓？",@"Move the old backup to Trash?");
    confirm.informativeText=[NSString stringWithFormat:@"%@\n%@\n%@.SysClean-%@",source,job[@"destination"],source,job[@"uuid"]];
    [confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[confirm addButtonWithTitle:SCBilingual(@"确认",@"Confirm")];
    if([confirm runModal]!=NSAlertSecondButtonReturn)return;
    NSAlert *wait=[NSAlert new];wait.messageText=SCBilingual(@"正在核验并处理文件…",@"Verifying and processing files…");
    NSProgressIndicator *spinner=[[NSProgressIndicator alloc]initWithFrame:NSMakeRect(0,0,350,20)];
    spinner.indeterminate=YES;[spinner startAnimation:nil];wait.accessoryView=spinner;
    SCCancellationToken *token=[SCCancellationToken new];
    SCMigrationCancelTarget *cancelTarget=[SCMigrationCancelTarget new];cancelTarget.token=token;
    NSButton *cancelButton=[wait addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    cancelButton.target=cancelTarget;cancelButton.action=@selector(cancel:);
    [wait beginSheetModalForWindow:parent completionHandler:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{
        NSThread.currentThread.threadDictionary[@"SCMigrationCancel"]=token;
        NSString *result=Transfer(source,key,job,action,policy);
        [NSThread.currentThread.threadDictionary removeObjectForKey:@"SCMigrationCancel"];
        if(token.cancelled)result=[result stringByAppendingString:SCBilingual(@"\n已请求取消；请查看迁移记录并保留现有副本。",@"\nCancellation requested; review the migration record and retain existing copies.")];
        SCAppendHistory(@{@"page":@"空间迁移",@"path":source,@"timestamp":NSDate.date.description,@"result":result},NULL);
        dispatch_async(dispatch_get_main_queue(),^{
            (void)cancelTarget;[parent endSheet:wait.window];if(refresh)refresh();Message(result);
        });
    }});
}
