#import "SCRecovery.h"
#import "SCMigration.h"
#import "SCScanEngine.h"
#import "SCStorage.h"
#import "SCLanguage.h"
#import "SCTransferMetadata.h"
#import "SCManagementInspector.h"
#import <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>

static int OpenLocalFolder(NSString *path){
    if(!path.isAbsolutePath||![path isEqual:[NSString pathWithComponents:path.pathComponents]])return -1;
    int fd=open("/",O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    for(NSString *part in path.pathComponents){
        if([part isEqual:@"/"])continue;
        if([part isEqual:@"."]||[part isEqual:@".."]||fd<0){if(fd>=0)close(fd);return -1;}
        int next=openat(fd,part.fileSystemRepresentation,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);fd=next;
    }
    struct stat st;struct statfs fs;
    BOOL ok=fd>=0&&fstat(fd,&st)==0&&st.st_uid==getuid()&&!(st.st_mode&0022)&&
        fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL)&&!(fs.f_flags&MNT_RDONLY);
    if(!ok&&fd>=0){close(fd);fd=-1;}
    return ok?fd:-1;
}
static BOOL LocalFolder(NSString *path){int fd=OpenLocalFolder(path);if(fd<0)return NO;close(fd);return YES;}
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
static NSDictionary *ManifestDescriptor(int fd,struct stat expected){
    struct stat live,after;
    NSDictionary *attributes=SCTransferMetadata(fd,&live);
    BOOL ok=attributes&&SCTransferStableStat(expected,live);
    NSData *hash=nil;
    if(ok&&S_ISREG(live.st_mode)){
        if(live.st_size<0||(uint64_t)live.st_size>(UINT64_C(64)<<30))ok=NO;
        CC_SHA256_CTX ctx;CC_SHA256_Init(&ctx);
        unsigned char buffer[65536],digest[CC_SHA256_DIGEST_LENGTH];off_t total=0;
        while(ok){if(Cancelled()){ok=NO;break;}ssize_t n=pread(fd,buffer,sizeof buffer,total);if(n<0&&errno==EINTR)continue;if(n<0){ok=NO;break;}if(!n)break;total+=n;if(total>live.st_size){ok=NO;break;}CC_SHA256_Update(&ctx,buffer,(CC_LONG)n);}
        ok=ok&&total==live.st_size;CC_SHA256_Final(digest,&ctx);hash=[NSData dataWithBytes:digest length:sizeof digest];
        memset(buffer,0,sizeof buffer);
    }
    ok=ok&&fstat(fd,&after)==0&&SCTransferStableStat(expected,after);
    if(!ok)return nil;
    return @{@"attributes":attributes,@"type":S_ISDIR(live.st_mode)?@"directory":@"file",
        @"size":@(S_ISDIR(live.st_mode)?0:live.st_size),@"hash":hash?:[NSData data],
        @"identity":@[@(live.st_dev),@(live.st_ino),@(live.st_ctimespec.tv_sec),@(live.st_ctimespec.tv_nsec)]};
}
// Descriptor enumeration avoids Foundation URL aliases (e.g. /var versus
// /private/var). Every opened child is checked against the parent name, and
// each directory's observed identity and timestamps are rechecked on return.
static BOOL ManifestTree(int parent,const char *leaf,struct stat expected,dev_t device,
                         NSString *root,NSString *relative,NSArray *policy,
                         NSMutableDictionary *entries,uint64_t *bytes,NSUInteger depth){
    if(Cancelled()||!SCTransferValidLeaf(leaf)||expected.st_dev!=device||depth>128||entries.count>=100000||entries[relative])return NO;
    NSString *path=relative.length?[root stringByAppendingPathComponent:relative]:root;
    if(SCPathIsProtected(path,policy)||
       ([NSThread.currentThread.threadDictionary[@"SCMigrationCustom"] boolValue]&&!CustomSourceAllowed(path,policy)))return NO;
    BOOL directory=S_ISDIR(expected.st_mode);
    if(!directory&&!S_ISREG(expected.st_mode))return NO;
    if(directory&&[NSWorkspace.sharedWorkspace isFilePackageAtPath:path])return NO;
    if(!directory){if(expected.st_size<0||(uint64_t)expected.st_size>(UINT64_C(64)<<30)-*bytes)return NO;*bytes+=(uint64_t)expected.st_size;}
    int flags=O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    int fd=openat(parent,leaf,flags|(directory?O_DIRECTORY:0));if(fd<0)return NO;
    NSDictionary *entry=ManifestDescriptor(fd,expected);struct stat actual,now;
    BOOL ok=entry&&fstat(fd,&actual)==0&&SCTransferStableStat(expected,actual)&&
        fstatat(parent,leaf,&now,AT_SYMLINK_NOFOLLOW)==0&&SCTransferStableStat(expected,now);
    if(ok)entries[relative]=entry;
    if(ok&&directory){
        // Do not share directory offsets between successive scans.
        int fresh=openat(fd,".",flags|O_DIRECTORY);DIR *stream=NULL;
        if(fresh>=0&&fstat(fresh,&now)==0&&SCTransferStableStat(actual,now))stream=fdopendir(fresh);
        if(!stream){if(fresh>=0)close(fresh);ok=NO;}
        while(stream&&ok){
            if(Cancelled()){ok=NO;break;}
            errno=0;struct dirent *child=readdir(stream);if(!child){if(errno)ok=NO;break;}
            if(!strcmp(child->d_name,".")||!strcmp(child->d_name,".."))continue;
            NSString *name=[[NSString alloc]initWithBytes:child->d_name length:child->d_namlen encoding:NSUTF8StringEncoding];
            struct stat st;if(!name||fstatat(fd,child->d_name,&st,AT_SYMLINK_NOFOLLOW)){ok=NO;break;}
            NSString *rel=relative.length?[relative stringByAppendingPathComponent:name]:name;
            if(!ManifestTree(fd,child->d_name,st,device,root,rel,policy,entries,bytes,depth+1)){ok=NO;break;}
        }
        if(stream&&closedir(stream))ok=NO;
    }
    ok=ok&&fstat(fd,&now)==0&&SCTransferStableStat(expected,now)&&
        fstatat(parent,leaf,&now,AT_SYMLINK_NOFOLLOW)==0&&SCTransferStableStat(expected,now);
    close(fd);return ok;
}
// Manifest covers root, empty directories, ordinary bytes and bounded
// metadata. It remains an observation, not an atomic deletion authorization.
static NSDictionary *Manifest(NSString *root,NSArray *policy){
    if(Cancelled()||SCPathIsProtected(root,policy))return nil;
    int parent=OpenLocalFolder(root.stringByDeletingLastPathComponent);if(parent<0)return nil;
    const char *name=root.lastPathComponent.fileSystemRepresentation;
    struct stat expected,base;NSMutableDictionary *entries=[NSMutableDictionary dictionary];uint64_t bytes=0;
    BOOL ok=fstat(parent,&base)==0&&fstatat(parent,name,&expected,AT_SYMLINK_NOFOLLOW)==0&&
        expected.st_dev==base.st_dev&&ManifestTree(parent,name,expected,base.st_dev,root,@"",policy,entries,&bytes,0);
    close(parent);return ok?[entries copy]:nil;
}
static BOOL ManifestEquivalent(NSDictionary *a,NSDictionary *b){
    if(!a||!b||a.count!=b.count)return NO;
    for(NSString *key in a){
        NSDictionary *x=a[key],*y=b[key];if(!y)return NO;
        for(NSString *part in @[@"attributes",@"type",@"size",@"hash"])if(![x[part] isEqual:y[part]])return NO;
    }return YES;
}
static BOOL ManifestRootSameObject(NSDictionary *a,NSDictionary *b){
    NSArray *x=a[@""][@"identity"],*y=b[@""][@"identity"];
    return x.count==4&&y.count==4&&[x[0] isEqual:y[0]]&&[x[1] isEqual:y[1]];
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
static BOOL CopyVerified(NSString *from,NSString *to,NSDictionary *manifest,NSArray *policy,BOOL custom){
    int source=OpenLocalFolder(from.stringByDeletingLastPathComponent),target=OpenLocalFolder(to.stringByDeletingLastPathComponent);
    if(source<0||target<0){if(source>=0)close(source);if(target>=0)close(target);return NO;}
    struct stat base,dst,conflict;struct statfs fs;uint64_t total=0;
    for(NSDictionary *entry in manifest.allValues){uint64_t size=[entry[@"size"] unsignedLongLongValue];if(size>(UINT64_C(64)<<30)-total){total=UINT64_MAX;break;}total+=size;}
    BOOL ok=SCTransferWritableFilesystem(target)&&fstat(target,&dst)==0&&fstatfs(target,&fs)==0&&fs.f_bsize&&
        fs.f_bavail<=UINT64_MAX/fs.f_bsize&&total<=fs.f_bavail*(uint64_t)fs.f_bsize&&
        fstatat(source,from.lastPathComponent.fileSystemRepresentation,&base,AT_SYMLINK_NOFOLLOW)==0&&
        fstatat(target,to.lastPathComponent.fileSystemRepresentation,&conflict,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT;
    SCTransferBudget budget={0};
    if(ok)ok=SCTransferCopyAt(source,from.lastPathComponent.fileSystemRepresentation,target,to.lastPathComponent.fileSystemRepresentation,
        base,base.st_dev,dst.st_dev,0,&budget,^BOOL{return Cancelled();},@"",^BOOL(NSString *rel){
        NSString *s=rel.length?[from stringByAppendingPathComponent:rel]:from,*d=rel.length?[to stringByAppendingPathComponent:rel]:to;
        return manifest[rel]&&!SCPathIsProtected(s,policy)&& !SCPathIsProtected(d,policy)&&
            (!custom||CustomSourceAllowed(s,policy))&&[SCLoadProtections() isEqual:policy];
    });
    close(target);close(source);return ok&&budget.items==manifest.count;
}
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
    NSString *failure=SCBilingual(@"未完成。请检查访问权限、磁盘空间、目标文件系统、受保护文件、链接或正在变化的文件。文件内容及扩展属性必须验证一致。已有副本保留在原位。",@"Could not finish. Check permissions, disk space, destination filesystem, protections, links and changing files. Content and extended metadata must match. Existing copies were preserved.");
#ifndef SC_TRASH_TESTING
    if(!SCManagementAllowsOrdinaryMigration(NSThread.currentThread.threadDictionary[@"SCMigrationCancel"]?:[SCCancellationToken new]))return SCBilingual(@"无法确认设备不是组织管理状态。未移动任何文件。",@"Unmanaged device status could not be confirmed. Nothing was moved.");
    NSFileManager *fm=NSFileManager.defaultManager;
#endif
    NSString *rule=[source hasSuffix:@"/.npm/_cacache"]?@"rule:dev.npm":
        [source hasSuffix:@"/Library/Caches/pip"]?@"rule:dev.pip":nil;
    NSString *legacy=[rule isEqual:@"rule:dev.pip"]?@"rule:cache":@"rule:personal";
    for(NSString *entry in policy)if((rule&&[entry caseInsensitiveCompare:rule]==NSOrderedSame)||
        [entry caseInsensitiveCompare:legacy]==NSOrderedSame)return failure;
    for(NSString *root in @[source,backup]){
        if([dest.lowercaseString hasPrefix:[root.lowercaseString stringByAppendingString:@"/"]]||
           [root.lowercaseString hasPrefix:[dest.lowercaseString stringByAppendingString:@"/"]])return failure;
    }
    if(action==0||action==1){
        NSString *toParent=action==0?dest.stringByDeletingLastPathComponent:source.stringByDeletingLastPathComponent;
        int fd=OpenLocalFolder(toParent);BOOL supported=fd>=0&&SCTransferWritableFilesystem(fd);if(fd>=0)close(fd);
        if(!supported)return SCBilingual(@"目标文件系统无法验证完整的权限、ACL、时间戳和扩展属性；未开始复制。",@"The destination filesystem cannot verify full permissions, ACLs, timestamps and extended attributes; no copy was started.");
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
        if(!CopyVerified(source,dest,before,policy,[key hasPrefix:@"SCMigration.Custom."])||!ManifestEquivalent(before,Manifest(dest,policy))||
           ![before isEqual:Manifest(source,policy)]||![SCLoadProtections() isEqual:policy]||
           Cancelled()||!MoveExclusive(source,backup))return failure;
        NSDictionary *backupManifest=Manifest(backup,policy);
        if(!ManifestEquivalent(before,backupManifest)||!ManifestRootSameObject(before,backupManifest)||symlink(dest.fileSystemRepresentation,source.fileSystemRepresentation)!=0){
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
                if(!current||!ManifestEquivalent(current,Manifest(dest,policy))||!MatchesLink(oldLink,dest)||!SaveJob(key,nil))return failure;
                return SCBilingual(@"恢复已完成，保留目标副本及旧链接供人工复核。",@"Restore complete. Destination and old link retained for manual review.");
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
                if(!restored||!ManifestEquivalent(restored,Manifest(dest,policy))||!SaveJob(key,nil))return failure;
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
        if(!CopyVerified(dest,staging,now,policy,NO)||!ManifestEquivalent(now,Manifest(staging,policy))||
           ![now isEqual:Manifest(dest,policy)]||![SCLoadProtections() isEqual:policy]||
           !MatchesLink(source,dest)||Cancelled()||!MoveExclusive(source,oldLink))return failure;
        if(!MatchesLink(oldLink,dest)||!MoveExclusive(staging,source)){MoveExclusive(oldLink,source);return failure;}
        if(!MatchesLink(oldLink,dest)||!SaveJob(key,nil))return failure;
        return SCBilingual(@"已按目标当前内容恢复原路径。目标、已有备份及旧链接均保留。",@"Original path restored with current data. Destination, any backup and old link were retained.");
    }
#ifndef SC_TRASH_TESTING
    if(action==2&&MatchesLink(source,dest)){
        struct stat before,after;
        if(lstat(backup.fileSystemRepresentation,&before)!=0||!(S_ISDIR(before.st_mode)||S_ISREG(before.st_mode)))return failure;
        NSURL *trashed=nil;
        NSDictionary *original=Manifest(backup,policy);
        if(!original||!ManifestEquivalent(original,Manifest(dest,policy))||![SCLoadProtections() isEqual:policy]||
           !MatchesLink(source,dest)||lstat(backup.fileSystemRepresentation,&after)!=0||
           before.st_dev!=after.st_dev||before.st_ino!=after.st_ino)return failure;
        if(Cancelled())return failure;
        SCTrashJournalTransaction *tx=SCTrashJournalBegin(uuid,backup,NULL);if(!tx)return failure;
        if(Cancelled()||![SCLoadProtections() isEqual:policy]||!MatchesLink(source,dest)||
           ![original isEqual:Manifest(backup,policy)]||!ManifestEquivalent(original,Manifest(dest,policy))){
            SCTrashJournalFinish(tx,@"failed",0,NULL);return failure;
        }
        if(![fm trashItemAtURL:[NSURL fileURLWithPath:backup] resultingItemURL:&trashed error:NULL]||
           !Unoccupied(backup)||!trashed.isFileURL||lstat(trashed.path.fileSystemRepresentation,&after)!=0||
           before.st_dev!=after.st_dev||before.st_ino!=after.st_ino){
            SCTrashJournalFinish(tx,@"uncertain",0,NULL);
            return SCBilingual(@"无法确认备份移动结果，请核对原路径与废纸篓。",@"Backup move unverified. Check the original path and Trash.");
        }
        if(!SCRecoveryRecord(backup,trashed.path,uuid)){
            SCTrashJournalFinish(tx,@"uncertain",0,NULL);
            return SCBilingual(@"备份已移入废纸篓，但未能保存原位置。请在 Finder 中检查。",@"Backup moved to Trash, but its original location was not saved. Check Finder.");
        }
        uint64_t bytes=0;for(NSDictionary *node in original.allValues)bytes+=[node[@"size"] unsignedLongLongValue];
        if(!SCTrashJournalFinish(tx,@"moved",bytes,NULL))return SCBilingual(@"备份已移入废纸篓；最终日志未确认。请核对恢复记录。",@"Backup moved to Trash; final journal unconfirmed. Review recovery records.");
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
    pick.informativeText=SCBilingual(@"关闭正在使用目录的应用。迁移将复制并逐文件核对内容、权限、ACL、修改与创建时间及扩展属性，再用符号链接指向目标。目标必须为启用所有权的 APFS/HFS 本地卷并保持连接。访问时间可能随读取变化。",@"Close apps using this folder. Migration verifies file content, permissions, ACL, modification and creation times, and extended attributes before redirecting the original path with a symbolic link. Destination must be a local APFS/HFS volume with ownership enabled. Keep it connected; access times can change on reads.");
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
