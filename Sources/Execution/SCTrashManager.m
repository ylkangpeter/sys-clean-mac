#import "SCTrashManager.h"
#import "SCScanEngine.h"
#import "SCStorage.h"
#import "SCRecovery.h"
#import "SCTrashDelete.h"
#import "SCLanguage.h"
#import <objc/runtime.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <fcntl.h>
#import <dirent.h>
#import <unistd.h>
#import <errno.h>
#import <limits.h>
#import <copyfile.h>
#import "SCTransferMetadata.h"

// Open every component without resolving links. The descriptor remains the
// authority for enumeration, even if a pathname is changed concurrently.
static BOOL ExactAbsoluteTrashPath(NSString *path){
    if(![path isKindOfClass:NSString.class]||!path.isAbsolutePath||
        ![path isEqual:[NSString pathWithComponents:path.pathComponents]])return NO;
    for(NSString *part in path.pathComponents)if([part isEqual:@"."]||[part isEqual:@".."])return NO;
    return YES;
}
static int SCOpenTrashDirectory(NSString *path) {
    if(!ExactAbsoluteTrashPath(path))return -1;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    for (NSString *part in path.pathComponents) {
        if ([part isEqual:@"/"]) continue;
        if (fd<0 || [part isEqual:@"."] || [part isEqual:@".."]) { if(fd>=0)close(fd); return -1; }
        int next=openat(fd,part.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd); fd=next;
    }
    return fd;
}

// Count regular-file logical sizes without following links or crossing volumes.
static unsigned long long SCTrashSizeBounded(int parent, const char *name, dev_t device, SCCancellationToken *token, BOOL *incomplete, NSUInteger depth, NSUInteger maxDepth) {
    struct stat st;
    if (token.isCancelled || depth>maxDepth || fstatat(parent,name,&st,AT_SYMLINK_NOFOLLOW)!=0 || st.st_dev!=device) { *incomplete=YES; return 0; }
    if (S_ISREG(st.st_mode)) return st.st_size>0?(unsigned long long)st.st_size:0;
    if (!S_ISDIR(st.st_mode)) return 0;
    errno=0;
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) { *incomplete=YES; return 0; }
    DIR *dir=fdopendir(fd); if(!dir) { close(fd); *incomplete=YES; return 0; }
    unsigned long long total=0; struct dirent *entry;
    for (;;) {
        if(token.isCancelled) { *incomplete=YES; break; }
        errno=0; entry=readdir(dir); if(!entry) { if(errno)*incomplete=YES; break; }
        if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."))continue;
        unsigned long long size=SCTrashSizeBounded(fd,entry->d_name,device,token,incomplete,depth+1,maxDepth);
        if(ULLONG_MAX-total<size) { total=ULLONG_MAX; *incomplete=YES; } else total+=size;
    }
    closedir(dir); return total;
}
static unsigned long long SCTrashSize(int parent, const char *name, dev_t device, SCCancellationToken *token, BOOL *incomplete, NSUInteger depth) {
    return SCTrashSizeBounded(parent,name,device,token,incomplete,depth,SCTransferDepthLimit(1,256));
}

static BOOL SameRestoreIdentity(struct stat a,struct stat b,BOOL strict){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid&&a.st_mode==b.st_mode&&
        a.st_flags==b.st_flags&&a.st_nlink==b.st_nlink&&a.st_size==b.st_size&&
        a.st_birthtimespec.tv_sec==b.st_birthtimespec.tv_sec&&a.st_birthtimespec.tv_nsec==b.st_birthtimespec.tv_nsec&&
        (!strict||(a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec&&
        a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec));
}
static NSDictionary *RestoreIdentity(struct stat s){
    return @{@"device":@((uint64_t)s.st_dev),@"inode":@(s.st_ino),@"uid":@(s.st_uid),@"gid":@(s.st_gid),@"mode":@(s.st_mode),
        @"size":@(s.st_size),@"links":@(s.st_nlink),@"flags":@(s.st_flags),
        @"birthSec":@(s.st_birthtimespec.tv_sec),@"birthNS":@(s.st_birthtimespec.tv_nsec),
        @"ctimeSec":@(s.st_ctimespec.tv_sec),@"ctimeNS":@(s.st_ctimespec.tv_nsec),
        @"mtimeSec":@(s.st_mtimespec.tv_sec),@"mtimeNS":@(s.st_mtimespec.tv_nsec)};
}
static NSDictionary *DirectoryBinding(struct stat s){
    return @{@"device":@((uint64_t)s.st_dev),@"inode":@(s.st_ino),@"uid":@(s.st_uid),@"gid":@(s.st_gid),@"mode":@(s.st_mode),
        @"birthSec":@(s.st_birthtimespec.tv_sec),@"birthNS":@(s.st_birthtimespec.tv_nsec),@"flags":@(s.st_flags)};
}
static BOOL WritableLocal(int fd,struct stat *st){
    struct statfs fs;
    return getuid()!=0&&geteuid()==getuid()&&fd>=0&&!fstat(fd,st)&&S_ISDIR(st->st_mode)&&st->st_uid==getuid()&&
        !(st->st_mode&0022)&&!st->st_flags&&!fstatfs(fd,&fs)&&(fs.f_flags&MNT_LOCAL)&&!(fs.f_flags&MNT_RDONLY);
}
#ifdef SC_TRASH_TESTING
static NSString *TestTrashRoot;
static NSDictionary *TestTrashBinding;
static NSDictionary *TestRecovery;
static NSArray *TestProtections;
#endif
static NSDictionary *RestoreRecovery(NSString *path){
#ifdef SC_TRASH_TESTING
    return [path.stringByDeletingLastPathComponent isEqual:TestTrashRoot]?TestRecovery[path]?:@{}:nil;
#else
    return SCRecoveryLookup(path);
#endif
}
static NSArray *RestoreProtections(void){
#ifdef SC_TRASH_TESTING
    return TestProtections;
#else
    return SCLoadProtections();
#endif
}
static NSString *MountedVolumeKey(int fd){
    struct statfs fs;if(fstatfs(fd,&fs))return nil;
    return [NSString stringWithFormat:@"%d:%d:%s",fs.f_fsid.val[0],fs.f_fsid.val[1],fs.f_mntonname];
}
static BOOL VerifiedTrashRoot(NSString *path,int fd,struct stat *st){
    if(!WritableLocal(fd,st))return NO;
#ifdef SC_TRASH_TESTING
    return [path isEqual:TestTrashRoot]&&[DirectoryBinding(*st) isEqual:TestTrashBinding];
#else
    struct statfs fs;if(fstatfs(fd,&fs))return NO;
    if([path isEqual:[SCCurrentHome() stringByAppendingPathComponent:@".Trash"]])return YES;
    NSString *volume=[NSFileManager.defaultManager stringWithFileSystemRepresentation:fs.f_mntonname length:strlen(fs.f_mntonname)];
    return [path isEqual:[volume stringByAppendingPathComponent:[NSString stringWithFormat:@".Trashes/%u",getuid()]]];
#endif
}
static BOOL StillNamedDirectory(NSString *path,int fd,NSDictionary *binding){
    int named=SCOpenTrashDirectory(path);struct stat actual,other;
    BOOL same=named>=0&&WritableLocal(fd,&actual)&&WritableLocal(named,&other)&&
        [DirectoryBinding(actual) isEqual:binding]&&[DirectoryBinding(other) isEqual:binding];
    if(named>=0)close(named);return same;
}
static BOOL SCSafeRestoreDestination(NSString *path) {
    if(!ExactAbsoluteTrashPath(path)||[path isEqual:@"/"])return NO;
    for(NSString *part in path.pathComponents) if([part isEqual:@".Trash"] || [part isEqual:@".Trashes"]) return NO;
    return YES;
}

BOOL SCTrashParseBytes(NSString *value,unsigned long long *bytes){
    if(!value.length){*bytes=0;return YES;}
    if([value rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet].location!=NSNotFound)return NO;
    errno=0;
    char *end=NULL;
    unsigned long long n=strtoull(value.UTF8String,&end,10);
    if(errno||!end||*end)return NO;
    *bytes=n;
    return YES;
}

// Legacy recovery tags are category names, not unique batches.
NSString *SCTrashBatchID(id value) {
    if(![value isKindOfClass:NSString.class])return @"";
    NSUUID *uuid=[[NSUUID alloc] initWithUUIDString:value];
    return uuid?uuid.UUIDString:@"";
}

NSDictionary *SCTrashDates(struct stat st, NSDictionary *recovery) {
    NSDate *modified=[NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)st.st_mtimespec.tv_sec + (NSTimeInterval)st.st_mtimespec.tv_nsec/1e9];
    id trashed=recovery[@"date"];
    return @{@"modified":modified,@"trashedAt":[trashed isKindOfClass:NSDate.class]?trashed:NSNull.null};
}

static void SCInventoryDirectory(NSString *path, SCCancellationToken *token,
    NSArray *protections, NSMutableArray *rows, void (^issue)(NSString *)) {
    int fd=SCOpenTrashDirectory(path);
    if(fd<0) { if(errno!=ENOENT && issue)issue([NSString stringWithFormat:SCBilingual(@"无法打开 %@：%s",@"Cannot open %@: %s"),path,strerror(errno)]); return; }
    struct stat root; struct statfs fs;
    if(fstat(fd,&root)!=0 || fstatfs(fd,&fs)!=0 || root.st_uid!=getuid() || !(fs.f_flags&MNT_LOCAL)) {
        if(issue)issue([NSString stringWithFormat:SCBilingual(@"无法验证废纸篓目录：%@",@"Trash directory could not be verified: %@"),path]); close(fd); return;
    }
    DIR *dir=fdopendir(fd); if(!dir) { if(issue)issue([NSString stringWithFormat:SCBilingual(@"无法列出 %@",@"Cannot enumerate %@"),path]); close(fd); return; }
    int readError=0; struct dirent *entry;
    while(!token.isCancelled) {
        errno=0; entry=readdir(dir); if(!entry) { readError=errno; break; }
        @autoreleasepool {
            if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
            NSString *name=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)];
            if(!name||strcmp(name.fileSystemRepresentation,entry->d_name)) { if(issue)issue(SCBilingual(@"废纸篓中有无法读取名称的项目。",@"A Trash entry has an unreadable name.")); continue; }
            struct stat st;
            if(fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0) { if(issue)issue([NSString stringWithFormat:SCBilingual(@"无法检查 %@",@"Cannot inspect %@"),name]); continue; }
            NSString *item=[path stringByAppendingPathComponent:name];
            NSDictionary *recovery=SCRecoveryLookup(item);
            if(!recovery&&issue)issue(SCBilingual(@"恢复索引无法核验，该项目仅供查看。",@"Recovery index unavailable. Item is view only."));
            NSString *original=recovery[@"originalPath"];
            BOOL protected=SCPathIsProtected(item,protections) || (original && SCOriginalIsProtected(original,protections));
            BOOL owned=st.st_uid==getuid() && st.st_dev==root.st_dev;
            BOOL sizeIncomplete=NO; unsigned long long bytes=SCTrashSize(fd,entry->d_name,root.st_dev,token,&sizeIncomplete,0);
            if(sizeIncomplete && issue)issue([NSString stringWithFormat:SCBilingual(@"无法完整计算大小：%@",@"Could not calculate the full size: %@"),item]);
            BOOL supported=(S_ISREG(st.st_mode)&&st.st_nlink==1) || S_ISDIR(st.st_mode);
            BOOL writable=!(fs.f_flags&MNT_RDONLY)&&!(root.st_mode&0022)&&!root.st_flags&&!st.st_flags;
            NSString *status=!recovery?SCBilingual(@"恢复索引不可用",@"Recovery index unavailable"):protected?SCBilingual(@"受保护",@"Protected"):(!owned?SCBilingual(@"未验证",@"Unverified"):(!supported?SCBilingual(@"不支持恢复",@"Restore unsupported"):!writable?SCBilingual(@"只读",@"Read only"):sizeIncomplete?SCBilingual(@"大小不完整",@"Size incomplete"):SCBilingual(@"在废纸篓中",@"In Trash")));
            NSDictionary *dates=SCTrashDates(st,recovery);
            NSString *detail=original?[NSString stringWithFormat:SCBilingual(@"原始位置：%@",@"Original location: %@"),original]:SCBilingual(@"原始位置不可用",@"Original location unavailable");
            [rows addObject:@{@"name":name,@"path":item,@"category":@"Trash",@"status":status,
                @"bytes":@(bytes),
                @"detail":detail,@"recoverySnapshot":recovery?:NSNull.null,@"protected":@(protected),@"modified":dates[@"modified"],@"trashedAt":dates[@"trashedAt"],@"batch":SCTrashBatchID(recovery[@"batch"]),@"volume":@(root.st_dev),@"trashRoot":path,@"rootDevice":@((uint64_t)root.st_dev),
                @"rootInode":@(root.st_ino),@"rootBirthSec":@(root.st_birthtimespec.tv_sec),@"rootBirthNS":@(root.st_birthtimespec.tv_nsec),
                @"volumeKey":[NSString stringWithFormat:@"%d:%d:%s",fs.f_fsid.val[0],fs.f_fsid.val[1],fs.f_mntonname],
                @"volumeLabel":[NSFileManager.defaultManager stringWithFileSystemRepresentation:fs.f_mntonname length:strlen(fs.f_mntonname)]?:@"—",
                @"birthSec":@(st.st_birthtimespec.tv_sec),@"birthNS":@(st.st_birthtimespec.tv_nsec),
                @"rootBinding":DirectoryBinding(root),@"observedIdentity":RestoreIdentity(st), @"device":@(st.st_dev), @"inode":@(st.st_ino), @"ctimeSec":@(st.st_ctimespec.tv_sec), @"ctimeNS":@(st.st_ctimespec.tv_nsec)}];
            errno=0;
        }
    }
    if(token.isCancelled) { if(issue)issue(SCBilingual(@"废纸篓扫描已取消，结果不完整。",@"Trash inventory cancelled; results are incomplete.")); }
    else if(readError && issue)issue([NSString stringWithFormat:SCBilingual(@"废纸篓扫描不完整：%@",@"Trash inventory incomplete: %@"),path]);
    closedir(dir);
}

NSArray<NSDictionary *> *SCTrashInventory(SCCancellationToken *token, NSArray<NSString *> *protections,
    void (^issue)(NSString *)) {
    if(!token || ![protections isKindOfClass:NSArray.class]) { if(issue)issue(SCBilingual(@"保护设置不可用。",@"Protection settings are unavailable.")); return @[]; }
    for(id entry in protections) if(![entry isKindOfClass:NSString.class] || !SCValidProtection(entry)) {
        if(issue)issue(SCBilingual(@"保护设置无效。",@"Protection settings are invalid.")); return @[];
    }
    if(token.cancelled){if(issue)issue(SCBilingual(@"废纸篓扫描已取消，结果不完整。",@"Trash inventory cancelled; results are incomplete."));return @[];}
#ifdef SC_TRASH_TESTING
    if(issue)issue(SCBilingual(@"测试构建仅允许隔离夹具。",@"Test build permits only isolated fixtures."));
    return @[];
#endif
    NSMutableArray *rows=[NSMutableArray array]; NSMutableSet *roots=[NSMutableSet set];
    NSString *home=SCCurrentHome();
    if(home) [roots addObject:[home stringByAppendingPathComponent:@".Trash"]];
    else if(issue) issue(SCBilingual(@"当前用户的主目录不可用。",@"The current user's home directory is unavailable."));
    NSArray *volumes=[NSFileManager.defaultManager mountedVolumeURLsIncludingResourceValuesForKeys:nil options:0];
    if(!volumes && issue)issue(SCBilingual(@"无法列出已挂载的卷。",@"Mounted volumes could not be listed."));
    for(NSURL *volume in volumes) {
        if(!volume.isFileURL || [volume.path isEqual:@"/"])continue;
        NSString *path=[[volume.path stringByAppendingPathComponent:@".Trashes"] stringByAppendingPathComponent:[NSString stringWithFormat:@"%u",getuid()]];
        [roots addObject:path];
    }
    for(NSString *root in [[roots allObjects] sortedArrayUsingSelector:@selector(compare:)]) {
        if(token.isCancelled) { if(issue)issue(SCBilingual(@"废纸篓扫描已取消，结果不完整。",@"Trash inventory cancelled; results are incomplete.")); break; }
        SCInventoryDirectory(root,token,protections,rows,issue);
    }
    return [rows copy];
}

static BOOL OriginalRestoreProtected(NSString *path,NSArray *policy){
#ifdef SC_TRASH_TESTING
    return SCPathIsProtected(path,policy);
#else
    return SCOriginalIsProtected(path,policy);
#endif
}
static const NSUInteger RestoreManifestLimit=100000;
static BOOL RestoreCollect(int parent,const char *name,NSString *path,NSString *original,NSString *dest,
                           dev_t device,NSArray *policy,SCCancellationToken *token,NSMutableArray *items,NSUInteger depth){
    struct stat st,check;
    if(token.cancelled||depth>SCTransferDepthLimit(1,256)||items.count>=RestoreManifestLimit||!name||
       fstatat(parent,name,&st,AT_SYMLINK_NOFOLLOW)||st.st_dev!=device||st.st_uid!=getuid()||st.st_flags||
       (!S_ISDIR(st.st_mode)&&(!S_ISREG(st.st_mode)||st.st_nlink!=1))||
       (path&&SCPathIsProtected(path,policy))||(original&&OriginalRestoreProtected(original,policy))||
       (dest&&SCPathIsProtected(dest,policy)))return NO;
    int fd=openat(parent,name,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC|(S_ISDIR(st.st_mode)?O_DIRECTORY:0));
    if(fd<0)return NO;
    BOOL ok=!fstat(fd,&check)&&SameRestoreIdentity(st,check,YES);
    if(ok&&S_ISDIR(st.st_mode)){
        if(st.st_mode&0022)ok=NO;
        int readFD=ok?openat(fd,".",O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC):-1;
        DIR *stream=readFD>=0?fdopendir(readFD):NULL;
        if(!stream){if(readFD>=0)close(readFD);ok=NO;}
        NSMutableArray<NSString *> *parts=stream?[NSMutableArray array]:nil;
        while(stream&&ok)@autoreleasepool{
            if(token.cancelled){ok=NO;break;}
            errno=0;struct dirent *entry=readdir(stream);
            if(!entry){ok=errno==0;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            NSString *part=[NSFileManager.defaultManager stringWithFileSystemRepresentation:entry->d_name length:entry->d_namlen];
            if(!part.length||!part.fileSystemRepresentation||strcmp(part.fileSystemRepresentation,entry->d_name)){ok=NO;break;}
            if(parts.count>=RestoreManifestLimit||items.count>=RestoreManifestLimit-parts.count){ok=NO;break;}
            [parts addObject:part];
        }
        if(stream&&closedir(stream))ok=NO;
        if(ok){
            for(NSString *part in parts)@autoreleasepool{
                if(token.cancelled){ok=NO;break;}
                ok=RestoreCollect(fd,part.fileSystemRepresentation,
                    [path stringByAppendingPathComponent:part],
                    [original stringByAppendingPathComponent:part],
                    [dest stringByAppendingPathComponent:part],
                    device,policy,token,items,depth+1);
                if(!ok)break;
            }
        }
    }
    ok=ok&&!token.cancelled&&items.count<RestoreManifestLimit&&!fstat(fd,&check)&&SameRestoreIdentity(st,check,YES)&&
        !fstatat(parent,name,&check,AT_SYMLINK_NOFOLLOW)&&SameRestoreIdentity(st,check,YES);
    close(fd);
    if(ok)[items addObject:@{@"path":path?:@"",@"identity":RestoreIdentity(st)}];
    return ok;
}
static NSArray *RestoreManifest(int source,const char *name,NSString *path,NSString *original,NSString *dest,
                                dev_t device,NSArray *policy,SCCancellationToken *token){
    if(![policy isKindOfClass:NSArray.class]||!token)return nil;
    for(id entry in policy)if(![entry isKindOfClass:NSString.class]||!SCValidProtection(entry))return nil;
    NSMutableArray *items=[NSMutableArray array];
    if(!RestoreCollect(source,name,path,original,dest,device,policy,token,items,0))return nil;
    BOOL directory=([items.lastObject[@"identity"][@"mode"] unsignedIntValue]&S_IFMT)==S_IFDIR;
    for(NSString *rule in policy){
        if(!original&&([rule hasPrefix:@"/"]||[rule hasPrefix:@"volume:"]))return nil;
        if(([rule hasPrefix:@"bundle:"]||[rule hasPrefix:@"rule:"])&&(!original||directory))return nil;
    }
    return [items sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
        return [a[@"path"] compare:b[@"path"] options:NSLiteralSearch];
    }];
}
// Use the same strictly verified descriptor-copy engine as migration.
// Destination must support the attributes; source is always retained. A
// partial stage is never automatically removed or blindly published.
static BOOL CopyAcrossCore(int source,const char *name,int target,const char *newName,
                           struct stat expected,NSString *path,NSString *original,NSString *dest,
                           NSArray *policy,SCCancellationToken *token,BOOL (^policyUnchanged)(void)){
    struct stat conflict,targetState,staged,sourceNow,after;
    if(!SCTransferValidLeaf(name)||!SCTransferValidLeaf(newName)||!SCTransferWritableFilesystem(target)||
       fstat(target,&targetState)||fstatat(target,newName,&conflict,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)return NO;
    // Protection matching intentionally fails closed for relative paths.
    // Every production call carries the exact absolute source and target.
    if(!ExactAbsoluteTrashPath(path)||!ExactAbsoluteTrashPath(dest))return NO;
    NSArray *manifest=RestoreManifest(source,name,path,original,dest,expected.st_dev,policy,token);
    if(!manifest.count)return NO;
    NSString *temporary=[@".sc-restore-" stringByAppendingString:NSUUID.UUID.UUIDString];
    SCTransferBudget budget={0};
    BOOL (^stop)(void)=^BOOL{return token.cancelled;};
    BOOL (^allowed)(NSString *)=^BOOL(NSString *rel){
        NSString *a=rel.length?[path stringByAppendingPathComponent:rel]:path;
        NSString *b=rel.length?[original stringByAppendingPathComponent:rel]:original;
        NSString *d=rel.length?[dest stringByAppendingPathComponent:rel]:dest;
        return !stop()&&(!policyUnchanged||policyUnchanged())&&!SCPathIsProtected(a,policy)&&(!b||!OriginalRestoreProtected(b,policy))&&(!d||!SCPathIsProtected(d,policy));
    };
    BOOL copied=SCTransferCopyAt(source,name,target,temporary.fileSystemRepresentation,expected,expected.st_dev,targetState.st_dev,
        0,&budget,stop,@"",allowed);
    if(!copied||stop()||(policyUnchanged&&!policyUnchanged())||fstatat(target,temporary.fileSystemRepresentation,&staged,AT_SYMLINK_NOFOLLOW)||
       staged.st_uid!=getuid()||staged.st_dev!=targetState.st_dev||
       ![manifest isEqual:RestoreManifest(source,name,path,original,dest,expected.st_dev,policy,token)]||
       fstatat(source,name,&sourceNow,AT_SYMLINK_NOFOLLOW)||!SameRestoreIdentity(expected,sourceNow,YES)||
       fstatat(target,temporary.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)||!SameRestoreIdentity(staged,after,YES)||
       stop()||(policyUnchanged&&!policyUnchanged())||renameatx_np(target,temporary.fileSystemRepresentation,target,newName,RENAME_EXCL))return NO;
    return !fstatat(target,newName,&after,AT_SYMLINK_NOFOLLOW)&&SameRestoreIdentity(staged,after,NO)&&
        !fstatat(source,name,&sourceNow,AT_SYMLINK_NOFOLLOW)&&SameRestoreIdentity(expected,sourceNow,YES)&&fsync(target)==0;
}
#ifdef SC_TRASH_TESTING
// Resolve only the explicitly opened synthetic parent descriptors for these
// test entry points. The production path-protection predicate is intentionally
// strict about absolute paths; do not disable it to accommodate a test.
static NSString *FixtureAbsoluteChild(int fd,const char *name){
    char parent[PATH_MAX]={0},resolved[PATH_MAX];struct stat held,named;
    if(!SCTransferValidLeaf(name)||fcntl(fd,F_GETPATH,parent)!=0||!parent[0]||fstat(fd,&held)||!realpath(parent,resolved))return nil;
    NSString *root=[NSFileManager.defaultManager stringWithFileSystemRepresentation:resolved length:strlen(resolved)];
    int check=SCOpenTrashDirectory(root);
    BOOL same=check>=0&&!fstat(check,&named)&&held.st_dev==named.st_dev&&held.st_ino==named.st_ino&&held.st_uid==getuid();
    if(check>=0)close(check);
    NSString *leaf=[NSFileManager.defaultManager stringWithFileSystemRepresentation:name length:strlen(name)];
    return same&&leaf.length?[root stringByAppendingPathComponent:leaf]:nil;
}
BOOL SCTrashVerifiedCopy(int source,const char *name,int target,const char *newName,struct stat expected){
    return S_ISREG(expected.st_mode)&&CopyAcrossCore(source,name,target,newName,expected,
        FixtureAbsoluteChild(source,name),nil,FixtureAbsoluteChild(target,newName),@[],[SCCancellationToken new],nil);
}
BOOL SCTrashVerifiedDirectoryCopy(int source,const char *name,int target,const char *newName,struct stat expected){
    return S_ISDIR(expected.st_mode)&&CopyAcrossCore(source,name,target,newName,expected,
        FixtureAbsoluteChild(source,name),nil,FixtureAbsoluteChild(target,newName),@[],[SCCancellationToken new],nil);
}
#endif

// Restore preparation captures both source and target root identities plus
// exact descendant observations. Recovery metadata is descriptive, not an
// operation grant; every execution repeats the checks after confirmation.
static NSDictionary *RestorePlanForRow(NSDictionary *row,NSString *destination,NSArray *policy,BOOL original,SCCancellationToken *token){
    NSString *path=row[@"path"],*trashRoot=row[@"trashRoot"];
    if(![path isKindOfClass:NSString.class]||!SCSafeRestoreDestination(destination)||
       ![trashRoot isEqual:path.stringByDeletingLastPathComponent]||[row[@"protected"] boolValue]||token.cancelled)return nil;
    NSDictionary *record=RestoreRecovery(path);NSString *verified=record[@"originalPath"];
    if(!record||![record isEqual:row[@"recoverySnapshot"]]||(original&&![verified isEqual:destination]))return nil;
    int source=SCOpenTrashDirectory(trashRoot),target=SCOpenTrashDirectory(destination.stringByDeletingLastPathComponent);
    struct stat srcRoot,dstRoot,st,conflict;
    BOOL valid=source>=0&&target>=0&&VerifiedTrashRoot(trashRoot,source,&srcRoot)&&
        [DirectoryBinding(srcRoot) isEqual:row[@"rootBinding"]]&&[MountedVolumeKey(source) isEqual:row[@"volumeKey"]]&&WritableLocal(target,&dstRoot)&&
        !fstatat(source,path.lastPathComponent.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)&&
        [RestoreIdentity(st) isEqual:row[@"observedIdentity"]]&&
        fstatat(target,destination.lastPathComponent.fileSystemRepresentation,&conflict,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
    BOOL across=valid&&st.st_dev!=dstRoot.st_dev;
    NSArray *manifest=valid&&(!across||SCTransferWritableFilesystem(target))?
        RestoreManifest(source,path.lastPathComponent.fileSystemRepresentation,path,verified,destination,srcRoot.st_dev,policy,token):nil;
    NSDictionary *result=manifest.count?@{@"row":row,@"destination":destination,@"targetBinding":DirectoryBinding(dstRoot),@"targetVolumeKey":MountedVolumeKey(target)?:@"",
        @"manifest":manifest,@"across":@(across),@"original":@(original)}:nil;
    if(source>=0)close(source);if(target>=0)close(target);return result;
}

static NSString *RunRestorePlan(NSDictionary *plan,NSArray *policy,SCCancellationToken *token){
    if(token.cancelled||![policy isEqual:RestoreProtections()])return @"skipped";
    NSDictionary *row=plan[@"row"];NSString *path=row[@"path"],*dest=plan[@"destination"];
    NSDictionary *fresh=RestorePlanForRow(row,dest,policy,[plan[@"original"] boolValue],token);
    if(![plan isEqual:fresh])return @"skipped";
    int source=SCOpenTrashDirectory(row[@"trashRoot"]),target=SCOpenTrashDirectory(dest.stringByDeletingLastPathComponent);
    struct stat srcRoot,dstRoot,st,conflict,after;
    BOOL valid=source>=0&&target>=0&&VerifiedTrashRoot(row[@"trashRoot"],source,&srcRoot)&&
        [DirectoryBinding(srcRoot) isEqual:row[@"rootBinding"]]&&[MountedVolumeKey(source) isEqual:row[@"volumeKey"]]&&WritableLocal(target,&dstRoot)&&
        [DirectoryBinding(dstRoot) isEqual:plan[@"targetBinding"]]&&[MountedVolumeKey(target) isEqual:plan[@"targetVolumeKey"]]&&
        !fstatat(source,path.lastPathComponent.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)&&
        [RestoreIdentity(st) isEqual:row[@"observedIdentity"]]&&
        fstatat(target,dest.lastPathComponent.fileSystemRepresentation,&conflict,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
    NSDictionary *record=valid?RestoreRecovery(path):nil;
    NSString *original=record[@"originalPath"];
    valid=valid&&record&&[record isEqual:row[@"recoverySnapshot"]]&&
        [plan[@"manifest"] isEqual:RestoreManifest(source,path.lastPathComponent.fileSystemRepresentation,path,original,dest,srcRoot.st_dev,policy,token)]&&
        [policy isEqual:RestoreProtections()]&&!token.cancelled&&
        StillNamedDirectory(row[@"trashRoot"],source,row[@"rootBinding"])&&
        StillNamedDirectory(dest.stringByDeletingLastPathComponent,target,plan[@"targetBinding"]);
    NSString *outcome=@"skipped";
    if(valid){
        BOOL across=st.st_dev!=dstRoot.st_dev;
        if(across){
            BOOL copied=CopyAcrossCore(source,path.lastPathComponent.fileSystemRepresentation,target,dest.lastPathComponent.fileSystemRepresentation,
                st,path,original,dest,policy,token,^BOOL{
                    return [policy isEqual:RestoreProtections()]&&StillNamedDirectory(row[@"trashRoot"],source,row[@"rootBinding"])&&
                        StillNamedDirectory(dest.stringByDeletingLastPathComponent,target,plan[@"targetBinding"]);});
            BOOL sourceStill=!fstatat(source,path.lastPathComponent.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)&&SameRestoreIdentity(st,after,YES);
            BOOL absent=fstatat(target,dest.lastPathComponent.fileSystemRepresentation,&conflict,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
            BOOL parentsStill=StillNamedDirectory(row[@"trashRoot"],source,row[@"rootBinding"])&&
                StillNamedDirectory(dest.stringByDeletingLastPathComponent,target,plan[@"targetBinding"]);
            outcome=copied&&parentsStill?@"copied":!copied&&sourceStill&&absent&&parentsStill?@"failed":@"uncertain";
        }else{
            // Recheck fresh parent/name bindings immediately before the
            // exclusive rename. OS does not offer compare-and-rename by inode;
            // the residual same-UID race must be treated as uncertain.
            BOOL moved=renameatx_np(source,path.lastPathComponent.fileSystemRepresentation,target,dest.lastPathComponent.fileSystemRepresentation,RENAME_EXCL)==0;
            BOOL sourceAbsent=fstatat(source,path.lastPathComponent.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
            BOOL destinationMatches=!fstatat(target,dest.lastPathComponent.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)&&SameRestoreIdentity(st,after,NO);
            BOOL still=!fstatat(source,path.lastPathComponent.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)&&SameRestoreIdentity(st,after,YES);
            BOOL parentsStill=StillNamedDirectory(row[@"trashRoot"],source,row[@"rootBinding"])&&
                StillNamedDirectory(dest.stringByDeletingLastPathComponent,target,plan[@"targetBinding"]);
            outcome=moved&&sourceAbsent&&destinationMatches&&parentsStill&&fsync(target)==0&&fsync(source)==0?@"restored":!moved&&still&&parentsStill?@"failed":@"uncertain";
        }
    }
    if(source>=0)close(source);if(target>=0)close(target);return outcome;
}

#ifdef SC_TRASH_TESTING
static NSString *FixtureVolumeKey(NSString *path){
    int fd=SCOpenTrashDirectory(path);NSString *key=fd>=0?MountedVolumeKey(fd):nil;if(fd>=0)close(fd);return key?:@"";
}
static NSDictionary *FixtureRow(NSString *path){
    struct stat st;
    if(lstat(path.fileSystemRepresentation,&st))return nil;
    return @{@"path":path,@"trashRoot":TestTrashRoot,@"rootBinding":TestTrashBinding,
        @"observedIdentity":RestoreIdentity(st),@"recoverySnapshot":RestoreRecovery(path)?:NSNull.null,
        @"volumeKey":FixtureVolumeKey(TestTrashRoot),
        @"bytes":@(st.st_size),@"protected":@NO};
}
// Private, newly-created test children only. The test never consults actual
// Trash or recovery history. Calls the identical prepare/execute engine after
// binding the synthetic Trash root in the test-only resolver.
BOOL SCTrashRestoreFixtureCases(NSString *privateRoot){
    int parent=SCOpenTrashDirectory(privateRoot);struct stat root;
    if(!WritableLocal(parent,&root)){if(parent>=0)close(parent);fprintf(stderr,"Restore fixture: private root verification failed (%d)\n",errno);return NO;}
    NSString *identifier=NSUUID.UUID.UUIDString,*trash=[@"synthetic-trash-" stringByAppendingString:identifier],*dest=[@"synthetic-dest-" stringByAppendingString:identifier];
    if(mkdirat(parent,trash.fileSystemRepresentation,0700)||mkdirat(parent,dest.fileSystemRepresentation,0700)){close(parent);fprintf(stderr,"Restore fixture: directory creation failed (%d)\n",errno);return NO;}
    int source=openat(parent,trash.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    int target=openat(parent,dest.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    if(source<0||target<0||!WritableLocal(source,&st)){if(source>=0)close(source);if(target>=0)close(target);close(parent);fprintf(stderr,"Restore fixture: descriptor setup failed (%d)\n",errno);return NO;}
    TestTrashRoot=[privateRoot stringByAppendingPathComponent:trash];TestTrashBinding=DirectoryBinding(st);
    NSString *targetPath=[privateRoot stringByAppendingPathComponent:dest];TestProtections=@[];
    NSString *first=[TestTrashRoot stringByAppendingPathComponent:@"a"],*second=[TestTrashRoot stringByAppendingPathComponent:@"b"];
    NSString *original=[targetPath stringByAppendingPathComponent:@"original"],*chosen=[targetPath stringByAppendingPathComponent:@"chosen"];
    TestRecovery=@{first:@{@"originalPath":original,@"batch":identifier}};
    BOOL ok=YES;
    for(NSString *name in @[@"a",@"b",@"blocked",@"replaced",@"cancelled"]){
        int fd=openat(source,name.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd<0){ok=NO;break;}ok=write(fd,"fixture",7)==7;close(fd);if(!ok)break;
    }
    SCCancellationToken *token=[SCCancellationToken new];
    NSDictionary *row=FixtureRow(first),*plan=ok&&row?RestorePlanForRow(row,original,@[],YES,token):nil;
    // Original and manually chosen restores share the exact engine.
    NSString *firstResult=plan?RunRestorePlan(plan,@[],token):@"no-plan";
    ok=plan&&[firstResult isEqual:@"restored"]&&
        fstatat(source,"a",&st,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT&&fstatat(target,"original",&st,AT_SYMLINK_NOFOLLOW)==0;
    if(!ok)fprintf(stderr,"Restore fixture: original restore failed (%s)\n",firstResult.UTF8String);
    row=FixtureRow(second);plan=ok&&row?RestorePlanForRow(row,chosen,@[],NO,token):nil;
    NSString *secondResult=plan?RunRestorePlan(plan,@[],token):@"no-plan";
    ok=plan&&[secondResult isEqual:@"restored"]&&
        fstatat(source,"b",&st,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT&&fstatat(target,"chosen",&st,AT_SYMLINK_NOFOLLOW)==0;
    if(!ok)fprintf(stderr,"Restore fixture: chosen restore failed (%s)\n",secondResult.UTF8String);
    NSString *blocked=[TestTrashRoot stringByAppendingPathComponent:@"blocked"];
    row=FixtureRow(blocked);
    ok=ok&&row&&!RestorePlanForRow(row,original,@[],NO,token)&&
        !RestorePlanForRow(row,[targetPath stringByAppendingPathComponent:@"blocked"],@[blocked],NO,token)&&
        fstatat(source,"blocked",&st,AT_SYMLINK_NOFOLLOW)==0;
    if(!ok)fprintf(stderr,"Restore fixture: protection or collision check failed\n");
    NSString *replaced=[TestTrashRoot stringByAppendingPathComponent:@"replaced"];
    row=FixtureRow(replaced);plan=row?RestorePlanForRow(row,[targetPath stringByAppendingPathComponent:@"new"],@[],NO,token):nil;
    if(ok&&plan){
        ok=renameatx_np(source,"replaced",source,"old",RENAME_EXCL)==0;
        int replacement=openat(source,"replaced",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        ok=ok&&replacement>=0;if(replacement>=0)close(replacement);
        ok=ok&&[RunRestorePlan(plan,@[],token) isEqual:@"skipped"]&&fstatat(source,"replaced",&st,AT_SYMLINK_NOFOLLOW)==0;
    }else ok=NO;
    if(!ok)fprintf(stderr,"Restore fixture: replacement check failed\n");
    NSString *cancelled=[TestTrashRoot stringByAppendingPathComponent:@"cancelled"];
    row=FixtureRow(cancelled);plan=row?RestorePlanForRow(row,[targetPath stringByAppendingPathComponent:@"cancelled"],@[],NO,token):nil;
    [token cancel];
    ok=ok&&plan&&[RunRestorePlan(plan,@[],token) isEqual:@"skipped"]&&fstatat(source,"cancelled",&st,AT_SYMLINK_NOFOLLOW)==0;
    if(!ok)fprintf(stderr,"Restore fixture: cancellation check failed or earlier failure\n");
    else fprintf(stderr,"Restore fixture: original/chosen/collision/protection/replacement/cancellation passed\n");
    close(source);close(target);close(parent);
    TestTrashRoot=nil;TestTrashBinding=nil;TestRecovery=nil;TestProtections=nil;
    // No automatic fixture removal: caller can only dispose isolated test
    // roots outside the production application, after reviewing their identity.
    return ok;
}
#endif

@interface SCTrashManagerController : NSWindowController <NSTableViewDataSource,NSTableViewDelegate,NSSearchFieldDelegate,NSWindowDelegate>
@property(nonatomic,copy) NSArray *rows;
@property(nonatomic,copy) NSArray *visible;
@property(nonatomic) BOOL complete;
@property(nonatomic,strong) NSTableView *table;
@property(nonatomic,strong) NSSearchField *search;
@property(nonatomic,strong) NSTextField *notice;
@property(nonatomic,strong) NSTextField *totals;
@property(nonatomic,strong) NSTextField *batchFilter;
@property(nonatomic,strong) NSTextField *minSize;
@property(nonatomic,strong) NSTextField *maxSize;
@property(nonatomic,strong) NSTextField *fromDate;
@property(nonatomic,strong) NSTextField *toDate;
@property(nonatomic,copy) void (^refreshBlock)(void);
@property(nonatomic,strong) SCCancellationToken *inventoryToken;
@property(nonatomic,strong) SCCancellationToken *restoreToken;
@property(nonatomic,copy) NSString *restoreNotice;
@end
@implementation SCTrashManagerController
- (BOOL)windowShouldClose:(NSWindow *)sender {return sender.attachedSheet==nil;}
- (void)windowWillClose:(NSNotification *)notification { NSWindow *window=notification.object; [self.inventoryToken cancel]; self.inventoryToken=nil; [self.restoreToken cancel]; if(self.refreshBlock)self.refreshBlock(); objc_setAssociatedObject(window, (__bridge const void *)(window), nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC); }
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView { (void)tableView; return self.visible.count; }
- (id)tableView:(NSTableView *)tableView objectValueForTableColumn:(NSTableColumn *)column row:(NSInteger)row {
    (void)tableView;
    id value=self.visible[(NSUInteger)row][column.identifier];
    if([value isKindOfClass:NSDate.class])return [NSDateFormatter localizedStringFromDate:value dateStyle:NSDateFormatterShortStyle timeStyle:NSDateFormatterShortStyle];
    return value==NSNull.null?@"—":value;
}
- (void)controlTextDidChange:(NSNotification *)notification { (void)notification; [self filter]; }
- (void)filter {
    NSString *query=self.search.stringValue, *batch=self.batchFilter.stringValue;
    NSDateFormatter *formatter=[NSDateFormatter new];formatter.locale=[[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];formatter.dateFormat=@"yyyy-MM-dd";formatter.lenient=NO;
    NSDate *from=self.fromDate.stringValue.length?[formatter dateFromString:self.fromDate.stringValue]:nil;
    NSDate *through=self.toDate.stringValue.length?[formatter dateFromString:self.toDate.stringValue]:nil;
    NSString *batchID=SCTrashBatchID(batch);
    BOOL invalid=(batch.length&&!batchID.length)||
        (self.fromDate.stringValue.length&&(!from||![[formatter stringFromDate:from] isEqual:self.fromDate.stringValue]))||
        (self.toDate.stringValue.length&&(!through||![[formatter stringFromDate:through] isEqual:self.toDate.stringValue]))||
        (from&&through&&[from compare:through]==NSOrderedDescending);
    if(through)through=[formatter.calendar dateByAddingUnit:NSCalendarUnitDay value:1 toDate:through options:0];
    unsigned long long min=0,max=0;
    invalid|=!SCTrashParseBytes(self.minSize.stringValue,&min)||!SCTrashParseBytes(self.maxSize.stringValue,&max)||
        (self.maxSize.stringValue.length&&min>max)||(self.toDate.stringValue.length&&!through);
    NSMutableArray *filtered=[NSMutableArray array];unsigned long long total=0;
    for(NSDictionary *row in self.rows){
        if(invalid)break;
        if(query.length && ![row[@"name"] localizedCaseInsensitiveContainsString:query] && ![row[@"path"] localizedCaseInsensitiveContainsString:query] && ![row[@"detail"] localizedCaseInsensitiveContainsString:query])continue;
        if(batch.length&&![row[@"batch"] isEqual:batchID])continue;
        unsigned long long bytes=[row[@"bytes"] unsignedLongLongValue];if((self.minSize.stringValue.length && bytes<min)||(self.maxSize.stringValue.length && bytes>max))continue;
        id date=row[@"modified"];if((from||through)&&![date isKindOfClass:NSDate.class])continue;
        if(from && [date compare:from]==NSOrderedAscending)continue;if(through && [date compare:through]!=NSOrderedAscending)continue;
        [filtered addObject:row];total=ULLONG_MAX-total<bytes?ULLONG_MAX:total+bytes;
    }
    self.visible=filtered;
    self.totals.stringValue=invalid?SCBilingual(@"筛选值无效（日期：YYYY-MM-DD；大小：字节）",@"Invalid filter (dates: YYYY-MM-DD; sizes: bytes)"):[NSString stringWithFormat:SCBilingual(@"%lu 项 · %llu 字节",@"%lu items · %llu bytes"),(unsigned long)filtered.count,total];
    self.totals.toolTip=self.totals.stringValue;
    [self.table deselectAll:nil];[self.table reloadData];
}
- (void)cancelInventory:(id)sender { (void)sender; [self.inventoryToken cancel]; [self.restoreToken cancel]; if(self.restoreToken)self.notice.stringValue=SCBilingual(@"将在当前项目完成后停止。",@"Stopping after the current item."); }
- (void)reload:(id)sender {
    (void)sender; if(self.restoreToken)return; [self.inventoryToken cancel];
    SCCancellationToken *token=[SCCancellationToken new]; self.inventoryToken=token; self.complete=NO;
    self.rows=@[]; [self filter];
    self.notice.stringValue=SCBilingual(@"正在扫描废纸篓…",@"Scanning Trash…");
    NSArray *protections=SCLoadProtections();
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0), ^{
        NSMutableArray *issues=[NSMutableArray array];
        NSArray *rows=SCTrashInventory(token,protections,^(NSString *message){ [issues addObject:message]; });
        dispatch_async(dispatch_get_main_queue(), ^{
            if(self.inventoryToken!=token)return;
            self.inventoryToken=nil;
            BOOL unchanged=[protections isEqual:SCLoadProtections()];
            self.rows=unchanged?rows:@[];
            self.complete=unchanged && !token.isCancelled && issues.count==0;
            self.notice.stringValue=!unchanged?SCBilingual(@"保护设置已更改，请刷新。",@"Protection settings changed; refresh the inventory."):(issues.count?[issues componentsJoinedByString:@"  "]:SCBilingual(@"大小为普通文件的逻辑大小，包含文件夹内容。",@"Sizes are logical file sizes, including folder contents."));
            if(self.restoreNotice){self.notice.stringValue=self.restoreNotice; self.restoreNotice=nil;}
            [self filter];
        });
    });
}
- (NSArray *)selectedRows {
    NSMutableArray *items=[NSMutableArray array];
    [self.table.selectedRowIndexes enumerateIndexesUsingBlock:^(NSUInteger idx, BOOL *stop) {
        (void)stop; if(idx<self.visible.count)[items addObject:self.visible[idx]];
    }];
    return items;
}
- (void)filterSelectedBatch:(id)sender {
    (void)sender;NSArray *items=[self selectedRows];if(!items.count)return;
    NSString *batch=items[0][@"batch"];
    if(!batch.length){self.notice.stringValue=SCBilingual(@"此项目没有恢复批次。",@"This item has no recovery batch.");return;}
    self.batchFilter.stringValue=batch;[self filter];
    if(self.visible.count)[self.table selectRowIndexes:[NSIndexSet indexSetWithIndexesInRange:NSMakeRange(0,self.visible.count)] byExtendingSelection:NO];
    self.notice.stringValue=SCBilingual(@"已选择当前筛选条件匹配的批次项目；受保护或不支持的项目不能恢复。",@"Selected batch items matching the current filters; protected or unsupported items cannot be restored.");
}
- (void)deleteScope:(SCTrashDeletionScope)scope {
    if(self.inventoryToken||self.restoreToken||self.window.attachedSheet)return;
    if(scope!=SCTrashDeletionSelected&&!self.complete){
        self.notice.stringValue=SCBilingual(@"扫描不完整，请刷新后再批量删除。",@"Inventory is incomplete; refresh before deleting a scope.");return;
    }
    NSArray *items=SCTrashDeletionRows(scope,self.rows,self.visible,[self selectedRows],self.complete);
    if(!items.count){
        self.notice.stringValue=scope==SCTrashDeletionVolume?
            SCBilingual(@"请选择同一废纸篓卷的项目。",@"Select items from one Trash volume."):
            SCBilingual(@"此范围内没有项目。",@"No items in this scope.");return;
    }
    SCConfirmPermanentDeletion(self.window,items,scope,^{ [self reload:nil]; if(self.refreshBlock)self.refreshBlock(); });
}
- (void)deleteSelected:(id)sender { (void)sender;[self deleteScope:SCTrashDeletionSelected]; }
- (void)deleteFiltered:(id)sender { (void)sender;[self deleteScope:SCTrashDeletionFiltered]; }
- (void)deleteAll:(id)sender { (void)sender;[self deleteScope:SCTrashDeletionAll]; }
- (void)deleteVolume:(id)sender { (void)sender;[self deleteScope:SCTrashDeletionVolume]; }
static void ShowRestoreList(NSAlert *alert,NSArray *lines){
    NSScrollView *scroll=[[NSScrollView alloc]initWithFrame:NSMakeRect(0,0,560,260)];scroll.hasVerticalScroller=YES;
    NSTextView *text=[[NSTextView alloc]initWithFrame:scroll.bounds];text.editable=NO;text.string=[lines componentsJoinedByString:@"\n"];
    scroll.documentView=text;alert.accessoryView=scroll;
}
static void RestoreAlertButtons(NSAlert *alert){
    [alert addButtonWithTitle:SCBilingual(@"取消",@"Cancel")].keyEquivalent=@"\r";
    [alert addButtonWithTitle:SCBilingual(@"恢复",@"Restore")].keyEquivalent=@"";
}
- (void)executeRestore:(NSArray *)plans policy:(NSArray *)policy token:(SCCancellationToken *)token excluded:(NSArray *)excluded {
    self.notice.stringValue=SCBilingual(@"正在恢复；可取消，当前项目可能需要完成。",@"Restoring; cancellation may need to wait for the current item.");
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0), ^{
        NSUInteger restored=0,copied=0,failed=0,skipped=excluded.count,uncertain=0;
        NSMutableArray *results=[excluded mutableCopy];BOOL stopped=NO;
        NSString *batch=NSUUID.UUID.UUIDString;
        for(NSDictionary *plan in plans)@autoreleasepool{
            NSDictionary *row=plan[@"row"];NSString *path=row[@"path"],*destination=plan[@"destination"];
            NSString *state=@"skipped";NSString *detail=nil;
            if(!stopped&&!token.cancelled){
                // Persist before any move/copy and revalidate the frozen plan
                // under the same durable journal lock. An interrupted entry
                // is never replayed; later actions require manual review.
                SCTrashJournalTransaction *journal=SCTrashJournalBeginOperation(batch,path,@"page.trash_restore",@{@"destination":destination},NULL);
                if(!journal){
                    detail=SCBilingual(@"无法写入日志，未尝试", @"Journal unavailable; not attempted");stopped=YES;
                }else{
                    state=RunRestorePlan(plan,policy,token);
                    NSString *terminal=[state isEqual:@"skipped"]?@"failed":state;
                    BOOL successful=[@[@"restored",@"copied"] containsObject:state];
                    BOOL saved=SCTrashJournalFinish(journal,terminal,successful?[row[@"bytes"] unsignedLongLongValue]:0,NULL);
                    if(!saved){state=@"uncertain";detail=SCBilingual(@"无法保存结果，请核实源位置、目标和废纸篓", @"Could not persist result; inspect source, destination and Trash");stopped=YES;}
                    else if([state isEqual:@"uncertain"])stopped=YES;
                }
            }
            if([state isEqual:@"restored"]){restored++;if(!detail)detail=SCBilingual(@"已恢复",@"Restored");}
            else if([state isEqual:@"copied"]){copied++;if(!detail)detail=SCBilingual(@"已复制，原件保留",@"Copied, original retained");}
            else if([state isEqual:@"failed"]){failed++;if(!detail)detail=SCBilingual(@"失败，可能留有临时副本",@"Failed, temporary stage may remain");}
            else if([state isEqual:@"uncertain"]){uncertain++;if(!detail)detail=SCBilingual(@"结果无法核验",@"Outcome uncertain");}
            else{skipped++;if(!detail)detail=SCBilingual(@"跳过（取消、变化或停止）",@"Skipped (cancelled, changed or stopped)");}
            [results addObject:[NSString stringWithFormat:@"%@ · %@ → %@",detail,path,destination]];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if(self.restoreToken!=token)return;
            self.restoreToken=nil;
            self.restoreNotice=[NSString stringWithFormat:SCBilingual(@"已恢复 %lu，跨卷复制 %lu，跳过 %lu，失败 %lu，无法核验 %lu。",@"Restored %lu, copied across volumes %lu, skipped %lu, failed %lu, uncertain %lu."),(unsigned long)restored,(unsigned long)copied,(unsigned long)skipped,(unsigned long)failed,(unsigned long)uncertain];
            NSString *summary=self.restoreNotice;
            [self reload:nil]; if(self.refreshBlock)self.refreshBlock();
            if(self.window.isVisible){
                NSAlert *report=[NSAlert new];report.messageText=SCBilingual(@"恢复结果",@"Restore results");report.informativeText=summary;
                ShowRestoreList(report,results);[report runModal];
            }
        });
    });
}
- (void)prepareRestore:(NSArray *)items destinations:(NSArray *)destinations policy:(NSArray *)policy
               original:(BOOL)original chosenBinding:(NSDictionary *)chosenBinding {
    if(!policy||!items.count||items.count!=destinations.count)return;
    SCCancellationToken *token=[SCCancellationToken new];self.restoreToken=token;
    self.notice.stringValue=SCBilingual(@"正在核对恢复清单…",@"Checking restore manifest…");
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0), ^{
        NSMutableArray *plans=[NSMutableArray array],*excluded=[NSMutableArray array],*review=[NSMutableArray array];
        NSCountedSet *duplicates=[[NSCountedSet alloc]initWithArray:destinations];
        NSUInteger descendants=0;BOOL limited=NO;
        for(NSUInteger i=0;i<items.count&&!token.cancelled;i++)@autoreleasepool{
            NSDictionary *row=items[i];id dest=destinations[i];
            NSDictionary *plan=[dest isKindOfClass:NSString.class]&&[duplicates countForObject:dest]==1?
                RestorePlanForRow(row,dest,policy,original,token):nil;
            if(plan&&(!chosenBinding||[chosenBinding isEqual:plan[@"targetBinding"]])){
                NSUInteger count=[plan[@"manifest"] count];
                if(count>RestoreManifestLimit-descendants){limited=YES;break;}
                descendants+=count;[plans addObject:plan];
                [review addObject:[NSString stringWithFormat:@"%@ → %@ (%@)",row[@"path"],dest,
                    [plan[@"across"] boolValue]?SCBilingual(@"跨卷复制，保留原件",@"Cross-volume copy, original retained"):
                    SCBilingual(@"同卷恢复",@"Same-volume restore")]];
            }else [excluded addObject:[NSString stringWithFormat:@"%@ · %@ → %@",SCBilingual(@"跳过：保护、身份、原位置、冲突或目标属性不可核验",@"Skipped: protection, identity, original location, conflict or target attributes unverified"),row[@"path"],dest==NSNull.null?@"—":dest]];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if(self.restoreToken!=token)return;
            if(token.cancelled||limited||![policy isEqual:SCLoadProtections()]||!plans.count){
                self.restoreToken=nil;self.notice.stringValue=SCBilingual(@"没有完整可复核的恢复清单；请刷新、缩小范围或检查目标。",@"No complete verifiable restore manifest; refresh, narrow the scope or inspect destinations.");return;
            }
            NSAlert *alert=[NSAlert new];alert.messageText=original?SCBilingual(@"恢复到原始位置？",@"Restore to original locations?"):SCBilingual(@"恢复到所选位置？",@"Restore to chosen location?");
            alert.informativeText=[NSString stringWithFormat:SCBilingual(@"符合条件 %lu 项，排除 %lu 项。不会覆盖已有名称。跨卷仅在目标支持权限、所有者、创建/修改时间、ACL 与扩展属性校验时复制；原件不删除。失败可能留下 .sc-restore- 临时副本。",@"%lu eligible, %lu excluded. Existing names are never overwritten. Cross-volume copying requires verified permissions, ownership, creation/modification times, ACLs and xattrs; originals are retained. Failures may leave .sc-restore- staging copies."),(unsigned long)plans.count,(unsigned long)excluded.count];
            [review addObjectsFromArray:excluded];ShowRestoreList(alert,review);RestoreAlertButtons(alert);
            if([alert runModal]!=NSAlertSecondButtonReturn||token.cancelled){self.restoreToken=nil;self.notice.stringValue=SCBilingual(@"已取消恢复。",@"Restore cancelled.");return;}
            [self executeRestore:[plans copy] policy:policy token:token excluded:[excluded copy]];
        });
    });
}
- (void)restoreOriginal:(id)sender {
    (void)sender;if(self.inventoryToken||self.restoreToken||self.window.attachedSheet)return;
    NSArray *items=[self selectedRows];if(!items.count)return;
    NSMutableArray *destinations=[NSMutableArray array];
    for(NSDictionary *row in items){
        id observation=row[@"recoverySnapshot"];NSString *path=[observation isKindOfClass:NSDictionary.class]?observation[@"originalPath"]:nil;
        [destinations addObject:SCSafeRestoreDestination(path)?path:NSNull.null];
    }
    [self prepareRestore:items destinations:destinations policy:SCLoadProtections() original:YES chosenBinding:nil];
}
- (void)restore:(id)sender {
    (void)sender;if(self.inventoryToken||self.restoreToken||self.window.attachedSheet)return;
    NSArray *items=[self selectedRows];if(!items.count)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseFiles=NO;panel.canChooseDirectories=YES;panel.allowsMultipleSelection=NO;
    panel.message=SCBilingual(@"选择所选废纸篓项目的目标位置。",@"Choose a destination for the selected Trash items.");
    if([panel runModal]!=NSModalResponseOK)return;
    NSString *destination=panel.URL.path;NSArray *policy=SCLoadProtections();
    int target=policy&&SCSafeRestoreDestination(destination)&&!SCPathIsProtected(destination,policy)?SCOpenTrashDirectory(destination):-1;struct stat dst;
    BOOL valid=WritableLocal(target,&dst);if(target>=0)close(target);
    if(!valid){self.notice.stringValue=SCBilingual(@"目标必须是不含符号链接的私有、可写本地目录。",@"Destination must be a private, writable local directory without symbolic links.");return;}
    NSMutableArray *destinations=[NSMutableArray array];
    for(NSDictionary *row in items)[destinations addObject:[destination stringByAppendingPathComponent:[row[@"path"] lastPathComponent]]];
    [self prepareRestore:items destinations:destinations policy:policy original:NO chosenBinding:DirectoryBinding(dst)];
}
- (void)closeWindow:(id)sender { (void)sender; [self.window close]; }
@end

void SCShowTrashManager(NSWindow *parent, void (^refresh)(void)) {
    (void)parent;
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,850,500)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    SCTrashManagerController *controller=[[SCTrashManagerController alloc] initWithWindow:window];
    window.contentMinSize=NSMakeSize(850,500);
    controller.refreshBlock=refresh; window.title=SCBilingual(@"废纸篓清单",@"Trash inventory"); window.releasedWhenClosed=NO;
    // Keep the controller alive for the lifetime of its window.
    window.delegate=controller;
    NSView *content=window.contentView;
    NSSearchField *search=[[NSSearchField alloc] initWithFrame:NSMakeRect(20,455,200,25)];
    search.autoresizingMask=NSViewMinYMargin|NSViewWidthSizable; search.placeholderString=SCBilingual(@"筛选废纸篓",@"Filter Trash");
    search.delegate=controller; controller.search=search; [content addSubview:search];
    NSArray *filters=@[@[@"batchFilter",SCBilingual(@"批次 ID",@"Batch ID"),@20,@150],@[@"fromDate",SCBilingual(@"修改日期起 YYYY-MM-DD",@"Modified from YYYY-MM-DD"),@175,@135],@[@"toDate",SCBilingual(@"修改日期止 YYYY-MM-DD",@"Modified to YYYY-MM-DD"),@315,@135],@[@"minSize",SCBilingual(@"最小字节",@"Min bytes"),@455,@100],@[@"maxSize",SCBilingual(@"最大字节",@"Max bytes"),@560,@100]];
    for(NSArray *spec in filters){NSTextField *field=[[NSTextField alloc] initWithFrame:NSMakeRect([spec[2] doubleValue],420,[spec[3] doubleValue],24)];field.placeholderString=spec[1];field.toolTip=spec[1];field.delegate=controller;field.autoresizingMask=NSViewMinYMargin;[controller setValue:field forKey:spec[0]];[content addSubview:field];}
    NSTextField *totals=[NSTextField labelWithString:@""];totals.frame=NSMakeRect(665,420,165,24);totals.autoresizingMask=NSViewMinYMargin|NSViewMinXMargin;controller.totals=totals;[content addSubview:totals];
    NSScrollView *scroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(20,70,810,340)];
    scroll.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable; scroll.hasVerticalScroller=YES; scroll.hasHorizontalScroller=YES;
    NSTableView *table=[[NSTableView alloc] initWithFrame:scroll.bounds];
    table.columnAutoresizingStyle=NSTableViewNoColumnAutoresizing;
    table.accessibilityLabel=SCBilingual(@"废纸篓项目",@"Trash items");
    for(NSArray *spec in @[@[@"name",SCBilingual(@"名称",@"Name"),@200],@[@"status",SCBilingual(@"状态",@"Status"),@150],
        @[@"bytes",SCBilingual(@"字节",@"Bytes"),@115],@[@"modified",SCBilingual(@"修改时间",@"Modified"),@160],
        @[@"trashedAt",SCBilingual(@"回收时间",@"Moved to Trash"),@160],@[@"detail",SCBilingual(@"原始位置",@"Original location"),@330],
        @[@"volumeLabel",SCBilingual(@"卷",@"Volume"),@200],@[@"path",SCBilingual(@"路径",@"Path"),@340],@[@"batch",SCBilingual(@"批次 ID",@"Batch ID"),@310]]) {
        NSTableColumn *column=[[NSTableColumn alloc] initWithIdentifier:spec[0]]; column.title=spec[1]; column.width=[spec[2] doubleValue]; [table addTableColumn:column];
    }
    table.allowsMultipleSelection=YES; table.dataSource=controller; table.delegate=controller; controller.table=table; scroll.documentView=table; [content addSubview:scroll];
    NSTextField *notice=[NSTextField labelWithString:@""]; notice.frame=NSMakeRect(20,35,810,24); notice.autoresizingMask=NSViewWidthSizable|NSViewMaxYMargin; controller.notice=notice; [content addSubview:notice];
    NSArray *actions=@[@[SCBilingual(@"恢复到…",@"Restore to…"),@"restore:"],@[SCBilingual(@"恢复原始位置",@"Restore original"),@"restoreOriginal:"],@[SCBilingual(@"删除所选",@"Delete selected"),@"deleteSelected:"],@[SCBilingual(@"删除筛选结果",@"Delete filtered"),@"deleteFiltered:"],@[SCBilingual(@"删除卷内项目",@"Delete volume"),@"deleteVolume:"],@[SCBilingual(@"全部删除",@"Delete all"),@"deleteAll:"]];
    CGFloat x=20; for(NSArray *action in actions) { NSButton *button=[NSButton buttonWithTitle:action[0] target:controller action:NSSelectorFromString(action[1])]; button.frame=NSMakeRect(x,5,125,25); button.autoresizingMask=NSViewMaxYMargin; [content addSubview:button]; x+=130; }
    NSButton *batch=[NSButton buttonWithTitle:SCBilingual(@"选择匹配批次",@"Select matching batch") target:controller action:@selector(filterSelectedBatch:)];batch.frame=NSMakeRect(225,455,190,25);batch.autoresizingMask=NSViewMinYMargin;[content addSubview:batch];
    NSButton *reload=[NSButton buttonWithTitle:SCBilingual(@"刷新",@"Refresh") target:controller action:@selector(reload:)]; reload.frame=NSMakeRect(720,455,110,25); reload.autoresizingMask=NSViewMinXMargin|NSViewMinYMargin; [content addSubview:reload];
    // NSWindowController owns its window, so retain it until the window closes.
    objc_setAssociatedObject(window, (__bridge const void *)(window), controller, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSButton *cancel=[NSButton buttonWithTitle:SCBilingual(@"取消操作",@"Cancel operation") target:controller action:@selector(cancelInventory:)]; cancel.frame=NSMakeRect(565,455,145,25); cancel.autoresizingMask=NSViewMinXMargin|NSViewMinYMargin; [content addSubview:cancel];
    [controller reload:nil]; [window center]; [window makeKeyAndOrderFront:nil];
}
