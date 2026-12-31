// Whole-folder operations are an explicit manual workflow, never a default
// cache recommendation. Exclude account roots, standard personal folders
// themselves and OS mount namespaces; their ordinary subfolders may be reviewed.
static BOOL OrdinaryFolderRoot(NSString *path,SCFileScan *scan) {
    if(!path.isAbsolutePath||path.pathComponents.count<2||!DirectoryAllowed(path,scan.home,scan.temp))return NO;
    for(NSString *root in @[@"/Users",@"/Users/Shared",@"/Volumes",@"/private/tmp",@"/Library/Caches",@"/Library/Logs",scan.home])
        if([path caseInsensitiveCompare:root]==NSOrderedSame)return NO;
    if(path.pathComponents.count==3&&Prefix(@"/Volumes",path))return NO;
    for(NSString *name in @[@"Desktop",@"Documents",@"Downloads",@"Pictures",@"Movies",@"Music",@"Public",@"Library",@"Applications"])
        if([path caseInsensitiveCompare:[scan.home stringByAppendingPathComponent:name]]==NSOrderedSame)return NO;
    return YES;
}
static BOOL FolderPathAllowed(SCFileScan *scan,NSString *path,BOOL directory) {
    if(!DirectoryAllowed(directory?path:path.stringByDeletingLastPathComponent,scan.home,scan.temp)||
       SystemProtected(path,scan.home,scan.temp)||OriginalRuleProtected(scan,path,scan.protections))return NO;
    NSDictionary *rule=Classification(scan,path);
    NSString *bundle=rule[@"bundle"];
    // Do not bypass existing application/process running checks by bundling
    // otherwise protected contents under a parent folder.
    if(bundle.length&&[scan.running containsObject:bundle.lowercaseString])return NO;
    if(rule[@"expanded"]&&!ExpandedInactive(rule[@"expanded"],scan.running,scan.processes))return NO;
    return YES;
}
@interface SCFolderManifest : NSObject
@property(nonatomic,copy) NSString *source;
@property(nonatomic,copy) NSString *actual;
@property(nonatomic,strong) SCFileScan *policy;
@property(nonatomic,strong) NSMutableDictionary<NSString *,NSArray *> *records;
@property(nonatomic,copy) BOOL (^cancelled)(void);
@property(nonatomic) dev_t device;
@property(nonatomic) fsid_t fsid;
@property(nonatomic) uint64_t bytes,allocated;
@property(nonatomic) NSUInteger fileCount,folderCount;
@property(nonatomic,copy) NSString *error;
@end
@implementation SCFolderManifest
@end
static const NSUInteger FolderMaxNodes=50000,FolderMaxDepth=128;
static BOOL FolderFail(SCFolderManifest *m,NSString *relative,NSString *reason) {
    if(!m.error)m.error=[NSString stringWithFormat:@"%@ — %@",relative.length?relative:m.source,reason];
    return NO;
}
static NSString *FolderRelativePath(NSString *root,NSString *relative){
    return relative.length?[root stringByAppendingPathComponent:relative]:root;
}
// POSIX mode bits alone do not describe macOS access: an extended ACE
// can grant add/write/delete or permission-changing rights without changing
// those bits. Read ACLs through the already-open nofollow descriptor. Only
// explicitly known non-mutating permissions, denies, and grants to the
// current user's exact UUID can pass; never rely on ACE ordering, group
// membership guesses or inheritance flags to dismiss a possible grant.
// The digest freezes the entire binary ACL, including flags, without
// displaying, persisting or resolving other users' names/ACE payloads.
static NSData *FolderACLSignature(int fd,BOOL *foreignWrite) {
    if(foreignWrite)*foreignWrite=NO;
    errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!acl){
        // Native Darwin reports absent extended ACL as ENOENT/ENOATTR.
        // Actual descriptor/namespace identity is independently checked.
        return (errno==ENOENT||errno==ENOATTR)?[NSData data]:nil;
    }
    NSData *digest=nil;
    if(acl_valid(acl)!=0)goto finished;
    const acl_permset_mask_t readOnly=ACL_READ_DATA|ACL_EXECUTE|ACL_READ_ATTRIBUTES|
        ACL_READ_EXTATTRIBUTES|ACL_READ_SECURITY|ACL_SYNCHRONIZE;
    const acl_permset_mask_t writeRights=ACL_WRITE_DATA|ACL_APPEND_DATA|ACL_DELETE|
        ACL_DELETE_CHILD|ACL_WRITE_ATTRIBUTES|ACL_WRITE_EXTATTRIBUTES|ACL_WRITE_SECURITY|ACL_CHANGE_OWNER;
    BOOL ownerUUIDLoaded=NO;
    uuid_t ownerUUID;
    for(NSUInteger index=0;index<=ACL_MAX_ENTRIES;index++){
        acl_entry_t entry=NULL;errno=0;
        // Darwin's documented integer-index extension returns EINVAL
        // after the last entry. acl_valid already checked the kernel snapshot.
        if(acl_get_entry(acl,(int)index,&entry)!=0){
            if(errno!=EINVAL)goto finished;
            break;
        }
        if(index==ACL_MAX_ENTRIES||!entry)goto finished;
        acl_tag_t tag;acl_permset_mask_t mask=0;
        if(acl_get_tag_type(entry,&tag)!=0||(tag!=ACL_EXTENDED_ALLOW&&tag!=ACL_EXTENDED_DENY)||
           acl_get_permset_mask_np(entry,&mask)!=0||(mask&~(readOnly|writeRights)))goto finished;
        void *principal=acl_get_qualifier(entry);
        if(!principal)goto finished;
        BOOL mutatingGrant=tag==ACL_EXTENDED_ALLOW&&(mask&writeRights)!=0;
        BOOL own=NO;
        if(mutatingGrant){
            if(!ownerUUIDLoaded){
                if(mbr_uid_to_uuid(getuid(),ownerUUID)!=0){acl_free(principal);goto finished;}
                ownerUUIDLoaded=YES;
            }
            own=memcmp(principal,ownerUUID,sizeof ownerUUID)==0;
        }
        acl_free(principal);
        if(mutatingGrant&&!own){if(foreignWrite)*foreignWrite=YES;goto finished;}
    }
    // acl_size and acl_copy_ext export one bounded, zero-initialized,
    // portable binary snapshot. No ACL text or principal is emitted.
    {
        ssize_t size=acl_size(acl);
        if(size<=0||size>65536)goto finished;
        NSMutableData *exported=[NSMutableData dataWithLength:(NSUInteger)size];
        if(!exported||acl_copy_ext(exported.mutableBytes,acl,size)!=size)goto finished;
        unsigned char bytes[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(exported.bytes,(CC_LONG)exported.length,bytes);
        digest=[NSData dataWithBytes:bytes length:sizeof bytes];
        memset(exported.mutableBytes,0,exported.length);
    }
finished:
    acl_free(acl);return digest;
}
static BOOL FolderParentSafe(int fd,NSString **reason){
    struct stat before,after;
    if(fstat(fd,&before)!=0||!S_ISDIR(before.st_mode)||
       (before.st_uid!=getuid()&&before.st_uid!=0)||(before.st_mode&0022)){
        if(reason)*reason=SCBilingual(@"父目录身份不明或可被其他用户写入；不能整体移动。",@"The parent directory has unknown ownership or is other-user-writable; cannot move the whole folder.");
        return NO;
    }
    BOOL foreignWrite=NO;
    NSData *acl=FolderACLSignature(fd,&foreignWrite);
    if(!acl||fstat(fd,&after)!=0||before.st_gid!=after.st_gid||
       ![ObservedIdentity(after) matchesSnapshot:ObservedIdentity(before)]){
        if(reason)*reason=foreignWrite?SCBilingual(@"父目录 ACL 允许其他用户修改路径；不能整体移动。",@"Parent ACL permits another principal to modify the path; cannot move the whole folder."):
            SCBilingual(@"父目录 ACL 无法核验或已变化；不能整体移动。",@"Parent ACL could not be verified or changed; cannot move the whole folder.");
        return NO;
    }
    return YES;
}
static BOOL FolderNode(SCFolderManifest *m,int fd,NSString *relative,NSUInteger depth) {
    if(m.cancelled&&m.cancelled())return FolderFail(m,relative,SCBilingual(@"已取消。",@"Cancelled."));
    if(depth>FolderMaxDepth||m.records.count>=FolderMaxNodes)
        return FolderFail(m,relative,SCBilingual(@"清单超过安全上限（50,000 项或 128 层）。",@"Manifest exceeds the safe limit (50,000 entries or 128 levels)."));
    struct stat st;fsid_t fsid=m.fsid;
    if(fstat(fd,&st)!=0||st.st_dev!=m.device||!Local(fd,&fsid))
        return FolderFail(m,relative,SCBilingual(@"无法核验本地同卷身份。",@"Could not verify local same-volume identity."));
    BOOL directory=S_ISDIR(st.st_mode);
    SCFileIdentity *identity=ObservedIdentity(st);
    if(!identity||st.st_uid!=getuid()||st.st_flags||(!directory&&st.st_nlink!=1)||
       (st.st_mode&0022))
        return FolderFail(m,relative,SCBilingual(@"含非普通、非当前用户、硬链接、标记受限或可被其他用户写入的项目。",@"Contains a non-ordinary, non-owned, multiply linked, flagged or other-user-writable item."));
    BOOL foreignWrite=NO;
    NSData *acl=FolderACLSignature(fd,&foreignWrite);
    if(!acl)return FolderFail(m,relative,foreignWrite?
        SCBilingual(@"扩展 ACL 授予其他用户或组修改、删除或更改权限的权利。",@"Extended ACL grants another user or group modification, deletion or permission-changing rights."):
        SCBilingual(@"无法可靠读取或解释扩展 ACL。",@"Extended ACL could not be reliably read or interpreted."));
    NSString *path=FolderRelativePath(m.source,relative);
    if(!FolderPathAllowed(m.policy,path,directory))
        return FolderFail(m,relative,SCBilingual(@"含受保护、风险用途或关联程序正在运行的项目。",@"Contains a protected, risky-purpose or associated running-app item."));
    if(!OrdinaryLocalMetadata(FolderRelativePath(m.actual,relative)))
        return FolderFail(m,relative,SCBilingual(@"云状态不能确认为本地普通项目。",@"Cloud state cannot be verified as an ordinary local item."));
    if(m.records[relative])return FolderFail(m,relative,SCBilingual(@"清单名称冲突。",@"Manifest name collision."));
    m.records[relative]=@[identity,@(st.st_gid),acl];
    if(!directory){
        if(UINT64_MAX-m.bytes<identity.logicalBytes||UINT64_MAX-m.allocated<identity.allocatedBytes.unsignedLongLongValue)
            return FolderFail(m,relative,SCBilingual(@"大小超出统计上限。",@"Size exceeds the accounting limit."));
        m.bytes+=identity.logicalBytes;m.allocated+=identity.allocatedBytes.unsignedLongLongValue;m.fileCount++;return YES;
    }
    if(relative.length)m.folderCount++;
    // A fresh descriptor of "." is needed: dup(fd) shares the readdir offset
    // with the held source descriptor and could hide descendants on recheck.
    int enumeration=openat(fd,".",dirFlags);
    if(enumeration<0)return FolderFail(m,relative,SCBilingual(@"目录不可读取。",@"Directory is unreadable."));
    struct stat opened;
    if(fstat(enumeration,&opened)!=0||![ObservedIdentity(opened) matchesSnapshot:identity]){
        close(enumeration);return FolderFail(m,relative,SCBilingual(@"目录身份变化。",@"Directory identity changed."));
    }
    DIR *stream=fdopendir(enumeration);
    if(!stream){close(enumeration);return FolderFail(m,relative,SCBilingual(@"目录不可枚举。",@"Directory cannot be enumerated."));}
    BOOL ok=YES;
    for(;;)@autoreleasepool{
        if(m.cancelled&&m.cancelled()){ok=FolderFail(m,relative,SCBilingual(@"已取消。",@"Cancelled."));break;}
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){if(errno)ok=FolderFail(m,relative,SCBilingual(@"目录枚举失败。",@"Directory enumeration failed."));break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        NSString *name=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)];
        if(!ValidComponent(name)){ok=FolderFail(m,relative,SCBilingual(@"含无法安全显示的名称。",@"Contains a name that cannot be safely displayed."));break;}
        NSString *child=relative.length?[relative stringByAppendingPathComponent:name]:name;
        struct stat named,current;
        if(fstatat(fd,entry->d_name,&named,AT_SYMLINK_NOFOLLOW)!=0||named.st_dev!=m.device||
           (!S_ISREG(named.st_mode)&&!S_ISDIR(named.st_mode))){
            ok=FolderFail(m,child,SCBilingual(@"含不可读取项目、链接、特殊文件或挂载点。",@"Contains an unreadable entry, link, special file or mount point."));break;
        }
        // Confirm the filesystem spelling before relying on a string path.
        // Do not reconstruct names with a different Unicode byte sequence.
        const char *encoded=name.fileSystemRepresentation;
        if(!encoded||strcmp(encoded,entry->d_name)){
            ok=FolderFail(m,child,SCBilingual(@"文件名无法无损复核。",@"File name cannot be verified losslessly."));break;
        }
        // Policy and cloud metadata checks happen before opening a regular
        // child read-only, to avoid opening a protected or cloud-only object.
        if(!FolderPathAllowed(m.policy,FolderRelativePath(m.source,child),S_ISDIR(named.st_mode))||
           !OrdinaryLocalMetadata(FolderRelativePath(m.actual,child))||named.st_uid!=getuid()||
           named.st_flags||(!S_ISDIR(named.st_mode)&&named.st_nlink!=1)){
            ok=FolderFail(m,child,SCBilingual(@"含受保护、非本地、关联程序运行中或身份受限的内容。",@"Contains protected, non-local, associated running-app or identity-restricted content."));break;
        }
        int childFD=openat(fd,entry->d_name,S_ISDIR(named.st_mode)?dirFlags:O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
        SCFileIdentity *original=ObservedIdentity(named);
        if(childFD<0||!original||!Bound(fd,entry->d_name,childFD)||fstat(childFD,&current)!=0||
           current.st_gid!=named.st_gid||![ObservedIdentity(current) matchesSnapshot:original]){
            if(childFD>=0)close(childFD);
            ok=FolderFail(m,child,SCBilingual(@"项目不可读取或身份已变。",@"Entry is unreadable or its identity changed."));break;
        }
        ok=FolderNode(m,childFD,child,depth+1);
        struct stat final;
        if(ok){
            NSData *currentACL=FolderACLSignature(childFD,NULL);
            if(!currentACL||![currentACL isEqual:m.records[child][2]]||!Bound(fd,entry->d_name,childFD)||
               fstat(childFD,&final)!=0||final.st_gid!=named.st_gid||![ObservedIdentity(final) matchesSnapshot:original])
                ok=FolderFail(m,child,SCBilingual(@"子项目身份或 ACL 在复核中变化。",@"A descendant's identity or ACL changed during review."));
        }
        close(childFD);if(!ok)break;
    }
    closedir(stream);
    struct stat after;
    if(ok){
        NSData *currentACL=FolderACLSignature(fd,NULL);
        if(!currentACL||![currentACL isEqual:acl]||fstat(fd,&after)!=0||after.st_gid!=st.st_gid||
           ![ObservedIdentity(after) matchesSnapshot:identity])
            ok=FolderFail(m,relative,SCBilingual(@"目录身份或 ACL 在复核中变化。",@"Directory identity or ACL changed during review."));
    }
    return ok;
}
static SCFolderManifest *ReadFolderManifest(int fd,NSString *source,NSString *actual,
        NSArray *protections,BOOL (^cancelled)(void)) {
    SCFolderManifest *m=[SCFolderManifest new];m.source=source;m.actual=actual;m.cancelled=cancelled;
    m.policy=FolderPolicy(protections);m.records=[NSMutableDictionary dictionary];
    struct stat st;struct statfs fs;
    if(!m.policy||!ProtectionSnapshotMatches(protections)||!OrdinaryFolderRoot(source,m.policy)||
       fstat(fd,&st)!=0||!S_ISDIR(st.st_mode)||fstatfs(fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL)||
       (fs.f_flags&MNT_RDONLY)
#ifdef MNT_IGNORE_OWNERSHIP
       ||(fs.f_flags&MNT_IGNORE_OWNERSHIP)
#endif
       ){
        FolderFail(m,@"",SCBilingual(@"所选路径不是可复核的普通目录根。",@"The selected path is not a reviewable ordinary folder root."));return m;
    }
    m.device=st.st_dev;m.fsid=fs.f_fsid;
    m.policy.running=ObservedRunningBundleIDs();m.policy.processes=ExpandedProcessNames();
    if(!FolderNode(m,fd,@"",0)||!ProtectionSnapshotMatches(protections)){
        if(!m.error)FolderFail(m,@"",SCBilingual(@"保护配置已变化。",@"Protection settings changed."));
    }
    return m;
}
static BOOL FolderManifestMatches(NSDictionary *expected,NSDictionary *actual,BOOL rootMoved) {
    if(!expected||expected.count!=actual.count)return NO;
    for(NSString *key in expected){
        NSArray *a=expected[key],*b=actual[key];
        if(a.count!=3||b.count!=3||![a[1] isEqual:b[1]]||![a[2] isEqual:b[2]])return NO;
        SCFileIdentity *left=a[0],*right=b[0];
        // A same-volume system rename changes the root directory ctime.
        // Descendants must still match the full reviewed metadata identities.
        if(rootMoved&&!key.length){
            if(![left isSameFileAsIdentity:right]||left.mode!=right.mode||
               left.ownerUID!=right.ownerUID||left.fileFlags!=right.fileFlags||
               left.linkCount!=right.linkCount||left.fileKind!=right.fileKind||
               left.logicalBytes!=right.logicalBytes||
               !SCFileTimestampEqual(left.modificationTime,right.modificationTime)||
               left.hasBirthTime!=right.hasBirthTime||
               (left.hasBirthTime&&!SCFileTimestampEqual(left.birthTime,right.birthTime)))return NO;
        }else if(![left matchesSnapshot:right])return NO;
    }
    return YES;
}
static BOOL OpenFolderRoot(NSString *path,OpenFile *out,struct stat *st,NSString **reason) {
    NSString *parent=path.stringByDeletingLastPathComponent,*name=path.lastPathComponent;
    if(!ValidComponent(name)||[path isEqual:parent])return NO;
    OpenFile f={OpenDirectory(parent),-1};
    if(f.dir>=0&&FolderParentSafe(f.dir,reason))f.fd=openat(f.dir,name.fileSystemRepresentation,dirFlags);
    BOOL ok=f.fd>=0&&fstat(f.fd,st)==0&&S_ISDIR(st->st_mode)&&Bound(f.dir,name.fileSystemRepresentation,f.fd)&&
        SameFS(f.dir,f.fd)&&DirectoryBound(f.dir,parent);
    if(ok){*out=f;return YES;}ReleaseFile(f);return NO;
}
static BOOL FolderReviewCurrent(NSDictionary *row,NSArray *protections,BOOL (^cancelled)(void),OpenFile *held,NSString **reason) {
    if(!Issued(row)||![row[@"preview"] boolValue]||!ProtectionSnapshotMatches(protections))return NO;
    SCObservation *observation=row[@"observation"];
    if(!observation.folderManifest)return NO;
    NSString *path=row[@"path"];
    OpenFile f;struct stat st;
    if(!OpenFolderRoot(path,&f,&st,reason)){
        if(!*reason)*reason=SCBilingual(@"目录身份不可确认、不可读取或跨卷。",@"Folder identity is unverified, unreadable or cross-volume.");return NO;
    }
    SCFolderManifest *m=ReadFolderManifest(f.fd,path,path,protections,cancelled);
    struct stat final;
    BOOL ok=!m.error&&FolderManifestMatches(observation.folderManifest,m.records,NO)&&
        DirectoryBound(f.dir,path.stringByDeletingLastPathComponent)&&Bound(f.dir,path.lastPathComponent.fileSystemRepresentation,f.fd)&&
        FolderParentSafe(f.dir,reason)&&fstat(f.fd,&final)==0&&[ObservedIdentity(final) matchesSnapshot:row[@"identity"]]&&
        !(cancelled&&cancelled());
    if(ok&&held){*held=f;return YES;}
    ReleaseFile(f);
    if(!ok&&!*reason)*reason=m.error?:SCBilingual(@"目录或后代自扫描以来变化，请重新核对。",@"The folder or a descendant changed since scanning; review again.");
    return ok;
}
static BOOL FolderContentsMatchAfterMove(NSDictionary *row,int fd,NSString *path,NSArray *protections,BOOL (^cancelled)(void)) {
    SCObservation *observation=row[@"observation"];
    SCFolderManifest *m=ReadFolderManifest(fd,row[@"path"],path,protections,cancelled);
    struct stat held,named;
    return !m.error&&FolderManifestMatches(observation.folderManifest,m.records,YES)&&
        fstat(fd,&held)==0&&lstat(path.fileSystemRepresentation,&named)==0&&
        held.st_dev==named.st_dev&&held.st_ino==named.st_ino&&S_ISDIR(named.st_mode)&&named.st_uid==getuid();
}
