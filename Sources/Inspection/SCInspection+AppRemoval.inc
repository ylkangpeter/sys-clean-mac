static BOOL SCIActionStatOK(const struct stat *st,BOOL directory){
    if(st->st_uid!=geteuid()||(st->st_mode&(S_IWGRP|S_IWOTH|S_ISUID|S_ISGID))||
       (st->st_flags&(UF_IMMUTABLE|SF_IMMUTABLE|UF_APPEND|SF_APPEND)))return NO;
#ifdef SF_RESTRICTED
    if(st->st_flags&SF_RESTRICTED)return NO;
#endif
    return directory?S_ISDIR(st->st_mode):(S_ISREG(st->st_mode)&&st->st_nlink==1);
}
static BOOL SCIActionNoACL(int fd){
    errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!acl)return errno==ENOATTR;
    acl_entry_t entry=NULL;errno=0;
    int result=acl_get_entry(acl,ACL_FIRST_ENTRY,&entry),error=errno;
    acl_free(acl);
    // A valid freshly returned ACL with no valid first entry is empty.
    // Any actual ACL entry or unexpected error is a refusal.
    return result==-1&&error==EINVAL;
}
static NSArray *SCIActionStat(const struct stat *st){
    return @[@((uint64_t)st->st_dev),@((uint64_t)st->st_ino),@((uint64_t)st->st_size),
      @((uint64_t)st->st_mode),@((uint64_t)st->st_uid),@((uint64_t)st->st_nlink),@((uint64_t)st->st_flags),
      @(st->st_mtimespec.tv_sec),@(st->st_mtimespec.tv_nsec),@(st->st_ctimespec.tv_sec),@(st->st_ctimespec.tv_nsec)];
}
static BOOL SCIActionTree(int fd,NSString *path,NSString *root,NSArray *protect,NSMutableDictionary *fingerprint,NSUInteger depth,SCCancellationToken *token){
    if(token.isCancelled||depth>20||fingerprint.count>=10000)return NO;
    struct stat parent;
    if(fstat(fd,&parent)!=0||!SCIActionStatOK(&parent,YES)||!SCIActionNoACL(fd))return NO;
    DIR *stream=SCIStream(fd,path,nil);if(!stream)return NO;
    BOOL ok=YES;
    while(ok&&!token.isCancelled){
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){if(errno)ok=NO;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        if(fingerprint.count>=10000){ok=NO;break;}
        NSString *name=SCIName(entry);if(!name){ok=NO;break;}
        NSString *childPath=[path stringByAppendingPathComponent:name];
        if(SCIProtected(childPath,protect)||[@[@"app",@"appex",@"xpc",@"kext",@"systemextension"] containsObject:name.pathExtension.lowercaseString]||
           [@[@"LoginItems",@"LaunchAgents",@"LaunchDaemons",@"PrivilegedHelperTools",@"SystemExtensions"] containsObject:name]){
            ok=NO;break;
        }
        struct stat st,again;
        if(fstatat(fd,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)!=0||st.st_dev!=parent.st_dev||
           !SCIActionStatOK(&st,S_ISDIR(st.st_mode))){ok=NO;break;}
        NSString *relative=[childPath substringFromIndex:root.length+1];
        fingerprint[relative]=SCIActionStat(&st);
        if(S_ISDIR(st.st_mode)){
            int child=SCIOpenDirectoryChild(fd,name,childPath,protect,YES,nil,NO);
            if(child<0){ok=NO;break;}
            ok=SCIActionTree(child,childPath,root,protect,fingerprint,depth+1,token)&&SCIBinding(fd,name,child);
            if(close(child)!=0)ok=NO;
        }else{
            int child=openat(fd,name.fileSystemRepresentation,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
            struct stat check;
            if(child<0){ok=NO;break;}
            ok=fstat(child,&check)==0&&SCISameSnapshot(&st,&check)&&SCIActionNoACL(child);
            if(close(child)!=0)ok=NO;
        }
        if(fstatat(fd,name.fileSystemRepresentation,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameSnapshot(&st,&again))ok=NO;
    }
    if(closedir(stream)!=0)ok=NO;
    struct stat after;
    return ok&&!token.isCancelled&&fstat(fd,&after)==0&&SCISameSnapshot(&parent,&after);
}
NSDictionary *SCInspectionUserAppFingerprint(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token){
    if(token.isCancelled||![row[@"category"] isEqual:SCCategoryApplication])return nil;
    NSString *home=SCIHome(nil);if(!home)return nil;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return nil;
    NSString *path=row[@"path"],*root=[home stringByAppendingPathComponent:@"Applications"];
    NSDictionary *fresh=SCIUserAppRow(path,home,protect,token);
    if(!fresh||![fresh[@"bundleID"] isEqual:row[@"bundleID"]]||
       ![fresh[@"inspectionDevice"] isEqual:row[@"inspectionDevice"]]||
       ![fresh[@"inspectionInode"] isEqual:row[@"inspectionInode"]]||
       ![fresh[@"inspectionOwner"] isEqual:row[@"inspectionOwner"]])return nil;
    int fd=SCIOpenRoot(root,protect,nil,NO);if(fd<0)return nil;
    int app=SCIOpenDirectoryChild(fd,path.lastPathComponent,path,protect,YES,nil,NO);
    NSMutableDictionary *fingerprint=[NSMutableDictionary dictionary];
    BOOL ok=NO;struct stat st;
    if(app>=0){
        ok=fstat(app,&st)==0&&SCIRowIdentity(row,&st)&&SCIActionStatOK(&st,YES);
        if(ok){fingerprint[@""]=SCIActionStat(&st);
            ok=SCIActionTree(app,path,path,protect,fingerprint,0,token)&&SCIBinding(fd,path.lastPathComponent,app)&&SCIRootStable(fd,root,protect,nil);}
        if(close(app)!=0)ok=NO;
    }
    if(close(fd)!=0)ok=NO;
    return ok&&!token.isCancelled?[fingerprint copy]:nil;
}
NSString *SCInspectionMoveConfirmedAppToTrash(NSDictionary *row,NSArray<NSString *> *protections,NSDictionary *fingerprint,SCCancellationToken *token){
    NSString *home=SCIHome(nil);if(!home||token.isCancelled||!SCManagementAllowsOrdinaryMigration(token)||!SCInspectionVersionRemovalAllowed(row,protections,token))return @"inspection.actions.refused";
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return @"inspection.actions.refused";
    NSString *path=row[@"path"],*root=[home stringByAppendingPathComponent:@"Applications"];
    if(![path isKindOfClass:NSString.class]||![path.stringByDeletingLastPathComponent isEqual:root]||
       ![SCInspectionUserAppFingerprint(row,protections,token) isEqual:fingerprint])return @"inspection.actions.refused";
    NSString *trash=[home stringByAppendingPathComponent:@".Trash"];
    NSArray *trashPolicy=SCIFixedInventoryPolicy(protect,trash);
    int parent=SCIOpenRoot(root,protect,nil,NO),destination=SCIOpenRoot(trash,trashPolicy,nil,NO);
    int app=parent>=0?SCIOpenDirectoryChild(parent,path.lastPathComponent,path,protect,YES,nil,NO):-1;
    NSString *outcome=@"inspection.actions.refused";
    struct stat source={0},dest={0},post={0},gone={0};
    if(parent>=0&&destination>=0&&app>=0&&fstat(app,&source)==0&&fstat(destination,&dest)==0&&
       SCIRowIdentity(row,&source)&&SCIActionStatOK(&source,YES)&&dest.st_uid==geteuid()&&!(dest.st_mode&0077)&&
       dest.st_dev==source.st_dev&&SCIActionNoACL(destination)&&SCIBinding(parent,path.lastPathComponent,app)&&
       SCIRootStable(parent,root,protect,nil)&&SCIRootStable(destination,trash,trashPolicy,nil)&&
       [SCInspectionUserAppFingerprint(row,protections,token) isEqual:fingerprint]&&!token.isCancelled){
        NSURL *result=nil;
        // Native Trash still resolves a pathname, not an atomic compare and
        // move. Hold source and destination descriptors, verify final identity,
        // stop on any uncertainty, absolutely never retry or unlink.
#ifdef SC_TRASH_TESTING
        BOOL moved=NO;
#else
        BOOL moved=[[NSFileManager defaultManager] trashItemAtURL:[NSURL fileURLWithPath:path] resultingItemURL:&result error:NULL];
#endif
        outcome=@"inspection.actions.uncertain";
        if(moved&&result.isFileURL&&[result.path.stringByDeletingLastPathComponent isEqual:trash]&&SCIComponent(result.path.lastPathComponent)&&
           SCIRootStable(parent,root,protect,nil)&&SCIRootStable(destination,trash,trashPolicy,nil)&&
           fstatat(parent,path.lastPathComponent.fileSystemRepresentation,&gone,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT&&
           fstatat(destination,result.path.lastPathComponent.fileSystemRepresentation,&post,AT_SYMLINK_NOFOLLOW)==0&&
           SCISameIdentity(&source,&post)&&fstat(app,&gone)==0&&SCISameIdentity(&source,&gone))
        {
#ifndef SC_TRASH_TESTING
            outcome=SCRecoveryRecord(path,result.path,NSUUID.UUID.UUIDString)?@"inspection.actions.trashed":@"inspection.actions.unindexed";
#endif
        }
    }
    if(app>=0)close(app);if(destination>=0)close(destination);if(parent>=0)close(parent);
    return outcome;
}
