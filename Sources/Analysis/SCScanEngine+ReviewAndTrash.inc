static NSData *FolderACLSignature(int fd,BOOL *foreignWrite);
static BOOL FolderParentSafe(int fd,NSString **reason);
static BOOL FolderReviewCurrent(NSDictionary *row,NSArray *protections,BOOL (^cancelled)(void),OpenFile *held,NSString **reason);
static BOOL FolderContentsMatchAfterMove(NSDictionary *row,int fd,NSString *path,NSArray *protections,BOOL (^cancelled)(void));
NSDictionary *SCFreezeObservedRow(NSDictionary *row,NSArray *protections,NSString **reason){
    if(!Issued(row)||![row[@"preview"] isEqual:@YES]){
        *reason=SCBilingual(@"不是本次扫描可操作的原始文件记录。",@"This is not an actionable original file record from this scan.");return nil;
    }
    NSString *path=row[@"path"],*home=SCCurrentHome();
    if([row[@"identity"] fileKind]==SCFileKindDirectory) {
        SCObservation *observation=row[@"observation"];
        if(!observation.folderManifest||!home||SystemProtected(path,home,UserTemporaryDirectory())||
           SCOriginalIsProtected(path,protections)||!ProtectionSnapshotMatches(protections)){
            *reason=SCBilingual(@"整目录的保护或原始清单无法核验。",@"The whole-folder protection or original manifest could not be verified.");return nil;
        }
        return row;
    }
    if(!home||SystemProtected(path,home,UserTemporaryDirectory())||
       !OrdinaryLocalMetadata(path)||SCPathIsProtected(path,protections)||ProtectedRule(@{@"id":row[@"rule"],@"bundle":row[@"bundle"]},protections)){
        *reason=SCBilingual(@"系统或用户保护、云端或未知本地状态禁止清理。",@"System or user protection, cloud or unknown local status prevents cleanup.");return nil;
    }
    if(ProtectedRule(@{@"id":row[@"baseRule"]?:@"",@"bundle":row[@"baseBundle"]?:@""},protections)){*reason=SCBilingual(@"用户保护禁止清理。",@"User protection prevents cleanup.");return nil;}
    if([row[@"legacyRule"] length]){
        for(NSString *entry in protections)if([entry caseInsensitiveCompare:row[@"legacyRule"]]==NSOrderedSame){
            *reason=SCBilingual(@"用户保护禁止清理。",@"User protection prevents cleanup.");return nil;
        }
    }
    NSDictionary *expanded=ExpandedRuleForRow(row);
    if(expanded&&![row[@"personal"] boolValue]&&!ExpandedInactive(expanded,ObservedRunningBundleIDs(),ExpandedProcessNames())){*reason=SCBilingual(@"关联进程正在运行或状态未知。",@"Associated process is running or its state is unknown.");return nil;}
    return row;
}
BOOL SCScanRowReview(NSDictionary *row,NSArray *protections,SCCancellationToken *token,NSString **reason) {
    if(token.cancelled){*reason=SCBilingual(@"已取消。",@"Cancelled.");return NO;}
    if(!SCFreezeObservedRow(row,protections,reason))return NO;
    if([row[@"identity"] fileKind]==SCFileKindDirectory)
        return FolderReviewCurrent(row,protections,^BOOL{return token.cancelled;},NULL,reason);
    NSString *bundle=row[@"bundle"];
    if(bundle.length&&[ObservedRunningBundleIDs() containsObject:bundle.lowercaseString]){
        *reason=SCBilingual(@"关联应用正在运行。",@"The associated app is running.");return NO;
    }
    OpenFile f;if(!OpenObserved(row,protections,YES,&f)){
        *reason=SCBilingual(@"文件不可读取、保护已变或身份无法确认。",@"The file is unreadable, its protection changed, or identity could not be verified.");return NO;
    }
    ReleaseFile(f);return YES;
}
BOOL SCScanRowCanTrashWithToken(NSDictionary *row,NSArray *protections,SCCancellationToken *token) {
    NSString *reason=nil;return SCScanRowReview(row,protections,token,&reason);
}
BOOL SCScanRowCanTrash(NSDictionary *row,NSArray *protections) {
    return SCScanRowCanTrashWithToken(row,protections,nil);
}

#if !defined(SC_SCAN_TESTING) && !defined(SC_TRASH_TESTING)
// Keep the verified source open across Finder's path-based Trash operation.
NSString *SCMoveReviewedFile(NSDictionary *row,NSArray *protections,NSString *batch,BOOL (^cancelled)(void),NSString **detail,BOOL *indexed) {
    *indexed=NO;
    NSString *path=row[@"path"];
    BOOL directory=[row[@"identity"] fileKind]==SCFileKindDirectory;
    NSURL *source=[NSURL fileURLWithPath:path isDirectory:directory], *destination=nil;
    NSError *error=nil;
    OpenFile f;
    if(!SCFreezeObservedRow(row,protections,detail)||
       !(directory?FolderReviewCurrent(row,protections,cancelled,&f,detail):OpenObserved(row,protections,YES,&f))){
        if(!*detail)*detail=SCBilingual(@"关联应用正在运行、保护已变化或文件无法复核。",@"The associated app is running, protection has changed, or the file cannot be verified.");return @"stale";
    }
    @try {
        if(flock(f.fd,LOCK_EX|LOCK_NB)!=0){
            *detail=SCBilingual(@"文件被锁定或无法取得锁，跳过。",@"The file is locked or cannot be locked; skipped.");return @"stale";
        }
        NSString *bundle=row[@"bundle"];
        if(bundle.length&&[ObservedRunningBundleIDs() containsObject:bundle.lowercaseString]){
            *detail=SCBilingual(@"关联应用正在运行。",@"The associated app is running.");return @"stale";
        }
        // The folder review above traversed every descendant using the held
        // source descriptor. Revalidate its root binding after acquiring the
        // advisory lock and immediately before the path-based system call.
        struct stat currentRoot;
        BOOL stable=directory?(DirectoryBound(f.dir,path.stringByDeletingLastPathComponent)&&
            Bound(f.dir,path.lastPathComponent.fileSystemRepresentation,f.fd)&&SameFS(f.dir,f.fd)&&
            fstat(f.fd,&currentRoot)==0&&[ObservedIdentity(currentRoot) matchesSnapshot:row[@"identity"]]):FileStable(f,row);
        if(directory&&stable){
            SCObservation *observation=row[@"observation"];
            NSData *acl=FolderACLSignature(f.fd,NULL);
            if(!acl||![acl isEqual:observation.folderManifest[@""][2]]){
                *detail=SCBilingual(@"整目录的扩展 ACL 已变化或无法复核。",@"The whole folder's extended ACL changed or could not be verified.");
                stable=NO;
            }else stable=FolderParentSafe(f.dir,detail)&&fstat(f.fd,&currentRoot)==0&&
                [ObservedIdentity(currentRoot) matchesSnapshot:row[@"identity"]];
        }
        if(!ProtectionSnapshotMatches(protections)||!stable){
            if(!*detail)*detail=SCBilingual(@"文件或保护已变化。",@"The file or protection has changed.");return @"stale";
        }
        if(cancelled()){*detail=SCBilingual(@"已取消。",@"Cancelled.");return @"cancelled";}
        // Check the full pathname once more after the slower preferences and
        // process checks. The OS does not provide an atomic compare-and-trash.
        struct stat named;
        if(lstat(path.fileSystemRepresentation,&named)!=0||![ObservedIdentity(named) matchesSnapshot:row[@"identity"]]){
            *detail=SCBilingual(@"原路径已变化。",@"The original path has changed.");return @"stale";
        }
        BOOL moved=[NSFileManager.defaultManager trashItemAtURL:source resultingItemURL:&destination error:&error];
        struct stat old,current,post;
        BOOL gone=fstatat(f.dir,[row[@"name"] fileSystemRepresentation],&current,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
        if(moved&&gone&&destination.isFileURL&&destination.path.length&&fstat(f.fd,&old)==0&&
           lstat(destination.path.fileSystemRepresentation,&post)==0&&(directory?S_ISDIR(post.st_mode):S_ISREG(post.st_mode))&&
           old.st_dev==post.st_dev&&old.st_ino==post.st_ino&&post.st_uid==getuid()&&
           (!directory||FolderContentsMatchAfterMove(row,f.fd,destination.path,protections,^BOOL{return NO;}))){
            *indexed=SCRecoveryRecord(source.path,destination.path,batch);
            if(!*indexed){
                *detail=SCBilingual(@"文件已移入废纸篓，但未保存原位置，后续移动已停止。请在 Finder 中检查。",@"Moved to Trash, but the original location could not be saved. Further moves stopped. Check Finder.");
                return @"moved";
            }
            *detail=SCBilingual(@"可在 Finder 废纸篓中恢复。",@"You can restore it from the Trash in Finder.");return @"moved";
        }
        if(!moved&&(directory?FolderReviewCurrent(row,protections,^BOOL{return NO;},NULL,detail):FileStable(f,row))){
            *detail=error.localizedDescription?:SCBilingual(@"系统拒绝移动，原文件仍在。",@"The system refused the move; the original file remains.");return @"failed";
        }
        *detail=SCBilingual(@"无法确认移动结果，已停止。请检查原位置和废纸篓。",@"The move result could not be confirmed. Check the original location and Trash.");return @"uncertain";
    } @catch(NSException *exception) {
        (void)exception;
        *detail=SCBilingual(@"系统移动时发生异常，已停止。请检查原位置和废纸篓。",@"An exception occurred during the move. Check the original location and Trash.");return @"uncertain";
    } @finally { ReleaseFile(f); }
}
#endif
