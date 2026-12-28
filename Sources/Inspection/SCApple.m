#import "SCScanEngine.h"
#import "SCLanguage.h"
#import "SCApple.h"
#import "SCStorage.h"
#include <sys/stat.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <math.h>
#include <string.h>

// All actions are selected from this table, never from URLs supplied by a row.
static NSDictionary *SCATools(void) {
    return @{@"storage":@"x-apple.systempreferences:com.apple.preference.general?Storage",
             @"timeMachine":@"x-apple.systempreferences:com.apple.prefs.backup",
             @"privacy":@"x-apple.systempreferences:com.apple.preference.security?Privacy",
             @"disk":@"/System/Applications/Utilities/Disk Utility.app",
             @"activity":@"/System/Applications/Utilities/Activity Monitor.app",
             @"system":@"/System/Applications/Utilities/System Information.app",
             @"icloud":@"x-apple.systempreferences:com.apple.preferences.AppleIDPrefPane",
             @"photos":@"/System/Applications/Photos.app"};
}
static NSDictionary *SCARow(NSString *name, NSString *category, NSString *path, NSNumber *bytes, NSString *status, NSString *detail, NSString *action) {
    NSMutableDictionary *r=[@{@"name":name?:@"",@"category":category?:@"",@"path":path?:@"",@"status":status?:@"",@"detail":detail?:@""} mutableCopy];
    if(bytes)r[@"bytes"]=bytes;
    if(action)r[@"appleAction"]=action;
    return r;
}
static BOOL SCAUnder(NSString *path, NSString *root) {
    NSArray *a=path.stringByStandardizingPath.pathComponents,*b=root.stringByStandardizingPath.pathComponents;
    if(a.count<b.count)return NO;
    for(NSUInteger i=0;i<b.count;i++)if([a[i] caseInsensitiveCompare:b[i]]!=NSOrderedSame)return NO;
    return YES;
}
static BOOL SCAProtected(NSString *path, NSArray *protections, NSString *home) {
    if(![protections isKindOfClass:NSArray.class])return YES;
    for(id p in protections){
        if(![p isKindOfClass:NSString.class])return YES;
        NSString *s=p;
        if([s hasPrefix:@"~/"])s=[home stringByAppendingPathComponent:[s substringFromIndex:2]];
        if([s hasPrefix:@"/"] && (SCAUnder(path,s)||SCAUnder(s,path)))return YES;
        if(![s hasPrefix:@"/"] && ![s containsString:@":"])return YES;
    }
    return NO;
}
// Read-only metadata traversal. Open every path component without following links.
// APFS firmlinks at the selected root's ancestors are permitted, but traversal
// never crosses the selected directory's local volume. A scan is not a snapshot.
enum { SCAMaxNodes=250000, SCAMaxDepth=96, SCAMaxInventoryRows=500 };
static BOOL SCASame(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&
      (a->st_mode&S_IFMT)==(b->st_mode&S_IFMT);
}
// Validate lexical absolute paths without Foundation's Darwin-specific
// /private aliases or filesystem-dependent normalization. Components are
// subsequently opened nofollow and independently bound by descriptors.
static BOOL SCAAbsoluteLexical(NSString *path){
    if(![path isKindOfClass:NSString.class]||![path hasPrefix:@"/"]||path.length>=PATH_MAX)return NO;
    if([path isEqual:@"/"])return YES;
    NSArray *parts=[path componentsSeparatedByString:@"/"];
    for(NSUInteger i=1;i<parts.count;i++){
        NSString *part=parts[i];
        if(!part.length||[part isEqual:@"."]||[part isEqual:@".."])return NO;
        for(NSUInteger j=0;j<part.length;j++)if([part characterAtIndex:j]==0)return NO;
    }
    const char *raw=path.fileSystemRepresentation;return raw&&strlen(raw)<PATH_MAX;
}
static int SCAOpenDirectory(NSString *path,struct stat *out) {
    if(!SCAAbsoluteLexical(path)){errno=EINVAL;return -1;}
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    NSArray *parts=[path componentsSeparatedByString:@"/"];
    if([path isEqual:@"/"])parts=@[@""];
    for(NSUInteger i=1;i<parts.count;i++){
        NSString *name=parts[i];struct stat listed,opened;
        if(fstatat(fd,name.fileSystemRepresentation,&listed,AT_SYMLINK_NOFOLLOW)){int e=errno;close(fd);errno=e;return -1;}
        if(!S_ISDIR(listed.st_mode)){close(fd);errno=ENOTDIR;return -1;}
        int child=openat(fd,name.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(child<0){int e=errno;close(fd);errno=e;return -1;}
        if(fstat(child,&opened)||!SCASame(&listed,&opened)){close(child);close(fd);errno=ESTALE;return -1;}
        close(fd);fd=child;
    }
    struct stat st;struct statfs fs;
    if(fstat(fd,&st)||fstatfs(fd,&fs)||!(fs.f_flags&MNT_LOCAL)){close(fd);errno=EACCES;return -1;}
    if(out)*out=st;
    return fd;
}
static BOOL SCABinding(NSString *path,const struct stat *before) {
    struct stat now;int fd=SCAOpenDirectory(path,&now);if(fd<0)return NO;
    close(fd);return SCASame(before,&now);
}
typedef struct { uint64_t logical,allocated,files; NSUInteger visited; BOOL partial; } SCAStats;
static NSString *SCAFileKind(const char *name){
    NSString *file=[NSString stringWithUTF8String:name],*ext=file.pathExtension.lowercaseString?:@"";
    if([@[@"jpg",@"jpeg",@"png",@"heic",@"heif",@"gif",@"tiff",@"tif",@"raw",@"dng",@"webp",@"bmp"] containsObject:ext])return @"image";
    if([@[@"mov",@"mp4",@"m4v",@"avi",@"mkv",@"mpeg",@"mpg",@"webm"] containsObject:ext])return @"video";
    if([@[@"mp3",@"wav",@"m4a",@"aac",@"aiff",@"flac",@"ogg"] containsObject:ext])return @"audio";
    if([ext isEqual:@"pdf"]||[@[@"doc",@"docx",@"xls",@"xlsx",@"ppt",@"pptx",@"txt",@"rtf",@"pages",@"numbers",@"key"] containsObject:ext])return @"document";
    if([@[@"zip",@"tar",@"gz",@"7z",@"rar",@"dmg"] containsObject:ext])return @"archive";
    return @"other";
}
static void SCAScanDirectory(int fd,dev_t dev,NSUInteger depth,SCAStats *s,NSMutableSet *hardlinks,NSMutableDictionary *groups,SCCancellationToken *token) {
    DIR *dir=fdopendir(fd);if(!dir){close(fd);s->partial=YES;return;}
    while(!token.cancelled&&s->visited<SCAMaxNodes){
        @autoreleasepool {
            errno=0;struct dirent *entry=readdir(dir);if(!entry){if(errno)s->partial=YES;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            s->visited++;struct stat st;
            if(fstatat(dirfd(dir),entry->d_name,&st,AT_SYMLINK_NOFOLLOW)||st.st_dev!=dev){s->partial=YES;continue;}
            if(S_ISDIR(st.st_mode)){
                if(depth>=SCAMaxDepth){s->partial=YES;continue;}
                int child=openat(dirfd(dir),entry->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
                struct stat opened;
                if(child<0||fstat(child,&opened)||!SCASame(&st,&opened)){
                    if(child>=0)close(child);s->partial=YES;continue;
                }
                SCAScanDirectory(child,dev,depth+1,s,hardlinks,groups,token);
                struct stat after;
                if(fstatat(dirfd(dir),entry->d_name,&after,AT_SYMLINK_NOFOLLOW)||!SCASame(&st,&after))s->partial=YES;
            }else if(S_ISREG(st.st_mode)){
                if(st.st_nlink>1){
                    NSNumber *inode=@((uint64_t)st.st_ino);
                    if([hardlinks containsObject:inode])continue;[hardlinks addObject:inode];
                }
                if(st.st_size<0||st.st_blocks<0||(uint64_t)st.st_blocks>UINT64_MAX/512||
                   (uint64_t)st.st_size>UINT64_MAX-s->logical||(uint64_t)st.st_blocks*512>UINT64_MAX-s->allocated){s->partial=YES;continue;}
                s->logical+=(uint64_t)st.st_size;s->allocated+=(uint64_t)st.st_blocks*512;s->files++;
                NSString *kind=SCAFileKind(entry->d_name);NSDictionary *before=groups[kind];
                groups[kind]=@{@"logical":@([before[@"logical"] unsignedLongLongValue]+(uint64_t)st.st_size),
                  @"allocated":@([before[@"allocated"] unsignedLongLongValue]+(uint64_t)st.st_blocks*512),@"files":@([before[@"files"] unsignedLongLongValue]+1)};
            }else if(!S_ISLNK(st.st_mode))s->partial=YES; // links are never followed or counted
        }
    }
    if(token.cancelled||s->visited>=SCAMaxNodes)s->partial=YES;
    closedir(dir);
}
static NSDictionary *SCAMeasure(NSString *path,SCCancellationToken *token,struct stat *result) {
    struct stat st;int fd=SCAOpenDirectory(path,&st);if(fd<0)return nil;
    SCAStats value={0};
    NSMutableDictionary *groups=[NSMutableDictionary dictionary];
    SCAScanDirectory(fd,st.st_dev,0,&value,[NSMutableSet set],groups,token);
    if(!SCABinding(path,&st)){errno=ESTALE;return nil;} // root no longer binds
    if(result)*result=st;
    return @{@"logical":@(value.logical),@"allocated":@(value.allocated),@"files":@(value.files),@"partial":@(value.partial),@"groups":groups};
}
static NSString *SCAMeasureDetails(NSDictionary *stats) {
    return [NSString stringWithFormat:SCBilingual(@"普通文件 %@ 个；逻辑与本地分配大小是观察值，不等于可释放空间。按行统计可能重叠；链接不跟随。",@"%@ ordinary files. Logical and local allocated sizes are observations, not reclaimable space. Rows may overlap; links are not followed."),stats[@"files"]];
}
static void SCAFolder(NSMutableArray *rows, NSString *home, NSString *relative, NSString *name, NSArray *protect, SCCancellationToken *token) {
    (void)protect;NSString *path=[home stringByAppendingPathComponent:relative];
    NSDictionary *stats=SCAMeasure(path,token,NULL);
    if(!stats){
        if(errno==ENOENT)return;
        [rows addObject:SCARow(name,SCBilingual(@"Apple 数据",@"Apple data"),path,nil,
          SCBilingual(@"无法统计",@"Unavailable"),SCBilingual(@"目录不可访问、非本地或已变化；覆盖范围未知。",@"Folder inaccessible, nonlocal or changed; coverage unknown."),nil)];return;
    }
    NSMutableDictionary *row=[SCARow(name,SCBilingual(@"Apple 数据",@"Apple data"),path,stats[@"logical"],[stats[@"partial"] boolValue]?SCBilingual(@"部分统计",@"Partial"):SCBilingual(@"已统计",@"Measured"),SCAMeasureDetails(stats),nil) mutableCopy];
    row[@"allocated"]=stats[@"allocated"];[rows addObject:row];
}
// Restrict actions to verified descendants of the current iCloud Drive root.
// Never read file contents or accept an action URL from a row.
static NSString *SCACloudRoot(NSString *home) {
    return [home stringByAppendingPathComponent:@"Library/Mobile Documents/com~apple~CloudDocs"];
}
static BOOL SCACloudValid(NSString *path, NSString *home, NSArray *policy, struct stat *result) {
    NSString *root=SCACloudRoot(home);
    if(!SCAAbsoluteLexical(path)||![path hasPrefix:[root stringByAppendingString:@"/"]]||SCAProtected(path,policy,home))return NO;
    struct stat rootStat,parentStat,st;int rootFD=SCAOpenDirectory(root,&rootStat);
    if(rootFD<0)return NO;
    int parentFD=SCAOpenDirectory(path.stringByDeletingLastPathComponent,&parentStat);
    BOOL ok=parentFD>=0&&parentStat.st_dev==rootStat.st_dev&&
      !fstatat(parentFD,path.lastPathComponent.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)&&
      S_ISREG(st.st_mode)&&st.st_dev==rootStat.st_dev&&st.st_uid==geteuid()&&st.st_nlink==1;
    if(parentFD>=0)close(parentFD);close(rootFD);
    if(ok&&result)*result=st;
    return ok;
}
static NSNumber *SCABool(id flag){
    if(![flag isKindOfClass:NSNumber.class]||!isfinite([flag doubleValue]))return nil;
    return [flag doubleValue]==0||[flag doubleValue]==1?flag:nil;
}
static NSNumber *SCAPercent(id value){
    if(![value isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)value)==CFBooleanGetTypeID())return nil;
    double n=[value doubleValue];return isfinite(n)&&n>=0&&n<=100?value:nil;
}
static NSString *SCAErrorText(id value){
    if(![value isKindOfClass:NSError.class])return nil;
    // A system error code is useful without exposing server URLs/credentials.
    NSError *e=value;return [NSString stringWithFormat:@"%@ (%ld)",e.domain,(long)e.code];
}
// Evidence projection is pure and tested with no account or actual cloud file.
// A missing flag never implies false; uncertain state disables local-copy actions.
static NSDictionary *SCACloudDisposition(NSDictionary *e){
    NSString *downloadStatus=[e[@"downloadStatus"] isKindOfClass:NSString.class]?e[@"downloadStatus"]:nil;
    NSNumber *uploaded=SCABool(e[@"uploaded"]),*uploading=SCABool(e[@"uploading"]),*downloading=SCABool(e[@"downloading"]),*conflicted=SCABool(e[@"conflicted"]),*requested=SCABool(e[@"requested"]);
    NSString *downloadError=SCAErrorText(e[@"downloadError"]),*uploadError=SCAErrorText(e[@"uploadError"]);
    BOOL current=[downloadStatus isEqualToString:NSURLUbiquitousItemDownloadingStatusCurrent];
    BOOL local=current||[downloadStatus isEqualToString:NSURLUbiquitousItemDownloadingStatusDownloaded];
    BOOL remote=[downloadStatus isEqualToString:NSURLUbiquitousItemDownloadingStatusNotDownloaded];
    NSString *status=local?(current?SCBilingual(@"已下载（当前版本）",@"Downloaded (current)"):SCBilingual(@"已下载（非当前版本）",@"Downloaded (not current)")):(remote?SCBilingual(@"仅云端",@"Cloud only"):SCBilingual(@"状态未知",@"Status unknown"));
    NSMutableArray *detail=[NSMutableArray arrayWithObject:uploaded?(uploaded.boolValue?SCBilingual(@"已上传",@"Uploaded"):SCBilingual(@"尚未上传完成",@"Upload not complete")):SCBilingual(@"上传状态未知",@"Upload state unknown")];
    NSNumber *downloadProgress=SCAPercent(e[@"downloadPercent"]),*uploadProgress=SCAPercent(e[@"uploadPercent"]);
    if(downloading.boolValue){
        [detail addObject:downloadProgress?[NSString stringWithFormat:SCBilingual(@"正在下载 %.1f%%",@"Downloading %.1f%%"),downloadProgress.doubleValue]:SCBilingual(@"正在下载；系统未报告百分比",@"Downloading; system percentage unavailable")];
        status=SCBilingual(@"正在下载",@"Downloading");
    }else if(remote&&requested.boolValue){status=SCBilingual(@"等待下载",@"Download requested");[detail addObject:status];}
    if(uploading.boolValue){
        [detail addObject:uploadProgress?[NSString stringWithFormat:SCBilingual(@"正在上传 %.1f%%",@"Uploading %.1f%%"),uploadProgress.doubleValue]:SCBilingual(@"正在上传；系统未报告百分比",@"Uploading; system percentage unavailable")];
        if(!downloading.boolValue)status=SCBilingual(@"正在上传",@"Uploading");
    }
    if(downloadError){status=SCBilingual(@"下载失败",@"Download failed");[detail addObject:[NSString stringWithFormat:SCBilingual(@"下载错误 %@",@"Download error %@"),downloadError]];}
    if(uploadError){status=SCBilingual(@"上传失败",@"Upload failed");[detail addObject:[NSString stringWithFormat:SCBilingual(@"上传错误 %@",@"Upload error %@"),uploadError]];}
    if(conflicted.boolValue){status=SCBilingual(@"同步冲突",@"Sync conflict");[detail addObject:SCBilingual(@"请在访达中解决冲突",@"Resolve the conflict in Finder")];}
    BOOL stable=uploading&&downloading&&conflicted&&!uploading.boolValue&&!downloading.boolValue&&!conflicted.boolValue&&
      !downloadError&&!uploadError&&[e[@"errorsKnown"] boolValue];
    if(!stable&&(!uploading||!downloading||!conflicted||![e[@"errorsKnown"] boolValue]))
        [detail addObject:SCBilingual(@"活动、冲突或错误状态未完全确认；不能操作",@"Activity, conflict or error state is incomplete; action unavailable")];
    NSMutableDictionary *out=[@{@"status":status,@"detail":[detail componentsJoinedByString:@"; "]} mutableCopy];
    if(stable&&current&&uploaded.boolValue)out[@"appleAction"]=@"cloudEvict";
    else if(stable&&remote&&requested&&!requested.boolValue)out[@"appleAction"]=@"cloudDownload";
    return out;
}
static NSDictionary *SCACloudEvidence(NSURL *url,BOOL progress){
    NSMutableDictionary *e=[NSMutableDictionary dictionary];
    NSDictionary *keys=@{@"downloadStatus":NSURLUbiquitousItemDownloadingStatusKey,
      @"uploaded":NSURLUbiquitousItemIsUploadedKey,@"uploading":NSURLUbiquitousItemIsUploadingKey,
      @"downloading":NSURLUbiquitousItemIsDownloadingKey,@"conflicted":NSURLUbiquitousItemHasUnresolvedConflictsKey,
      @"requested":NSURLUbiquitousItemDownloadRequestedKey,@"downloadError":NSURLUbiquitousItemDownloadingErrorKey,
      @"uploadError":NSURLUbiquitousItemUploadingErrorKey};
    BOOL errorsKnown=YES;
    for(NSString *name in keys){
        id value=nil;NSError *error=nil;BOOL ok=[url getResourceValue:&value forKey:keys[name] error:&error];
        if(ok&&value&&value!=NSNull.null)e[name]=value;
        if(([name isEqual:@"downloadError"]||[name isEqual:@"uploadError"])&&(!ok||error))errorsKnown=NO;
    }
    e[@"errorsKnown"]=@(errorsKnown);
    if(progress&&([e[@"downloading"] boolValue]||[e[@"uploading"] boolValue])){
        // Documented Spotlight iCloud attributes are optional. Do not invent
        // a percentage if the item or its latest indexed metadata is unavailable.
        NSMetadataItem *item=[[NSMetadataItem alloc] initWithURL:url];
        id down=[item valueForAttribute:NSMetadataUbiquitousItemPercentDownloadedKey],up=[item valueForAttribute:NSMetadataUbiquitousItemPercentUploadedKey];
        if(SCAPercent(down))e[@"downloadPercent"]=down;if(SCAPercent(up))e[@"uploadPercent"]=up;
    }
    return e;
}
static void SCACloudRows(NSMutableArray *rows, NSString *home, NSArray *policy, SCCancellationToken *token, void (^issue)(NSString *)) {
    NSString *root=SCACloudRoot(home);struct stat rootStat;
    int fd=SCAOpenDirectory(root,&rootStat);
    if(fd<0){
        [rows addObject:SCARow(@"iCloud Drive",@"iCloud Drive",root,nil,SCBilingual(@"不可访问或未启用",@"Unavailable or not enabled"),SCBilingual(@"找不到可访问的本地 iCloud Drive；不能由此确认 Apple ID 登录状态。",@"No accessible local iCloud Drive; Apple ID sign-in state cannot be inferred."),@"icloud")];return;
    }
    close(fd);
    NSArray *keys=@[NSURLIsDirectoryKey,NSURLIsSymbolicLinkKey,NSURLIsUbiquitousItemKey,NSURLFileAllocatedSizeKey,NSURLFileSizeKey];
    NSDirectoryEnumerator *items=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:root isDirectory:YES] includingPropertiesForKeys:keys options:NSDirectoryEnumerationSkipsPackageDescendants errorHandler:^BOOL(NSURL *url,NSError *error){
        if(issue)issue([NSString stringWithFormat:@"%@ · %@",url.path,error.localizedDescription]);return YES;
    }];
    if(!items){if(issue)issue(SCBilingual(@"无法读取 iCloud Drive",@"Cannot access iCloud Drive"));return;}
    NSUInteger visited=0;
    for(NSURL *u in items)@autoreleasepool{
        if(token.isCancelled)break;
        if(++visited>SCAMaxNodes||rows.count>=SCAMaxInventoryRows){if(issue)issue(SCBilingual(@"iCloud 元数据检查达到上限；结果不完整。",@"iCloud metadata limit reached; results incomplete."));break;}
        if(!SCABinding(root,&rootStat)){if(issue)issue(SCBilingual(@"iCloud Drive 根目录已变化；检查停止。",@"iCloud Drive root changed; inspection stopped."));break;}
        NSNumber *directory=nil,*symlink=nil;
        if(![u getResourceValue:&symlink forKey:NSURLIsSymbolicLinkKey error:NULL]||symlink.boolValue){[items skipDescendants];continue;}
        [u getResourceValue:&directory forKey:NSURLIsDirectoryKey error:NULL];
        if(directory.boolValue){
            struct stat child;int childFD=SCAOpenDirectory(u.path,&child);
            if(childFD<0||child.st_dev!=rootStat.st_dev){[items skipDescendants];if(issue)issue(SCBilingual(@"跳过无法验证的 iCloud 子目录。",@"Skipped an unverified iCloud subfolder."));}
            if(childFD>=0)close(childFD);continue;
        }
        struct stat st;if(!SCACloudValid(u.path,home,@[],&st))continue;
        NSNumber *ubiquitous=nil,*allocated=nil,*size=nil;
        if(![u getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:NULL]||!ubiquitous.boolValue){
            NSString *state=[u.lastPathComponent hasPrefix:@"."]&&[u.pathExtension.lowercaseString isEqual:@"icloud"]?SCBilingual(@"占位文件（只读）",@"Placeholder (read only)"):SCBilingual(@"同步状态未知（只读）",@"Sync state unknown (read only)");
            [rows addObject:SCARow(u.lastPathComponent,@"iCloud Drive",u.path,@(st.st_size),state,SCBilingual(@"系统未确认此项目的同步状态。",@"The system did not confirm this item's sync state."),nil)];continue;
        }
        [u getResourceValue:&allocated forKey:NSURLFileAllocatedSizeKey error:NULL];[u getResourceValue:&size forKey:NSURLFileSizeKey error:NULL];
        NSDictionary *e=SCACloudEvidence(u,YES),*projection=SCACloudDisposition(e);
        NSMutableDictionary *r=[SCARow(u.lastPathComponent,@"iCloud Drive",u.path,size,projection[@"status"],projection[@"detail"],projection[@"appleAction"]) mutableCopy];
        if(SCAProtected(u.path,policy,home)||SCOriginalIsProtected(u.path,policy)){
            [r removeObjectForKey:@"appleAction"];r[@"protected"]=@YES;
            r[@"detail"]=[r[@"detail"] stringByAppendingString:SCBilingual(@"；受保护，不可操作。",@"; protected; action unavailable.")];
        }
        if(allocated)r[@"allocated"]=allocated;
        struct stat fresh;if(!SCACloudValid(u.path,home,@[],&fresh)||!SCASame(&st,&fresh)){if(issue)issue(SCBilingual(@"iCloud 文件身份已变化。",@"iCloud file identity changed."));continue;}
        r[@"appleDevice"]=@((unsigned long long)st.st_dev);r[@"appleInode"]=@((unsigned long long)st.st_ino);
        [rows addObject:r];
    }
    if(!rows.count&&!token.cancelled)[rows addObject:SCARow(@"iCloud Drive",@"iCloud Drive",root,nil,SCBilingual(@"未发现可验证文件",@"No verifiable files"),SCBilingual(@"本地目录存在；不能据此确认云空间或账户状态。",@"Local folder exists; cloud storage or account state cannot be inferred."),@"icloud")];
}
// These inventories inspect names and filesystem metadata, never photo or
// message contents. A package's size includes verified ordinary descendants.
static NSDictionary *SCAInventoryRow(NSMutableArray *rows, NSString *path, NSString *category, SCCancellationToken *token) {
    if(rows.count>=SCAMaxInventoryRows||token.cancelled)return nil;
    struct stat st;NSDictionary *stats=SCAMeasure(path,token,&st);
    if(!stats){
        if(errno!=ENOENT)[rows addObject:SCARow(path.lastPathComponent,category,path,nil,
          SCBilingual(@"无法统计",@"Unavailable"),SCBilingual(@"目录不可访问、非本地或已变化；覆盖范围未知。",@"Folder inaccessible, nonlocal or changed; coverage unknown."),nil)];
        return nil;
    }
    NSMutableDictionary *r=[SCARow(path.lastPathComponent,category,path,stats[@"logical"],[stats[@"partial"] boolValue]?SCBilingual(@"部分统计",@"Partial"):SCBilingual(@"只读",@"Read only"),SCAMeasureDetails(stats),@"inventoryReveal") mutableCopy];
    r[@"allocated"]=stats[@"allocated"];r[@"appleDevice"]=@((unsigned long long)st.st_dev);r[@"appleInode"]=@((unsigned long long)st.st_ino);
    [rows addObject:r];return stats;
}
static BOOL SCAInventoryAllowed(NSString *path, NSString *home) {
    if(!SCAAbsoluteLexical(path))return NO;
    for(NSString *relative in @[@"Library/Mail",@"Library/Messages/Attachments",@"Pictures",@"Music",@"Movies",@"Library/Application Support/GarageBand",@"Library/Application Support/Logic",@"Library/Application Support/Final Cut Pro",@"Library/Group Containers/243LU875E5.groups.com.apple.podcasts"])
        { NSString *root=[home stringByAppendingPathComponent:relative];
          if([path isEqualToString:root]||[path hasPrefix:[root stringByAppendingString:@"/"]])return YES; }
    return NO;
}
static void SCAFileKinds(NSMutableArray *rows,NSString *root,NSDictionary *stats){
    NSDictionary *labels=@{@"image":SCBilingual(@"图片",@"Images"),@"video":SCBilingual(@"影片",@"Videos"),@"audio":SCBilingual(@"音频",@"Audio"),@"document":SCBilingual(@"文档",@"Documents"),@"archive":SCBilingual(@"归档",@"Archives"),@"other":SCBilingual(@"其他",@"Other")};
    for(NSString *key in @[@"image",@"video",@"audio",@"document",@"archive",@"other"]){
        if(rows.count>=SCAMaxInventoryRows)break;
        NSDictionary *group=stats[@"groups"][key];if(!group)continue;
        NSString *detail=[NSString stringWithFormat:SCBilingual(@"%@ 个文件；按扩展名分类，仅是上级目录统计的子集，不应重复相加；不检查内容。",@"%@ files, classified by extension only; subset of the parent measurement, do not add again; content not inspected."),group[@"files"]];
        NSMutableDictionary *r=[SCARow(labels[key],SCBilingual(@"类型明细",@"Type breakdown"),root,group[@"logical"],[stats[@"partial"] boolValue]?SCBilingual(@"部分统计",@"Partial"):SCBilingual(@"只读",@"Read only"),detail,nil) mutableCopy];
        r[@"allocated"]=group[@"allocated"];[rows addObject:r];
    }
}
typedef BOOL (^SCADirectoryVisitor)(NSString *path);
static void SCAFindDirectories(int fd,NSString *path,dev_t dev,NSUInteger depth,NSUInteger *count,BOOL *partial,SCCancellationToken *token,SCADirectoryVisitor visitor){
    DIR *dir=fdopendir(fd);if(!dir){close(fd);*partial=YES;return;}
    while(!token.cancelled&&*count<SCAMaxNodes){
        @autoreleasepool {
            errno=0;struct dirent *entry=readdir(dir);if(!entry){if(errno)*partial=YES;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            (*count)++;struct stat st;
            if(fstatat(dirfd(dir),entry->d_name,&st,AT_SYMLINK_NOFOLLOW)){*partial=YES;continue;}
            if(!S_ISDIR(st.st_mode))continue;
            if(st.st_dev!=dev){*partial=YES;continue;}
            NSString *name=[NSString stringWithUTF8String:entry->d_name];
            if(!name){*partial=YES;continue;}
            int child=openat(dirfd(dir),entry->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            struct stat opened;
            if(child<0||fstat(child,&opened)||!SCASame(&st,&opened)){if(child>=0)close(child);*partial=YES;continue;}
            NSString *childPath=[path stringByAppendingPathComponent:name];
            if(!SCABinding(childPath,&opened)){close(child);*partial=YES;continue;}
            if(visitor(childPath)){
                if(depth<SCAMaxDepth)SCAFindDirectories(child,childPath,dev,depth+1,count,partial,token,visitor);
                else{close(child);*partial=YES;}
            }else close(child);
        }
    }
    if(token.cancelled||*count>=SCAMaxNodes)*partial=YES;
    closedir(dir);
}
static void SCAFind(NSString *root,SCCancellationToken *token,SCIssueSink issue,SCADirectoryVisitor visitor){
    struct stat st;int fd=SCAOpenDirectory(root,&st);
    if(fd<0){
        if(issue)issue([NSString stringWithFormat:SCBilingual(@"无法访问目录 %@；覆盖范围未知。",@"Cannot access folder %@; coverage unknown."),root]);return;
    }
    NSUInteger count=0;BOOL partial=NO;
    SCAFindDirectories(fd,root,st.st_dev,0,&count,&partial,token,visitor);
    if((partial||!SCABinding(root,&st))&&issue)issue(SCBilingual(@"目录发现不完整：访问、跨卷、变化或扫描上限。",@"Folder discovery incomplete: access, volume, identity or scan limit."));
}
static void SCAAttachmentRows(NSMutableArray *rows,NSString *home,BOOL mail,SCCancellationToken *token,SCIssueSink issue) {
    NSString *root=[home stringByAppendingPathComponent:mail?@"Library/Mail":@"Library/Messages/Attachments"];
    if(!mail){
        NSDictionary *stats=SCAInventoryRow(rows,root,SCBilingual(@"信息附件",@"Messages attachments"),token);
        if(stats)SCAFileKinds(rows,root,stats);
        else if(issue)issue(SCBilingual(@"信息附件目录未能统计。",@"Messages attachment folder could not be measured."));
        return;
    }
    SCAFind(root,token,issue,^BOOL(NSString *path){
        if(rows.count>=SCAMaxInventoryRows)return NO;
        if([path.lastPathComponent caseInsensitiveCompare:@"Attachments"]!=NSOrderedSame)return YES;
        NSDictionary *stats=SCAInventoryRow(rows,path,SCBilingual(@"邮件附件",@"Mail attachments"),token);
        if(stats)SCAFileKinds(rows,path,stats);return NO;
    });
    if(rows.count>=SCAMaxInventoryRows&&issue)issue(SCBilingual(@"附件明细达到显示上限。",@"Attachment detail row limit reached."));
}
static void SCAPhotoRows(NSMutableArray *rows,NSString *home,SCCancellationToken *token,SCIssueSink issue) {
    NSString *root=[home stringByAppendingPathComponent:@"Pictures"];
    SCAFind(root,token,issue,^BOOL(NSString *path){
        if(rows.count>=SCAMaxInventoryRows)return NO;
        if(![path.pathExtension.lowercaseString isEqualToString:@"photoslibrary"])return YES;
        NSDictionary *stats=SCAInventoryRow(rows,path,SCBilingual(@"照片图库",@"Photos library"),token);
        if(stats)SCAFileKinds(rows,path,stats);
        // Names are version-dependent, and absence is not evidence of no originals.
        for(NSString *component in @[@"originals",@"Masters",@"resources",@"database"]){
            if(token.cancelled||rows.count>=SCAMaxInventoryRows)break;
            SCAInventoryRow(rows,[path stringByAppendingPathComponent:component],SCBilingual(@"图库内部目录（只读）",@"Library component (read only)"),token);
            // Library internals should be managed only with the Photos app.
            if([rows.lastObject[@"path"] isEqual:[path stringByAppendingPathComponent:component]]){
                NSMutableDictionary *r=[rows.lastObject mutableCopy];[r removeObjectForKey:@"appleAction"];
                r[@"detail"]=[r[@"detail"] stringByAppendingString:SCBilingual(@"；请在照片应用中管理，勿修改内部目录。",@"; manage in Photos, do not modify internal folders.")];[rows removeLastObject];[rows addObject:r];
            }
        }
        return NO;
    });
    if(rows.count>=SCAMaxInventoryRows&&issue)issue(SCBilingual(@"图库明细达到显示上限。",@"Photos detail row limit reached."));
    [rows addObject:SCARow(@"Photos",SCBilingual(@"照片图库",@"Photos library"),@"",nil,SCBilingual(@"打开",@"Open"),SCBilingual(@"仅检查 Pictures 下找到的图库；其他位置或外接图库可能未覆盖。在照片中管理。",@"Only libraries found under Pictures were inspected; other or external libraries may be omitted. Manage in Photos."),@"photos")];
}
static NSString *SCASysctl(const char *key) {
    size_t size=0;if(sysctlbyname(key,NULL,&size,NULL,0)!=0||size==0||size>4096)return SCBilingual(@"未知",@"Unknown");
    char *buffer=calloc(size+1,1);if(!buffer)return SCBilingual(@"未知",@"Unknown");
    NSString *value=sysctlbyname(key,buffer,&size,NULL,0)==0?[NSString stringWithUTF8String:buffer]:nil;
    free(buffer);return value?:SCBilingual(@"未知",@"Unknown");
}
static void SCAPermission(NSMutableArray *rows, NSString *home, NSString *relative, NSString *name) {
    NSString *path=[home stringByAppendingPathComponent:relative];
    int fd=SCAOpenDirectory(path,NULL);int e=errno;
    if(fd>=0)close(fd);
    NSString *status=fd>=0?SCBilingual(@"可访问",@"Accessible"):(e==ENOENT?SCBilingual(@"不存在",@"Not present"):SCBilingual(@"不可访问",@"Inaccessible"));
    [rows addObject:SCARow(name,SCBilingual(@"目录访问",@"Folder access"),path,@0,status,SCBilingual(@"仅检查本应用能否打开目录；系统权限可在隐私设置中更改。",@"Checks whether this app can open the folder; permissions can be changed in Privacy settings."),@"privacy")];
}
#include <sys/attr.h>
#include <sys/snapshot.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <string.h>

// The kernel returns length-prefixed records. Never interpret unknown fields.
static NSString *SCASnapshotName(const uint8_t *record,size_t size){
    attrreference_t ref;
    if(size<sizeof(uint32_t)+sizeof(ref))return nil;
    memcpy(&ref,record+sizeof(uint32_t),sizeof(ref));
    if(ref.attr_dataoffset<(int)sizeof(ref)||ref.attr_length<2)return nil;
    size_t start=sizeof(uint32_t)+(size_t)ref.attr_dataoffset;
    if(start>=size||ref.attr_length>size-start||record[start+ref.attr_length-1])return nil;
    return [[NSString alloc]initWithBytes:record+start length:ref.attr_length-1 encoding:NSUTF8StringEncoding];
}
static NSString *SCASnapshotSource(NSString *name){
    if([name hasPrefix:@"com.apple.TimeMachine."])return @"timeMachine";
    if([name hasPrefix:@"com.apple.os.update-"]||[name hasPrefix:@"com.apple.os.update."])return @"systemUpdate";
    return @"unknown";
}
static NSString *SCASnapshotDescription(NSString *source){
    if([source isEqual:@"timeMachine"])return SCBilingual(@"名称匹配 Time Machine；备份状态未核实，可在 Time Machine 设置查看备份。",@"Name matches Time Machine; backup status unverified. Review backups in Time Machine settings.");
    if([source isEqual:@"systemUpdate"])return SCBilingual(@"名称匹配系统更新；不要手动修改，使用系统更新或磁盘工具查看。",@"Name matches a system update; do not modify manually. Review with Software Update or Disk Utility.");
    return SCBilingual(@"名称未能确定创建来源；使用磁盘工具查看。",@"Name does not identify a creation source; review with Disk Utility.");
}
static void SCASnapshots(NSMutableArray *rows,NSString *home,SCCancellationToken *token,SCIssueSink issue){
    (void)home;struct statfs *mounts=NULL;int count=getmntinfo(&mounts,MNT_NOWAIT);
    NSMutableArray *paths=[NSMutableArray array];
    for(int i=0;i<count&&paths.count<128;i++){
        struct statfs *fs=&mounts[i];if(!(fs->f_flags&MNT_LOCAL)||strcmp(fs->f_fstypename,"apfs"))continue;
        NSString *path=[NSString stringWithUTF8String:fs->f_mntonname];if(path&&![paths containsObject:path])[paths addObject:path];
    }
    if(!paths.count){
        [rows addObject:SCARow(@"APFS",@"APFS",@"",nil,SCBilingual(@"未发现可验证 APFS 宗卷",@"No verifiable APFS volume"),SCBilingual(@"检查限于本机已挂载的 APFS 宗卷。",@"Inspection is limited to mounted local APFS volumes."),@"disk")];return;
    }
    for(NSString *path in paths){
        if(token.cancelled)break;
        struct stat volume;int fd=SCAOpenDirectory(path,&volume);
        struct statfs fs;
        if(fd<0||fstatfs(fd,&fs)||strcmp(fs.f_fstypename,"apfs")||strcmp(fs.f_mntonname,path.fileSystemRepresentation)){
            if(fd>=0)close(fd);
            [rows addObject:SCARow(@"APFS",@"APFS",path,nil,SCBilingual(@"无法验证宗卷",@"Volume unverified"),SCBilingual(@"宗卷不可访问或挂载身份变化。",@"Volume inaccessible or mount identity changed."),@"disk")];continue;
        }
        struct attrlist attrs={0};attrs.bitmapcount=ATTR_BIT_MAP_COUNT;attrs.commonattr=ATTR_CMN_NAME;
        uint8_t buffer[32768];NSMutableSet *seen=[NSMutableSet set];BOOL complete=NO;
        for(NSUInteger batch=0;batch<64&&!token.cancelled&&seen.count<500;batch++){
            int n=fs_snapshot_list(fd,&attrs,buffer,sizeof(buffer),0);
            if(n<0)break;if(!n){complete=YES;break;}
            size_t offset=0;NSUInteger previous=seen.count;BOOL valid=YES;
            for(int i=0;i<n;i++){
                if(offset+4>sizeof(buffer)){valid=NO;break;}
                uint32_t size;memcpy(&size,buffer+offset,4);
                if(size<4||size>sizeof(buffer)-offset){valid=NO;break;}
                NSString *name=SCASnapshotName(buffer+offset,size);offset+=size;
                if(!name){valid=NO;break;}
                if([seen containsObject:name])continue;
                if(seen.count>=500){valid=NO;break;}
                [seen addObject:name];NSString *source=SCASnapshotSource(name);
                NSString *category=[source isEqual:@"timeMachine"]?@"Time Machine":@"APFS";
                NSString *detail=[SCASnapshotDescription(source) stringByAppendingString:SCBilingual(@" 本地快照可能共享磁盘块，不计入可清理容量。",@" Local snapshots may share blocks and are excluded from cleanup estimates.")];
                NSMutableDictionary *row=[SCARow(name,category,path,nil,SCBilingual(@"只读",@"Read only"),detail,[source isEqual:@"timeMachine"]?@"timeMachine":@"disk") mutableCopy];
                row[@"snapshotSource"]=source;[rows addObject:row];
            }
            if(!valid||seen.count==previous)break;
        }
        close(fd);complete=complete&&SCABinding(path,&volume);
        if(!complete&&issue)issue([NSString stringWithFormat:SCBilingual(@"%@：快照清单不完整或无访问权限；请在磁盘工具中查看。",@"%@: snapshot list incomplete or access unavailable; review in Disk Utility."),path]);
        [rows addObject:SCARow(SCBilingual(@"快照观察汇总",@"Snapshot observation summary"),@"APFS",path,nil,
            complete?SCBilingual(@"已观察",@"Observed"):SCBilingual(@"部分统计／未知",@"Partial / unknown"),
            [NSString stringWithFormat:SCBilingual(@"观察到 %@ 个名称；不表示快照的独占物理容量。",@"%@ names observed; does not establish exclusive physical snapshot size."),@(seen.count)],@"disk")];
    }
}
static NSDictionary *SCABackupAttributes(int directory,const char *name){
    struct stat parent;
    if(fstat(directory,&parent))return nil;
    int fd=openat(directory,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);if(fd<0)return nil;
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_dev!=parent.st_dev||st.st_uid!=getuid()||st.st_nlink!=1||st.st_size<1||st.st_size>4*1024*1024){close(fd);return nil;}
    NSMutableData *bytes=[NSMutableData dataWithLength:st.st_size];ssize_t n=pread(fd,bytes.mutableBytes,bytes.length,0);
    struct stat after,bound;BOOL stable=!fstat(fd,&after)&&!fstatat(directory,name,&bound,AT_SYMLINK_NOFOLLOW)&&
      SCASame(&st,&after)&&SCASame(&st,&bound)&&st.st_size==after.st_size&&st.st_size==bound.st_size&&
      st.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec&&st.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec&&
      st.st_ctimespec.tv_sec==after.st_ctimespec.tv_sec&&st.st_ctimespec.tv_nsec==after.st_ctimespec.tv_nsec;
    close(fd);if(n!=st.st_size||!stable)return nil;
    id plist=[NSPropertyListSerialization propertyListWithData:bytes options:NSPropertyListImmutable format:NULL error:NULL];
    return [plist isKindOfClass:NSDictionary.class]?plist:nil;
}
static NSString *SCABackupText(id value){
    if(![value isKindOfClass:NSString.class]||![value length]||[value length]>256||
       [value rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
    return value;
}
// Only these allowlisted backup metadata fields become display data. Unique
// device identifiers, phone numbers, accounts and application lists are not copied.
static NSDictionary *SCABackupProjection(NSDictionary *info,NSDictionary *manifest){
    NSMutableDictionary *result=[NSMutableDictionary dictionary];
    for(NSArray *entry in @[@[@"Device Name",@"device"],@[@"Product Version",@"version"],@[@"Product Type",@"model"]]){
        NSString *value=SCABackupText(info[entry[0]]);if(value)result[entry[1]]=value;
    }
    NSDate *date=[info[@"Last Backup Date"] isKindOfClass:NSDate.class]?info[@"Last Backup Date"]:nil;
    if(date&&isfinite(date.timeIntervalSinceReferenceDate))result[@"date"]=date;
    NSNumber *flag=SCABool(manifest[@"IsEncrypted"]);if(flag)result[@"encrypted"]=flag;
    return result;
}
static void SCADeviceBackups(NSMutableArray *rows,NSString *home,NSArray *policy,SCCancellationToken *token,SCIssueSink issue){
    (void)policy;NSString *root=[home stringByAppendingPathComponent:@"Library/Application Support/MobileSync/Backup"];
    struct stat rootStat;int rootFD=SCAOpenDirectory(root,&rootStat);
    if(rootFD<0){
        if(errno!=ENOENT&&issue)issue(SCBilingual(@"备份目录不可访问；覆盖未知。",@"Backup folder inaccessible; coverage unknown."));
        [rows addObject:SCARow(SCBilingual(@"设备备份",@"Device backups"),SCBilingual(@"设备备份",@"Device backup"),root,nil,SCBilingual(@"未发现可访问备份",@"No accessible backup"),SCBilingual(@"仅检查当前用户 MobileSync/Backup 目录；在访达的设备页面中选择管理备份。",@"Only the current user's MobileSync/Backup folder is checked. Choose Manage Backups on the connected device's Finder page."),nil)];return;
    }
    DIR *dir=fdopendir(rootFD);if(!dir){close(rootFD);if(issue)issue(SCBilingual(@"无法枚举设备备份。",@"Could not enumerate device backups."));return;}
    NSUInteger count=0;
    while(!token.cancelled&&count<SCAMaxInventoryRows)@autoreleasepool{
        errno=0;struct dirent *entry=readdir(dir);if(!entry){if(errno&&issue)issue(SCBilingual(@"设备备份枚举不完整。",@"Device backup enumeration incomplete."));break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        NSString *name=[NSString stringWithUTF8String:entry->d_name];if(!name){if(issue)issue(SCBilingual(@"无法解释备份目录名称。",@"Could not interpret backup directory name."));continue;}
        struct stat entryStat,opened;
        if(fstatat(dirfd(dir),entry->d_name,&entryStat,AT_SYMLINK_NOFOLLOW)||!S_ISDIR(entryStat.st_mode)||entryStat.st_dev!=rootStat.st_dev)continue;
        count++;NSString *path=[root stringByAppendingPathComponent:name];
        int fd=openat(dirfd(dir),entry->d_name,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if(fd<0||fstat(fd,&opened)||!SCASame(&entryStat,&opened)){if(fd>=0)close(fd);if(issue)issue(SCBilingual(@"设备备份目录无法验证。",@"Device backup directory could not be verified."));continue;}
        NSDictionary *projected=SCABackupProjection(SCABackupAttributes(fd,"Info.plist"),SCABackupAttributes(fd,"Manifest.plist"));
        close(fd);
        struct stat measured;NSDictionary *stats=SCAMeasure(path,token,&measured);
        if(!stats||!SCASame(&opened,&measured)||!SCABinding(root,&rootStat)){if(issue)issue(SCBilingual(@"备份大小或身份未能验证。",@"Backup size or identity could not be verified."));continue;}
        if(token.cancelled)break;
        NSNumber *flag=projected[@"encrypted"];
        NSString *encryption=flag?(flag.boolValue?SCBilingual(@"加密",@"Encrypted"):SCBilingual(@"未加密",@"Unencrypted")):SCBilingual(@"加密状态未知",@"Encryption unknown");
        NSString *unknown=SCBilingual(@"未知",@"Unknown");
        NSString *detail=[NSString stringWithFormat:SCBilingual(@"机型 %@ · 系统版本 %@ · %@ · 备份时间 %@。%@ 在访达连接设备页面中选择管理备份。",@"Model %@ · OS %@ · %@ · Backup date %@. %@ Choose Manage Backups in the connected device's Finder page."),projected[@"model"]?:unknown,projected[@"version"]?:unknown,encryption,
          projected[@"date"]?[NSDateFormatter localizedStringFromDate:projected[@"date"] dateStyle:NSDateFormatterMediumStyle timeStyle:NSDateFormatterShortStyle]:unknown,SCAMeasureDetails(stats)];
        NSMutableDictionary *r=[SCARow(projected[@"device"]?:SCBilingual(@"未识别设备",@"Unidentified device"),SCBilingual(@"设备备份",@"Device backup"),path,stats[@"logical"],[stats[@"partial"] boolValue]?SCBilingual(@"部分统计",@"Partial"):SCBilingual(@"只读",@"Read only"),detail,@"backupReveal") mutableCopy];
        if(projected[@"date"])r[@"modified"]=projected[@"date"];
        r[@"allocated"]=stats[@"allocated"];r[@"appleDevice"]=@((uint64_t)opened.st_dev);r[@"appleInode"]=@((uint64_t)opened.st_ino);[rows addObject:r];
    }
    closedir(dir);
    if(count>=SCAMaxInventoryRows&&issue)issue(SCBilingual(@"备份目录数量达到上限。",@"Device backup folder limit reached."));
}
NSArray<NSDictionary *> *SCAppleInspect(NSString *page, SCCancellationToken *token, NSArray<NSString *> *protections, void (^issue)(NSString *)) {
    if(![token isKindOfClass:SCCancellationToken.class]||token.isCancelled||![protections isKindOfClass:NSArray.class])return @[];
    NSMutableArray *rows=[NSMutableArray array]; NSString *home=SCCurrentHome();if(!home){if(issue)issue(SCBilingual(@"无法确认当前普通用户。",@"Cannot verify the current unprivileged user."));return @[];}
    if([page isEqual:@"Apple 生态"]){
        SCADeviceBackups(rows,home,protections,token,issue);
        SCASnapshots(rows,home,token,issue);
        NSArray *folders=@[@[@"Pictures/Photos Library.photoslibrary",SCBilingual(@"照片图库",@"Photos library")],@[@"Library/Mail",SCBilingual(@"邮件",@"Mail")],@[@"Library/Messages",SCBilingual(@"信息",@"Messages")],@[@"Music",SCBilingual(@"音乐",@"Music")],@[@"Movies",SCBilingual(@"影片与专业媒体",@"Movies and professional media")],@[@"Library/Group Containers/243LU875E5.groups.com.apple.podcasts",@"Podcasts"],@[@"Library/Application Support/GarageBand",@"GarageBand"],@[@"Library/Application Support/Logic",@"Logic Pro"],@[@"Library/Application Support/Final Cut Pro",@"Final Cut Pro"]];
        for(NSArray *entry in folders){if(token.isCancelled)break;SCAFolder(rows,home,entry[0],entry[1],protections,token);}
        [rows addObject:SCARow(@"iCloud",SCBilingual(@"云服务",@"Cloud services"),@"",nil,SCBilingual(@"系统设置",@"System Settings"),SCBilingual(@"在 Apple ID 设置中查看云空间和同步状态。",@"View cloud storage and sync status in Apple ID settings."),@"icloud")];
        [rows addObject:SCARow(@"Time Machine",SCBilingual(@"备份",@"Backups"),@"",nil,SCBilingual(@"系统设置",@"System Settings"),SCBilingual(@"通过 Time Machine 查看备份及备份磁盘。",@"View backups and disks in Time Machine."),@"timeMachine")];
    } else if([page isEqual:@"邮件附件"]){
        SCAAttachmentRows(rows,home,YES,token,issue);
    } else if([page isEqual:@"信息附件"]){
        SCAAttachmentRows(rows,home,NO,token,issue);
    } else if([page isEqual:@"照片图库"]){
        SCAPhotoRows(rows,home,token,issue);
    } else if([page isEqual:@"媒体资源"]){
        for(NSString *relative in @[@"Music",@"Movies",@"Library/Application Support/GarageBand",@"Library/Application Support/Logic",@"Library/Application Support/Final Cut Pro",@"Library/Group Containers/243LU875E5.groups.com.apple.podcasts"]){if(token.cancelled)break;SCAInventoryRow(rows,[home stringByAppendingPathComponent:relative],SCBilingual(@"媒体资源",@"Media"),token);}
    } else if([page isEqual:@"iCloud"]){
        SCACloudRows(rows,home,protections,token,issue);
    } else if([page isEqual:@"系统工具"]){
        [rows addObject:SCARow(SCBilingual(@"硬件型号",@"Hardware model"),SCBilingual(@"硬件",@"Hardware"),@"",@0,SCASysctl("hw.model"),SCBilingual(@"由系统提供的型号标识。",@"Model identifier reported by the system."),@"system")];
        [rows addObject:SCARow(SCBilingual(@"处理器架构",@"Processor architecture"),SCBilingual(@"硬件",@"Hardware"),@"",@0,SCASysctl("hw.machine"),SCBilingual(@"由系统提供的架构标识。",@"Architecture identifier reported by the system."),@"system")];
        [rows addObject:SCARow(SCBilingual(@"存储空间",@"Storage"),SCBilingual(@"系统工具",@"System tools"),@"",nil,SCBilingual(@"打开",@"Open"),SCBilingual(@"管理 Mac 存储空间。",@"Manage Mac storage."),@"storage")];
        [rows addObject:SCARow(SCBilingual(@"磁盘工具",@"Disk Utility"),SCBilingual(@"系统工具",@"System tools"),@"",nil,SCBilingual(@"打开",@"Open"),SCBilingual(@"查看磁盘、宗卷与 APFS 容器。",@"View disks, volumes and APFS containers."),@"disk")];
        [rows addObject:SCARow(SCBilingual(@"活动监视器",@"Activity Monitor"),SCBilingual(@"系统工具",@"System tools"),@"",nil,SCBilingual(@"打开",@"Open"),SCBilingual(@"查看进程与资源使用情况。",@"View processes and resource usage."),@"activity")];
        [rows addObject:SCARow(SCBilingual(@"系统信息",@"System Information"),SCBilingual(@"系统工具",@"System tools"),@"",nil,SCBilingual(@"打开",@"Open"),SCBilingual(@"查看硬件、软件及安全信息。",@"View hardware, software and security information."),@"system")];
    } else if([page isEqual:@"权限中心"]){
        SCAPermission(rows,home,@"Library/Mail",@"Mail");
        SCAPermission(rows,home,@"Library/Messages",@"Messages");
        SCAPermission(rows,home,@"Library/Application Support/MobileSync/Backup",@"MobileSync");
        SCAPermission(rows,home,@"Desktop",SCBilingual(@"桌面",@"Desktop"));
        SCAPermission(rows,home,@"Documents",SCBilingual(@"文稿",@"Documents"));
        SCAPermission(rows,home,@"Downloads",SCBilingual(@"下载",@"Download"));
        [rows addObject:SCARow(SCBilingual(@"隐私与安全性",@"Privacy & Security"),SCBilingual(@"权限",@"Permissions"),@"",nil,SCBilingual(@"系统设置",@"System Settings"),SCBilingual(@"在系统设置中查看和更改应用权限。",@"View and change app permissions in System Settings."),@"privacy")];
    } else if([page isEqual:@"外接磁盘"]){
        NSArray *keys=@[NSURLVolumeIsInternalKey,NSURLVolumeIsLocalKey,NSURLVolumeNameKey,NSURLVolumeTotalCapacityKey,NSURLVolumeAvailableCapacityKey,NSURLVolumeLocalizedFormatDescriptionKey];
        for(NSURL *u in [NSFileManager.defaultManager mountedVolumeURLsIncludingResourceValuesForKeys:keys options:NSVolumeEnumerationSkipHiddenVolumes]){
            if(token.isCancelled)break;NSNumber *internal=nil,*local=nil,*total=nil,*available=nil;NSString *name=nil,*format=nil;
            [u getResourceValue:&local forKey:NSURLVolumeIsLocalKey error:NULL];if(!local.boolValue)continue;
            [u getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:nil];if(!internal||internal.boolValue)continue;
            [u getResourceValue:&name forKey:NSURLVolumeNameKey error:nil];[u getResourceValue:&total forKey:NSURLVolumeTotalCapacityKey error:nil];[u getResourceValue:&available forKey:NSURLVolumeAvailableCapacityKey error:nil];[u getResourceValue:&format forKey:NSURLVolumeLocalizedFormatDescriptionKey error:nil];
            NSString *detail=[NSString stringWithFormat:SCBilingual(@"%@；可用 %@ / 总计 %@",@"%@: %@ available / %@ total"),format?:SCBilingual(@"格式未知",@"Format unknown"),[NSByteCountFormatter stringFromByteCount:available.longLongValue countStyle:NSByteCountFormatterCountStyleFile],[NSByteCountFormatter stringFromByteCount:total.longLongValue countStyle:NSByteCountFormatterCountStyleFile]];
            [rows addObject:SCARow(name?:u.lastPathComponent,SCBilingual(@"外接磁盘",@"External disk"),u.path,total,SCBilingual(@"已挂载",@"Mounted"),detail,@"disk")];
        }
    } else if(issue)issue(SCBilingual(@"未知的 Apple 检查页面。",@"Unknown Apple inspection page."));
    return token.isCancelled?@[]:rows;
}
static void SCACloudUnavailable(NSWindow *parent) {
    if(!parent)return;NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"iCloud 操作未完成",@"iCloud request not completed");
    a.informativeText=SCBilingual(@"文件、权限或同步状态已变化，或无法确认。请刷新后重试。",@"The file, permissions or sync state changed or could not be verified. Refresh and try again.");
    [a addButtonWithTitle:SCBilingual(@"好",@"OK")];[a beginSheetModalForWindow:parent completionHandler:nil];
}
static void SCACloudAction(NSWindow *parent, NSDictionary *row, NSString *action, void (^refresh)(void)) {
    if(!parent)return;
    NSString *path=row[@"path"],*home=SCCurrentHome();if(!home)return;
    NSArray *policy=SCLoadProtections();struct stat before;
    if(!policy||!SCACloudValid(path,home,policy,&before)||
       ![row[@"appleDevice"] isKindOfClass:NSNumber.class]||![row[@"appleInode"] isKindOfClass:NSNumber.class]||
       (unsigned long long)before.st_dev!=[row[@"appleDevice"] unsignedLongLongValue]||
       (unsigned long long)before.st_ino!=[row[@"appleInode"] unsignedLongLongValue]){SCACloudUnavailable(parent);return;}
    BOOL evict=[action isEqualToString:@"cloudEvict"];
    NSAlert *a=[NSAlert new];a.messageText=evict?SCBilingual(@"移除本地下载？",@"Remove local download?"):SCBilingual(@"下载 iCloud 文件？",@"Download iCloud file?");
    a.informativeText=evict?SCBilingual(@"将请求 macOS 移除此文件的本地副本；云端副本会保留。请先确认文件已完成上传。",@"Ask macOS to remove the local copy. The cloud copy remains. First confirm the upload is complete."):SCBilingual(@"将请求 macOS 下载此文件的本地副本。",@"Ask macOS to download a local copy of this file.");
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[a addButtonWithTitle:evict?SCBilingual(@"移除下载",@"Remove download"):SCBilingual(@"下载",@"Download")];
    [a beginSheetModalForWindow:parent completionHandler:^(NSModalResponse response){
        if(response!=NSAlertSecondButtonReturn)return;
        NSArray *current=SCLoadProtections();struct stat now;
        if(!current||![current isEqual:policy]||!SCACloudValid(path,home,current,&now)||!SCASame(&before,&now)){SCACloudUnavailable(parent);return;}
        NSURL *url=[NSURL fileURLWithPath:path];NSNumber *ubiquitous=nil;
        if(![url getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:NULL]||!ubiquitous.boolValue||
           ![SCACloudDisposition(SCACloudEvidence(url,NO))[@"appleAction"] isEqual:action]||SCOriginalIsProtected(path,current)){SCACloudUnavailable(parent);return;}
        struct stat final;if(![current isEqual:SCLoadProtections()]||!SCACloudValid(path,home,current,&final)||!SCASame(&before,&final)){SCACloudUnavailable(parent);return;}
        // The OS APIs request local-copy state changes only. Success means
        // accepted, not that transfer or physical space recovery has completed.
        NSError *error=nil;BOOL ok=evict?[NSFileManager.defaultManager evictUbiquitousItemAtURL:url error:&error]:[NSFileManager.defaultManager startDownloadingUbiquitousItemAtURL:url error:&error];
        BOOL logged=SCAppendHistory(@{@"page":@"iCloud",@"path":path,@"action":action,@"result":ok?@"requested":@"failed",@"timestamp":NSDate.date.description},NULL);
        NSAlert *notice=[NSAlert new];
        notice.messageText=ok?SCBilingual(@"iCloud 请求已接受",@"iCloud request accepted"):SCBilingual(@"iCloud 操作未完成",@"iCloud request not completed");
        notice.informativeText=ok?SCBilingual(@"系统已接受请求，但传输或释放空间尚未确认。刷新列表查看系统报告的进度及错误；也可在访达查看。",@"The system accepted the request, but completion or freed space is unconfirmed. Refresh for reported progress and errors, or view in Finder."):SCAErrorText(error)?:SCBilingual(@"系统未接受此请求。",@"The system did not accept the request.");
        if(!logged)notice.informativeText=[notice.informativeText stringByAppendingString:SCBilingual(@" 本地操作历史写入失败；请勿据此重复执行。",@" Local history write failed; do not repeat based on this alone.")];
        [notice addButtonWithTitle:SCBilingual(@"好",@"OK")];
        [notice beginSheetModalForWindow:parent completionHandler:^(__unused NSModalResponse r){if(refresh)refresh();}];
    }];
}
void SCAppleManage(NSWindow *parent, NSDictionary *row, void (^refresh)(void)) {
    if(![row isKindOfClass:NSDictionary.class])return;
    NSString *action=row[@"appleAction"];if(![action isKindOfClass:NSString.class])return;
    if([action isEqualToString:@"cloudEvict"]||[action isEqualToString:@"cloudDownload"]){SCACloudAction(parent,row,action,refresh);return;}
    if([action isEqualToString:@"inventoryReveal"]||[action isEqualToString:@"backupReveal"]){
        NSString *path=row[@"path"],*home=SCCurrentHome();if(!home)return;struct stat st;char actual[PATH_MAX];
        NSString *backupRoot=[home stringByAppendingPathComponent:@"Library/Application Support/MobileSync/Backup"];
        BOOL allowed=SCAAbsoluteLexical(path)&&([action isEqual:@"backupReveal"]?[path.stringByDeletingLastPathComponent isEqual:backupRoot]:SCAInventoryAllowed(path,home));
        if(!allowed||!realpath(path.fileSystemRepresentation,actual)||![[NSString stringWithUTF8String:actual] isEqual:path]||lstat(path.fileSystemRepresentation,&st)||!S_ISDIR(st.st_mode)||![row[@"appleDevice"] isKindOfClass:NSNumber.class]||![row[@"appleInode"] isKindOfClass:NSNumber.class]||(unsigned long long)st.st_dev!=[row[@"appleDevice"] unsignedLongLongValue]||(unsigned long long)st.st_ino!=[row[@"appleInode"] unsignedLongLongValue])return;
        [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];return;
    }
    NSString *target=SCATools()[action];if(!target)return;
    NSURL *url=[target hasPrefix:@"/"]?[NSURL fileURLWithPath:target]:[NSURL URLWithString:target];
    if(![NSWorkspace.sharedWorkspace openURL:url]&&parent){NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"无法打开系统工具",@"Cannot open system tool");a.informativeText=SCBilingual(@"此 macOS 版本可能使用了不同的系统设置位置。",@"This macOS version may use a different settings location.");[a addButtonWithTitle:SCBilingual(@"好",@"OK")];[a beginSheetModalForWindow:parent completionHandler:nil];}
}
