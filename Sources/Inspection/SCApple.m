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
    NSMutableDictionary *r=[@{@"name":name?:@"",@"category":category?:@"",@"path":path?:@"",@"bytes":bytes?:@0,@"status":status?:@"",@"detail":detail?:@""} mutableCopy];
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
static NSNumber *SCASize(NSString *path, NSArray *protect, NSString *home, SCCancellationToken *token, BOOL *partial) {
    (void)protect;(void)home;
    NSFileManager *fm=NSFileManager.defaultManager;
    NSURL *root=[NSURL fileURLWithPath:path];
    NSArray *keys=@[NSURLIsSymbolicLinkKey,NSURLIsRegularFileKey,NSURLFileAllocatedSizeKey];
    NSDirectoryEnumerator *en=[fm enumeratorAtURL:root includingPropertiesForKeys:keys options:0 errorHandler:^BOOL(NSURL *u,NSError *e){(void)u;(void)e;*partial=YES;return YES;}];
    if(!en){*partial=YES;return @0;}
    unsigned long long total=0;
    for(NSURL *url in en)@autoreleasepool{
        if(token.isCancelled){*partial=YES;break;}

        NSNumber *sym=nil,*regular=nil,*size=nil;
        if(![url getResourceValue:&sym forKey:NSURLIsSymbolicLinkKey error:nil]){*partial=YES;[en skipDescendants];continue;}
        if(sym.boolValue){[en skipDescendants];continue;}
        [url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
        if(regular.boolValue){if([url getResourceValue:&size forKey:NSURLFileAllocatedSizeKey error:nil]) total+=size.unsignedLongLongValue;else *partial=YES;}
    }
    return @(total);
}
static void SCAFolder(NSMutableArray *rows, NSString *home, NSString *relative, NSString *name, NSArray *protect, SCCancellationToken *token) {
    NSString *path=[home stringByAppendingPathComponent:relative]; struct stat st;
    if(lstat(path.fileSystemRepresentation,&st)!=0||!S_ISDIR(st.st_mode))return;
    BOOL partial=NO;NSNumber *size=SCASize(path,protect,home,token,&partial);
    [rows addObject:SCARow(name,SCBilingual(@"Apple 数据",@"Apple data"),path,size,partial?SCBilingual(@"部分统计",@"Partial"):SCBilingual(@"已统计",@"Measured"),SCBilingual(@"本地分配空间；不删除数据。",@"Local allocated space; no data is deleted."),nil)];
}
// Restrict actions to verified descendants of the current iCloud Drive root.
// Never read file contents or accept an action URL from a row.
static NSString *SCACloudRoot(NSString *home) {
    return [home stringByAppendingPathComponent:@"Library/Mobile Documents/com~apple~CloudDocs"];
}
static BOOL SCACloudValid(NSString *path, NSString *home, NSArray *policy, struct stat *result) {
    NSString *root=SCACloudRoot(home);
    if(![path isKindOfClass:NSString.class]||!SCAUnder(path,root)||[path isEqual:root]||
       ![path isEqualToString:path.stringByStandardizingPath]||SCAProtected(path,policy,home))return NO;
    char actual[PATH_MAX], expected[PATH_MAX];
    if(!realpath(path.fileSystemRepresentation,actual)||!realpath(home.fileSystemRepresentation,expected))return NO;
    NSString *resolved=[NSString stringWithUTF8String:actual];
    NSString *resolvedHome=[NSString stringWithUTF8String:expected];
    if(![resolved isEqual:path]||!SCAUnder(resolved,resolvedHome))return NO;
    struct stat st;
    if(lstat(path.fileSystemRepresentation,&st)!=0||!S_ISREG(st.st_mode)||st.st_uid!=geteuid())return NO;
    if(result)*result=st;
    return YES;
}
static void SCACloudRows(NSMutableArray *rows, NSString *home, NSArray *policy, SCCancellationToken *token, void (^issue)(NSString *)) {
    NSString *root=SCACloudRoot(home);
    NSArray *keys=@[NSURLIsUbiquitousItemKey,NSURLUbiquitousItemDownloadingStatusKey,NSURLUbiquitousItemIsUploadedKey,NSURLFileAllocatedSizeKey,NSURLFileSizeKey];
    NSDirectoryEnumerator *items=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:root isDirectory:YES] includingPropertiesForKeys:keys options:NSDirectoryEnumerationSkipsPackageDescendants errorHandler:^BOOL(NSURL *url,NSError *error){
        if(issue)issue([NSString stringWithFormat:@"%@ · %@",url.path,error.localizedDescription]);return YES;
    }];
    if(!items){if(issue)issue(SCBilingual(@"无法读取 iCloud Drive",@"Cannot access iCloud Drive"));return;}
    for(NSURL *u in items)@autoreleasepool{
        if(token.isCancelled)break;
        struct stat st;if(!SCACloudValid(u.path,home,@[],&st))continue;
        NSNumber *ubiquitous=nil,*uploaded=nil,*allocated=nil,*size=nil;NSString *status=nil;
        if(![u getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:nil]||!ubiquitous.boolValue){
            if([u.lastPathComponent hasPrefix:@"."]&&[u.pathExtension.lowercaseString isEqual:@"icloud"]){
                NSMutableDictionary *placeholder=[SCARow(u.lastPathComponent,@"iCloud Drive",u.path,@(st.st_size),SCBilingual(@"占位文件（只读）",@"Placeholder (read only)"),SCBilingual(@"无法确认此占位文件的同步状态。",@"The sync state of this placeholder cannot be verified."),nil) mutableCopy];
                [rows addObject:placeholder];
            }continue;
        }
        [u getResourceValue:&status forKey:NSURLUbiquitousItemDownloadingStatusKey error:nil];
        [u getResourceValue:&uploaded forKey:NSURLUbiquitousItemIsUploadedKey error:nil];
        [u getResourceValue:&allocated forKey:NSURLFileAllocatedSizeKey error:nil];
        [u getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
        BOOL current=[status isEqualToString:NSURLUbiquitousItemDownloadingStatusCurrent];
        BOOL local=current||[status isEqualToString:NSURLUbiquitousItemDownloadingStatusDownloaded];
        NSString *state=local?SCBilingual(@"已下载",@"Downloaded"):([status isEqualToString:NSURLUbiquitousItemDownloadingStatusNotDownloaded]?SCBilingual(@"仅云端",@"Cloud only"):SCBilingual(@"状态未知",@"Status unknown"));
        NSMutableDictionary *r=[SCARow(u.lastPathComponent,@"iCloud Drive",u.path,allocated?:@0,state,[NSString stringWithFormat:SCBilingual(@"文件大小 %@；%@",@"File size %@; %@"),[NSByteCountFormatter stringFromByteCount:size.longLongValue countStyle:NSByteCountFormatterCountStyleFile],uploaded.boolValue?SCBilingual(@"已上传",@"Uploaded"):SCBilingual(@"上传状态未确认",@"Upload status unconfirmed")],local&&current&&uploaded.boolValue?@"cloudEvict":(!local&&[status isEqualToString:NSURLUbiquitousItemDownloadingStatusNotDownloaded]?@"cloudDownload":nil)) mutableCopy];
        if(SCAProtected(u.path,policy,home)||SCOriginalIsProtected(u.path,policy)){
            [r removeObjectForKey:@"appleAction"];r[@"protected"]=@YES;r[@"status"]=SCBilingual(@"已保护",@"Protected");
        }
        if(allocated)r[@"allocated"]=allocated;
        if(size)r[@"bytes"]=size;else [r removeObjectForKey:@"bytes"];
        r[@"appleDevice"]=@((unsigned long long)st.st_dev);r[@"appleInode"]=@((unsigned long long)st.st_ino);
        [rows addObject:r];
    }
}
// These inventories inspect names and filesystem metadata only. Packages remain opaque.
static void SCAInventoryRow(NSMutableArray *rows, NSString *path, NSString *category, SCCancellationToken *token) {
    struct stat st;if(lstat(path.fileSystemRepresentation,&st)||!S_ISDIR(st.st_mode))return;
    BOOL partial=NO;NSNumber *size=SCASize(path,@[],NSHomeDirectory(),token,&partial);
    NSMutableDictionary *r=[SCARow(path.lastPathComponent,category,path,size,partial?SCBilingual(@"部分统计",@"Partial"):SCBilingual(@"只读",@"Read only"),SCBilingual(@"本地分配空间；通过访达管理。",@"Local allocated space; manage in Finder."),@"inventoryReveal") mutableCopy];
    r[@"appleDevice"]=@((unsigned long long)st.st_dev);r[@"appleInode"]=@((unsigned long long)st.st_ino);[rows addObject:r];
}
static BOOL SCAInventoryAllowed(NSString *path, NSString *home) {
    if(![path isKindOfClass:NSString.class]||![path isEqualToString:path.stringByStandardizingPath])return NO;
    for(NSString *relative in @[@"Library/Mail",@"Library/Messages/Attachments",@"Pictures",@"Music",@"Movies",@"Library/Application Support/GarageBand",@"Library/Application Support/Logic",@"Library/Application Support/Final Cut Pro",@"Library/Group Containers/243LU875E5.groups.com.apple.podcasts"])
        { NSString *root=[home stringByAppendingPathComponent:relative];
          if([path isEqualToString:root]||[path hasPrefix:[root stringByAppendingString:@"/"]])return YES; }
    return NO;
}
static void SCAAttachmentRows(NSMutableArray *rows,NSString *home,BOOL mail,SCCancellationToken *token,SCIssueSink issue) {
    NSString *root=[home stringByAppendingPathComponent:mail?@"Library/Mail":@"Library/Messages/Attachments"];
    if(!mail){SCAInventoryRow(rows,root,SCBilingual(@"信息附件",@"Messages attachments"),token);return;}
    NSDirectoryEnumerator *en=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:root isDirectory:YES] includingPropertiesForKeys:@[NSURLIsDirectoryKey,NSURLIsSymbolicLinkKey] options:NSDirectoryEnumerationSkipsPackageDescendants errorHandler:^BOOL(NSURL *u,NSError *e){if(issue)issue([NSString stringWithFormat:@"%@ · %@",u.path,e.localizedDescription]);return YES;}];
    for(NSURL *u in en)@autoreleasepool {
        if(token.cancelled)break;NSNumber *dir=nil,*sym=nil;
        if(![u getResourceValue:&sym forKey:NSURLIsSymbolicLinkKey error:NULL]||sym.boolValue){[en skipDescendants];continue;}
        if(![u getResourceValue:&dir forKey:NSURLIsDirectoryKey error:NULL]||!dir.boolValue)continue;
        if([u.lastPathComponent caseInsensitiveCompare:@"Attachments"]==NSOrderedSame){SCAInventoryRow(rows,u.path,SCBilingual(@"邮件附件",@"Mail attachments"),token);[en skipDescendants];}
    }
}
static void SCAPhotoRows(NSMutableArray *rows,NSString *home,SCCancellationToken *token,SCIssueSink issue) {
    NSString *root=[home stringByAppendingPathComponent:@"Pictures"];
    NSDirectoryEnumerator *en=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:root isDirectory:YES] includingPropertiesForKeys:@[NSURLIsSymbolicLinkKey] options:NSDirectoryEnumerationSkipsPackageDescendants errorHandler:^BOOL(NSURL *u,NSError *e){if(issue)issue([NSString stringWithFormat:@"%@ · %@",u.path,e.localizedDescription]);return YES;}];
    for(NSURL *u in en)@autoreleasepool {
        if(token.cancelled)break;NSNumber *sym=nil;if(![u getResourceValue:&sym forKey:NSURLIsSymbolicLinkKey error:NULL]||sym.boolValue){[en skipDescendants];continue;}
        if([u.pathExtension.lowercaseString isEqualToString:@"photoslibrary"]){SCAInventoryRow(rows,u.path,SCBilingual(@"照片图库",@"Photos library"),token);[en skipDescendants];}
    }
    [rows addObject:SCARow(@"Photos",SCBilingual(@"照片图库",@"Photos library"),@"",@0,SCBilingual(@"打开",@"Open"),SCBilingual(@"在照片中管理图库。",@"Manage libraries in Photos."),@"photos")];
}
static NSString *SCASysctl(const char *key) {
    size_t size=0;if(sysctlbyname(key,NULL,&size,NULL,0)!=0||size==0||size>4096)return SCBilingual(@"未知",@"Unknown");
    char *buffer=calloc(size+1,1);if(!buffer)return SCBilingual(@"未知",@"Unknown");
    NSString *value=sysctlbyname(key,buffer,&size,NULL,0)==0?[NSString stringWithUTF8String:buffer]:nil;
    free(buffer);return value?:SCBilingual(@"未知",@"Unknown");
}
static void SCAPermission(NSMutableArray *rows, NSString *home, NSString *relative, NSString *name) {
    NSString *path=[home stringByAppendingPathComponent:relative];
    DIR *d=opendir(path.fileSystemRepresentation);int e=errno;
    if(d)closedir(d);
    NSString *status=d?SCBilingual(@"可访问",@"Accessible"):(e==ENOENT?SCBilingual(@"不存在",@"Not present"):SCBilingual(@"不可访问",@"Inaccessible"));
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
static void SCASnapshots(NSMutableArray *rows,NSString *home,SCCancellationToken *token,SCIssueSink issue){
    struct statfs fs;
    if(statfs(home.fileSystemRepresentation,&fs)||strcmp(fs.f_fstypename,"apfs"))return;
    int fd=open(fs.f_mntonname,O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0){issue(SCBilingual(@"无法查看 APFS 宗卷",@"APFS volume unavailable"));return;}
    struct attrlist attrs={0};attrs.bitmapcount=ATTR_BIT_MAP_COUNT;attrs.commonattr=ATTR_CMN_NAME;
    uint8_t buffer[32768];NSMutableSet *seen=[NSMutableSet set];
    while(!token.cancelled){
        int n=fs_snapshot_list(fd,&attrs,buffer,sizeof(buffer),0);
        if(n<0){issue(SCBilingual(@"无法列出本地快照，请在磁盘工具中查看。",@"Snapshot list unavailable. Check Disk Utility."));break;}
        if(!n)break;
        size_t offset=0;NSUInteger previous=seen.count;
        for(int i=0;i<n&&offset+4<=sizeof(buffer);i++){
            uint32_t size;memcpy(&size,buffer+offset,4);
            if(size<4||size>sizeof(buffer)-offset)break;
            NSString *name=SCASnapshotName(buffer+offset,size);offset+=size;
            if(!name||[seen containsObject:name])continue;
            [seen addObject:name];
            BOOL tm=[name hasPrefix:@"com.apple.TimeMachine."];
            NSMutableDictionary *row=[SCARow(name,tm?@"Time Machine":@"APFS",@"",nil,SCBilingual(@"只读",@"Read only"),
                SCBilingual(@"本地快照可能共享磁盘块，不计入可清理容量。",@"Local snapshots may share blocks and are excluded from cleanup estimates."),@"disk") mutableCopy];
            [row removeObjectForKey:@"bytes"];[rows addObject:row];
        }
        if(seen.count==previous)break;
    }
    close(fd);
}
static NSDictionary *SCABackupAttributes(int directory,const char *name){
    int fd=openat(directory,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);if(fd<0)return nil;
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_nlink!=1||st.st_size<1||st.st_size>4*1024*1024){close(fd);return nil;}
    NSMutableData *bytes=[NSMutableData dataWithLength:st.st_size];ssize_t n=pread(fd,bytes.mutableBytes,bytes.length,0);close(fd);
    if(n!=st.st_size)return nil;
    id plist=[NSPropertyListSerialization propertyListWithData:bytes options:NSPropertyListImmutable format:NULL error:NULL];
    return [plist isKindOfClass:NSDictionary.class]?plist:nil;
}
static void SCADeviceBackups(NSMutableArray *rows,NSString *home,NSArray *policy,SCCancellationToken *token,SCIssueSink issue){
    NSString *root=[home stringByAppendingPathComponent:@"Library/Application Support/MobileSync/Backup"];
    char real[PATH_MAX];
    if(!realpath(root.fileSystemRepresentation,real)||![[NSString stringWithUTF8String:real] isEqual:root]){
        if(errno!=ENOENT)issue(SCBilingual(@"备份目录不可访问",@"Backup folder inaccessible"));return;
    }
    NSError *error=nil;
    NSArray *names=[NSFileManager.defaultManager contentsOfDirectoryAtPath:root error:&error];
    if(error)issue(error.localizedDescription);
    for(NSString *name in names)@autoreleasepool{
        if(token.cancelled)break;
        NSString *path=[root stringByAppendingPathComponent:name];
        int fd=open(path.fileSystemRepresentation,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)continue;
        NSDictionary *info=SCABackupAttributes(fd,"Info.plist"),*manifest=SCABackupAttributes(fd,"Manifest.plist");
        close(fd);
        NSString *device=[info[@"Device Name"] isKindOfClass:NSString.class]?info[@"Device Name"]:name;
        NSString *version=[info[@"Product Version"] isKindOfClass:NSString.class]?info[@"Product Version"]:@"—";
        NSDate *date=[info[@"Last Backup Date"] isKindOfClass:NSDate.class]?info[@"Last Backup Date"]:nil;
        NSNumber *flag=manifest[@"IsEncrypted"];
        NSString *encryption=[flag isKindOfClass:NSNumber.class]?(flag.boolValue?SCBilingual(@"加密",@"Encrypted"):SCBilingual(@"未加密",@"Unencrypted")):SCBilingual(@"加密状态未知",@"Encryption unknown");
        BOOL partial=NO;NSNumber *size=SCASize(path,policy,home,token,&partial);
        NSMutableDictionary *r=[SCARow(device,SCBilingual(@"设备备份",@"Device backup"),path,size,partial?SCBilingual(@"部分统计",@"Partial"):SCBilingual(@"只读",@"Read only"),
            [NSString stringWithFormat:SCBilingual(@"系统版本 %@ · %@ · 请通过访达管理整个备份。",@"OS %@ · %@ · Manage the entire backup in Finder."),version,encryption],nil) mutableCopy];
        if(date)r[@"modified"]=date;[rows addObject:r];
    }
}

NSArray<NSDictionary *> *SCAppleInspect(NSString *page, SCCancellationToken *token, NSArray<NSString *> *protections, void (^issue)(NSString *)) {
    if(![token isKindOfClass:SCCancellationToken.class]||token.isCancelled||![protections isKindOfClass:NSArray.class])return @[];
    NSMutableArray *rows=[NSMutableArray array]; NSString *home=NSHomeDirectory();
    if([page isEqual:@"Apple 生态"]){
        SCADeviceBackups(rows,home,protections,token,issue);
        SCASnapshots(rows,home,token,issue);
        NSArray *folders=@[@[@"Pictures/Photos Library.photoslibrary",SCBilingual(@"照片图库",@"Photos library")],@[@"Library/Mail",SCBilingual(@"邮件",@"Mail")],@[@"Library/Messages",SCBilingual(@"信息",@"Messages")],@[@"Music",SCBilingual(@"音乐",@"Music")],@[@"Movies",SCBilingual(@"影片与专业媒体",@"Movies and professional media")],@[@"Library/Group Containers/243LU875E5.groups.com.apple.podcasts",@"Podcasts"],@[@"Library/Application Support/GarageBand",@"GarageBand"],@[@"Library/Application Support/Logic",@"Logic Pro"],@[@"Library/Application Support/Final Cut Pro",@"Final Cut Pro"]];
        for(NSArray *entry in folders){if(token.isCancelled)break;SCAFolder(rows,home,entry[0],entry[1],protections,token);}
        [rows addObject:SCARow(@"iCloud",SCBilingual(@"云服务",@"Cloud services"),@"",@0,SCBilingual(@"系统设置",@"System Settings"),SCBilingual(@"在 Apple ID 设置中查看云空间和同步状态。",@"View cloud storage and sync status in Apple ID settings."),@"icloud")];
        [rows addObject:SCARow(@"Time Machine",SCBilingual(@"备份",@"Backups"),@"",@0,SCBilingual(@"系统设置",@"System Settings"),SCBilingual(@"通过 Time Machine 查看备份及备份磁盘。",@"View backups and disks in Time Machine."),@"timeMachine")];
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
        [rows addObject:SCARow(SCBilingual(@"存储空间",@"Storage"),SCBilingual(@"系统工具",@"System tools"),@"",@0,SCBilingual(@"打开",@"Open"),SCBilingual(@"管理 Mac 存储空间。",@"Manage Mac storage."),@"storage")];
        [rows addObject:SCARow(SCBilingual(@"磁盘工具",@"Disk Utility"),SCBilingual(@"系统工具",@"System tools"),@"",@0,SCBilingual(@"打开",@"Open"),SCBilingual(@"查看磁盘、宗卷与 APFS 容器。",@"View disks, volumes and APFS containers."),@"disk")];
        [rows addObject:SCARow(SCBilingual(@"活动监视器",@"Activity Monitor"),SCBilingual(@"系统工具",@"System tools"),@"",@0,SCBilingual(@"打开",@"Open"),SCBilingual(@"查看进程与资源使用情况。",@"View processes and resource usage."),@"activity")];
        [rows addObject:SCARow(SCBilingual(@"系统信息",@"System Information"),SCBilingual(@"系统工具",@"System tools"),@"",@0,SCBilingual(@"打开",@"Open"),SCBilingual(@"查看硬件、软件及安全信息。",@"View hardware, software and security information."),@"system")];
    } else if([page isEqual:@"权限中心"]){
        SCAPermission(rows,home,@"Library/Mail",@"Mail");
        SCAPermission(rows,home,@"Library/Messages",@"Messages");
        SCAPermission(rows,home,@"Library/Application Support/MobileSync/Backup",@"MobileSync");
        SCAPermission(rows,home,@"Desktop",SCBilingual(@"桌面",@"Desktop"));
        SCAPermission(rows,home,@"Documents",SCBilingual(@"文稿",@"Documents"));
        SCAPermission(rows,home,@"Downloads",SCBilingual(@"下载",@"Download"));
        [rows addObject:SCARow(SCBilingual(@"隐私与安全性",@"Privacy & Security"),SCBilingual(@"权限",@"Permissions"),@"",@0,SCBilingual(@"系统设置",@"System Settings"),SCBilingual(@"在系统设置中查看和更改应用权限。",@"View and change app permissions in System Settings."),@"privacy")];
    } else if([page isEqual:@"外接磁盘"]){
        NSArray *keys=@[NSURLVolumeIsInternalKey,NSURLVolumeNameKey,NSURLVolumeTotalCapacityKey,NSURLVolumeAvailableCapacityKey,NSURLVolumeLocalizedFormatDescriptionKey];
        for(NSURL *u in [NSFileManager.defaultManager mountedVolumeURLsIncludingResourceValuesForKeys:keys options:NSVolumeEnumerationSkipHiddenVolumes]){
            if(token.isCancelled)break;NSNumber *internal=nil,*total=nil,*available=nil;NSString *name=nil,*format=nil;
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
    NSString *path=row[@"path"],*home=NSHomeDirectory();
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
        if(!current||![current isEqual:policy]||!SCACloudValid(path,home,current,&now)||now.st_dev!=before.st_dev||now.st_ino!=before.st_ino){SCACloudUnavailable(parent);return;}
        NSURL *url=[NSURL fileURLWithPath:path];NSNumber *ubiquitous=nil,*uploaded=nil;NSString *status=nil;
        if(![url getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:nil]||!ubiquitous.boolValue||
           ![url getResourceValue:&status forKey:NSURLUbiquitousItemDownloadingStatusKey error:nil]){SCACloudUnavailable(parent);return;}
        for(NSString *key in @[NSURLUbiquitousItemIsUploadingKey,NSURLUbiquitousItemIsDownloadingKey,NSURLUbiquitousItemHasUnresolvedConflictsKey]){
            NSNumber *flag=nil;
            if(![url getResourceValue:&flag forKey:key error:NULL]||!flag||flag.boolValue){SCACloudUnavailable(parent);return;}
        }
        if(SCOriginalIsProtected(path,current)){SCACloudUnavailable(parent);return;}
        if(evict){
            if(![status isEqualToString:NSURLUbiquitousItemDownloadingStatusCurrent]||
               ![url getResourceValue:&uploaded forKey:NSURLUbiquitousItemIsUploadedKey error:nil]||!uploaded.boolValue){SCACloudUnavailable(parent);return;}
        } else if(![status isEqualToString:NSURLUbiquitousItemDownloadingStatusNotDownloaded]){SCACloudUnavailable(parent);return;}
        struct stat final;if(!SCACloudValid(path,home,current,&final)||final.st_dev!=before.st_dev||final.st_ino!=before.st_ino){SCACloudUnavailable(parent);return;}
        NSError *error=nil;BOOL ok=evict?[NSFileManager.defaultManager evictUbiquitousItemAtURL:url error:&error]:[NSFileManager.defaultManager startDownloadingUbiquitousItemAtURL:url error:&error];
        SCAppendHistory(@{@"page":@"iCloud",@"path":path,@"action":action,@"result":ok?@"requested":@"failed",@"timestamp":NSDate.date.description},NULL);
        if(!ok){NSAlert *notice=[NSAlert new];notice.messageText=SCBilingual(@"iCloud 操作未完成",@"iCloud request not completed");notice.informativeText=error.localizedDescription?:SCBilingual(@"系统未接受此请求。",@"The system did not accept the request.");[notice addButtonWithTitle:SCBilingual(@"好",@"OK")];[notice beginSheetModalForWindow:parent completionHandler:nil];}
        if(refresh)refresh();
    }];
}
void SCAppleManage(NSWindow *parent, NSDictionary *row, void (^refresh)(void)) {
    if(![row isKindOfClass:NSDictionary.class])return;
    NSString *action=row[@"appleAction"];if(![action isKindOfClass:NSString.class])return;
    if([action isEqualToString:@"cloudEvict"]||[action isEqualToString:@"cloudDownload"]){SCACloudAction(parent,row,action,refresh);return;}
    if([action isEqualToString:@"inventoryReveal"]){
        NSString *path=row[@"path"],*home=NSHomeDirectory();struct stat st;char actual[PATH_MAX];
        if(!SCAInventoryAllowed(path,home)||!realpath(path.fileSystemRepresentation,actual)||![[NSString stringWithUTF8String:actual] isEqual:path]||lstat(path.fileSystemRepresentation,&st)||!S_ISDIR(st.st_mode)||![row[@"appleDevice"] isKindOfClass:NSNumber.class]||![row[@"appleInode"] isKindOfClass:NSNumber.class]||(unsigned long long)st.st_dev!=[row[@"appleDevice"] unsignedLongLongValue]||(unsigned long long)st.st_ino!=[row[@"appleInode"] unsignedLongLongValue])return;
        [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];return;
    }
    NSString *target=SCATools()[action];if(!target)return;
    NSURL *url=[target hasPrefix:@"/"]?[NSURL fileURLWithPath:target]:[NSURL URLWithString:target];
    if(![NSWorkspace.sharedWorkspace openURL:url]&&parent){NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"无法打开系统工具",@"Cannot open system tool");a.informativeText=SCBilingual(@"此 macOS 版本可能使用了不同的系统设置位置。",@"This macOS version may use a different settings location.");[a addButtonWithTitle:SCBilingual(@"好",@"OK")];[a beginSheetModalForWindow:parent completionHandler:nil];}
}
