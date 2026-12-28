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

// Open every component without resolving links. The descriptor remains the
// authority for enumeration, even if a pathname is changed concurrently.
static int SCOpenTrashDirectory(NSString *path) {
    if (!path.isAbsolutePath || ![path isEqual:path.stringByStandardizingPath]) return -1;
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
static unsigned long long SCTrashSize(int parent, const char *name, dev_t device, SCCancellationToken *token, BOOL *incomplete, NSUInteger depth) {
    struct stat st;
    if (token.isCancelled || depth>256 || fstatat(parent,name,&st,AT_SYMLINK_NOFOLLOW)!=0 || st.st_dev!=device) { *incomplete=YES; return 0; }
    if (S_ISREG(st.st_mode)) return st.st_size>0?(unsigned long long)st.st_size:0;
    if (!S_ISDIR(st.st_mode)) return 0;
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) { *incomplete=YES; return 0; }
    DIR *dir=fdopendir(fd); if(!dir) { close(fd); *incomplete=YES; return 0; }
    unsigned long long total=0; struct dirent *entry;
    for (;;) {
        if(token.isCancelled) { *incomplete=YES; break; }
        errno=0; entry=readdir(dir); if(!entry) { if(errno)*incomplete=YES; break; }
        if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."))continue;
        unsigned long long size=SCTrashSize(fd,entry->d_name,device,token,incomplete,depth+1);
        if(ULLONG_MAX-total<size) { total=ULLONG_MAX; *incomplete=YES; } else total+=size;
    }
    closedir(dir); return total;
}

static BOOL SCSafeRestoreDestination(NSString *path) {
    if(!path.isAbsolutePath || ![path isEqual:path.stringByStandardizingPath] || [path isEqual:@"/"]) return NO;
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
            if(!name) { if(issue)issue(SCBilingual(@"废纸篓中有无法读取名称的项目。",@"A Trash entry has an unreadable name.")); continue; }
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
            BOOL supported=S_ISREG(st.st_mode) || S_ISDIR(st.st_mode);
            NSString *status=!recovery?SCBilingual(@"恢复索引不可用",@"Recovery index unavailable"):protected?SCBilingual(@"受保护",@"Protected"):(!owned?SCBilingual(@"未验证",@"Unverified"):(!supported?SCBilingual(@"不支持恢复",@"Restore unsupported"):SCBilingual(@"在废纸篓中",@"In Trash")));
            NSDictionary *dates=SCTrashDates(st,recovery);
            NSString *detail=original?[NSString stringWithFormat:SCBilingual(@"原始位置：%@",@"Original location: %@"),original]:SCBilingual(@"原始位置不可用",@"Original location unavailable");
            [rows addObject:@{@"name":name,@"path":item,@"category":@"Trash",@"status":status,
                @"bytes":@(bytes),
                @"detail":detail,@"recoverySnapshot":recovery?:NSNull.null,@"protected":@(protected),@"modified":dates[@"modified"],@"trashedAt":dates[@"trashedAt"],@"batch":SCTrashBatchID(recovery[@"batch"]),@"volume":@(root.st_dev), @"device":@(st.st_dev), @"inode":@(st.st_ino), @"ctimeSec":@(st.st_ctimespec.tv_sec), @"ctimeNS":@(st.st_ctimespec.tv_nsec)}];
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

static BOOL RestoreAllowed(NSString *path,NSString *original,NSString *dest,NSArray *policy){
    if(!policy||SCPathIsProtected(path,policy)||SCPathIsProtected(dest,policy)||
       (original&&SCOriginalIsProtected(original,policy)))return NO;
    struct stat st;
    if(lstat(path.fileSystemRepresentation,&st)||(!S_ISDIR(st.st_mode)&&!S_ISREG(st.st_mode)))return NO;
    for(NSString *rule in policy){
        if(([rule hasPrefix:@"bundle:"]||[rule hasPrefix:@"rule:"])&&(!original||S_ISDIR(st.st_mode)))return NO;
    }
    if(!S_ISDIR(st.st_mode))return YES;
    __block BOOL failed=NO;
    NSDirectoryEnumerator *e=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:path isDirectory:YES]
        includingPropertiesForKeys:nil options:0 errorHandler:^BOOL(NSURL *url,NSError *error){(void)url;(void)error;failed=YES;return NO;}];
    if(!e)return NO;
    for(NSURL *child in e) {
        if(![child.path hasPrefix:[path stringByAppendingString:@"/"]])return NO;
        NSString *relative=[child.path substringFromIndex:path.length];
        if(SCPathIsProtected(child.path,policy) || SCPathIsProtected([dest stringByAppendingString:relative],policy))return NO;
    }
    return !failed;
}
// Copy regular files only. A temporary file is published with an exclusive rename
// after byte verification; the Trash source is never removed for this path.
BOOL SCTrashVerifiedCopy(int source, const char *name, int target, const char *newName, struct stat expected) {
    if(!S_ISREG(expected.st_mode)||expected.st_nlink!=1||expected.st_uid!=getuid()||expected.st_flags)return NO;
    int in=openat(source,name,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);struct stat before,after;
    if(in<0)return NO;
    if(fstat(in,&before)!=0 || before.st_dev!=expected.st_dev || before.st_ino!=expected.st_ino || before.st_ctimespec.tv_sec!=expected.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=expected.st_ctimespec.tv_nsec){close(in);return NO;}
    NSString *temporary=[@".sc-restore-" stringByAppendingString:NSUUID.UUID.UUIDString];
    int out=openat(target,temporary.fileSystemRepresentation,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(out<0){close(in);return NO;}
    struct stat created;BOOL haveCreated=fstat(out,&created)==0;
    BOOL ok=haveCreated && fcopyfile(in,out,NULL,COPYFILE_ALL)==0 && fstat(in,&after)==0 &&
        before.st_size==after.st_size && before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec && before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec &&
        before.st_ctimespec.tv_sec==after.st_ctimespec.tv_sec && before.st_ctimespec.tv_nsec==after.st_ctimespec.tv_nsec;
    struct stat copied;if(ok)ok=fstat(out,&copied)==0 && copied.st_size==before.st_size;
    char a[16384],b[16384];off_t offset=0;
    while(ok && offset<before.st_size){size_t count=(size_t)MIN((off_t)sizeof(a),before.st_size-offset);ssize_t x=pread(in,a,count,offset),y=pread(out,b,count,offset);if(x!=(ssize_t)count||y!=x||memcmp(a,b,count))ok=NO;else offset+=x;}
    if(ok)ok=fstat(in,&after)==0 && before.st_size==after.st_size && before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec && before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec && before.st_ctimespec.tv_sec==after.st_ctimespec.tv_sec && before.st_ctimespec.tv_nsec==after.st_ctimespec.tv_nsec;
    struct stat sourceNow,staged;
    if(ok)ok=fstatat(source,name,&sourceNow,AT_SYMLINK_NOFOLLOW)==0 &&
        sourceNow.st_dev==expected.st_dev && sourceNow.st_ino==expected.st_ino &&
        sourceNow.st_ctimespec.tv_sec==expected.st_ctimespec.tv_sec &&
        sourceNow.st_ctimespec.tv_nsec==expected.st_ctimespec.tv_nsec &&
        fstatat(target,temporary.fileSystemRepresentation,&staged,AT_SYMLINK_NOFOLLOW)==0 &&
        staged.st_dev==created.st_dev && staged.st_ino==created.st_ino &&
        renameatx_np(target,temporary.fileSystemRepresentation,target,newName,RENAME_EXCL)==0;
    if(!ok && haveCreated){struct stat current;if(fstatat(target,temporary.fileSystemRepresentation,&current,AT_SYMLINK_NOFOLLOW)==0 && current.st_dev==created.st_dev && current.st_ino==created.st_ino)unlinkat(target,temporary.fileSystemRepresentation,0);}
    close(out);close(in);return ok;
}
// Cross-volume directory restores are conservative: reject links, special files,
// mount points and changes during enumeration. The source is always retained.
static BOOL SCTrashCopyDirectoryContents(int source,int target,dev_t device,NSUInteger depth) {
    if(depth>256)return NO;
    struct stat before,after; if(fstat(source,&before)!=0 || before.st_dev!=device)return NO;
    int duplicate=dup(source); if(duplicate<0)return NO;
    DIR *dir=fdopendir(duplicate); if(!dir){close(duplicate);return NO;}
    BOOL ok=YES; struct dirent *entry;
    for(;;) {
        errno=0; entry=readdir(dir); if(!entry){if(errno)ok=NO;break;}
        if(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."))continue;
        struct stat st; if(fstatat(source,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0 || st.st_dev!=device || st.st_uid!=getuid() || st.st_flags){ok=NO;break;}
        if(S_ISREG(st.st_mode))ok=SCTrashVerifiedCopy(source,entry->d_name,target,entry->d_name,st);
        else if(S_ISDIR(st.st_mode)) {
            int in=openat(source,entry->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            struct stat opened; int out=-1;
            if(in>=0 && fstat(in,&opened)==0 && opened.st_dev==st.st_dev && opened.st_ino==st.st_ino &&
               opened.st_ctimespec.tv_sec==st.st_ctimespec.tv_sec && opened.st_ctimespec.tv_nsec==st.st_ctimespec.tv_nsec &&
               mkdirat(target,entry->d_name,0700)==0)out=openat(target,entry->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            ok=in>=0 && out>=0 && SCTrashCopyDirectoryContents(in,out,device,depth+1);
            if(ok)ok=fchmod(out,st.st_mode & 0777)==0;
            if(in>=0)close(in); if(out>=0)close(out);
        } else ok=NO;
        if(!ok)break;
    }
    closedir(dir);
    return ok && fstat(source,&after)==0 && before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec &&
        before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec && before.st_ctimespec.tv_sec==after.st_ctimespec.tv_sec &&
        before.st_ctimespec.tv_nsec==after.st_ctimespec.tv_nsec;
}
BOOL SCTrashVerifiedDirectoryCopy(int source,const char *name,int target,const char *newName,struct stat expected) {
    if(!S_ISDIR(expected.st_mode)||expected.st_uid!=getuid()||expected.st_flags)return NO;
    int in=openat(source,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC); struct stat st;
    if(in<0)return NO;
    if(fstat(in,&st)!=0 || st.st_dev!=expected.st_dev || st.st_ino!=expected.st_ino ||
       st.st_ctimespec.tv_sec!=expected.st_ctimespec.tv_sec || st.st_ctimespec.tv_nsec!=expected.st_ctimespec.tv_nsec){close(in);return NO;}
    NSString *temporary=[@".sc-restore-" stringByAppendingString:NSUUID.UUID.UUIDString];
    struct stat conflict;
    if(fstatat(target,newName,&conflict,AT_SYMLINK_NOFOLLOW)==0 || errno!=ENOENT || mkdirat(target,temporary.fileSystemRepresentation,0700)!=0){close(in);return NO;}
    int out=openat(target,temporary.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat created,current; BOOL haveCreated=out>=0 && fstat(out,&created)==0;
    BOOL ok=haveCreated && SCTrashCopyDirectoryContents(in,out,st.st_dev,0) && fchmod(out,st.st_mode & 0777)==0;
    struct stat sourceNow,staged;
    if(ok)ok=fstatat(source,name,&sourceNow,AT_SYMLINK_NOFOLLOW)==0 &&
        sourceNow.st_dev==expected.st_dev && sourceNow.st_ino==expected.st_ino &&
        sourceNow.st_ctimespec.tv_sec==expected.st_ctimespec.tv_sec &&
        sourceNow.st_ctimespec.tv_nsec==expected.st_ctimespec.tv_nsec &&
        fstatat(target,temporary.fileSystemRepresentation,&staged,AT_SYMLINK_NOFOLLOW)==0 &&
        staged.st_dev==created.st_dev && staged.st_ino==created.st_ino &&
        renameatx_np(target,temporary.fileSystemRepresentation,target,newName,RENAME_EXCL)==0;
    if(!ok && haveCreated && fstatat(target,temporary.fileSystemRepresentation,&current,AT_SYMLINK_NOFOLLOW)==0 &&
       current.st_dev==created.st_dev && current.st_ino==created.st_ino){/* Never recursively delete unverified files in a failed copy. */ unlinkat(target,temporary.fileSystemRepresentation,AT_REMOVEDIR);}
    if(out>=0)close(out);close(in);return ok;
}
static BOOL SCTrashCopyAcrossVolumes(int source,const char *name,int target,const char *newName,struct stat st) {
    return S_ISDIR(st.st_mode)?SCTrashVerifiedDirectoryCopy(source,name,target,newName,st):SCTrashVerifiedCopy(source,name,target,newName,st);
}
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
- (void)deleteSelected:(id)sender { (void)sender; if(self.inventoryToken || self.restoreToken)return; SCConfirmPermanentDeletion(self.window,[self selectedRows],^{ [self reload:nil]; if(self.refreshBlock)self.refreshBlock(); }); }
- (void)deleteFiltered:(id)sender { (void)sender; if(self.restoreToken)return; if(!self.complete){self.notice.stringValue=SCBilingual(@"扫描不完整，请刷新后再批量删除。",@"Inventory is incomplete; refresh before deleting a scope."); return;} SCConfirmPermanentDeletion(self.window,[self.visible copy],^{ [self reload:nil]; if(self.refreshBlock)self.refreshBlock(); }); }
- (void)deleteAll:(id)sender { (void)sender; if(self.restoreToken)return; if(!self.complete){self.notice.stringValue=SCBilingual(@"扫描不完整，请刷新后再批量删除。",@"Inventory is incomplete; refresh before deleting a scope."); return;} SCConfirmPermanentDeletion(self.window,[self.rows copy],^{ [self reload:nil]; if(self.refreshBlock)self.refreshBlock(); }); }
- (void)deleteVolume:(id)sender {
    (void)sender; if(self.restoreToken)return; if(!self.complete){self.notice.stringValue=SCBilingual(@"扫描不完整，请刷新后再批量删除。",@"Inventory is incomplete; refresh before deleting a scope."); return;} NSArray *selected=[self selectedRows]; if(!selected.count)return;
    id volume=selected[0][@"volume"]; NSMutableArray *items=[NSMutableArray array];
    for(NSDictionary *row in self.rows)if([row[@"volume"] isEqual:volume])[items addObject:row];
    SCConfirmPermanentDeletion(self.window,items,^{ [self reload:nil]; if(self.refreshBlock)self.refreshBlock(); });
}
- (void)startRestore:(NSArray *)items destinations:(NSArray *)destinations policy:(NSArray *)policy original:(BOOL)original chosenDirectory:(NSString *)chosen expectedDevice:(dev_t)device expectedInode:(ino_t)inode {
    SCCancellationToken *token=[SCCancellationToken new]; self.restoreToken=token;
    self.notice.stringValue=SCBilingual(@"正在恢复；可取消，当前项目完成后停止。",@"Restoring; cancellation stops after the current item.");
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0), ^{
        NSUInteger restored=0,copied=0,attempted=0;
        for(NSUInteger i=0;i<items.count && !token.isCancelled;i++) {
            @autoreleasepool {
                attempted++; NSDictionary *row=items[i]; NSString *path=row[@"path"], *name=path.lastPathComponent;
                NSString *destination=destinations[i], *newName=destination.lastPathComponent;
                NSArray *current=SCLoadProtections(); NSDictionary *record=SCRecoveryLookup(path);
                NSString *verified=record[@"originalPath"];
                BOOL allowed=[record isEqual:row[@"recoverySnapshot"]] && current && [current isEqual:policy] && (!original || [verified isEqual:destination]) && RestoreAllowed(path,verified,destination,current);
                int source=allowed?SCOpenTrashDirectory(path.stringByDeletingLastPathComponent):-1;
                int target=allowed?SCOpenTrashDirectory(destination.stringByDeletingLastPathComponent):-1;
                struct stat st,dir,dst; struct statfs fs;
                BOOL valid=source>=0 && target>=0 && fstat(source,&dir)==0 && dir.st_uid==getuid() &&
                    fstat(target,&dst)==0 && dst.st_uid==getuid() && !(dst.st_mode&0022) && fstatfs(target,&fs)==0 && (fs.f_flags&MNT_LOCAL) && !(fs.f_flags&MNT_RDONLY) &&
                    (!chosen || (dst.st_dev==device && dst.st_ino==inode)) &&
                    fstatat(source,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)==0 && st.st_uid==getuid() && st.st_dev==dir.st_dev &&
                    (uint64_t)st.st_dev==[row[@"device"] unsignedLongLongValue] && st.st_ino==[row[@"inode"] unsignedLongLongValue] &&
                    st.st_ctimespec.tv_sec==[row[@"ctimeSec"] longLongValue] && st.st_ctimespec.tv_nsec==[row[@"ctimeNS"] longValue] && !st.st_flags;
                BOOL across=valid && st.st_dev!=dst.st_dev;
                BOOL moved=valid && (across ? SCTrashCopyAcrossVolumes(source,name.fileSystemRepresentation,target,newName.fileSystemRepresentation,st) : renameatx_np(source,name.fileSystemRepresentation,target,newName.fileSystemRepresentation,RENAME_EXCL)==0);
                if(source>=0)close(source); if(target>=0)close(target);
                if(moved){restored++; if(across)copied++;}
                SCAppendHistory(@{@"page":@"Trash",@"action":@"restore",@"path":path,@"destination":destination,@"timestamp":NSDate.date.description,@"result":moved?@"succeeded":@"skipped"},NULL);
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if(self.restoreToken!=token)return;
            self.restoreToken=nil;
            self.restoreNotice=[NSString stringWithFormat:SCBilingual(@"已恢复 %lu / %lu 项（跨卷副本 %lu 项，原件保留）；已处理 %lu 项。失败时可能留下 .sc-restore- 临时副本。",@"Restored %lu of %lu items (%lu cross-volume copies; originals retained); %lu processed. Failed operations may leave .sc-restore- temporary copies."),(unsigned long)restored,(unsigned long)items.count,(unsigned long)copied,(unsigned long)attempted];
            [self reload:nil]; if(self.refreshBlock)self.refreshBlock();
        });
    });
}
- (void)restoreOriginal:(id)sender {
    (void)sender; if(self.inventoryToken || self.restoreToken)return; NSArray *items=[self selectedRows]; if(!items.count)return;
    NSMutableArray *destinations=[NSMutableArray array];
    for(NSDictionary *row in items) {
        NSString *path=SCRecoveryLookup(row[@"path"])[@"originalPath"];
        if(!SCSafeRestoreDestination(path)) { self.notice.stringValue=SCBilingual(@"至少一个所选项目的原始位置不可用或不安全。",@"Original location is unavailable for at least one selected item."); return; }
        [destinations addObject:path];
    }
    NSAlert *alert=[NSAlert new]; alert.messageText=SCBilingual(@"恢复到原始位置？",@"Restore to original locations?");
    alert.informativeText=[NSString stringWithFormat:SCBilingual(@"不会替换已有名称。跨卷恢复保留废纸篓原件；失败可能留下 .sc-restore- 临时副本。目标位置：\n%@",@"Existing names will not be replaced. Cross-volume restores retain originals in Trash; failures may leave .sc-restore- temporary copies. Destinations:\n%@"),[destinations componentsJoinedByString:@"\n"]];
    [alert addButtonWithTitle:SCBilingual(@"取消",@"Cancel")]; [alert addButtonWithTitle:SCBilingual(@"恢复",@"Restore")];
    if([alert runModal]!=NSAlertSecondButtonReturn)return;
    NSArray *policy=SCLoadProtections(); if(!policy) { self.notice.stringValue=SCBilingual(@"保护设置不可用。",@"Protection settings are unavailable."); return; }
    [self startRestore:items destinations:destinations policy:policy original:YES chosenDirectory:nil expectedDevice:0 expectedInode:0];
}
- (void)restore:(id)sender {
    (void)sender; if(self.inventoryToken || self.restoreToken)return; NSArray *items=[self selectedRows]; if(!items.count)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel]; panel.canChooseFiles=NO; panel.canChooseDirectories=YES;
    panel.allowsMultipleSelection=NO; panel.message=SCBilingual(@"选择所选废纸篓项目的目标位置。",@"Choose a destination for the selected Trash items.");
    if([panel runModal]!=NSModalResponseOK)return;
    NSString *destination=panel.URL.path; NSArray *policy=SCLoadProtections();
    if(!policy || !SCSafeRestoreDestination(destination) || SCPathIsProtected(destination,policy)) { self.notice.stringValue=SCBilingual(@"无法验证目标位置或保护设置。",@"Destination or protection settings cannot be verified."); return; }
    int target=SCOpenTrashDirectory(destination); struct stat dst; struct statfs fs;
    BOOL valid=target>=0 && fstat(target,&dst)==0 && fstatfs(target,&fs)==0 && dst.st_uid==getuid() && !(dst.st_mode&0022) && (fs.f_flags&MNT_LOCAL) && !(fs.f_flags&MNT_RDONLY);
    if(target>=0)close(target);
    if(!valid) { self.notice.stringValue=SCBilingual(@"目标必须是不含符号链接的私有、可写本地目录。",@"Destination must be a private, writable local directory without symbolic links."); return; }
    NSAlert *alert=[NSAlert new]; alert.messageText=SCBilingual(@"恢复所选项目？",@"Restore selected items?");
    alert.informativeText=[NSString stringWithFormat:SCBilingual(@"将 %lu 个项目恢复到 %@。不会替换已有名称。跨卷恢复保留废纸篓原件；失败可能留下 .sc-restore- 临时副本。",@"Restore %lu items to %@. Existing names will not be replaced. Cross-volume restores retain originals in Trash; failures may leave .sc-restore- temporary copies."),(unsigned long)items.count,destination];
    [alert addButtonWithTitle:SCBilingual(@"取消",@"Cancel")]; [alert addButtonWithTitle:SCBilingual(@"恢复",@"Restore")];
    if([alert runModal]!=NSAlertSecondButtonReturn)return;
    target=SCOpenTrashDirectory(destination); struct stat after;
    valid=target>=0 && fstat(target,&after)==0 && after.st_dev==dst.st_dev && after.st_ino==dst.st_ino;
    if(target>=0)close(target);
    if(!valid){self.notice.stringValue=SCBilingual(@"目标目录已更改，请重试。",@"The destination directory changed; try again.");return;}
    NSMutableArray *destinations=[NSMutableArray array]; for(NSDictionary *row in items)[destinations addObject:[destination stringByAppendingPathComponent:[row[@"path"] lastPathComponent]]];
    [self startRestore:items destinations:destinations policy:policy original:NO chosenDirectory:destination expectedDevice:dst.st_dev expectedInode:dst.st_ino];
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
        @[@"path",SCBilingual(@"路径",@"Path"),@340],@[@"batch",SCBilingual(@"批次 ID",@"Batch ID"),@310]]) {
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
