#import "SCIndex.h"
#import "SCScanEngine.h"
#import "SCLanguage.h"
#include <errno.h>
#include <math.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#import <sqlite3.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <unistd.h>

// A single lock serializes a scan with readers, so a page always comes from a
// committed generation. Cancellation rolls the complete generation back.
static NSObject *IndexLock(void) {
    static NSObject *lock; static dispatch_once_t once;
    dispatch_once(&once, ^{ lock=[NSObject new]; }); return lock;
}
#ifdef SC_INDEX_TESTING
static NSURL *SCTestIndexDirectory;
// Test-only seam for deterministic dirty-directory comparison. It bypasses
// stream delivery but not the production transaction/replacement algorithm.
static NSArray *SCTestDirtyFolders;
static BOOL SCTestUsedIncremental;
static BOOL SCTestAllowWatch;
#endif
// Use Darwin's literal physical path, not NSString's presentation-oriented
// normalization (which can strip /private on some Foundation versions).
// The path identity remains an observation, not same-UID race protection.
static NSString *IndexCanonicalPath(NSString *path){
    if(!path.isAbsolutePath)return nil;
    char physical[PATH_MAX];
    if(!realpath(path.fileSystemRepresentation,physical))return nil;
    return [NSFileManager.defaultManager stringWithFileSystemRepresentation:physical length:strlen(physical)];
}
static sqlite3 *OpenIndexMode(BOOL writable) {
    if(getuid()==0||getuid()!=geteuid())return NULL;
#ifdef SC_INDEX_TESTING
    // Native index tests must never touch the real Application Support.
    NSURL *dir=SCTestIndexDirectory;
#else
    NSURL *base=[NSFileManager.defaultManager URLForDirectory:NSApplicationSupportDirectory inDomain:NSUserDomainMask appropriateForURL:nil create:writable error:NULL];
    NSURL *dir=[base URLByAppendingPathComponent:@"SysClean" isDirectory:YES];
#endif
    if(!dir||![dir.path.stringByDeletingLastPathComponent isEqual:IndexCanonicalPath(dir.path.stringByDeletingLastPathComponent)]||
       (writable&&![NSFileManager.defaultManager createDirectoryAtURL:dir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL])) return NULL;
    struct stat ds,existing;struct statfs fs;
    if(![dir.path isEqual:IndexCanonicalPath(dir.path)]||lstat(dir.path.fileSystemRepresentation,&ds)!=0||!S_ISDIR(ds.st_mode)||ds.st_uid!=getuid()||(ds.st_mode&0077)||
       statfs(dir.path.fileSystemRepresentation,&fs)||!(fs.f_flags&MNT_LOCAL))return NULL;
    NSString *dbPath=[dir URLByAppendingPathComponent:@"file-index.sqlite3"].path;
    for(NSString *suffix in @[@"",@"-journal",@"-wal",@"-shm"]){
        NSString *file=[dbPath stringByAppendingString:suffix];
        if(lstat(file.fileSystemRepresentation,&existing)){
            if(errno!=ENOENT)return NULL;
        }else if(!S_ISREG(existing.st_mode)||existing.st_uid!=getuid()||existing.st_nlink!=1||existing.st_dev!=ds.st_dev)return NULL;
    }
    int flags=(writable?(SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE):SQLITE_OPEN_READONLY)|SQLITE_OPEN_FULLMUTEX;
#ifdef SQLITE_OPEN_NOFOLLOW
    flags|=SQLITE_OPEN_NOFOLLOW;
#endif
    sqlite3 *db=NULL;
    if(sqlite3_open_v2(dbPath.fileSystemRepresentation,&db,flags,NULL)!=SQLITE_OK) { if(db)sqlite3_close(db); return NULL; }
    sqlite3_busy_timeout(db,5000);
    if(!writable)return db;
    if(sqlite3_exec(db,"CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, bytes INTEGER NOT NULL, allocated INTEGER NOT NULL, modified REAL NOT NULL, generation TEXT NOT NULL); CREATE INDEX IF NOT EXISTS files_size ON files(bytes DESC,path);",NULL,NULL,NULL)!=SQLITE_OK){sqlite3_close(db);return NULL;}
    // Existing databases predate inode accounting; duplicate-column errors are harmless.
    sqlite3_exec(db,"ALTER TABLE files ADD COLUMN device INTEGER",NULL,NULL,NULL);
    sqlite3_exec(db,"ALTER TABLE files ADD COLUMN inode INTEGER",NULL,NULL,NULL);
    return db;
}
static sqlite3 *OpenIndex(void){return OpenIndexMode(YES);}
static NSString *Category(NSString *path){
    NSString *ext=path.pathExtension.lowercaseString;
    if([@[@"jpg",@"jpeg",@"png",@"heic",@"gif",@"webp",@"tiff"] containsObject:ext])return @"图片";
    if([@[@"mov",@"mp4",@"mkv",@"avi"] containsObject:ext])return @"视频";
    if([@[@"mp3",@"m4a",@"wav",@"flac"] containsObject:ext])return @"音频";
    if([@[@"zip",@"tar",@"gz",@"dmg",@"7z"] containsObject:ext])return @"归档";
    if([@[@"pdf",@"doc",@"docx",@"txt",@"md",@"xlsx"] containsObject:ext])return @"文档";
    return @"其他文件";
}
static NSArray *Page(sqlite3 *db,NSUInteger offset,NSString *query){
    sqlite3_stmt *stmt=NULL; NSMutableArray *rows=[NSMutableArray array];
    const char *sql=query.length
        ?"SELECT path,bytes,allocated,modified,device,inode FROM files WHERE instr(lower(path),lower(?))>0 ORDER BY bytes DESC,path LIMIT 200 OFFSET ?"
        :"SELECT path, bytes, allocated, modified, device, inode FROM files ORDER BY bytes DESC, path LIMIT 200 OFFSET ?";
    BOOL ok=sqlite3_prepare_v2(db,sql,-1,&stmt,NULL)==SQLITE_OK&&
        (!query.length||sqlite3_bind_text(stmt,1,query.UTF8String,-1,SQLITE_TRANSIENT)==SQLITE_OK)&&
        sqlite3_bind_int64(stmt,query.length?2:1,(sqlite3_int64)MIN(offset,(NSUInteger)INT64_MAX))==SQLITE_OK;
    int step=SQLITE_ERROR;
    while(ok&&(step=sqlite3_step(stmt))==SQLITE_ROW){
        const char *raw=(const char *)sqlite3_column_text(stmt,0); NSString *path=raw?[NSString stringWithUTF8String:raw]:nil;
        if(!path){ok=NO;break;}
        [rows addObject:@{@"path":path,@"name":path.lastPathComponent,@"category":Category(path),@"status":@"仅查看",@"indexDevice":@(sqlite3_column_int64(stmt,4)),@"indexInode":@(sqlite3_column_int64(stmt,5)),@"detail":SCBilingual(@"索引快照，清理前请重新扫描。",@"Index snapshot. Scan again before cleanup."),@"preview":@NO,@"bytes":@(sqlite3_column_int64(stmt,1)),@"allocated":@(sqlite3_column_int64(stmt,2)),@"modified":[NSDate dateWithTimeIntervalSince1970:sqlite3_column_double(stmt,3)]}];
    }
    if(sqlite3_finalize(stmt)!=SQLITE_OK)ok=NO;
    return ok&&step==SQLITE_DONE?rows:nil;
}
static NSNumber *Count(sqlite3 *db,NSString *query){
    sqlite3_stmt *stmt=NULL;NSNumber *count=nil;
    const char *sql=query.length?"SELECT count(*) FROM files WHERE instr(lower(path),lower(?))>0":"SELECT count(*) FROM files";
    if(sqlite3_prepare_v2(db,sql,-1,&stmt,NULL)==SQLITE_OK&&
       (!query.length||sqlite3_bind_text(stmt,1,query.UTF8String,-1,SQLITE_TRANSIENT)==SQLITE_OK)&&
       sqlite3_step(stmt)==SQLITE_ROW){
        sqlite3_int64 n=sqlite3_column_int64(stmt,0);
        if(n>=0&&sqlite3_step(stmt)==SQLITE_DONE)count=@(n);
    }
    if(sqlite3_finalize(stmt)!=SQLITE_OK)count=nil;return count;
}
static NSDictionary *Summary(sqlite3 *db){
    sqlite3_stmt *stmt=NULL;NSDictionary *result=nil;
    const char *sql="SELECT count(*),coalesce(sum(bytes),0),coalesce(sum(allocated),0) FROM (SELECT max(bytes) AS bytes,max(allocated) AS allocated FROM files GROUP BY CASE WHEN device IS NULL OR inode IS NULL THEN rowid ELSE 0 END,device,inode)";
    if(sqlite3_prepare_v2(db,sql,-1,&stmt,NULL)==SQLITE_OK&&sqlite3_step(stmt)==SQLITE_ROW){
        NSDictionary *values=@{@"uniqueFiles":@(sqlite3_column_int64(stmt,0)),@"bytes":@(sqlite3_column_int64(stmt,1)),@"allocated":@(sqlite3_column_int64(stmt,2))};
        if(sqlite3_step(stmt)==SQLITE_DONE)result=values;
    }
    if(sqlite3_finalize(stmt)!=SQLITE_OK)result=nil;return result;
}
static BOOL GenerationMatches(sqlite3 *db,const char *generation){
    sqlite3_stmt *q=NULL;BOOL match=NO;
    if(sqlite3_prepare_v2(db,"SELECT value FROM baseline",-1,&q,NULL)==SQLITE_OK&&sqlite3_step(q)==SQLITE_ROW&&sqlite3_column_text(q,0)){
        match=!strcmp((const char *)sqlite3_column_text(q,0),generation);
        if(sqlite3_step(q)!=SQLITE_DONE)match=NO;
    }
    if(sqlite3_finalize(q)!=SQLITE_OK)match=NO;return match;
}
NSDictionary *SCIndexQuery(SCIndexScanStatus expected,NSUInteger offset,NSString *query){
    if(!SCIndexStatusCanBrowse(expected)||strnlen(expected.generation,sizeof expected.generation)!=36)return nil;
    @synchronized(IndexLock()){
        sqlite3 *db=OpenIndexMode(NO);if(!db)return nil;
        BOOL ok=sqlite3_exec(db,"BEGIN DEFERRED",NULL,NULL,NULL)==SQLITE_OK&&GenerationMatches(db,expected.generation);
        NSNumber *fullCount=ok?Count(db,@""):nil;
        ok=fullCount&&(!expected.totalKnown||fullCount.unsignedIntegerValue==expected.totalIndexed);
        NSNumber *count=ok?(query.length?Count(db,query):fullCount):nil;
        NSArray *rows=count?Page(db,offset,query):nil;
        NSUInteger total=count.unsignedIntegerValue;
        NSDictionary *summary=rows&&offset==0&&!query.length?Summary(db):@{};
        ok=count&&rows&&summary&&rows.count==(offset>=total?0:MIN((NSUInteger)200,total-offset));
        NSDictionary *result=nil;
        if(ok&&sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)==SQLITE_OK)
            result=@{@"count":count,@"rows":rows,@"summary":summary};
        else sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
        sqlite3_close(db);return result;
    }
}
BOOL SCIndexRowCanReveal(NSDictionary *row){
    NSString *path=row[@"path"];
    if(![path isKindOfClass:NSString.class]||!path.isAbsolutePath||
       ![row[@"indexInode"] unsignedLongLongValue]||!row[@"indexDevice"]||
       ![row[@"modified"] isKindOfClass:NSDate.class]||!row[@"bytes"])return NO;
    struct stat st;struct statfs fs;
    if(![path isEqual:IndexCanonicalPath(path)]||lstat(path.fileSystemRepresentation,&st)||!S_ISREG(st.st_mode)||
       statfs(path.fileSystemRepresentation,&fs)||!(fs.f_flags&MNT_LOCAL)||
       st.st_dev!=[row[@"indexDevice"] longLongValue]||st.st_ino!=[row[@"indexInode"] unsignedLongLongValue]||
       st.st_size!=[row[@"bytes"] longLongValue])return NO;
    NSDate *modified=[NSDate dateWithTimeIntervalSince1970:st.st_mtimespec.tv_sec+st.st_mtimespec.tv_nsec/1e9];
    return [modified isEqualToDate:row[@"modified"]];
}
NSArray *SCIndexPage(NSUInteger offset,NSString *query){
    @synchronized(IndexLock()){sqlite3 *db=OpenIndexMode(NO);if(!db)return @[];NSArray *rows=Page(db,offset,query);sqlite3_close(db);return rows?:@[];}
}
NSUInteger SCIndexCount(NSString *query){
    @synchronized(IndexLock()){sqlite3 *db=OpenIndexMode(NO);if(!db)return 0;NSNumber *n=Count(db,query);sqlite3_close(db);return n.unsignedIntegerValue;}
}
NSDictionary *SCIndexSummary(void){
    @synchronized(IndexLock()){sqlite3 *db=OpenIndexMode(NO);if(!db)return @{};NSDictionary *result=Summary(db);sqlite3_close(db);return result?:@{};}
}
#import <CoreServices/CoreServices.h>
// Only a live stream spanning two completed scans authorizes reuse. A restart,
// mount change, event loss or a different database generation forces traversal.
@interface SCIndexWatch : NSObject
@property(nonatomic) FSEventStreamRef stream;
@property(nonatomic,strong) dispatch_queue_t queue;
@property(nonatomic,strong) NSMutableSet<NSString *> *dirty;
@property(nonatomic,copy) NSString *scope;
@property(nonatomic,copy) NSString *generation;
@property(nonatomic) BOOL lost;
@property(nonatomic) BOOL hardlinks;
@property(nonatomic) NSTimeInterval lastWall;
@property(nonatomic) NSTimeInterval lastUptime;
@end
static SCIndexWatch *watch;
static void Changed(ConstFSEventStreamRef stream,void *context,size_t n,void *paths,
                    const FSEventStreamEventFlags flags[],const FSEventStreamEventId ids[]){
    (void)stream;(void)ids;
    SCIndexWatch *w=(__bridge SCIndexWatch *)context;
    NSArray *names=(__bridge NSArray *)paths;
    for(size_t i=0;i<n;i++){
        if(flags[i]&(kFSEventStreamEventFlagMustScanSubDirs|kFSEventStreamEventFlagUserDropped|
            kFSEventStreamEventFlagKernelDropped|kFSEventStreamEventFlagEventIdsWrapped|
            kFSEventStreamEventFlagRootChanged|kFSEventStreamEventFlagMount|kFSEventStreamEventFlagUnmount|
            kFSEventStreamEventFlagItemIsHardlink|kFSEventStreamEventFlagItemIsLastHardlink)){
            w.lost=YES;break;
        }
        NSString *path=names[i];
        // File-level notifications carry the changed entry, not its directory.
        // Include both sides of rename/create/remove and rescan the parent.
        if(flags[i]&(kFSEventStreamEventFlagItemIsFile|kFSEventStreamEventFlagItemIsSymlink|
            kFSEventStreamEventFlagItemRenamed|kFSEventStreamEventFlagItemCreated|kFSEventStreamEventFlagItemRemoved))
            path=path.stringByDeletingLastPathComponent;
        if(!path.isAbsolutePath||w.dirty.count>=1024){w.lost=YES;break;}
        [w.dirty addObject:path];
    }
}
@implementation SCIndexWatch
- (void)stop{
    if(!_stream)return;
    FSEventStreamStop(_stream);FSEventStreamInvalidate(_stream);
    dispatch_sync(_queue, ^{});
    FSEventStreamRelease(_stream);_stream=NULL;
}
@end
static NSArray *ChangedFolders(NSString *root,NSSet *paths,dev_t device){
    NSMutableArray *out=[NSMutableArray array];
    NSString *prefix=[root stringByAppendingString:@"/"];
    for(NSString *name in [paths.allObjects sortedArrayUsingSelector:@selector(compare:)]){
        if(![name hasPrefix:prefix])return nil;
        NSString *path=name;struct stat st;
        while(lstat(path.fileSystemRepresentation,&st)!=0){
            if(errno!=ENOENT)return nil;
            path=path.stringByDeletingLastPathComponent;
            if(![path hasPrefix:prefix])return nil;
        }
        if(!S_ISDIR(st.st_mode)||st.st_dev!=device||![path isEqual:IndexCanonicalPath(path)])return nil;
        BOOL covered=NO;
        for(NSString *prior in out)if([prior isEqual:path]||[path hasPrefix:[prior stringByAppendingString:@"/"]]){covered=YES;break;}
        if(!covered)[out addObject:path];
    }
    return out;
}
// Root device/inode alone cannot distinguish mount replacement, permission
// changes in an ancestor, or a reused inode. Use this conservative local
// identity stamp only for optimization; it is not an atomic filesystem snapshot.
static NSString *ScopeStamp(NSString *root,struct statfs fs){
    NSData *mountToken=[NSData dataWithBytes:&fs.f_fsid length:sizeof(fs.f_fsid)];
    NSMutableString *scope=[NSMutableString stringWithFormat:@"%@:%@",root,[mountToken base64EncodedStringWithOptions:0]];
    for(NSString *path=root;path.length;path=path.stringByDeletingLastPathComponent){
        struct stat st;
        if(lstat(path.fileSystemRepresentation,&st)||!S_ISDIR(st.st_mode)||access(path.fileSystemRepresentation,X_OK|([path isEqual:root]?R_OK:0)))return nil;
        [scope appendFormat:@":%llu:%llu:%u:%u:%u:%lld:%ld",(uint64_t)st.st_dev,(uint64_t)st.st_ino,
            (unsigned)st.st_mode,(unsigned)st.st_uid,(unsigned)st.st_gid,(long long)st.st_ctimespec.tv_sec,st.st_ctimespec.tv_nsec];
        if([path isEqual:@"/"])break;
    }
    return scope;
}
static BOOL ReuseTimeValid(NSTimeInterval priorWall,NSTimeInterval priorUptime,NSTimeInterval nowWall,NSTimeInterval nowUptime){
    NSTimeInterval elapsed=nowWall-priorWall,runtime=nowUptime-priorUptime;
    // Force a full scan after a long idle interval or a sleep/clock adjustment.
    return priorWall>0&&priorUptime>0&&elapsed>=0&&elapsed<=300&&runtime>=0&&fabs(elapsed-runtime)<2;
}
static NSArray *StartWatch(sqlite3 *db,NSURL *directory,struct stat st,struct statfs fs){
    NSString *root=directory.path;
    BOOL allowed=(fs.f_flags&MNT_LOCAL)&&![root isEqual:@"/"]&&[root isEqual:IndexCanonicalPath(root)];
    NSString *scope=allowed?ScopeStamp(root,fs):nil;
    allowed=scope!=nil;
#ifdef SC_INDEX_TESTING
    if(!SCTestAllowWatch)allowed=NO;
#endif
    if(allowed&&watch.stream&&[scope isEqual:watch.scope]&&watch.generation&&!watch.hardlinks&&
       ReuseTimeValid(watch.lastWall,watch.lastUptime,NSDate.date.timeIntervalSince1970,NSProcessInfo.processInfo.systemUptime)){
        BOOL match=GenerationMatches(db,watch.generation.UTF8String);
        if(match){
            FSEventStreamFlushSync(watch.stream);
            __block NSSet *paths=nil;
            dispatch_sync(watch.queue,^{if(!watch.lost)paths=[watch.dirty copy];[watch.dirty removeAllObjects];});
            NSArray *folders=paths?ChangedFolders(root,paths,st.st_dev):nil;
            if(folders)return folders;
        }
    }
    [watch stop];watch=nil;
    if(!allowed)return nil;
    watch=[SCIndexWatch new];watch.scope=scope;watch.dirty=[NSMutableSet set];
    watch.queue=dispatch_queue_create("org.sysclean.index.events",DISPATCH_QUEUE_SERIAL);
    FSEventStreamContext context={0,(__bridge void *)watch,NULL,NULL,NULL};
    watch.stream=FSEventStreamCreate(NULL,Changed,&context,(__bridge CFArrayRef)@[root],
        kFSEventStreamEventIdSinceNow,0.15,kFSEventStreamCreateFlagUseCFTypes|kFSEventStreamCreateFlagWatchRoot|kFSEventStreamCreateFlagFileEvents);
    if(watch.stream){
        FSEventStreamSetDispatchQueue(watch.stream,watch.queue);
        if(!FSEventStreamStart(watch.stream)){
            FSEventStreamInvalidate(watch.stream);FSEventStreamRelease(watch.stream);watch.stream=NULL;
        }
    }
    return nil;
}

BOOL SCIndexClear(void){
    @synchronized(IndexLock()){
        sqlite3 *db=OpenIndex();
        if(!db)return NO;
        const char *clear="PRAGMA secure_delete=ON; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS baseline(value TEXT NOT NULL); DELETE FROM files; DELETE FROM baseline; COMMIT;";
        BOOL ok=sqlite3_exec(db,clear,NULL,NULL,NULL)==SQLITE_OK;
        if(ok){
            [watch stop];watch=nil;
            // Reclaim unused pages where possible. A busy reader can delay compaction.
            sqlite3_exec(db,"VACUUM",NULL,NULL,NULL);
        }else sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
        sqlite3_close(db);
        return ok;
    }
}

NSArray *SCIndexScanWithStatus(NSURL *directory,SCCancellationToken *token,NSArray *protections,SCIndexScanStatus *status,void (^issue)(NSString *)){
    (void)protections;
    SCIndexScanStatus fallback;
    if(!status)status=&fallback;
    *status=(SCIndexScanStatus){.completion=SCIndexCompletionFailed};
    if(token.cancelled){status->completion=SCIndexCompletionCancelled;return @[];}
    @synchronized(IndexLock()){
        struct stat root;struct statfs fs;
        if(getuid()==0||getuid()!=geteuid()||!directory.isFileURL||lstat(directory.path.fileSystemRepresentation,&root)!=0||!S_ISDIR(root.st_mode)||access(directory.path.fileSystemRepresentation,R_OK|X_OK)||statfs(directory.path.fileSystemRepresentation,&fs)!=0||
           ![directory.path isEqual:IndexCanonicalPath(directory.path)]) {
            issue(SCBilingual(@"[不完整] 无法索引：请选择可访问的实际目录。",@"[Incomplete] Select an accessible, canonical directory to index."));return @[];
        }
        if(!(fs.f_flags&MNT_LOCAL)){
            issue(SCBilingual(@"[不完整] 网络卷无法索引，请选择本地卷。",@"[Incomplete] Network volumes cannot be indexed; select a local volume."));return @[];
        }
        NSNumber *rootCloud=nil;
        if(![directory getResourceValue:&rootCloud forKey:NSURLIsUbiquitousItemKey error:NULL]||rootCloud.boolValue){issue(SCBilingual(@"[不完整] 云目录无法安全索引。",@"[Incomplete] Cloud directories cannot be safely indexed."));return @[];}
        sqlite3 *db=OpenIndex();if(!db){issue(SCBilingual(@"[不完整] 无法打开索引数据库。",@"[Incomplete] Index database could not be opened."));return @[];}
        BOOL ok=sqlite3_exec(db,"BEGIN IMMEDIATE;CREATE TABLE IF NOT EXISTS baseline(value TEXT NOT NULL);",NULL,NULL,NULL)==SQLITE_OK;
        NSArray *changed=ok?StartWatch(db,directory,root,fs):nil;
#ifdef SC_INDEX_TESTING
        if(ok&&SCTestDirtyFolders){changed=SCTestDirtyFolders;SCTestDirtyFolders=nil;}
        SCTestUsedIncremental=(changed!=nil);
#endif
        NSArray *folders=changed?:@[directory.path];
        // During an incremental pass, buffer issue diagnostics so a fallback
        // to full rebuild does not report the same unavailable paths twice.
        NSMutableArray<NSString *> *bufferedIssues=changed?[NSMutableArray array]:nil;
        void (^reportIssue)(NSString *)=^(NSString *message){
            if(!message)return;
            if(bufferedIssues)[bufferedIssues addObject:message];
            else if(issue)issue(message);
        };
        // SQLite mutates these files while the index is being built. Never
        // include the database or its transient sidecars in its own snapshot.
        const char *dbFilename=sqlite3_db_filename(db,"main");
        NSString *dbPath=dbFilename?IndexCanonicalPath([NSString stringWithUTF8String:dbFilename]):nil;
        if(!changed&&ok)ok=sqlite3_exec(db,"DELETE FROM files",NULL,NULL,NULL)==SQLITE_OK;
        sqlite3_stmt *put=NULL;
        if(ok)ok=sqlite3_prepare_v2(db,"INSERT INTO files(path,bytes,allocated,modified,generation,device,inode) VALUES(?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET bytes=excluded.bytes,allocated=excluded.allocated,modified=excluded.modified,generation=excluded.generation,device=excluded.device,inode=excluded.inode",-1,&put,NULL)==SQLITE_OK;
        NSString *generation=NSUUID.UUID.UUIDString;
        __block NSUInteger unavailable=0;NSUInteger excluded=0;BOOL foundHardlinks=NO;
        for(NSString *folder in folders)@autoreleasepool{
        if(!ok||token.cancelled)break;
        if(changed){
            NSString *prefix=[folder stringByAppendingString:@"/"];
            sqlite3_stmt *remove=NULL;
            ok=sqlite3_prepare_v2(db,"DELETE FROM files WHERE path=? OR (path>=? AND path<?)",-1,&remove,NULL)==SQLITE_OK;
            if(ok){
                sqlite3_bind_text(remove,1,folder.UTF8String,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(remove,2,prefix.UTF8String,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(remove,3,[folder stringByAppendingString:@"0"].UTF8String,-1,SQLITE_TRANSIENT);
                ok=sqlite3_step(remove)==SQLITE_DONE;
            }
            sqlite3_finalize(remove);
            if(!ok)break;
        }
        NSDirectoryEnumerator *enumerator=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:folder isDirectory:YES] includingPropertiesForKeys:@[NSURLIsUbiquitousItemKey] options:0 errorHandler:^BOOL(NSURL *url,NSError *error){unavailable++;reportIssue([NSString stringWithFormat:@"%@: %@",url.path,error.localizedDescription]);return YES;}];
        if(!enumerator)ok=NO;
        NSMutableSet *devices=[NSMutableSet setWithObject:@(root.st_dev)];
        BOOL volumeRoot=[directory.path isEqualToString:@"/"];
        for(NSURL *url in enumerator) @autoreleasepool {
            if(!ok||token.isCancelled)break;
            struct stat st;
            // Resolve aliases only for potential SQLite files. Resolving every
            // parent path adds a filesystem lookup per ancestor per indexed file.
            if([url.lastPathComponent hasPrefix:@"file-index.sqlite3"] && dbPath){
                NSString *resolvedPath=[IndexCanonicalPath(url.path.stringByDeletingLastPathComponent) stringByAppendingPathComponent:url.lastPathComponent];
                if([resolvedPath isEqual:dbPath]||[resolvedPath isEqual:[dbPath stringByAppendingString:@"-journal"]]||
                   [resolvedPath isEqual:[dbPath stringByAppendingString:@"-wal"]]||[resolvedPath isEqual:[dbPath stringByAppendingString:@"-shm"]]){excluded++;continue;}
            }
            if(volumeRoot&&[@[@"/System/Volumes",@"/dev",@"/net",@"/Network",@"/Volumes"] containsObject:url.path]){
                excluded++;[enumerator skipDescendants];continue;
            }
            if(lstat(url.path.fileSystemRepresentation,&st)!=0){unavailable++;reportIssue([NSString stringWithFormat:SCBilingual(@"无法读取：%@",@"Could not read: %@"),url.path]);continue;}
            if(![devices containsObject:@(st.st_dev)]){
                NSNumber *internal=nil;
                BOOL topLevel=volumeRoot && [url.path.stringByDeletingLastPathComponent isEqualToString:@"/"];
                struct statfs childFS;BOOL admit=NO,known=YES;
                if(topLevel){
                    if(statfs(url.path.fileSystemRepresentation,&childFS))known=NO;
                    else if(childFS.f_flags&MNT_LOCAL){
                        known=[url getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]&&[internal isKindOfClass:NSNumber.class];
                        admit=known&&internal.boolValue;
                    }
                }
                if(admit)[devices addObject:@(st.st_dev)];
                else {
                    if(known)excluded++;else unavailable++;
                    if(S_ISDIR(st.st_mode))[enumerator skipDescendants];continue;
                }
            }
            if(!S_ISDIR(st.st_mode)&&!S_ISREG(st.st_mode)){excluded++;continue;}
            NSNumber *cloud=nil;
            BOOL known=[url getResourceValue:&cloud forKey:NSURLIsUbiquitousItemKey error:NULL];
            if(!known||cloud.boolValue){
                if(known)excluded++;else unavailable++;
                if(S_ISDIR(st.st_mode))[enumerator skipDescendants];
                continue;
            }
            if(S_ISDIR(st.st_mode)&&access(url.path.fileSystemRepresentation,R_OK|X_OK)){
                unavailable++;[enumerator skipDescendants];
                reportIssue([NSString stringWithFormat:SCBilingual(@"无法读取：%@",@"Could not read: %@"),url.path]);continue;
            }
            if(!S_ISREG(st.st_mode))continue;
            if(st.st_size<0||st.st_blocks<0||st.st_blocks>INT64_MAX/512){unavailable++;continue;}
            if(st.st_nlink>1)foundHardlinks=YES;
            sqlite3_bind_text(put,1,url.path.UTF8String,-1,SQLITE_TRANSIENT);
            sqlite3_bind_int64(put,2,st.st_size);sqlite3_bind_int64(put,3,st.st_blocks*512);
            sqlite3_bind_double(put,4,st.st_mtimespec.tv_sec+st.st_mtimespec.tv_nsec/1e9);
            sqlite3_bind_text(put,5,generation.UTF8String,-1,SQLITE_TRANSIENT);
            sqlite3_bind_int64(put,6,(sqlite3_int64)st.st_dev);sqlite3_bind_int64(put,7,(sqlite3_int64)st.st_ino);
            ok=sqlite3_step(put)==SQLITE_DONE;sqlite3_reset(put);sqlite3_clear_bindings(put);
        }
        }
        sqlite3_finalize(put);
        // A newly observed hardlink may alias an unchanged directory's row, or
        // even an entry outside the watch root. Rebuild instead of retaining
        // any old row. Future scans with hardlinks also rebuild.
        if(changed&&(foundHardlinks||unavailable||excluded)&&ok&&!token.cancelled){
            [bufferedIssues removeAllObjects];
            sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
            sqlite3_close(db);watch.generation=nil;
            return SCIndexScanWithStatus(directory,token,protections,status,issue);
        }
        if(bufferedIssues){
            if(issue)for(NSString *msg in bufferedIssues)issue(msg);
            bufferedIssues=nil;
        }
        struct stat finalRoot;struct statfs finalFS;
        if(lstat(directory.path.fileSystemRepresentation,&finalRoot)||statfs(directory.path.fileSystemRepresentation,&finalFS)||
            root.st_dev!=finalRoot.st_dev||root.st_ino!=finalRoot.st_ino||memcmp(&fs.f_fsid,&finalFS.f_fsid,sizeof(fs.f_fsid)))ok=NO;
        status->excluded=excluded;status->unavailable=unavailable;
        // These are display-only diagnostics. No caller must parse them to
        // decide whether the newly committed generation can be browsed.
        if(excluded)issue([NSString stringWithFormat:SCBilingual(@"[覆盖受限] 按索引范围排除 %lu 个目录或项目（其他卷、云端、链接或特殊文件等）。",@"[Limited coverage] %lu directories or items excluded by the index scope (other volumes, cloud items, links or special files, etc.)."),(unsigned long)excluded]);
        if(unavailable)issue([NSString stringWithFormat:SCBilingual(@"[不完整] %lu 个目录或项目的元数据不可读取；已观察结果可分页查看。",@"[Incomplete] Metadata unavailable for %lu directories or items; observed rows can be browsed."),(unsigned long)unavailable]);
        if(ok&&!token.cancelled){
            sqlite3_stmt *stamp=NULL;
            ok=sqlite3_exec(db,"DELETE FROM baseline",NULL,NULL,NULL)==SQLITE_OK&&sqlite3_prepare_v2(db,"INSERT INTO baseline VALUES(?)",-1,&stamp,NULL)==SQLITE_OK;
            if(ok){sqlite3_bind_text(stamp,1,generation.UTF8String,-1,SQLITE_TRANSIENT);ok=sqlite3_step(stamp)==SQLITE_DONE;}
            sqlite3_finalize(stamp);
        }
        BOOL committed=NO;
        if(ok&&!token.isCancelled){ok=sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)==SQLITE_OK;committed=ok;}
        else sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
        watch.generation=ok&&!token.cancelled&&!unavailable&&!excluded?generation:nil;
        watch.hardlinks=foundHardlinks;
        watch.lastWall=NSDate.date.timeIntervalSince1970;
        watch.lastUptime=NSProcessInfo.processInfo.systemUptime;
        if(!ok){sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);issue(SCBilingual(@"[不完整] 索引未完成，保留上次结果。",@"[Incomplete] Index not completed; retained previous results."));}
        status->completion=token.cancelled?SCIndexCompletionCancelled:!committed?SCIndexCompletionFailed:
            unavailable?SCIndexCompletionPartial:excluded?SCIndexCompletionLimited:SCIndexCompletionComplete;
        status->committed=committed;
        if(committed)strlcpy(status->generation,generation.UTF8String,sizeof status->generation);
        sqlite3_close(db);
        if(!SCIndexStatusCanBrowse(*status))return @[];
        NSDictionary *view=SCIndexQuery(*status,0,@"");
        if(!view){
            status->completion=SCIndexCompletionFailed;
            issue(SCBilingual(@"[不完整] 已保存索引，但无法核验本次查询或索引已改变。",@"[Incomplete] Index was saved, but this query failed verification or its generation changed."));
            return @[];
        }
        status->totalIndexed=[view[@"count"] unsignedIntegerValue];status->totalKnown=YES;
        if(token.cancelled){status->completion=SCIndexCompletionCancelled;return @[];}
        return view[@"rows"];
    }
}

// Compatibility wrapper for callers that only need the first observed page.
NSArray *SCIndexScan(NSURL *directory,SCCancellationToken *token,NSArray *protections,void (^issue)(NSString *)){
    SCIndexScanStatus status;
    return SCIndexScanWithStatus(directory,token,protections,&status,issue);
}
