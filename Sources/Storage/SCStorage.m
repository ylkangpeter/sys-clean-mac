#import "SCProtectionMatch.h"
#import "SCStorage.h"
#import "SCScanEngine.h"
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/file.h>
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <CommonCrypto/CommonDigest.h>

static NSString * const ProtectionKey=@"SCProtectionListV1";
BOOL SCValidProtection(NSString *s) {
    if(![s isKindOfClass:NSString.class] || !s.length || s.length>4096 ||
        [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return NO;
    if(SCExtraProtectionValid(s))return YES;
    if([s hasPrefix:@"/"])return [s isEqual:s.stringByStandardizingPath];
    if([s hasPrefix:@"bundle:"] || [s hasPrefix:@"rule:"] || [s hasPrefix:@"ext:"]){
        NSString *idPart=[s substringFromIndex:[s rangeOfString:@":"].location+1];
        NSCharacterSet *valid=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
        return idPart.length>0 && [idPart rangeOfCharacterFromSet:valid.invertedSet].location==NSNotFound;
    }
    return NO;
}
static const int flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
static BOOL DirOK(int fd,uid_t owner,BOOL isPrivate){
    struct stat s;struct statfs fs;
    return fd>=0 && fstat(fd,&s)==0 && S_ISDIR(s.st_mode) && s.st_uid==owner &&
        !(s.st_mode&(isPrivate?0077:0022)) && fstatfs(fd,&fs)==0 && (fs.f_flags&MNT_LOCAL);
}
static BOOL Same(int parent,const char *name,int child){
    struct stat a,b;return fstat(child,&a)==0&&fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)==0&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&a.st_uid==b.st_uid;
}
static BOOL SameFS(int a,int b){
    struct statfs x,y;return fstatfs(a,&x)==0&&fstatfs(b,&y)==0&&memcmp(&x.f_fsid,&y.f_fsid,sizeof x.f_fsid)==0;
}
typedef struct {int root,users,home,lib,support,data,file;const char *name;} Store;
static void Close(Store f){int a[]={f.file,f.data,f.support,f.lib,f.home,f.users,f.root};for(unsigned i=0;i<7;i++)if(a[i]>=0)close(a[i]);}
static BOOL FileOK(Store f){
    struct stat a;return f.file>=0&&fstat(f.file,&a)==0&&S_ISREG(a.st_mode)&&a.st_uid==getuid()&&a.st_nlink==1&&!(a.st_mode&0077)&&Same(f.data,f.name,f.file)&&SameFS(f.data,f.file);
}
static BOOL ChainOK(Store f,NSString *home){
    return DirOK(f.root,0,NO)&&DirOK(f.users,0,NO)&&Same(f.root,"Users",f.users)&&
      DirOK(f.home,getuid(),NO)&&Same(f.users,home.lastPathComponent.fileSystemRepresentation,f.home)&&
      DirOK(f.lib,getuid(),NO)&&Same(f.home,"Library",f.lib)&&SameFS(f.home,f.lib)&&
      DirOK(f.support,getuid(),NO)&&Same(f.lib,"Application Support",f.support)&&SameFS(f.lib,f.support)&&
      DirOK(f.data,getuid(),YES)&&Same(f.support,"SysClean",f.data)&&SameFS(f.support,f.data);
}
static BOOL OpenStore(BOOL write,const char *name,Store *out,NSString **error){
    Store f={-1,-1,-1,-1,-1,-1,-1,name};NSString *home=SCCurrentHome();NSNumber *internal=nil;struct stat st;
    if(!home||![[NSURL fileURLWithPath:home] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]||!internal.boolValue)goto fail;
    f.root=open("/",flags);if(!DirOK(f.root,0,NO))goto fail;
    f.users=openat(f.root,"Users",flags);if(!DirOK(f.users,0,NO)||!Same(f.root,"Users",f.users))goto fail;
    f.home=openat(f.users,home.lastPathComponent.fileSystemRepresentation,flags);if(!DirOK(f.home,getuid(),NO)||!Same(f.users,home.lastPathComponent.fileSystemRepresentation,f.home))goto fail;
    f.lib=openat(f.home,"Library",flags);if(!DirOK(f.lib,getuid(),NO)||!Same(f.home,"Library",f.lib)||!SameFS(f.home,f.lib))goto fail;
    f.support=openat(f.lib,"Application Support",flags);if(!DirOK(f.support,getuid(),NO)||!Same(f.lib,"Application Support",f.support)||!SameFS(f.lib,f.support))goto fail;
    f.data=openat(f.support,"SysClean",flags);
    if(f.data<0 && errno==ENOENT && write){
        if(mkdirat(f.support,"SysClean",0700)!=0 && errno!=EEXIST)goto fail;
        f.data=openat(f.support,"SysClean",flags);
    }
    if(f.data<0&&!write&&errno==ENOENT){Close(f);return NO;}
    if(!ChainOK(f,home))goto fail;
    if(fstatat(f.data,name,&st,AT_SYMLINK_NOFOLLOW)==0){
        if(!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_nlink!=1||(st.st_mode&0077))goto fail;
        f.file=openat(f.data,name,(write?O_RDWR:O_RDONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    }else if(errno==ENOENT&&write)f.file=openat(f.data,name,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    else if(errno==ENOENT&&!write){Close(f);return NO;}
    if(!FileOK(f)||!ChainOK(f,home)||flock(f.file,(write?LOCK_EX:LOCK_SH)|LOCK_NB)<0||!FileOK(f)||!ChainOK(f,home))goto fail;
    *out=f;return YES;
fail: if(error)*error=@"历史文件路径、权限、身份或锁无法验证，已停止历史操作。";Close(f);return NO;
}
static BOOL OpenHistory(BOOL write,Store *out,NSString **error){return OpenStore(write,"History.jsonl",out,error);}
// Protection metadata is kept separately from defaults, so a missing defaults
// value after initialization is an error, rather than an empty allowlist.
static NSData *ProtectionDigest(NSArray *list) {
    CC_SHA256_CTX ctx; CC_SHA256_Init(&ctx);
    for (NSString *item in list) {
        NSData *bytes=[item dataUsingEncoding:NSUTF8StringEncoding];
        uint64_t n=(uint64_t)bytes.length;
        unsigned char size[8]; for (int i=7;i>=0;i--){size[i]=(unsigned char)n;n>>=8;}
        CC_SHA256_Update(&ctx,size,sizeof size);
        CC_SHA256_Update(&ctx,bytes.bytes,(CC_LONG)bytes.length);
    }
    unsigned char digest[CC_SHA256_DIGEST_LENGTH]; CC_SHA256_Final(digest,&ctx);
    return [NSData dataWithBytes:digest length:sizeof digest];
}
static BOOL ValidList(id list) {
    if(![list isKindOfClass:NSArray.class] || [list count]>256)return NO;
    for(id entry in list)if(!SCValidProtection(entry))return NO;
    return YES;
}
static BOOL MatchesProtectionState(id list,NSData *marker) {
    return ValidList(list)&&marker.length==CC_SHA256_DIGEST_LENGTH&&[marker isEqual:ProtectionDigest(list)];
}
static BOOL MarkerOK(Store f, int fd) {
    struct stat st;
    return fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_uid==getuid() && st.st_nlink==1 &&
      !(st.st_mode&0077) && Same(f.data,"Protections.state",fd) && SameFS(f.data,fd) &&
      FileOK(f) && ChainOK(f,SCCurrentHome());
}
static BOOL WriteMarker(Store f,int fd,NSData *digest) {
    return MarkerOK(f,fd) && ftruncate(fd,0)==0 &&
      pwrite(fd,digest.bytes,digest.length,0)==(ssize_t)digest.length && fsync(fd)==0 && MarkerOK(f,fd);
}
static NSArray *ProtectionOperation(NSArray *replacement, BOOL saving) {
    Store f; if(!OpenStore(YES,"Protections.lock",&f,NULL))return nil;
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    id current=[defaults objectForKey:ProtectionKey];
    int fd=openat(f.data,"Protections.state",O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    BOOL fresh=fd<0 && errno==ENOENT;
    if(fresh) fd=openat(f.data,"Protections.state",O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    if(fd<0 || !MarkerOK(f,fd)){if(fd>=0)close(fd);Close(f);return nil;}
    BOOL ok=YES;
    if(fresh){
        // A valid pre-marker preference is a legacy installation; migrate it.
        if(!current) current=@[];
        if(!ValidList(current))ok=NO;
        if(ok){
            [defaults setObject:current forKey:ProtectionKey];
            ok=[defaults synchronize] && [[defaults objectForKey:ProtectionKey] isEqual:current] && WriteMarker(f,fd,ProtectionDigest(current));
        }
    }else{
        unsigned char stored[CC_SHA256_DIGEST_LENGTH+1];
        ssize_t n=pread(fd,stored,sizeof stored,0);
        ok=n==CC_SHA256_DIGEST_LENGTH &&
           MatchesProtectionState(current,[NSData dataWithBytes:stored length:(NSUInteger)n])&&MarkerOK(f,fd);
    }
    if(ok && saving){
        // Write the marker first: any interrupted update fails closed.
        ok=WriteMarker(f,fd,ProtectionDigest(replacement));
        if(ok){[defaults setObject:replacement forKey:ProtectionKey];
            ok=[defaults synchronize] && [[defaults objectForKey:ProtectionKey] isEqual:replacement] && MarkerOK(f,fd);
        }
        current=replacement;
    }
    close(fd);Close(f);return ok?[current copy]:nil;
}
NSArray<NSString *> *SCLoadProtections(void){return ProtectionOperation(nil,NO);}
BOOL SCSaveProtections(NSArray<NSString *> *entries){
    return ValidList(entries) && ProtectionOperation(entries,YES)!=nil;
}
NSUInteger SCHistoryDays(void){
    NSInteger n=[NSUserDefaults.standardUserDefaults integerForKey:@"SCHistoryDays"];
    return n>=1&&n<=3650?(NSUInteger)n:90;
}
NSUInteger SCHistoryCapacity(void){
    NSInteger n=[NSUserDefaults.standardUserDefaults integerForKey:@"SCHistoryCapacity"];
    return n>=65536&&n<=16*1024*1024?(NSUInteger)n:2*1024*1024;
}
BOOL SCSetHistoryLimits(NSUInteger days, NSUInteger bytes){
    if(days<1||days>3650||bytes<65536||bytes>16*1024*1024)return NO;
    [NSUserDefaults.standardUserDefaults setInteger:(NSInteger)days forKey:@"SCHistoryDays"];
    [NSUserDefaults.standardUserDefaults setInteger:(NSInteger)bytes forKey:@"SCHistoryCapacity"];
    return [NSUserDefaults.standardUserDefaults synchronize];
}
NSArray<NSDictionary *> *SCRedactedHistory(NSArray<NSDictionary *> *rows){
    if(![rows isKindOfClass:NSArray.class])return @[];
    NSMutableArray *out=[NSMutableArray array];
    for(id row in rows){
        if(![row isKindOfClass:NSDictionary.class])continue;
        NSMutableDictionary *safe=[NSMutableDictionary dictionary];
        for(NSString *key in @[@"epoch",@"count",@"issues"]){id v=row[key];if([v isKindOfClass:NSNumber.class]&&isfinite([v doubleValue]))safe[key]=v;}
        [out addObject:safe];
    }return out;
}
// Parse a bounded suffix; discard a partial first line and any invalid records.
static NSData *RecentHistory(int fd,off_t size,NSUInteger budget,BOOL *damaged,BOOL *expired,NSTimeInterval now) {
    NSUInteger limit=SCHistoryCapacity();
    off_t start=size>(off_t)(limit+4097)?size-(off_t)(limit+4097):0;
    NSUInteger length=(NSUInteger)(size-start);
    NSMutableData *data=[NSMutableData dataWithLength:length]; NSUInteger got=0;
    while(got<length){ssize_t n=pread(fd,(char *)data.mutableBytes+got,length-got,start+(off_t)got);
        if(n<0&&errno==EINTR)continue;if(n<=0)return nil;got+=(NSUInteger)n;}
    const unsigned char *p=data.bytes; NSUInteger pos=0;
    if(start){while(pos<length&&p[pos]!='\n')pos++;if(pos<length)pos++;}
    NSMutableArray<NSData *> *lines=[NSMutableArray array]; NSUInteger total=0;
    while(pos<length){NSUInteger begin=pos;while(pos<length&&p[pos]!='\n')pos++;
        if(pos==length){*damaged=YES;break;}
        NSUInteger n=pos-begin;pos++;
        NSData *record=[NSData dataWithBytes:p+begin length:n];
        id obj=n<=4096?[NSJSONSerialization JSONObjectWithData:record options:0 error:NULL]:nil;
        if(![obj isKindOfClass:NSDictionary.class]){*damaged=YES;continue;}
        id epoch=obj[@"epoch"];
        if([epoch isKindOfClass:NSNumber.class] && isfinite([epoch doubleValue]) &&
           [epoch doubleValue]>=0 && [epoch doubleValue]<now-(NSTimeInterval)SCHistoryDays()*86400.0){
            if(expired)*expired=YES;continue;
        }
        NSData *line=[NSData dataWithBytes:p+begin length:n+1];[lines addObject:line];total+=line.length;
    }
    NSUInteger first=0;while(total>budget&&first<lines.count){total-=lines[first].length;first++;}
    NSMutableData *result=[NSMutableData dataWithCapacity:total];
    for(NSUInteger i=first;i<lines.count;i++)[result appendData:lines[i]];
    return result;
}
static BOOL WriteAll(int fd,const void *bytes,NSUInteger length,off_t offset){
    NSUInteger done=0;while(done<length){ssize_t n=pwrite(fd,(const char *)bytes+done,length-done,offset+(off_t)done);
        if(n<0&&errno==EINTR)continue;if(n<=0)return NO;done+=(NSUInteger)n;}return YES;
}
// Keep both inodes locked across publication. A concurrent opener either
// observes the locked replacement or fails the old file's binding check.
static BOOL CompactHistory(Store f,NSData *recent,NSData *line) {
    __attribute__((objc_precise_lifetime)) NSString *name=[@"History.tmp." stringByAppendingString:NSUUID.UUID.UUIDString];
    Store temp=f;
    temp.name=name.fileSystemRepresentation;
    temp.file=openat(f.data,temp.name,O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    if(temp.file<0)return NO;
    BOOL ok=flock(temp.file,LOCK_EX|LOCK_NB)==0&&FileOK(temp)&&
        WriteAll(temp.file,recent.bytes,recent.length,0)&&WriteAll(temp.file,line.bytes,line.length,recent.length)&&
        fsync(temp.file)==0&&FileOK(temp)&&FileOK(f)&&ChainOK(f,SCCurrentHome())&&
        renameat(f.data,temp.name,f.data,f.name)==0;
    if(ok){
        temp.name=f.name;
        ok=FileOK(temp)&&ChainOK(temp,SCCurrentHome());
    }else if(FileOK(temp)&&ChainOK(temp,SCCurrentHome())){
        // Remove only our own unpublished temporary history file.
        unlinkat(f.data,temp.name,0);
    }
    close(temp.file);
    return ok;
}
static NSMutableData *HistoryLine(NSDictionary *entry,NSTimeInterval now){
    if(![entry isKindOfClass:NSDictionary.class])return nil;
    NSMutableDictionary *stamped=[entry mutableCopy];stamped[@"epoch"]=@(now);
    NSData *data=[NSJSONSerialization dataWithJSONObject:stamped options:0 error:NULL];
    if(!data||data.length>4096)return nil;
    NSMutableData *line=[data mutableCopy];[line appendBytes:"\n" length:1];return line;
}
BOOL SCAppendHistory(NSDictionary *entry,NSString **error){
    NSTimeInterval now=NSDate.date.timeIntervalSince1970;
    NSMutableData *line=HistoryLine(entry,now);
    if(!line){if(error)*error=@"历史摘要格式不正确。";return NO;}
    Store f; if(!OpenHistory(YES,&f,error))return NO;
    struct stat s;BOOL ok=FileOK(f)&&ChainOK(f,SCCurrentHome())&&fstat(f.file,&s)==0&&s.st_size>=0;
    BOOL damaged=NO,expired=NO;NSData *recent=nil;
    if(ok){
        NSUInteger limit=SCHistoryCapacity();
        BOOL oversized=s.st_size>(off_t)(limit-line.length);
        NSUInteger budget=(oversized?limit*3/4:limit)-line.length;
        recent=RecentHistory(f.file,s.st_size,budget,&damaged,&expired,now);
        ok=recent!=nil;
        if(ok && (damaged||expired||oversized))ok=CompactHistory(f,recent,line);
        else if(ok)ok=WriteAll(f.file,line.bytes,line.length,s.st_size)&&fsync(f.file)==0&&FileOK(f)&&ChainOK(f,SCCurrentHome());
    }
    Close(f);if(!ok&&error)*error=@"未能确认历史摘要已保存。";return ok;
}
NSArray<NSDictionary *> *SCReadHistory(NSString **error){
    Store f;if(!OpenHistory(NO,&f,error))return @[];
    struct stat s;BOOL damaged=NO;NSData *data=nil;
    if(fstat(f.file,&s)==0&&s.st_size>=0)data=RecentHistory(f.file,s.st_size,SCHistoryCapacity(),&damaged,NULL,NSDate.date.timeIntervalSince1970);
    BOOL valid=data&&FileOK(f)&&ChainOK(f,SCCurrentHome());Close(f);
    if(!valid){if(error)*error=@"历史文件读取不完整。";return @[];}
    if(damaged&&error)*error=@"部分历史记录损坏，已跳过。";
    NSString *content=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];
    NSMutableArray *out=[NSMutableArray array];for(NSString *line in [content componentsSeparatedByString:@"\n"]){
        if(!line.length)continue;
        id r=[NSJSONSerialization JSONObjectWithData:[line dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
        if([r isKindOfClass:NSDictionary.class])[out addObject:r];
    }return [[out reverseObjectEnumerator] allObjects];
}

BOOL SCClearHistory(NSString **error){
    Store f;if(!OpenHistory(YES,&f,error))return NO;
    NSData *empty=[NSData data];BOOL ok=CompactHistory(f,empty,empty);Close(f);
    if(!ok&&error)*error=@"未能清除历史记录。";return ok;
}

#ifdef SC_STORAGE_TESTING
NSData *SCStorageRecentHistoryForTest(int fd, off_t size, NSUInteger budget, BOOL *damaged) {
    return RecentHistory(fd,size,budget,damaged,NULL,NSDate.date.timeIntervalSince1970);
}
NSData *SCStorageRecentHistoryAtForTest(int fd,off_t size,NSUInteger budget,BOOL *damaged,BOOL *expired,NSTimeInterval now) {
    return RecentHistory(fd,size,budget,damaged,expired,now);
}
NSData *SCStorageHistoryLineForTest(NSDictionary *entry,NSTimeInterval now){return HistoryLine(entry,now);}
BOOL SCStorageMatchesForTest(id list,NSData *marker){return MatchesProtectionState(list,marker);}
NSData *SCStorageProtectionDigestForTest(NSArray *entries) {
    return ValidList(entries)?ProtectionDigest(entries):nil;
}
#endif

// Recovery metadata is independent of the rotating, user-clearable activity log.
#import "SCRecovery.h"
#include <sqlite3.h>
static NSString *RecoveryIdentity(NSString *path) {
    struct stat st;
    if(![path isKindOfClass:NSString.class] || !path.isAbsolutePath ||
       lstat(path.fileSystemRepresentation,&st) || st.st_uid!=getuid())return nil;
    return [NSString stringWithFormat:@"%llu:%llu:%lld:%ld:%lld:%ld",
        (unsigned long long)st.st_dev,(unsigned long long)st.st_ino,(long long)st.st_birthtimespec.tv_sec,st.st_birthtimespec.tv_nsec,
        (long long)st.st_ctimespec.tv_sec,st.st_ctimespec.tv_nsec];
}
static BOOL RecoveryStoreOK(Store store,BOOL synthetic){
    return FileOK(store) && (synthetic || ChainOK(store,SCCurrentHome()));
}
static NSDictionary *RecoveryWithStore(NSString *path,NSString *source,NSString *batch,Store store,NSString *dbPath,BOOL synthetic){
    NSString *identity=RecoveryIdentity(path);
    if(!identity || !RecoveryStoreOK(store,synthetic))return nil;
    // Permit SQLite crash recovery only through private, single-link sidecars.
    struct stat database;
    if(fstat(store.file,&database))return nil;
    for(NSString *suffix in @[@"-journal",@"-wal",@"-shm"]){
        struct stat sidecar;
        NSString *name=[@"Recovery.sqlite" stringByAppendingString:suffix];
        if(fstatat(store.data,name.fileSystemRepresentation,&sidecar,AT_SYMLINK_NOFOLLOW)){
            if(errno!=ENOENT)return nil;
        }else if(!S_ISREG(sidecar.st_mode)||sidecar.st_uid!=getuid()||sidecar.st_nlink!=1||
                 sidecar.st_dev!=database.st_dev||(sidecar.st_mode&0077))return nil;
    }
    sqlite3 *db=NULL;sqlite3_stmt *q=NULL;NSDictionary *result=nil;
    if(sqlite3_open_v2(dbPath.fileSystemRepresentation,&db,source?SQLITE_OPEN_READWRITE:SQLITE_OPEN_READONLY,NULL)==SQLITE_OK&&RecoveryStoreOK(store,synthetic)){
        BOOL schemaOK=!source || sqlite3_exec(db,"CREATE TABLE IF NOT EXISTS items(path TEXT PRIMARY KEY, identity TEXT, source TEXT,batch TEXT,time REAL)",NULL,NULL,NULL)==SQLITE_OK;
        const char *sql=source?"INSERT OR REPLACE INTO items VALUES(?,?,?,?,?)":"SELECT source,batch,time FROM items WHERE path=? AND identity=?";
        if(schemaOK && sqlite3_prepare_v2(db,sql,-1,&q,NULL)==SQLITE_OK &&
           sqlite3_bind_text(q,1,path.UTF8String,-1,SQLITE_TRANSIENT)==SQLITE_OK &&
           sqlite3_bind_text(q,2,identity.UTF8String,-1,SQLITE_TRANSIENT)==SQLITE_OK){
            if(source){
                if(sqlite3_bind_text(q,3,source.UTF8String,-1,SQLITE_TRANSIENT)==SQLITE_OK &&
                   sqlite3_bind_text(q,4,batch.UTF8String,-1,SQLITE_TRANSIENT)==SQLITE_OK &&
                   sqlite3_bind_double(q,5,NSDate.date.timeIntervalSince1970)==SQLITE_OK && sqlite3_step(q)==SQLITE_DONE)result=@{};
            }else {
                int status=sqlite3_step(q);
                if(status==SQLITE_DONE)result=@{};
                else if(status==SQLITE_ROW&&sqlite3_column_type(q,0)==SQLITE_TEXT&&sqlite3_column_type(q,1)==SQLITE_TEXT&&
                        (sqlite3_column_type(q,2)==SQLITE_FLOAT||sqlite3_column_type(q,2)==SQLITE_INTEGER)){
                    NSString *original=[[NSString alloc]initWithBytes:sqlite3_column_text(q,0) length:sqlite3_column_bytes(q,0) encoding:NSUTF8StringEncoding];
                    NSString *tag=[[NSString alloc]initWithBytes:sqlite3_column_text(q,1) length:sqlite3_column_bytes(q,1) encoding:NSUTF8StringEncoding];
                    double time=sqlite3_column_double(q,2);
                    if(original.isAbsolutePath&&[original isEqual:[NSString pathWithComponents:original.pathComponents]]&&
                       ![original.pathComponents containsObject:@".."]&&![original.pathComponents containsObject:@"."]&&
                       [original rangeOfString:@"\0"].location==NSNotFound&&tag.length&&isfinite(time)&&time>=0)
                        result=@{@"originalPath":original,@"batch":tag,@"date":[NSDate dateWithTimeIntervalSince1970:time]};
                }
            }
        }
    }
    sqlite3_finalize(q);if(db && sqlite3_close(db)!=SQLITE_OK)result=nil;
    if(!RecoveryStoreOK(store,synthetic)||![identity isEqual:RecoveryIdentity(path)])result=nil;
    return result;
}
static NSDictionary *RecoveryEntry(NSString *path,NSString *source,NSString *batch){
    Store store;
    NSString *failure=nil;
    if(!OpenStore(source!=nil,"Recovery.sqlite",&store,&failure))return !source&&!failure?@{}:nil;
    NSString *dbPath=[SCCurrentHome() stringByAppendingPathComponent:@"Library/Application Support/SysClean/Recovery.sqlite"];
    NSDictionary *result=RecoveryWithStore(path,source,batch,store,dbPath,NO);
    Close(store);return result;
}
BOOL SCRecoveryRecord(NSString *original,NSString *destination,NSString *batch){
    return [original isKindOfClass:NSString.class]&&original.isAbsolutePath&&[batch isKindOfClass:NSString.class]&&batch.length&&RecoveryEntry(destination,original,batch)!=nil;
}
NSDictionary *SCRecoveryLookup(NSString *destination){return RecoveryEntry(destination,nil,nil);}
#ifdef SC_STORAGE_TESTING
NSDictionary *SCRecoveryInDirectoryForTest(NSString *directory,NSString *path,NSString *source,NSString *batch){
    Store store={-1,-1,-1,-1,-1,-1,-1,"Recovery.sqlite"};
    store.data=open(directory.fileSystemRepresentation,flags);
    if(store.data<0)return nil;
    store.file=openat(store.data,store.name,(source?O_RDWR|O_CREAT:O_RDONLY)|O_NOFOLLOW|O_CLOEXEC,0600);
    NSDictionary *result=nil;
    if(FileOK(store)&&flock(store.file,(source?LOCK_EX:LOCK_SH)|LOCK_NB)==0)
        result=RecoveryWithStore(path,source,batch,store,[directory stringByAppendingPathComponent:@"Recovery.sqlite"],YES);
    Close(store);return result;
}
#endif
