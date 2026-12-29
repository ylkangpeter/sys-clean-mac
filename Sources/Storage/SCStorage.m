#import "SCLocalization.h"
#import "SCLanguage.h"
#import "SCProtectionMatch.h"
#include <CommonCrypto/CommonDigest.h>
#import "SCStorage.h"
#import "SCScanEngine.h"
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/file.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <limits.h>
#include <stdio.h>
#import <CoreFoundation/CoreFoundation.h>

NSNotificationName const SCProtectionDidChangeNotification=@"SCProtectionDidChange";
static void SCPostProtectionChange(void){
    dispatch_async(dispatch_get_main_queue(),^{[NSNotificationCenter.defaultCenter postNotificationName:SCProtectionDidChangeNotification object:nil];});
}
static NSString * const ProtectionKey=@"SCProtectionListV1";
BOOL SCValidProtection(NSString *s) {
    if(![s isKindOfClass:NSString.class] || !s.length || s.length>4096 ||
        [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return NO;
    if(SCExtraProtectionValid(s))return YES;
    if([s hasPrefix:@"/"])return [s isEqual:s.stringByStandardizingPath];
    if([s hasPrefix:@"ext:"]){
        NSString *extension=[s substringFromIndex:4];
        NSCharacterSet *valid=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyz0123456789_-"];
        return extension.length>0&&extension.length<=32&&
            [extension rangeOfCharacterFromSet:valid.invertedSet].location==NSNotFound;
    }
    if([s hasPrefix:@"bundle:"] || [s hasPrefix:@"rule:"]){
        NSString *idPart=[s substringFromIndex:[s rangeOfString:@":"].location+1];
        NSCharacterSet *valid=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
        return idPart.length>0 && [idPart rangeOfCharacterFromSet:valid.invertedSet].location==NSNotFound;
    }
    return NO;
}
BOOL SCProtectionMatchesExtension(NSString *path,NSArray<NSString *> *protections){
    if(![path isKindOfClass:NSString.class]||!path.length||![protections isKindOfClass:NSArray.class])return NO;
    NSString *lower=path.lastPathComponent.lowercaseString;
    for(id token in protections){
        if([token isKindOfClass:NSString.class]&&[token hasPrefix:@"ext:"]&&SCValidProtection(token)){
            NSString *suffix=[@"." stringByAppendingString:[token substringFromIndex:4]];
            // Include dotfile names such as .env conservatively.
            if([lower hasSuffix:suffix])return YES;
        }
    }
    return NO;
}
static NSArray *ProtectionOperation(NSArray *replacement, BOOL saving, NSDictionary *rules);
static NSString * const SCCombinedKey=@"SCPreferencesCombinedV1";
static NSString * const SCRetentionKey=@"SCHistoryAutoRetentionV1";
static NSArray<NSString *> *sessionPaths;
// Both V1 rule formats have existed under the same legacy defaults key.
// A shape discriminator preserves independent definitions without promoting
// a broad legacy rule to the stricter custom-rule cleanup policy.
static id PreferenceValue(id combined,id legacy,NSString *section){
    if(combined&&![combined isKindOfClass:NSDictionary.class])return NSNull.null;
    if([section isEqual:@"rules"]&&[legacy isKindOfClass:NSArray.class])legacy=nil;
    if([section isEqual:@"legacyRules"]&&[legacy isKindOfClass:NSDictionary.class])legacy=nil;
    return combined[section]?:legacy;
}
static NSMutableDictionary *MergedPreferenceValue(id combined,id legacy,NSString *section,id value){
    if(combined&&![combined isKindOfClass:NSDictionary.class])return nil;
    if(!value)return nil;
    NSMutableDictionary *next=combined?[combined mutableCopy]:[NSMutableDictionary dictionary];
    if([section isEqual:@"rules"]&&!next[@"legacyRules"]&&[legacy isKindOfClass:NSArray.class])next[@"legacyRules"]=legacy;
    if([section isEqual:@"legacyRules"]&&!next[@"rules"]&&[legacy isKindOfClass:NSDictionary.class])next[@"rules"]=legacy;
    next[section]=value;
    return next;
}
#ifdef SC_STORAGE_TESTING
id SCStorageTestPreferenceValue(id combined,id legacy,NSString *section){
    return PreferenceValue(combined,legacy,section);
}
NSDictionary *SCStorageTestPreferenceMerge(id combined,id legacy,NSString *section,id value){
    return MergedPreferenceValue(combined,legacy,section,value);
}
#endif
id SCStoredPreferenceSection(NSString *section,NSString *legacyKey){
    NSUserDefaults *d=NSUserDefaults.standardUserDefaults;
    @synchronized(d){
        return PreferenceValue([d objectForKey:SCCombinedKey],[d objectForKey:legacyKey],section);
    }
}
BOOL SCSetPreferenceSection(NSString *section,id value){
    if([section isEqual:@"protections"])return ProtectionOperation(value,YES,nil)!=nil;
    NSUserDefaults *d=NSUserDefaults.standardUserDefaults;
    @synchronized(d){
        NSMutableDictionary *next=MergedPreferenceValue([d objectForKey:SCCombinedKey],
            [d objectForKey:@"SCCustomRulesV1"],section,value);
        if(!next)return NO;
        [d setObject:[next copy] forKey:SCCombinedKey];
        // Keep original rule preferences as downgrade evidence. Current
        // windows always read the explicitly named combined section first.
        return [d synchronize]&&[[d objectForKey:SCCombinedKey] isEqual:next];
    }
}
BOOL SCSetPreferencesBackupSections(NSArray *protections,NSDictionary *ruleEnvelope){
    return ProtectionOperation(protections,YES,ruleEnvelope)!=nil;
}
NSArray<NSString *> *SCLoadSavedProtections(void){
    return ProtectionOperation(nil,NO,nil);
}
NSArray<NSString *> *SCSessionIgnoredPaths(void){
    @synchronized(NSUserDefaults.standardUserDefaults){return sessionPaths?:@[];}
}
NSArray<NSString *> *SCLoadProtections(void){
    @synchronized(NSUserDefaults.standardUserDefaults){
        NSArray *saved=SCLoadSavedProtections();if(!saved)return nil;
        NSMutableOrderedSet *combined=[NSMutableOrderedSet orderedSetWithArray:saved];
        [combined addObjectsFromArray:SCSessionIgnoredPaths()];
        if(combined.count>256)return nil;
        return combined.array;
    }
}
BOOL SCSaveProtections(NSArray<NSString *> *entries){
    if(![entries isKindOfClass:NSArray.class]||entries.count>256)return NO;
    NSMutableArray *snapshot=[NSMutableArray array];
    for(id e in entries){if(!SCValidProtection(e))return NO;[snapshot addObject:[e copy]];}
    @synchronized(NSUserDefaults.standardUserDefaults){
        NSMutableOrderedSet *effective=[NSMutableOrderedSet orderedSetWithArray:snapshot];
        [effective addObjectsFromArray:SCSessionIgnoredPaths()];
        if(effective.count>256)return NO;
        return ProtectionOperation([snapshot copy],YES,nil)!=nil;
    }
}
BOOL SCAddProtectedPath(NSString *path,BOOL sessionOnly){
    if(!SCValidProtection(path)||![path hasPrefix:@"/"]||[path isEqual:@"/"])return NO;
    @synchronized(NSUserDefaults.standardUserDefaults){
        NSArray *saved=SCLoadSavedProtections(),*effective=SCLoadProtections();
        if(!saved||!effective||(![effective containsObject:path]&&effective.count>=256))return NO;
        if(sessionOnly){if(![effective containsObject:path]){sessionPaths=[SCSessionIgnoredPaths() arrayByAddingObject:[path copy]];SCPostProtectionChange();}return YES;}
        return [saved containsObject:path]||SCSaveProtections([saved arrayByAddingObject:path]);
    }
}
BOOL SCHistoryAutoRetentionEnabled(void){
    return [NSUserDefaults.standardUserDefaults boolForKey:SCRetentionKey];
}
void SCSetHistoryAutoRetentionEnabled(BOOL enabled){
    [NSUserDefaults.standardUserDefaults setBool:enabled forKey:SCRetentionKey];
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
static BOOL HistoryStatMatches(struct stat a,struct stat b);
static BOOL WriteAllBytes(int fd,NSData *data);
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
static BOOL AcquireFlock(int fd,int operation,int *outErrno){
    if(outErrno)*outErrno=0;
    if(fd<0){if(outErrno)*outErrno=EBADF;return NO;}
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+1.0;
    useconds_t delay=2000;
    for(;;){
        if(flock(fd,operation|LOCK_NB)==0){if(outErrno)*outErrno=0;return YES;}
        int err=errno;
        if(err==EINTR)continue;
        if(err==EWOULDBLOCK||err==EAGAIN){
            NSTimeInterval remaining=deadline-NSProcessInfo.processInfo.systemUptime;
            if(remaining<=0){if(outErrno)*outErrno=err;return NO;}
            useconds_t maxSleep=remaining<1.0?(useconds_t)(remaining*1000000.0):1000000;
            useconds_t sleepUS=delay<maxSleep?delay:maxSleep;
            if(sleepUS==0){if(outErrno)*outErrno=err;return NO;}
            usleep(sleepUS);
            useconds_t nextDelay=delay*2;
            delay=nextDelay>25000?25000:nextDelay;
            continue;
        }
        if(outErrno)*outErrno=err;
        return NO;
    }
}
static BOOL HomeIsVerifiedInternalVolume(NSString *home,int homeFD){
    if(!home.length||homeFD<0)return NO;
    struct statfs before;
    if(fstatfs(homeFD,&before)!=0||!(before.f_flags&MNT_LOCAL))return NO;
    static NSObject *cacheLock;
    static NSString *cachedHome;
    static fsid_t cachedFSID;
    static BOOL hasCached=NO;
    static dispatch_once_t once;
    dispatch_once(&once,^{cacheLock=[NSObject new];});
    @synchronized(cacheLock){
        if(hasCached&&[cachedHome isEqualToString:home]&&
           memcmp(&cachedFSID,&before.f_fsid,sizeof(fsid_t))==0){
            return YES;
        }
    }
    NSNumber *internal=nil;
    if(![[NSURL fileURLWithPath:home] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]||
       !internal.boolValue){
        return NO;
    }
    struct statfs after;
    if(fstatfs(homeFD,&after)!=0||!(after.f_flags&MNT_LOCAL)||
       memcmp(&before.f_fsid,&after.f_fsid,sizeof(fsid_t))!=0){
        return NO;
    }
    @synchronized(cacheLock){
        cachedHome=[home copy];
        cachedFSID=after.f_fsid;
        hasCached=YES;
    }
    return YES;
}
static BOOL OpenStoreWithLock(BOOL write,const char *name,Store *out,NSString **error,BOOL useFlock){
    if(error)*error=nil;
    Store f={-1,-1,-1,-1,-1,-1,-1,name};NSString *home=SCCurrentHome();struct stat st;
    int lockErr=0;BOOL lockBusy=NO;
    if(!home.length)goto fail;
    f.root=open("/",flags);if(!DirOK(f.root,0,NO))goto fail;
    f.users=openat(f.root,"Users",flags);if(!DirOK(f.users,0,NO)||!Same(f.root,"Users",f.users))goto fail;
    f.home=openat(f.users,home.lastPathComponent.fileSystemRepresentation,flags);if(!DirOK(f.home,getuid(),NO)||!Same(f.users,home.lastPathComponent.fileSystemRepresentation,f.home))goto fail;
    if(!HomeIsVerifiedInternalVolume(home,f.home))goto fail;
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
    else goto fail;
    if(!FileOK(f)||!ChainOK(f,home))goto fail;
    if(useFlock&&!AcquireFlock(f.file,write?LOCK_EX:LOCK_SH,&lockErr)){
        lockBusy=(lockErr==EWOULDBLOCK||lockErr==EAGAIN);
        goto fail;
    }
    if(!FileOK(f)||!ChainOK(f,home))goto fail;
    *out=f;return YES;
fail:
    if(error)*error=lockBusy
        ? SCBilingual(@"文件正被其他操作占用，请稍后重试。",@"The file is busy with another operation. Try again shortly.")
        : @"历史文件路径、权限、身份或锁无法验证，已停止历史操作。";
    Close(f);return NO;
}
static BOOL OpenStore(BOOL write,const char *name,Store *out,NSString **error){return OpenStoreWithLock(write,name,out,error,YES);}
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
static NSString *HexFromDigest(NSData *digest) {
    if(![digest isKindOfClass:NSData.class]||digest.length!=CC_SHA256_DIGEST_LENGTH)return nil;
    const unsigned char *bytes=digest.bytes;
    char hex[CC_SHA256_DIGEST_LENGTH*2+1];
    static const char digits[]="0123456789abcdef";
    for(NSUInteger i=0;i<CC_SHA256_DIGEST_LENGTH;i++){
        hex[i*2]=digits[(bytes[i]>>4)&0x0f];
        hex[i*2+1]=digits[bytes[i]&0x0f];
    }
    hex[CC_SHA256_DIGEST_LENGTH*2]='\0';
    return [NSString stringWithUTF8String:hex];
}
static NSData *DigestFromHex(id raw) {
    if(![raw isKindOfClass:NSString.class])return nil;
    NSString *str=raw;
    if(str.length!=CC_SHA256_DIGEST_LENGTH*2)return nil;
    unsigned char bytes[CC_SHA256_DIGEST_LENGTH];
    for(NSUInteger i=0;i<CC_SHA256_DIGEST_LENGTH;i++){
        unichar hi=[str characterAtIndex:i*2];
        unichar lo=[str characterAtIndex:i*2+1];
        int hv=(hi>='0'&&hi<='9')?(int)(hi-'0'):(hi>='a'&&hi<='f')?(int)(hi-'a'+10):-1;
        int lv=(lo>='0'&&lo<='9')?(int)(lo-'0'):(lo>='a'&&lo<='f')?(int)(lo-'a'+10):-1;
        if(hv<0||lv<0)return nil;
        bytes[i]=(unsigned char)((hv<<4)|lv);
    }
    return [NSData dataWithBytes:bytes length:sizeof bytes];
}
static BOOL ValidList(id list) {
    if(![list isKindOfClass:NSArray.class] || [list count]>256)return NO;
    for(id entry in list)if(!SCValidProtection(entry))return NO;
    return YES;
}
static BOOL MatchesProtectionState(id list,NSData *marker) {
    return ValidList(list)&&marker.length==CC_SHA256_DIGEST_LENGTH&&[marker isEqual:ProtectionDigest(list)];
}
// Return codes: 0 = Invalid (fail closed), 1 = Rollback, 2 = RollForward, 3 = AlreadyCommitted
static NSInteger ProtectionPendingDecision(id currentList,NSData *stateDigest,id pendingObj) {
    if(!ValidList(currentList)||![stateDigest isKindOfClass:NSData.class]||
       stateDigest.length!=CC_SHA256_DIGEST_LENGTH||![pendingObj isKindOfClass:NSDictionary.class]){
        return 0;
    }
    NSDictionary *pending=pendingObj;
    static NSSet *expectedKeys;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        expectedKeys=[NSSet setWithArray:@[@"version",@"previousDigest",@"nextDigest",@"next"]];
    });
    if(![[NSSet setWithArray:pending.allKeys] isEqualToSet:expectedKeys])return 0;
    id version=pending[@"version"];
    if(![version isKindOfClass:NSNumber.class]||
       CFGetTypeID((__bridge CFTypeRef)version)==CFBooleanGetTypeID()||
       ![version isEqualToNumber:@1]){
        return 0;
    }
    NSData *prevDigest=DigestFromHex(pending[@"previousDigest"]);
    NSData *nextDigest=DigestFromHex(pending[@"nextDigest"]);
    id nextList=pending[@"next"];
    if(!prevDigest||!nextDigest||!ValidList(nextList))return 0;
    if(![ProtectionDigest(nextList) isEqual:nextDigest])return 0;

    NSData *currentDigest=ProtectionDigest(currentList);
    BOOL stateIsPrev=[stateDigest isEqual:prevDigest];
    BOOL stateIsNext=[stateDigest isEqual:nextDigest];
    BOOL currentIsPrev=[currentDigest isEqual:prevDigest];
    BOOL currentIsNext=[currentDigest isEqual:nextDigest];

    if(stateIsNext&&currentIsNext&&[currentList isEqualToArray:nextList])return 3;
    if(stateIsPrev&&currentIsNext&&[currentList isEqualToArray:nextList])return 2;
    if(stateIsPrev&&currentIsPrev)return 1;
    return 0;
}
static const char * const SCPendingProtectionName="Protections.pending";
static const off_t SCPendingProtectionMaxBytes=1024*1024;
static NSObject *ProtectionStateCacheLock(void) {
    static NSObject *lock;
    static dispatch_once_t once;
    dispatch_once(&once,^{lock=[NSObject new];});
    return lock;
}
static BOOL sHasCachedProtectionState=NO;
static struct stat sCachedProtectionStateStat;
static NSArray *sCachedSavedProtections=nil;
static void InvalidateProtectionStateCache(void) {
    @synchronized(ProtectionStateCacheLock()){
        sHasCachedProtectionState=NO;
        sCachedSavedProtections=nil;
    }
}
static void UpdateProtectionStateCache(struct stat st,NSArray *saved) {
    if(!ValidList(saved)){InvalidateProtectionStateCache();return;}
    @synchronized(ProtectionStateCacheLock()){
        sHasCachedProtectionState=YES;
        sCachedProtectionStateStat=st;
        sCachedSavedProtections=[saved copy];
    }
}
static BOOL ProtectionStoreOK(Store f, BOOL synthetic) {
    return FileOK(f) && (synthetic ? DirOK(f.data, getuid(), YES) : ChainOK(f, SCCurrentHome()));
}
static BOOL MarkerOKForStore(Store f, int fd, BOOL synthetic) {
    struct stat st;
    return fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_uid==getuid() && st.st_nlink==1 &&
      !(st.st_mode&0077) && Same(f.data,"Protections.state",fd) && SameFS(f.data,fd) &&
      ProtectionStoreOK(f, synthetic);
}
static BOOL MarkerOK(Store f, int fd) {
    return MarkerOKForStore(f, fd, NO);
}
static void UnlinkVerifiedTempFile(int dirFD,const char *tmpName,int tmpFD) {
    struct stat cur;
    if(fstat(tmpFD,&cur)!=0||!S_ISREG(cur.st_mode)||cur.st_uid!=getuid()||
       cur.st_nlink!=1||(cur.st_mode&0077))return;
    (void)ftruncate(tmpFD,0);
    (void)fsync(tmpFD);
    if(!Same(dirFD,tmpName,tmpFD))return;
    (void)unlinkat(dirFD,tmpName,0);
    (void)fsync(dirFD);
}
static BOOL WriteAtomicMarkerForStore(Store f,NSData *digest,struct stat *outStat,BOOL synthetic) {
    if(![digest isKindOfClass:NSData.class]||digest.length!=CC_SHA256_DIGEST_LENGTH)return NO;
    if(!ProtectionStoreOK(f,synthetic))return NO;
    NSString *tmp=[NSString stringWithFormat:@".protections-%@.tmp",NSUUID.UUID.UUIDString];
    const char *tmpName=tmp.fileSystemRepresentation;
    int tmpFD=openat(f.data,tmpName,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if(tmpFD<0)return NO;
    BOOL ok=NO,renamed=NO;
    struct stat s;
    if(fstat(tmpFD,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&s.st_nlink==1&&!(s.st_mode&0077)&&
       Same(f.data,tmpName,tmpFD)&&SameFS(f.data,tmpFD)&&
       WriteAllBytes(tmpFD,digest)&&fsync(tmpFD)==0&&
       ProtectionStoreOK(f,synthetic)&&Same(f.data,tmpName,tmpFD)&&SameFS(f.data,tmpFD)){
        if(renameat(f.data,tmpName,f.data,"Protections.state")==0){
            renamed=YES;
            ok=MarkerOKForStore(f,tmpFD,synthetic)&&fsync(f.data)==0;
            if(ok&&outStat&&fstat(tmpFD,outStat)!=0)ok=NO;
        }
    }
    if(!renamed)UnlinkVerifiedTempFile(f.data,tmpName,tmpFD);
    if(close(tmpFD)!=0)ok=NO;
    return ok;
}
static BOOL WritePendingProtectionForStore(Store f,NSData *prevDigest,NSData *nextDigest,NSArray *nextList,BOOL synthetic) {
    if(![prevDigest isKindOfClass:NSData.class]||prevDigest.length!=CC_SHA256_DIGEST_LENGTH||
       ![nextDigest isKindOfClass:NSData.class]||nextDigest.length!=CC_SHA256_DIGEST_LENGTH||
       !ValidList(nextList)||![ProtectionDigest(nextList) isEqual:nextDigest])return NO;
    NSDictionary *record=@{
        @"version":@1,
        @"previousDigest":HexFromDigest(prevDigest),
        @"nextDigest":HexFromDigest(nextDigest),
        @"next":nextList
    };
    NSData *data=[NSJSONSerialization dataWithJSONObject:record options:0 error:NULL];
    if(!data||!data.length||data.length>(NSUInteger)SCPendingProtectionMaxBytes)return NO;
    if(!ProtectionStoreOK(f,synthetic))return NO;
    NSString *tmp=[NSString stringWithFormat:@".protections-pending-%@.tmp",NSUUID.UUID.UUIDString];
    const char *tmpName=tmp.fileSystemRepresentation;
    int tmpFD=openat(f.data,tmpName,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if(tmpFD<0)return NO;
    BOOL ok=NO,renamed=NO;
    struct stat s;
    if(fstat(tmpFD,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&s.st_nlink==1&&!(s.st_mode&0077)&&
       Same(f.data,tmpName,tmpFD)&&SameFS(f.data,tmpFD)&&
       WriteAllBytes(tmpFD,data)&&fsync(tmpFD)==0&&
       ProtectionStoreOK(f,synthetic)&&Same(f.data,tmpName,tmpFD)&&SameFS(f.data,tmpFD)){
        if(renameat(f.data,tmpName,f.data,SCPendingProtectionName)==0){
            renamed=YES;
            struct stat committed;
            ok=fstat(tmpFD,&committed)==0&&S_ISREG(committed.st_mode)&&committed.st_uid==getuid()&&
               committed.st_nlink==1&&!(committed.st_mode&0077)&&
               Same(f.data,SCPendingProtectionName,tmpFD)&&SameFS(f.data,tmpFD)&&
               ProtectionStoreOK(f,synthetic)&&fsync(f.data)==0;
        }
    }
    if(!renamed)UnlinkVerifiedTempFile(f.data,tmpName,tmpFD);
    if(close(tmpFD)!=0)ok=NO;
    return ok;
}
static id ReadPendingProtectionForStore(Store f,BOOL synthetic) {
    if(!ProtectionStoreOK(f,synthetic))return nil;
    int fd=openat(f.data,SCPendingProtectionName,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return nil;
    struct stat before,after;
    NSMutableData *data=nil;
    BOOL ok=NO;
    if(fstat(fd,&before)==0&&S_ISREG(before.st_mode)&&before.st_uid==getuid()&&
       before.st_nlink==1&&!(before.st_mode&0077)&&
       before.st_size>0&&before.st_size<=SCPendingProtectionMaxBytes&&
       Same(f.data,SCPendingProtectionName,fd)&&SameFS(f.data,fd)&&
       ProtectionStoreOK(f,synthetic)){
        data=[NSMutableData dataWithLength:(NSUInteger)before.st_size];
        NSUInteger offset=0;
        while(offset<data.length){
            ssize_t n=pread(fd,(unsigned char *)data.mutableBytes+offset,data.length-offset,(off_t)offset);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)break;
            offset+=(NSUInteger)n;
        }
        ok=offset==data.length&&fstat(fd,&after)==0&&HistoryStatMatches(before,after)&&
           Same(f.data,SCPendingProtectionName,fd)&&SameFS(f.data,fd)&&
           ProtectionStoreOK(f,synthetic);
    }
    close(fd);
    if(!ok||!data)return nil;
    id obj=[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class]?obj:nil;
}
static BOOL RemovePendingProtectionForStore(Store f,BOOL synthetic) {
    if(!ProtectionStoreOK(f,synthetic))return NO;
    struct stat st;
    if(fstatat(f.data,SCPendingProtectionName,&st,AT_SYMLINK_NOFOLLOW)!=0){
        return errno==ENOENT;
    }
    if(!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_nlink!=1||(st.st_mode&0077))return NO;
    int fd=openat(f.data,SCPendingProtectionName,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return NO;
    struct stat openSt;
    BOOL verified=fstat(fd,&openSt)==0&&HistoryStatMatches(st,openSt)&&
        Same(f.data,SCPendingProtectionName,fd)&&SameFS(f.data,fd)&&
        ProtectionStoreOK(f,synthetic);
    BOOL ok=verified&&unlinkat(f.data,SCPendingProtectionName,0)==0&&fsync(f.data)==0;
    close(fd);
    return ok;
}
static NSArray *ProtectionTransactionWithStore(
    Store f,
    NSArray *replacement,
    BOOL saving,
    NSDictionary *rules,
    BOOL synthetic,
    BOOL *outNeedPost,
    id (^readCurrent)(void),
    BOOL (^writeInitial)(NSArray *initial),
    BOOL (^writePrefs)(NSArray *nextList, NSDictionary *ruleSet, BOOL *attemptedMutation),
    void (^clearLegacy)(void),
    BOOL (^writeMarker)(Store store, NSData *digest, struct stat *outStat),
    BOOL (^removePending)(Store store))
{
    if(outNeedPost)*outNeedPost=NO;
    if(saving && (!ValidList(replacement) || (rules && ![rules isKindOfClass:NSDictionary.class])))return nil;
    if(saving && !synthetic)InvalidateProtectionStateCache();
    id current=readCurrent();
    int fd=openat(f.data,"Protections.state",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    BOOL fresh=fd<0 && errno==ENOENT;
    if(fd<0 && !fresh)return nil;
    BOOL ok=YES;
    NSData *stateDigest=nil;
    struct stat stateStat;
    BOOL hasStateStat=NO;
    if(fresh){
        struct stat pendingStat;
        if(fstatat(f.data,SCPendingProtectionName,&pendingStat,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT){
            ok=NO;
        }
        if(ok&&!current){
            current=@[];
            ok=writeInitial?writeInitial(current):NO;
        }
        if(ok&&!ValidList(current))ok=NO;
        if(ok){
            stateDigest=ProtectionDigest(current);
            ok=writeMarker(f,stateDigest,&stateStat);
            hasStateStat=ok;
            if(!synthetic){
                if(ok)UpdateProtectionStateCache(stateStat,current);
                else InvalidateProtectionStateCache();
            }
        }
    }else{
        if(!MarkerOKForStore(f,fd,synthetic)||fstat(fd,&stateStat)!=0){
            ok=NO;
        }else{
            unsigned char stored[CC_SHA256_DIGEST_LENGTH+1];
            ssize_t n=pread(fd,stored,sizeof stored,0);
            if(n!=CC_SHA256_DIGEST_LENGTH||!MarkerOKForStore(f,fd,synthetic))ok=NO;
            else{stateDigest=[NSData dataWithBytes:stored length:(NSUInteger)n];hasStateStat=YES;}
        }
        close(fd);fd=-1;
        if(ok){
            struct stat pendingStat;
            int pst=fstatat(f.data,SCPendingProtectionName,&pendingStat,AT_SYMLINK_NOFOLLOW);
            if(pst==0){
                id pending=ReadPendingProtectionForStore(f,synthetic);
                NSInteger decision=ProtectionPendingDecision(current,stateDigest,pending);
                if(decision==1||decision==3){
                    ok=removePending(f);
                }else if(decision==2){
                    NSData *nextDigest=DigestFromHex(pending[@"nextDigest"]);
                    ok=nextDigest&&writeMarker(f,nextDigest,&stateStat);
                    if(ok){
                        stateDigest=nextDigest;
                        hasStateStat=YES;
                        ok=removePending(f);
                    }
                }else{
                    ok=NO;
                }
                if(!ok&&!synthetic)InvalidateProtectionStateCache();
            }else if(errno!=ENOENT){
                ok=NO;
            }
        }
        if(ok){
            ok=MatchesProtectionState(current,stateDigest);
            if(!synthetic){
                if(ok&&hasStateStat)UpdateProtectionStateCache(stateStat,current);
                else if(!ok)InvalidateProtectionStateCache();
            }
        }
    }
    if(ok && saving){
        if(!synthetic)InvalidateProtectionStateCache();
        NSData *prevDigest=ProtectionDigest(current);
        NSData *nextDigest=ProtectionDigest(replacement);
        // 1. Write & fsync Protections.pending before mutating defaults.
        ok=WritePendingProtectionForStore(f,prevDigest,nextDigest,replacement,synthetic);
        if(ok){
            // 2. Update preferences (synchronize + verify readback).
            //    Only remove Protections.pending if we failed BEFORE mutating prefs.
            //    Once setObject: was attempted, keep Protections.pending so the next
            //    exclusive-lock read recovers cleanly (rollback or roll-forward).
            BOOL attemptedDefaultsMutation=NO;
            ok=writePrefs(replacement,rules,&attemptedDefaultsMutation);
            if(!ok&&!attemptedDefaultsMutation)(void)removePending(f);
        }
        if(ok){
            // 3. Atomically replace Protections.state. Leave pending on failure so recovery rolls forward.
            struct stat committedStat;
            if(writeMarker(f,nextDigest,&committedStat)){
                // 4. Remove Protections.pending.
                ok=removePending(f);
                // 5. Remove legacy ProtectionKey.
                if(ok){
                    if(clearLegacy)clearLegacy();
                    // 6. Update verified marker cache (production only).
                    if(!synthetic){
                        id verified=readCurrent();
                        if(ValidList(verified)&&[verified isEqualToArray:replacement]){
                            UpdateProtectionStateCache(committedStat,replacement);
                        }else{
                            InvalidateProtectionStateCache();
                        }
                    }
                }
            }else{
                ok=NO;
                if(!synthetic)InvalidateProtectionStateCache();
            }
        }
        if(ok){current=replacement;if(outNeedPost)*outNeedPost=YES;}
    }
    if(fd>=0)close(fd);
    return ok?[current copy]:nil;
}
static NSArray *ProtectionOperation(NSArray *replacement, BOOL saving, NSDictionary *rules) {
    if(saving && (!ValidList(replacement) || (rules && ![rules isKindOfClass:NSDictionary.class])))return nil;
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    @synchronized(defaults){
        Store f={-1,-1,-1,-1,-1,-1,-1,"Protections.lock"};
        if(!saving){
            NSString *openError=nil;
            if(OpenStore(NO,"Protections.lock",&f,&openError)){
                struct stat pendingStat;
                int pst=fstatat(f.data,SCPendingProtectionName,&pendingStat,AT_SYMLINK_NOFOLLOW);
                if(pst==0){
                    Close(f);
                }else if(errno!=ENOENT){
                    Close(f);return nil;
                }else{
                    int fd=openat(f.data,"Protections.state",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
                    if(fd<0&&errno==ENOENT){
                        Close(f);
                    }else if(fd<0){
                        Close(f);return nil;
                    }else{
                        struct stat stateStat;
                        if(!MarkerOK(f,fd)||fstat(fd,&stateStat)!=0){
                            InvalidateProtectionStateCache();
                            close(fd);Close(f);return nil;
                        }
                        id current=SCStoredPreferenceSection(@"protections",ProtectionKey);
                        BOOL cacheHit=NO;
                        if(ValidList(current)){
                            @synchronized(ProtectionStateCacheLock()){
                                cacheHit=sHasCachedProtectionState&&
                                    HistoryStatMatches(stateStat,sCachedProtectionStateStat)&&
                                    sCachedSavedProtections&&
                                    [current isEqualToArray:sCachedSavedProtections];
                            }
                        }
                        BOOL ok=NO;
                        if(cacheHit){
                            ok=YES;
                        }else{
                            unsigned char stored[CC_SHA256_DIGEST_LENGTH+1];
                            ssize_t n=pread(fd,stored,sizeof stored,0);
                            struct stat afterStat;
                            ok=n==CC_SHA256_DIGEST_LENGTH&&
                               MatchesProtectionState(current,[NSData dataWithBytes:stored length:(NSUInteger)n])&&
                               MarkerOK(f,fd)&&fstat(fd,&afterStat)==0&&HistoryStatMatches(stateStat,afterStat);
                            if(ok)UpdateProtectionStateCache(afterStat,current);
                            else InvalidateProtectionStateCache();
                        }
                        close(fd);Close(f);
                        return ok?[current copy]:nil;
                    }
                }
            }else if(openError!=nil){
                return nil;
            }
        }
        if(!OpenStore(YES,"Protections.lock",&f,NULL))return nil;
        BOOL needPost=NO;
        NSArray *result=ProtectionTransactionWithStore(
            f, replacement, saving, rules, NO, &needPost,
            ^id{
                return SCStoredPreferenceSection(@"protections",ProtectionKey);
            },
            ^BOOL(NSArray *initial){
                [defaults setObject:initial forKey:ProtectionKey];
                return [defaults synchronize] && [[defaults objectForKey:ProtectionKey] isEqual:initial];
            },
            ^BOOL(NSArray *nextList, NSDictionary *ruleSet, BOOL *attemptedMutation){
                if(attemptedMutation)*attemptedMutation=NO;
                id combined=[defaults objectForKey:SCCombinedKey];
                if(combined && ![combined isKindOfClass:NSDictionary.class])return NO;
                NSMutableDictionary *next=combined?[combined mutableCopy]:[NSMutableDictionary dictionary];
                next[@"protections"]=nextList;
                if(ruleSet)next=MergedPreferenceValue(next,[defaults objectForKey:@"SCCustomRulesV1"],@"rules",ruleSet);
                if(!next)return NO;
                if(attemptedMutation)*attemptedMutation=YES;
                [defaults setObject:next forKey:SCCombinedKey];
                return [defaults synchronize] && [[defaults objectForKey:SCCombinedKey] isEqual:next];
            },
            ^{
                [defaults removeObjectForKey:ProtectionKey];
            },
            ^BOOL(Store store, NSData *digest, struct stat *outStat){
                return WriteAtomicMarkerForStore(store,digest,outStat,NO);
            },
            ^BOOL(Store store){
                return RemovePendingProtectionForStore(store,NO);
            });
        Close(f);
        if(needPost)SCPostProtectionChange();
        return result;
    }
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
    NSISO8601DateFormatter *formatter=[NSISO8601DateFormatter new];
    for(id row in rows){
        if(![row isKindOfClass:NSDictionary.class])continue;
        NSMutableDictionary *safe=[NSMutableDictionary dictionary];
        for(NSString *key in @[@"epoch",@"count",@"issues"]){id v=row[key];if([v isKindOfClass:NSNumber.class]&&isfinite([v doubleValue]))safe[key]=v;}
        // Generate a timestamp from the numeric epoch instead of exporting
        // any user-controlled text (legacy timestamps may contain paths).
        double epoch=[safe[@"epoch"] doubleValue];
        if(epoch>0&&epoch<4102444800.0){
            safe[@"timestamp"]=[formatter stringFromDate:[NSDate dateWithTimeIntervalSince1970:epoch]];
        }
        [out addObject:safe];
    }return out;
}
static const NSUInteger SCHistoryLimit=16*1024*1024;
static BOOL MaintainHistory(NSDate *now, NSUInteger days, NSUInteger target, NSUInteger *removed, NSString **error);
static BOOL OpenHistory(BOOL write,BOOL create,Store *out,NSString **error){
    if(error)*error=nil;
    Store f={-1,-1,-1,-1,-1,-1,-1,"History.jsonl"};NSString *home=SCCurrentHome();struct stat st;
    int lockErr=0;BOOL lockBusy=NO;
    if(!home.length)goto fail;
    f.root=open("/",flags);if(!DirOK(f.root,0,NO))goto fail;
    f.users=openat(f.root,"Users",flags);if(!DirOK(f.users,0,NO)||!Same(f.root,"Users",f.users))goto fail;
    f.home=openat(f.users,home.lastPathComponent.fileSystemRepresentation,flags);if(!DirOK(f.home,getuid(),NO)||!Same(f.users,home.lastPathComponent.fileSystemRepresentation,f.home))goto fail;
    if(!HomeIsVerifiedInternalVolume(home,f.home))goto fail;
    f.lib=openat(f.home,"Library",flags);if(!DirOK(f.lib,getuid(),NO)||!Same(f.home,"Library",f.lib)||!SameFS(f.home,f.lib))goto fail;
    f.support=openat(f.lib,"Application Support",flags);if(!DirOK(f.support,getuid(),NO)||!Same(f.lib,"Application Support",f.support)||!SameFS(f.lib,f.support))goto fail;
    f.data=openat(f.support,"SysClean",flags);
    if(f.data<0 && errno==ENOENT && create){
        if(mkdirat(f.support,"SysClean",0700)!=0 && errno!=EEXIST)goto fail;
        f.data=openat(f.support,"SysClean",flags);
    }
    if(f.data<0&&!create&&errno==ENOENT){Close(f);return NO;}
    if(!ChainOK(f,home))goto fail;
    if(fstatat(f.data,"History.jsonl",&st,AT_SYMLINK_NOFOLLOW)==0){
        if(!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_nlink!=1||(st.st_mode&0077))goto fail;
        f.file=openat(f.data,"History.jsonl",(write?O_RDWR|O_APPEND:O_RDONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    }else if(errno==ENOENT&&create)f.file=openat(f.data,"History.jsonl",O_RDWR|O_APPEND|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    else if(errno==ENOENT&&!create){Close(f);return NO;}
    else goto fail;
    if(!FileOK(f)||!ChainOK(f,home))goto fail;
    if(!AcquireFlock(f.file,write?LOCK_EX:LOCK_SH,&lockErr)){
        lockBusy=(lockErr==EWOULDBLOCK||lockErr==EAGAIN);
        goto fail;
    }
    if(!FileOK(f)||!ChainOK(f,home))goto fail;
    *out=f;return YES;
fail:
    if(error)*error=lockBusy
        ? SCBilingual(@"历史文件正被其他操作占用，请稍后重试。",@"The history file is busy with another operation. Try again shortly.")
        : SCL(@"storage.history.file.path.permissions.identity.or.lock");
    Close(f);return NO;
}
static BOOL SafeHistoryRecord(NSDictionary *record);
static NSData *ReadHistoryData(Store f,struct stat *saved,NSString **error);
static NSDictionary *ParseJournal(NSData *data);
static BOOL EndsInNewline(NSData *data);
static NSData *WithNewlineIfNeeded(BOOL endsInNewline,NSData *line);
static BOOL HistoryFileExceedsTarget(NSUInteger target){
    NSString *home=SCCurrentHome();
    if(!home.length)return NO;
    NSString *path=[home stringByAppendingPathComponent:@"Library/Application Support/SysClean/History.jsonl"];
    struct stat st;
    if(lstat(path.fileSystemRepresentation,&st)!=0)return NO;
    return S_ISREG(st.st_mode)&&st.st_size>=0&&(uint64_t)st.st_size>target;
}
static NSObject *JournalCacheLock(void){
    static NSObject *lock;
    static dispatch_once_t once;
    dispatch_once(&once,^{lock=[NSObject new];});
    return lock;
}
static BOOL sHasCachedJournal=NO;
static struct stat sCachedJournalStat;
static NSUInteger sCachedJournalLength=0;
static BOOL sCachedJournalEndsInNewline=YES;
static NSMutableDictionary<NSString *,NSDictionary *> *sCachedLatest=nil;
static NSMutableArray<NSDictionary *> *sCachedUnresolvedChronological=nil;
static NSMutableArray<NSDictionary *> *sCachedDisplayChronological=nil;
static void InvalidateJournalCacheLocked(void){
    sHasCachedJournal=NO;
    sCachedJournalLength=0;
    sCachedJournalEndsInNewline=YES;
    sCachedLatest=nil;
    sCachedUnresolvedChronological=nil;
    sCachedDisplayChronological=nil;
}
static void InvalidateJournalCache(void){
    @synchronized(JournalCacheLock()){
        InvalidateJournalCacheLocked();
    }
}
static BOOL JournalMarked(NSDictionary *r);
static void RemoveObjectIdenticalFromTail(NSMutableArray *array,id target){
    if(!target)return;
    for(NSUInteger i=array.count;i>0;i--){
        if(array[i-1]==target){
            [array removeObjectAtIndex:i-1];
            return;
        }
    }
}
static void AppendEntryToJournalCache(struct stat expectedPriorStat,struct stat afterStat,NSDictionary *entry,NSUInteger appendedLength){
    if(!entry||afterStat.st_size<0){InvalidateJournalCache();return;}
    @synchronized(JournalCacheLock()){
        if(!sHasCachedJournal||!HistoryStatMatches(expectedPriorStat,sCachedJournalStat)||
           !sCachedLatest||!sCachedDisplayChronological||!sCachedUnresolvedChronological||
           appendedLength>SCHistoryLimit-sCachedJournalLength||
           (uint64_t)afterStat.st_size!=sCachedJournalLength+appendedLength){
            InvalidateJournalCacheLocked();
            return;
        }
        if(JournalMarked(entry)){
            NSString *ident=entry[@"journalID"];
            NSDictionary *previous=sCachedLatest[ident];
            if(previous){
                RemoveObjectIdenticalFromTail(sCachedDisplayChronological,previous);
                NSString *prevOutcome=previous[@"outcome"];
                if([prevOutcome isEqual:@"pending"]||[prevOutcome isEqual:@"uncertain"]){
                    RemoveObjectIdenticalFromTail(sCachedUnresolvedChronological,previous);
                }
            }
            sCachedLatest[ident]=entry;
            [sCachedDisplayChronological addObject:entry];
            if(SCTrashJournalNeedsReview(entry))[sCachedUnresolvedChronological addObject:entry];
        }else{
            [sCachedDisplayChronological addObject:entry];
        }
        sCachedJournalStat=afterStat;
        sCachedJournalLength+=appendedLength;
        sCachedJournalEndsInNewline=YES;
    }
}
static BOOL EnsureJournalCache(Store f,
                               struct stat *outStat,
                               NSUInteger *outLength,
                               BOOL *outEndsInNewline,
                               NSUInteger *outUnresolvedCount,
                               NSString *lookupJournalID,
                               NSDictionary **outLatestForID,
                               NSArray<NSDictionary *> **outDisplayReversed,
                               NSArray<NSDictionary *> **outUnresolvedReversed,
                               NSString **error){
    if(outLatestForID)*outLatestForID=nil;
    if(outDisplayReversed)*outDisplayReversed=nil;
    if(outUnresolvedReversed)*outUnresolvedReversed=nil;
    struct stat st;
    if(!FileOK(f)||!ChainOK(f,SCCurrentHome())||fstat(f.file,&st)!=0||
       st.st_size<0||(uint64_t)st.st_size>SCHistoryLimit){
        InvalidateJournalCache();
        if(error)*error=SCL(@"storage.the.history.file.is.too.large.or");
        return NO;
    }
    @synchronized(JournalCacheLock()){
        if(sHasCachedJournal&&HistoryStatMatches(st,sCachedJournalStat)&&
           sCachedLatest&&sCachedDisplayChronological&&sCachedUnresolvedChronological){
            if(outStat)*outStat=sCachedJournalStat;
            if(outLength)*outLength=sCachedJournalLength;
            if(outEndsInNewline)*outEndsInNewline=sCachedJournalEndsInNewline;
            if(outUnresolvedCount)*outUnresolvedCount=sCachedUnresolvedChronological.count;
            if(lookupJournalID&&outLatestForID)*outLatestForID=sCachedLatest[lookupJournalID];
            if(outDisplayReversed)*outDisplayReversed=[[sCachedDisplayChronological reverseObjectEnumerator] allObjects];
            if(outUnresolvedReversed)*outUnresolvedReversed=[[sCachedUnresolvedChronological reverseObjectEnumerator] allObjects];
            return YES;
        }
    }
    struct stat saved;
    NSData *data=ReadHistoryData(f,&saved,error);
    if(!data){InvalidateJournalCache();return NO;}
    NSDictionary *parsed=ParseJournal(data);
    if(!parsed){InvalidateJournalCache();return NO;}
    BOOL endsNL=EndsInNewline(data);
    NSUInteger len=data.length;
    @synchronized(JournalCacheLock()){
        if(saved.st_size<0||(uint64_t)saved.st_size!=len){
            InvalidateJournalCacheLocked();
            return NO;
        }
        sHasCachedJournal=YES;
        sCachedJournalStat=saved;
        sCachedJournalLength=len;
        sCachedJournalEndsInNewline=endsNL;
        sCachedLatest=[parsed[@"latest"] mutableCopy];
        sCachedDisplayChronological=[[[parsed[@"display"] reverseObjectEnumerator] allObjects] mutableCopy];
        sCachedUnresolvedChronological=[[[parsed[@"unresolved"] reverseObjectEnumerator] allObjects] mutableCopy];
        if(outStat)*outStat=saved;
        if(outLength)*outLength=len;
        if(outEndsInNewline)*outEndsInNewline=endsNL;
        if(outUnresolvedCount)*outUnresolvedCount=sCachedUnresolvedChronological.count;
        if(lookupJournalID&&outLatestForID)*outLatestForID=sCachedLatest[lookupJournalID];
        if(outDisplayReversed)*outDisplayReversed=parsed[@"display"];
        if(outUnresolvedReversed)*outUnresolvedReversed=parsed[@"unresolved"];
        return YES;
    }
}
BOOL SCAppendHistory(NSDictionary *entry,NSString **error){
    if(error)*error=nil;
    if(!SafeHistoryRecord(entry)||entry[@"journalVersion"]||entry[@"journalID"]||![NSJSONSerialization isValidJSONObject:entry]){
        if(error)*error=SCL(@"storage.invalid.history.summary.format");return NO;
    }
    NSMutableDictionary *stamped=[entry mutableCopy];stamped[@"epoch"]=@(NSDate.date.timeIntervalSince1970);
    NSData *data=[NSJSONSerialization dataWithJSONObject:stamped options:0 error:NULL];
    if(!data||data.length>4096){if(error)*error=SCL(@"storage.invalid.history.summary.format");return NO;}
    NSMutableData *serialized=[data mutableCopy];[serialized appendBytes:"\n" length:1];
    NSUInteger capacity=SCHistoryCapacity();
    NSUInteger target=capacity>4097?capacity-4097:0;
    if((SCHistoryAutoRetentionEnabled()||HistoryFileExceedsTarget(target))&&
       !MaintainHistory([NSDate date],SCHistoryAutoRetentionEnabled()?SCHistoryDays():0,target,NULL,error))return NO;
    Store f; if(!OpenHistory(YES,YES,&f,error))return NO;
    NSUInteger priorLen=0,unresolved=0;BOOL endsNL=YES;struct stat s,after;
    BOOL haveJournal=EnsureJournalCache(f,&s,&priorLen,&endsNL,&unresolved,nil,NULL,NULL,NULL,error);
    // Do not append regular scan rows to damaged history or consume the
    // reserved acknowledgement space for an unresolved attempt.
    NSData *line=haveJournal?WithNewlineIfNeeded(endsNL,serialized):nil;
    // Keep room for one possible acknowledgement per unresolved chain.
    BOOL space=unresolved<=(capacity/4097)&&line.length<=capacity-unresolved*4097&&
       priorLen<=capacity-unresolved*4097-line.length;
    struct stat preWrite;
    BOOL ok=haveJournal&&line&&space&&
        FileOK(f)&&ChainOK(f,SCCurrentHome())&&fstat(f.file,&preWrite)==0&&preWrite.st_size>=0&&(uint64_t)preWrite.st_size==priorLen &&
        write(f.file,line.bytes,line.length)==(ssize_t)line.length && fsync(f.file)==0 &&
        FileOK(f)&&ChainOK(f,SCCurrentHome())&&fstat(f.file,&after)==0&&
        after.st_size==(off_t)(priorLen+line.length);
    if(ok)AppendEntryToJournalCache(s,after,[stamped copy],line.length);
    else InvalidateJournalCache();
    Close(f);if(!ok&&error)*error=SCL(@"storage.could.not.confirm.the.history.summary.was");return ok;
}
static BOOL HistoryStatMatches(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_size==b.st_size&&a.st_mode==b.st_mode&&
      a.st_uid==b.st_uid&&a.st_nlink==b.st_nlink&&a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&
      a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec&&a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&
      a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec;
}
static NSData *ReadHistoryData(Store f,struct stat *saved,NSString **error){
    struct stat s,b;
    if(fstat(f.file,&s)!=0||s.st_size<0||(uint64_t)s.st_size>SCHistoryLimit){
        if(error)*error=SCL(@"storage.the.history.file.is.too.large.or");return nil;
    }
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)s.st_size]; NSUInteger count=0;
    while(count<data.length){ssize_t n=pread(f.file,(unsigned char*)data.mutableBytes+count,data.length-count,(off_t)count);
        if(n<0&&errno==EINTR)continue;if(n<=0)break;count+=(NSUInteger)n;}
    BOOL valid=count==data.length&&FileOK(f)&&ChainOK(f,SCCurrentHome())&&
        fstat(f.file,&b)==0&&HistoryStatMatches(s,b);
    if(!valid){if(error)*error=SCL(@"storage.the.history.file.could.not.be.read");return nil;}
    if(saved)*saved=b;return [data copy];
}
static BOOL SafeHistoryRecord(NSDictionary *record){
    // Only scalar values may reach label/CSV formatting. Keep legacy fields
    // that are not consumed opaque to the writer. Reject malformed display
    // fields rather than pass arbitrary object types to boolValue, etc.
    if(![record isKindOfClass:NSDictionary.class])return NO;
    for(NSString *key in @[@"page",@"timestamp",@"result",@"outcome",@"path",@"planID"]){
        id v=record[key];if(v&&![v isKindOfClass:NSString.class])return NO;
    }
    for(NSString *key in @[@"count",@"issues",@"cancelled",@"partial",@"logicalBytes",@"allocatedBytes",@"movedBytes",@"metadataOnly"]){
        id v=record[key];if(v&&![v isKindOfClass:NSNumber.class])return NO;
    }
    return YES;
}
static NSArray<NSString *> *HistoryLines(NSData *data,NSString **error){
    NSString *content=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];
    if(!content){if(error)*error=SCL(@"storage.invalid.history.record.encoding");return nil;}
    return [content componentsSeparatedByString:@"\n"];
}
static NSDictionary *HistoryLine(NSString *line){
    if(!line.length||[line lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>4096)return nil;
    id r=[NSJSONSerialization JSONObjectWithData:[line dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
    return SafeHistoryRecord(r)?r:nil;
}
// Journal events deliberately carry only bounded, private history metadata,
// never file contents, commands, environment, authorization or serialized
// move plans. The path is retained locally so an interrupted attempt can be
// inspected; it is excluded by default from CSV export.
static BOOL JournalMarked(NSDictionary *r){return r[@"journalID"]!=nil||r[@"journalVersion"]!=nil;}
static BOOL JournalUUID(id raw){
    if(![raw isKindOfClass:NSString.class]||[raw length]!=36)return NO;
    NSUUID *uuid=[[NSUUID alloc] initWithUUIDString:raw];
    return uuid&&[uuid.UUIDString isEqualToString:raw];
}
static BOOL JournalUnsigned(id raw){
    if(![raw isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)raw)==CFBooleanGetTypeID())return NO;
    double d=[raw doubleValue];
    // Compare via NSNumber to preserve exact uint64_t integers, not double.
    return isfinite(d)&&[raw compare:@0]!=NSOrderedAscending&&[raw isEqualToNumber:@([raw unsignedLongLongValue])];
}
static BOOL JournalPath(id raw){
    return [raw isKindOfClass:NSString.class]&&[raw hasPrefix:@"/"]&&![raw isEqual:@"/"]&&
      [raw lengthOfBytesUsingEncoding:NSUTF8StringEncoding]<=2048&&
      [raw isEqual:[NSString pathWithComponents:[raw pathComponents]]]&&
      ![[raw pathComponents] containsObject:@"."]&&![[raw pathComponents] containsObject:@".."]&&
      [raw rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}
static BOOL JournalPage(id page){
    return [@[@"page.review",@"page.trash_delete",@"page.trash_restore"] containsObject:page?:@""];
}
static BOOL JournalSuccess(NSString *page,id code){
    return [page isEqual:@"page.review"]?[code isEqual:@"moved"]:
        [page isEqual:@"page.trash_delete"]?[code isEqual:@"deleted"]:
        [page isEqual:@"page.trash_restore"]?[@[@"restored",@"copied"] containsObject:code?:@""]:NO;
}
static BOOL JournalTerminal(NSString *page,id code){
    return JournalSuccess(page,code)||[@[@"failed",@"uncertain"] containsObject:code?:@""];
}
// New Trash operations carry their exact confirmation or destination in the
// pending event, not a second best-effort history row. Old v1 cleanup chains
// have no review field. Older applications reject unfamiliar pages safely.
static BOOL JournalReviewValid(NSString *page,id review){
    if([page isEqual:@"page.review"])return review==nil;
    if(![review isKindOfClass:NSDictionary.class])return NO;
    if([page isEqual:@"page.trash_restore"])
        return [review count]==1&&JournalPath(review[@"destination"]);
    if(![page isEqual:@"page.trash_delete"]||[review count]!=2||!JournalUnsigned(review[@"plannedCount"])||
       [review[@"plannedCount"] unsignedLongLongValue]<1||[review[@"plannedCount"] unsignedLongLongValue]>100000)return NO;
    id times=review[@"confirmations"];
    if(![times isKindOfClass:NSArray.class]||[times count]!=2)return NO;
    for(id t in times)if(![t isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)t)==CFBooleanGetTypeID()||
        !isfinite([t doubleValue])||[t doubleValue]<0)return NO;
    return [times[0] doubleValue]<=[times[1] doubleValue];
}
static BOOL JournalValidUsingFormatter(NSDictionary *r,NSISO8601DateFormatter *formatter){
    if(!SafeHistoryRecord(r)||!JournalMarked(r))return NO;
    static NSSet *keys;static dispatch_once_t once;
    dispatch_once(&once,^{keys=[NSSet setWithArray:@[@"journalVersion",@"journalID",@"planID",@"path",@"page",
      @"timestamp",@"outcome",@"movedBytes",@"count",@"issues",@"cancelled"]];});
    NSSet *expected=[r[@"page"] isEqual:@"page.review"]?keys:[keys setByAddingObject:@"review"];
    if(![[NSSet setWithArray:r.allKeys] isEqualToSet:expected]||
        !JournalUnsigned(r[@"journalVersion"])||![r[@"journalVersion"] isEqualToNumber:@1]||
        !JournalUUID(r[@"journalID"])||!JournalUUID(r[@"planID"])||!JournalPath(r[@"path"])||
        !JournalPage(r[@"page"])||!JournalReviewValid(r[@"page"],r[@"review"])||![r[@"count"] isEqualToNumber:@1]||
        ![r[@"issues"] isEqualToNumber:@0]||![r[@"cancelled"] isEqualToNumber:@NO]||
        !JournalUnsigned(r[@"movedBytes"]))return NO;
    id code=r[@"outcome"];
    if(!(JournalTerminal(r[@"page"],code)||[@[@"pending",@"reviewed"] containsObject:code?:@""])||
        (!JournalSuccess(r[@"page"],code)&&![r[@"movedBytes"] isEqualToNumber:@0]))return NO;
    return [r[@"timestamp"] length]<=128&&[formatter dateFromString:r[@"timestamp"]]!=nil;
}
static BOOL JournalValid(NSDictionary *record){
    return JournalValidUsingFormatter(record,[NSISO8601DateFormatter new]);
}
BOOL SCTrashJournalNeedsReview(NSDictionary *record){
    if(![record isKindOfClass:NSDictionary.class])return NO;
    id state=record[@"outcome"];
    return ([state isEqual:@"pending"]||[state isEqual:@"uncertain"])&&JournalValid(record);
}
// Strict chronological parser. A terminal record without its exact pending
// predecessor, conflicting metadata, repetition, third-party unexpected
// event, malformed JSON or a torn final line is not "no pending operations."
// A complete legacy record without a final newline can be read; the append
// path inserts a record delimiter before its next event.
static NSDictionary *ParseJournal(NSData *data){
    if(!data||data.length>SCHistoryLimit)return nil;
    NSArray<NSString *> *lines=HistoryLines(data,NULL);if(!lines)return nil;
    NSMutableArray<NSDictionary *> *entries=[NSMutableArray array];
    NSMutableDictionary<NSString *,NSDictionary *> *latest=[NSMutableDictionary dictionary];
    NSISO8601DateFormatter *formatter=[NSISO8601DateFormatter new];
    for(NSString *line in lines) @autoreleasepool {
        if(!line.length)continue;
        NSDictionary *r=HistoryLine(line);if(!r)return nil;
        if(JournalMarked(r)){
            if(!JournalValidUsingFormatter(r,formatter))return nil;
            NSString *ident=r[@"journalID"],*state=r[@"outcome"];
            NSDictionary *previous=latest[ident];
            if(!previous){
                if(![state isEqual:@"pending"])return nil;
            }else{
                if(![r[@"path"] isEqual:previous[@"path"]]||![r[@"planID"] isEqual:previous[@"planID"]]||![r[@"page"] isEqual:previous[@"page"]]||
                   (r[@"review"]&&![r[@"review"] isEqual:previous[@"review"]]))return nil;
                NSString *prior=previous[@"outcome"];
                if([prior isEqual:@"pending"]){
                    if(!JournalTerminal(r[@"page"],state)&&![state isEqual:@"reviewed"])return nil;
                }else if([prior isEqual:@"uncertain"]){
                    if(![state isEqual:@"reviewed"])return nil;
                }else return nil;
            }
            latest[ident]=r;
        }
        [entries addObject:r];
    }
    // A journal event lacking the final record delimiter may be a torn
    // transaction. Its entire outcome is unknown. Legacy complete JSON may
    // lack that delimiter; the next append inserts it atomically with its line.
    if(entries.count&&!EndsInNewline(data)&&JournalMarked(entries.lastObject))return nil;
    // Collapse each attempt into its last observed state, retaining all
    // ordinary historical scan rows. For pending, no success is inferred.
    NSMutableArray *display=[NSMutableArray array],*unresolved=[NSMutableArray array];
    for(NSDictionary *r in [entries reverseObjectEnumerator]){
        if(JournalMarked(r)&&latest[r[@"journalID"]]!=r)continue;
        [display addObject:r];if(SCTrashJournalNeedsReview(r))[unresolved addObject:r];
    }
    return @{@"entries":[entries copy],@"latest":[latest copy],@"display":[display copy],@"unresolved":[unresolved copy]};
}
static BOOL EndsInNewline(NSData *data){
    return !data.length||((const unsigned char *)data.bytes)[data.length-1]=='\n';
}
static NSData *WithNewlineIfNeeded(BOOL endsInNewline,NSData *line){
    if(!line)return nil;
    if(endsInNewline)return line;
    NSMutableData *joined=[NSMutableData dataWithBytes:"\n" length:1];
    [joined appendData:line];return [joined copy];
}
static NSData *JournalLine(NSDictionary *record){
    if(!JournalValid(record))return nil;
    NSData *json=[NSJSONSerialization dataWithJSONObject:record options:0 error:NULL];
    if(!json||json.length>4096)return nil;
    NSMutableData *line=[json mutableCopy];[line appendBytes:"\n" length:1];
    return [line copy];
}
static NSDictionary *JournalRecord(NSString *ident,NSString *planID,NSString *path,NSString *page,NSDictionary *review,NSString *outcome,uint64_t movedBytes){
    NSMutableDictionary *r=[@{@"journalVersion":@1,@"journalID":ident?:@"",@"planID":planID?:@"",
      @"path":path?:@"",@"page":page?:@"",@"timestamp":SCHistoryTimestampNow(),
      @"outcome":outcome?:@"",@"movedBytes":@(movedBytes),@"count":@1,@"issues":@0,@"cancelled":@NO} mutableCopy];
    if(review)r[@"review"]=review;return [r copy];
}
static BOOL JournalAppend(Store f,NSData *line){
    struct stat before,after;
    NSString *home=SCCurrentHome();
    if(!line||!FileOK(f)||!ChainOK(f,home)||fstat(f.file,&before)!=0||
       before.st_size<0||(uint64_t)before.st_size>SCHistoryLimit-line.length)return NO;
    // O_APPEND with exclusive advisory lock; do not retry a partial write.
    // If it tears or fsync fails, future operations fail closed.
    return write(f.file,line.bytes,line.length)==(ssize_t)line.length&&
        fsync(f.file)==0&&fsync(f.data)==0&&fsync(f.support)==0&&
        FileOK(f)&&ChainOK(f,home)&&fstat(f.file,&after)==0&&
        after.st_size==before.st_size+(off_t)line.length;
}
@interface SCTrashJournalTransaction : NSObject {
    @public Store _store;
    @public BOOL _open;
    @public NSDictionary *_pending;
    @public struct stat _pendingStat;
}
@end
@implementation SCTrashJournalTransaction
-(void)dealloc {if(_open)Close(_store);}
@end
static SCTrashJournalTransaction *SCTrashJournalBeginForPage(NSString *planID,NSString *path,NSString *page,NSDictionary *review,NSString **error);
SCTrashJournalTransaction *SCTrashJournalBegin(NSString *planID,NSString *path,NSString **error){
    return SCTrashJournalBeginForPage(planID,path,@"page.review",nil,error);
}
SCTrashJournalTransaction *SCTrashJournalBeginOperation(NSString *planID,NSString *path,NSString *page,NSDictionary *review,NSString **error){
    return SCTrashJournalBeginForPage(planID,path,page,review,error);
}
static SCTrashJournalTransaction *SCTrashJournalBeginForPage(NSString *planID,NSString *path,NSString *page,NSDictionary *review,NSString **error){
    if(error)*error=nil;
    if(!JournalPage(page)||!JournalReviewValid(page,review)){if(error)*error=SCL(@"journal.invalid_target");return nil;}
    NSUInteger capacity=SCHistoryCapacity();
    NSUInteger target=capacity>3*4097?capacity-3*4097:0;
    if((SCHistoryAutoRetentionEnabled()||HistoryFileExceedsTarget(target))&&
       !MaintainHistory([NSDate date],SCHistoryAutoRetentionEnabled()?SCHistoryDays():0,target,NULL,error))return nil;
    NSDictionary *pending=JournalRecord(NSUUID.UUID.UUIDString,planID,path,page,review,@"pending",0);
    NSData *line=JournalLine(pending);
    if(!line){if(error)*error=SCL(@"journal.invalid_target");return nil;}
    Store f;
    if(!OpenHistory(YES,YES,&f,error))return nil;
    NSUInteger priorLen=0,unresolved=0;BOOL endsNL=YES;struct stat beforeStat;
    if(!EnsureJournalCache(f,&beforeStat,&priorLen,&endsNL,&unresolved,nil,NULL,NULL,NULL,error)){
        if(error)*error=SCL(@"journal.damaged");
        Close(f);return nil;
    }
    if(unresolved){
        if(error)*error=SCL(@"journal.review_required");Close(f);return nil;
    }
    // Reserve enough bounded capacity for a terminal event and possible
    // acknowledgement before any file operation. No journal truncation.
    NSData *boundedLine=WithNewlineIfNeeded(endsNL,line);
    struct stat pendingStat;
    if(!boundedLine||boundedLine.length+2*4097>capacity||priorLen>capacity-boundedLine.length-2*4097||
        !JournalAppend(f,boundedLine)||fstat(f.file,&pendingStat)!=0||
        pendingStat.st_size!=(off_t)(priorLen+boundedLine.length)){
        InvalidateJournalCache();
        if(error)*error=SCL(@"journal.pending_failed");Close(f);return nil;
    }
    AppendEntryToJournalCache(beforeStat,pendingStat,pending,boundedLine.length);
    SCTrashJournalTransaction *tx=[SCTrashJournalTransaction new];
    tx->_store=f;tx->_open=YES;tx->_pending=pending;tx->_pendingStat=pendingStat;
    return tx;
}
BOOL SCTrashJournalFinish(SCTrashJournalTransaction *tx,NSString *outcome,uint64_t movedBytes,NSString **error){
    if(error)*error=nil;
    if(![tx isMemberOfClass:SCTrashJournalTransaction.class]){if(error)*error=SCL(@"journal.finish_failed");return NO;}
    @synchronized(tx){
        if(!tx->_open){if(error)*error=SCL(@"journal.finish_failed");return NO;}
        NSDictionary *prior=tx->_pending;
        NSDictionary *record=JournalRecord(prior[@"journalID"],prior[@"planID"],prior[@"path"],prior[@"page"],prior[@"review"],outcome,movedBytes);
        NSData *line=JournalTerminal(prior[@"page"],outcome)?JournalLine(record):nil;
        struct stat current,after;NSUInteger currentLen=0;BOOL endsNL=YES;NSDictionary *latestForID=nil;
        BOOL haveJournal=EnsureJournalCache(tx->_store,&current,&currentLen,&endsNL,NULL,prior[@"journalID"],&latestForID,NULL,NULL,error);
        BOOL ok=haveJournal&&HistoryStatMatches(current,tx->_pendingStat)&&endsNL&&[latestForID isEqual:prior]&&
          line&&JournalAppend(tx->_store,line);
        if(ok&&fstat(tx->_store.file,&after)==0&&after.st_size==(off_t)(currentLen+line.length)){
            AppendEntryToJournalCache(current,after,record,line.length);
        }else{
            InvalidateJournalCache();
        }
        Close(tx->_store);tx->_open=NO;
        if(!ok&&error)*error=SCL(@"journal.finish_failed");
        return ok;
    }
}
BOOL SCTrashJournalAcknowledge(NSString *journalID,NSString *expectedOutcome,NSString **error){
    if(error)*error=nil;
    if(!JournalUUID(journalID)||![@[@"pending",@"uncertain"] containsObject:expectedOutcome?:@""]){
        if(error)*error=SCL(@"journal.review_changed");return NO;
    }
    Store f;if(!OpenHistory(YES,NO,&f,error)){
        if(error&&!*error)*error=SCL(@"journal.review_changed");return NO;
    }
    NSUInteger priorLen=0;BOOL endsNL=YES;struct stat beforeStat;NSDictionary *record=nil;
    BOOL haveJournal=EnsureJournalCache(f,&beforeStat,&priorLen,&endsNL,NULL,journalID,&record,NULL,NULL,error);
    BOOL valid=haveJournal&&SCTrashJournalNeedsReview(record)&&[record[@"outcome"] isEqual:expectedOutcome];
    BOOL ok=NO;
    if(valid){
        NSDictionary *ackRecord=JournalRecord(journalID,record[@"planID"],record[@"path"],record[@"page"],record[@"review"],@"reviewed",0);
        NSData *line=JournalLine(ackRecord);
        NSData *boundedLine=WithNewlineIfNeeded(endsNL,line);
        ok=boundedLine&&JournalAppend(f,boundedLine);
        struct stat after;
        if(ok&&fstat(f.file,&after)==0&&after.st_size==(off_t)(priorLen+boundedLine.length)){
            AppendEntryToJournalCache(beforeStat,after,ackRecord,boundedLine.length);
        }else{
            InvalidateJournalCache();
        }
    }
    Close(f);
    if(!ok&&error)*error=SCL(valid?@"journal.finish_failed":@"journal.review_changed");
    return ok;
}
static BOOL ReadJournalArrays(NSArray<NSDictionary *> **outDisplay,NSArray<NSDictionary *> **outUnresolved,NSString **error){
    if(error)*error=nil;
    if(outDisplay)*outDisplay=nil;
    if(outUnresolved)*outUnresolved=nil;
    NSString *openError=nil;Store f;
    if(!OpenHistory(NO,NO,&f,&openError)){
        if(openError){if(error)*error=openError;return NO;}
        if(outDisplay)*outDisplay=@[];
        if(outUnresolved)*outUnresolved=@[];
        return YES;
    }
    BOOL ok=EnsureJournalCache(f,NULL,NULL,NULL,NULL,nil,NULL,outDisplay,outUnresolved,error);
    Close(f);
    if(!ok&&error)*error=SCL(@"journal.damaged");
    return ok;
}
NSArray<NSDictionary *> *SCTrashJournalUnresolved(NSString **error){
    NSArray<NSDictionary *> *unresolved=nil;
    return ReadJournalArrays(NULL,&unresolved,error)?unresolved:nil;
}
NSArray<NSDictionary *> *SCReadHistory(NSString **error){
    if(error)*error=nil;
    if(SCHistoryAutoRetentionEnabled()&&!MaintainHistory([NSDate date],SCHistoryDays(),SCHistoryLimit,NULL,error))return @[];
    NSArray<NSDictionary *> *display=nil;
    return ReadJournalArrays(&display,NULL,error)?(display?:@[]):@[];
}

static NSDate *HistoryDate(NSDictionary *record,NSISO8601DateFormatter *formatter){
    NSString *time=[record[@"timestamp"] isKindOfClass:NSString.class]?record[@"timestamp"]:nil;
    if(time.length&&time.length<=128)return [formatter dateFromString:time];
    id epoch=record[@"epoch"];
    return [epoch isKindOfClass:NSNumber.class]&&isfinite([epoch doubleValue])&&[epoch doubleValue]>=0?[NSDate dateWithTimeIntervalSince1970:[epoch doubleValue]]:nil;
}
NSArray<NSDictionary *> *SCFilterHistory(NSArray<NSDictionary *> *records,NSString *query,NSDate *since){
    if(![records isKindOfClass:NSArray.class]||records.count>SCHistoryLimit||
        ![query isKindOfClass:NSString.class]||query.length>4096||
        (since&&![since isKindOfClass:NSDate.class]))return @[];
    NSString *needle=[query stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSISO8601DateFormatter *formatter=[NSISO8601DateFormatter new];
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *record in records){
        if(!SafeHistoryRecord(record))continue;
        NSDate *date=since?HistoryDate(record,formatter):nil;
        if(since&&!SCTrashJournalNeedsReview(record)&&(!date||[date compare:since]==NSOrderedAscending))continue;
        if(needle.length){
            NSArray *fields=@[record[@"page"]?:@"",record[@"path"]?:@"",record[@"timestamp"]?:@"",
                record[@"outcome"]?:@"",record[@"result"]?:@"",SCHistoryPageLabel(record[@"page"]),
                SCHistoryResultLabel(record), SCHistoryDateLabel(record[@"timestamp"])];
            BOOL match=NO;
            for(NSString *field in fields)if([field rangeOfString:needle options:NSCaseInsensitiveSearch|NSDiacriticInsensitiveSearch].location!=NSNotFound){match=YES;break;}
            if(!match)continue;
        }
        [out addObject:record];
    }
    return [out copy];
}

// Quote every field to preserve CSV commas, quotes and embedded newlines. A
// text cell beginning with a possible spreadsheet formula (including after
// leading whitespace/control chars) receives a literal apostrophe. Numeric
// columns derive only from NSNumber; never from strings supplied as numbers.
static NSString *CSVCell(NSString *value){
    NSString *text=value?:@"";
    NSUInteger i=0;
    NSCharacterSet *whitespace=NSCharacterSet.whitespaceAndNewlineCharacterSet;
    NSCharacterSet *controls=NSCharacterSet.controlCharacterSet;
    BOOL possibleFormula=NO;
    while(i<text.length){
        unichar c=[text characterAtIndex:i];
        if(c=='\t'||c=='\r'||c=='\n')possibleFormula=YES;
        if(c==0xfeff||[whitespace characterIsMember:c]||[controls characterIsMember:c]){i++;continue;}
        if(c=='='||c=='+'||c=='-'||c=='@'||c==0xff1d||c==0xff0b||c==0xff0d||c==0xff20)possibleFormula=YES;
        break;
    }
    if(possibleFormula)text=[@"'" stringByAppendingString:text];
    return [NSString stringWithFormat:@"\"%@\"",[text stringByReplacingOccurrencesOfString:@"\"" withString:@"\"\""]];
}
NSData *SCHistoryCSVData(NSArray<NSDictionary *> *records,BOOL includePaths,NSString **error){
    if(error)*error=nil;
    const NSUInteger cap=16*1024*1024;
    if(![records isKindOfClass:NSArray.class]||records.count>SCHistoryLimit){
        if(error)*error=SCL(@"history.export_invalid");return nil;
    }
    NSMutableData *csv=[NSMutableData dataWithBytes:"\xef\xbb\xbf" length:3];
    NSMutableArray *columns=[@[@"timestamp",@"page",@"result",@"count",@"issues",@"cancelled",@"partial",
        @"logicalBytes",@"allocatedBytes",@"movedBytes"] mutableCopy];
    if(includePaths)[columns addObject:@"path"];
    // Machine-readable stable headers, not translated identifiers.
    NSString *line=[[columns componentsJoinedByString:@","] stringByAppendingString:@"\r\n"];
    [csv appendData:[line dataUsingEncoding:NSUTF8StringEncoding]];
    for(NSDictionary *record in records) @autoreleasepool {
        if(!SafeHistoryRecord(record))goto failed;
        NSMutableArray *cells=[NSMutableArray array];
        for(NSString *key in columns){
            id raw=[key isEqual:@"result"]?(record[@"outcome"]?:record[@"result"]):record[key];
            if([raw isKindOfClass:NSNumber.class]){
                if(!isfinite([raw doubleValue]))goto failed;
                [cells addObject:CSVCell([raw stringValue])];
            }else [cells addObject:CSVCell(raw)];
        }
        NSData *bytes=[[[cells componentsJoinedByString:@","] stringByAppendingString:@"\r\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if(!bytes||bytes.length>cap-csv.length)goto failed;
        [csv appendData:bytes];
    }
    return [csv copy];
failed: if(error)*error=SCL(@"history.export_invalid");return nil;
}

static BOOL WriteAllBytes(int fd,NSData *data){
    size_t used=0;
    while(used<data.length){
        ssize_t n=write(fd,(const unsigned char *)data.bytes+used,data.length-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return NO;
        used+=(size_t)n;
    }
    return YES;
}
// Path supplied explicitly by save panel; validate literal components without
// silently resolving . or .., aliases, or remote/mounted symlink targets.
static BOOL ExportComponent(NSString *part){
    if(![part isKindOfClass:NSString.class]||!part.length||[part isEqual:@"."]||[part isEqual:@".."]||part.length>NAME_MAX)return NO;
    const char *raw=part.fileSystemRepresentation;
    return raw&&strnlen(raw,NAME_MAX+1)<=NAME_MAX&&
       [part rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}
typedef struct {int fds[65];NSUInteger count;} ExportChain;
static BOOL ExportChainStable(ExportChain *chain,NSArray<NSString *> *parts){
    for(NSUInteger i=0;i<chain->count;i++){
        struct stat s;struct statfs fs;
        int fd=chain->fds[i];
        if(fd<0||fstat(fd,&s)!=0||!S_ISDIR(s.st_mode)||fstatfs(fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL)||
            (s.st_uid!=0&&s.st_uid!=getuid())||(s.st_mode&0022))return NO;
        if(i&&!Same(chain->fds[i-1],parts[i-1].fileSystemRepresentation,fd))return NO;
        if(!i&&s.st_uid!=0)return NO;
    }
    return chain->count>0;
}
static BOOL ExportPrivateFile(NSData *bytes,NSString *extension,NSURL *destination,NSString **error){
    if(error)*error=nil;
    if(!bytes)return NO;
    ExportChain chain={.count=0};int fd=-1;BOOL created=NO,ok=NO;
    NSString *path=[destination isKindOfClass:NSURL.class]&&destination.isFileURL?destination.path:nil;
    NSArray<NSString *> *parts=path.length&&[path hasPrefix:@"/"]?[[path substringFromIndex:1] componentsSeparatedByString:@"/"]:nil;
    if(!parts.count||parts.count>65||path.length>16384)goto finish;
    for(NSString *part in parts)if(!ExportComponent(part))goto finish;
    if(![parts.lastObject.pathExtension.lowercaseString isEqual:extension])goto finish;
    chain.fds[chain.count++]=open("/",flags);
    for(NSUInteger i=0;i+1<parts.count;i++){
        if(!ExportChainStable(&chain,parts))goto finish;
        chain.fds[chain.count]=openat(chain.fds[chain.count-1],parts[i].fileSystemRepresentation,flags);
        chain.count++;
    }
    if(!ExportChainStable(&chain,parts))goto finish;
    int parent=chain.fds[chain.count-1];
    struct stat parentStat;
    if(fstat(parent,&parentStat)!=0||parentStat.st_uid!=getuid()||(parentStat.st_mode&0022))goto finish;
    // Reject an existing destination unconditionally, including symlinks.
    const char *name=parts.lastObject.fileSystemRepresentation;
    fd=openat(parent,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if(fd<0)goto finish;
    created=YES;
    struct stat s;
    ok=fstat(fd,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&s.st_nlink==1&&!(s.st_mode&0077)&&
        Same(parent,name,fd)&&SameFS(parent,fd)&&ExportChainStable(&chain,parts)&&
        WriteAllBytes(fd,bytes)&&fsync(fd)==0&&Same(parent,name,fd)&&ExportChainStable(&chain,parts);
finish:
    if(fd>=0&&close(fd)!=0)ok=NO;
    for(NSUInteger i=chain.count;i>0;i--)if(chain.fds[i-1]>=0)close(chain.fds[i-1]);
    // A failed new file may be partial. Do not unlink a possibly replaced
    // pathname; report the uncertainty so the user can inspect it.
    if(!ok&&error)*error=created?SCL(@"history.export_partial"):SCL(@"history.export_destination");
    return ok;
}

BOOL SCExportHistoryCSV(NSArray<NSDictionary *> *records,BOOL includePaths,NSURL *destination,NSString **error){
    NSData *bytes=SCHistoryCSVData(records,includePaths,error);return bytes&&ExportPrivateFile(bytes,@"csv",destination,error);
}
BOOL SCExportPrivateJSON(NSData *data,NSURL *destination,NSString **error){
    if(![data isKindOfClass:NSData.class]||!data.length||data.length>1024*1024){if(error)*error=SCL(@"prefs.invalid");return NO;}
    return ExportPrivateFile(data,@"json",destination,error);
}
NSData *SCImportPrivateJSON(NSURL *source,NSString **error){
    if(error)*error=nil;
    ExportChain chain={.count=0};int fd=-1;NSData *result=nil;NSMutableData *data=nil;
    NSString *path=[source isKindOfClass:NSURL.class]&&source.isFileURL?source.path:nil;
    NSArray<NSString *> *parts=path.length&&[path hasPrefix:@"/"]?[[path substringFromIndex:1] componentsSeparatedByString:@"/"]:nil;
    if(!parts.count||parts.count>65||path.length>16384)goto finish;
    for(NSString *part in parts)if(!ExportComponent(part))goto finish;
    if(![parts.lastObject.pathExtension.lowercaseString isEqual:@"json"])goto finish;
    chain.fds[chain.count++]=open("/",flags);
    for(NSUInteger i=0;i+1<parts.count;i++){
        if(!ExportChainStable(&chain,parts))goto finish;
        chain.fds[chain.count]=openat(chain.fds[chain.count-1],parts[i].fileSystemRepresentation,flags);
        chain.count++;
    }
    if(!ExportChainStable(&chain,parts))goto finish;
    int parent=chain.fds[chain.count-1];const char *name=parts.lastObject.fileSystemRepresentation;
    fd=openat(parent,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    struct stat before,after;
    if(fd<0||fstat(fd,&before)!=0||!S_ISREG(before.st_mode)||before.st_uid!=getuid()||before.st_nlink!=1||
        (before.st_mode&0022)||before.st_size<=0||before.st_size>1024*1024||!Same(parent,name,fd)||!SameFS(parent,fd))goto finish;
    data=[NSMutableData dataWithLength:(NSUInteger)before.st_size];NSUInteger offset=0;
    while(offset<data.length){ssize_t n=pread(fd,(unsigned char *)data.mutableBytes+offset,data.length-offset,(off_t)offset);
        if(n<0&&errno==EINTR)continue;if(n<=0)goto finish;offset+=(NSUInteger)n;}
    if(fstat(fd,&after)==0&&HistoryStatMatches(before,after)&&Same(parent,name,fd)&&ExportChainStable(&chain,parts))result=[data copy];
finish:
    if(fd>=0)close(fd);
    for(NSUInteger i=chain.count;i>0;i--)if(chain.fds[i-1]>=0)close(chain.fds[i-1]);
    if(!result&&error)*error=SCL(@"prefs.import_unreadable");
    return result;
}

static NSData *PruneHistoryData(NSData *data,NSDate *now,NSUInteger days,NSUInteger target,NSUInteger *removed){
    if(removed)*removed=0;
    if(!data||data.length>SCHistoryLimit||![now isKindOfClass:NSDate.class]||!isfinite(now.timeIntervalSince1970))return nil;
    NSArray *lines=HistoryLines(data,NULL);NSDictionary *journal=ParseJournal(data);if(!lines||!journal)return nil;
    NSDate *cutoff=days?[now dateByAddingTimeInterval:-(NSTimeInterval)days*24*60*60]:nil;
    NSISO8601DateFormatter *formatter=[NSISO8601DateFormatter new];
    NSMutableSet *keepChains=[NSMutableSet set];
    for(NSDictionary *r in journal[@"unresolved"])[keepChains addObject:r[@"journalID"]];
    for(NSDictionary *r in journal[@"entries"]){
        if(JournalMarked(r)){
            NSDate *date=HistoryDate(r,formatter);
            if(!cutoff||!date||[date compare:cutoff]!=NSOrderedAscending)[keepChains addObject:r[@"journalID"]];
        }
    }
    NSMutableData *retained=[NSMutableData data];NSUInteger count=0;
    for(NSString *line in lines) @autoreleasepool {
        if(!line.length)continue;
        NSDictionary *r=HistoryLine(line);
        if(!r)return nil; // malformed input must never be silently discarded
        NSDate *date=HistoryDate(r,formatter);
        if(cutoff&&date&&[date compare:cutoff]==NSOrderedAscending&&(!JournalMarked(r)||![keepChains containsObject:r[@"journalID"]])){count++;continue;}
        [retained appendData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [retained appendBytes:"\n" length:1];
    }
    // Capacity eviction removes complete oldest journal chains; unresolved
    // chains are never candidates, even when the configured limit shrinks.
    if(retained.length>target){
        NSArray *remaining=HistoryLines(retained,NULL);
        NSMutableSet *protected=[NSMutableSet set];
        for(NSDictionary *r in journal[@"unresolved"])[protected addObject:r[@"journalID"]];
        NSMutableDictionary *chainRows=[NSMutableDictionary dictionary];
        for(NSUInteger i=0;i<remaining.count;i++){
            NSString *line=remaining[i];if(!line.length)continue;
            NSDictionary *r=HistoryLine(line);if(!JournalMarked(r))continue;
            NSString *ident=r[@"journalID"];NSMutableArray *indexes=chainRows[ident];
            if(!indexes){indexes=[NSMutableArray array];chainRows[ident]=indexes;}
            [indexes addObject:@(i)];
        }
        NSMutableSet *dropChains=[NSMutableSet set];
        NSMutableIndexSet *dropRows=[NSMutableIndexSet indexSet];
        NSUInteger size=retained.length;
        for(NSUInteger i=0;i<remaining.count&&size>target;i++){
            NSString *line=remaining[i];if(!line.length)continue;
            NSDictionary *r=HistoryLine(line);NSString *ident=r[@"journalID"];
            if(JournalMarked(r)){
                if([protected containsObject:ident]||[dropChains containsObject:ident])continue;
                [dropChains addObject:ident];
                for(NSNumber *index in chainRows[ident]){
                    NSUInteger j=index.unsignedIntegerValue;NSString *candidate=remaining[j];
                    [dropRows addIndex:j];size-=[candidate lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+1;count++;
                }
            }else if(![dropRows containsIndex:i]){
                [dropRows addIndex:i];size-=[line lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+1;count++;
            }
        }
        NSMutableData *bounded=[NSMutableData data];
        for(NSUInteger i=0;i<remaining.count;i++)if(![dropRows containsIndex:i]&&[remaining[i] length]){
            [bounded appendData:[remaining[i] dataUsingEncoding:NSUTF8StringEncoding]];[bounded appendBytes:"\n" length:1];
        }
        retained=bounded;
    }
    if(retained.length>SCHistoryLimit)return nil;
    if(removed)*removed=count;
    return [retained copy];
}
#ifdef SC_STORAGE_TESTING
NSData *SCStorageTestPruneData(NSData *data,NSDate *now,NSUInteger *removed){return PruneHistoryData(data,now,90,SCHistoryLimit,removed);}
NSData *SCStorageTestLimitData(NSData *data,NSDate *now,NSUInteger days,NSUInteger target,NSUInteger *removed){return PruneHistoryData(data,now,days,target,removed);}
NSArray<NSDictionary *> *SCStorageTestHistoryDisplay(NSData *data){return ParseJournal(data)[@"display"];}
BOOL SCStorageTestJournalAllowsMove(NSData *data){
    NSDictionary *parsed=ParseJournal(data);return parsed&&![parsed[@"unresolved"] count];
}
BOOL SCStorageTestJournalAllowsClear(NSData *data){
    NSDictionary *parsed=ParseJournal(data);return parsed&&![parsed[@"unresolved"] count];
}
NSInteger SCStorageTestPendingRecovery(id currentList,NSData *stateDigest,id pendingRecord){
    return ProtectionPendingDecision(currentList,stateDigest,pendingRecord);
}
BOOL SCStorageTestAcquireFlock(int fd,BOOL exclusive,int *outErrno){
    return AcquireFlock(fd,exclusive?LOCK_EX:LOCK_SH,outErrno);
}
NSArray<NSString *> *SCStorageTestProtectionTransaction(
    NSString *directory,
    NSMutableDictionary *prefsState,
    NSArray<NSString *> *replacement,
    BOOL saving,
    SCStorageTestProtectionFault fault)
{
    if(![directory isKindOfClass:NSString.class]||!directory.length||[directory isEqual:@"/"]||
       ![prefsState isKindOfClass:NSMutableDictionary.class]){
        return nil;
    }
    Store store={-1,-1,-1,-1,-1,-1,-1,"Protections.lock"};
    store.data=open(directory.fileSystemRepresentation,flags);
    if(store.data<0)return nil;
    struct stat fixture;
    if(lstat(directory.fileSystemRepresentation,&fixture)!=0||!DirOK(store.data,getuid(),YES)){
        Close(store);return nil;
    }
    store.file=openat(store.data,store.name,O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if(!FileOK(store)||flock(store.file,LOCK_EX|LOCK_NB)!=0){
        Close(store);return nil;
    }
    NSArray *result=ProtectionTransactionWithStore(
        store, replacement, saving, nil, YES, NULL,
        ^id{
            return prefsState[@"protections"];
        },
        ^BOOL(NSArray *initial){
            prefsState[@"protections"]=initial;
            return YES;
        },
        ^BOOL(NSArray *nextList, NSDictionary *ruleSet, BOOL *attemptedMutation){
            (void)ruleSet;
            if(attemptedMutation)*attemptedMutation=NO;
            if(fault==SCStorageTestProtectionFaultBeforePrefs)return NO;
            if(attemptedMutation)*attemptedMutation=YES;
            if(fault==SCStorageTestProtectionFaultPrefsSyncNoMutate)return NO;
            prefsState[@"protections"]=[nextList copy];
            if(fault==SCStorageTestProtectionFaultPrefsSyncAfterMutate)return NO;
            return YES;
        },
        ^{},
        ^BOOL(Store s, NSData *digest, struct stat *outStat){
            if(fault==SCStorageTestProtectionFaultWriteMarker)return NO;
            return WriteAtomicMarkerForStore(s,digest,outStat,YES);
        },
        ^BOOL(Store s){
            if(fault==SCStorageTestProtectionFaultRemovePending)return NO;
            return RemovePendingProtectionForStore(s,YES);
        });
    Close(store);
    return result;
}
#endif
BOOL SCClearHistory(NSString **error){
    if(error)*error=nil;
    Store f;
    NSString *openError=nil;
    if(!OpenHistory(YES,NO,&f,&openError)){if(error)*error=openError;return openError==nil;}
    // No directory unlink and no external path. Only the already-open,
    // validated, locked regular history inode may be truncated explicitly.
    NSUInteger unresolved=0;
    BOOL haveJournal=EnsureJournalCache(f,NULL,NULL,NULL,&unresolved,nil,NULL,NULL,NULL,error);
    if(!haveJournal||unresolved){
        if(error)*error=SCL(haveJournal?@"journal.review_required":@"journal.damaged");
        Close(f);return NO;
    }
    BOOL ok=FileOK(f)&&ChainOK(f,SCCurrentHome())&&ftruncate(f.file,0)==0&&
        fsync(f.file)==0&&FileOK(f)&&ChainOK(f,SCCurrentHome());
    InvalidateJournalCache();
    Close(f);if(!ok&&error)*error=SCL(@"history.maintenance_uncertain");return ok;
}
static BOOL MaintainHistory(NSDate *now,NSUInteger days,NSUInteger target,NSUInteger *removed,NSString **error){
    if(error)*error=nil;if(removed)*removed=0;
    Store f;NSString *openError=nil;
    if(!OpenHistory(YES,NO,&f,&openError)){if(error)*error=openError;return openError==nil;}
    struct stat before,after;
    NSData *data=ReadHistoryData(f,&before,error);NSUInteger count=0;
    NSData *next=data?PruneHistoryData(data,now,days,target,&count):nil;
    if(!next){InvalidateJournalCache();Close(f);if(error&&!*error)*error=SCL(@"history.prune_invalid");return NO;}
    if(!count){Close(f);return YES;}
    NSString *temporary=[NSString stringWithFormat:@".history-%@.tmp",NSUUID.UUID.UUIDString];
    const char *tempName=temporary.fileSystemRepresentation;
    int replacement=openat(f.data,tempName,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    BOOL ok=NO,renamed=NO;
    if(replacement>=0){
        struct stat s;
        BOOL checked=fstat(replacement,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&s.st_nlink==1&&!(s.st_mode&0077)&&
            flock(replacement,LOCK_EX|LOCK_NB)==0&&Same(f.data,tempName,replacement)&&SameFS(f.data,replacement)&&
            WriteAllBytes(replacement,next)&&fsync(replacement)==0&&
            FileOK(f)&&ChainOK(f,SCCurrentHome())&&fstat(f.file,&after)==0&&HistoryStatMatches(before,after)&&
            Same(f.data,tempName,replacement);
        if(checked&&renameat(f.data,tempName,f.data,"History.jsonl")==0){
            renamed=YES;
            Store current=f;current.file=replacement;
            ok=FileOK(current)&&ChainOK(current,SCCurrentHome())&&fsync(f.data)==0;
        }
        // On failure the original stays intact unless replacement was already
        // published. Never unlink a pathname. If still the same private
        // temporary regular inode, clear its contents using its held FD so
        // retained records are not left in a second file.
        if(!renamed&&fstat(replacement,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&
            s.st_nlink==1&&!(s.st_mode&0077)){
            (void)ftruncate(replacement,0);(void)fsync(replacement);
        }
        if(close(replacement)!=0)ok=NO;
    }
    InvalidateJournalCache();
    Close(f);
    if(!ok&&error)*error=renamed?SCL(@"history.maintenance_uncertain"):SCL(@"history.prune_preserved");
    if(ok&&removed)*removed=count;
    return ok;
}

BOOL SCPruneHistory90Days(NSDate *now,NSUInteger *removed,NSString **error){return MaintainHistory(now,90,SCHistoryLimit,removed,error);}

#ifdef SC_STORAGE_TESTING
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
static NSMutableData *LegacyHistoryLine(NSDictionary *entry,NSTimeInterval now){
    if(![entry isKindOfClass:NSDictionary.class])return nil;
    NSMutableDictionary *stamped=[entry mutableCopy];stamped[@"epoch"]=@(now);
    NSData *data=[NSJSONSerialization dataWithJSONObject:stamped options:0 error:NULL];
    if(!data||data.length>4096)return nil;
    NSMutableData *line=[data mutableCopy];[line appendBytes:"\n" length:1];return line;
}
NSData *SCStorageRecentHistoryForTest(int fd, off_t size, NSUInteger budget, BOOL *damaged) {
    return RecentHistory(fd,size,budget,damaged,NULL,NSDate.date.timeIntervalSince1970);
}
NSData *SCStorageRecentHistoryAtForTest(int fd,off_t size,NSUInteger budget,BOOL *damaged,BOOL *expired,NSTimeInterval now) {
    return RecentHistory(fd,size,budget,damaged,expired,now);
}
NSData *SCStorageHistoryLineForTest(NSDictionary *entry,NSTimeInterval now){return LegacyHistoryLine(entry,now);}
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
    if(!identity || !RecoveryStoreOK(store,synthetic)){
#ifdef SC_STORAGE_TESTING
        if(synthetic)fprintf(stderr,"Recovery fixture initial identity=%d store=%d\n",identity!=nil,RecoveryStoreOK(store,synthetic));
#endif
        return nil;
    }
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
        BOOL schemaOK=!source || (sqlite3_exec(db,"PRAGMA synchronous=FULL",NULL,NULL,NULL)==SQLITE_OK&&
            sqlite3_exec(db,"PRAGMA fullfsync=ON",NULL,NULL,NULL)==SQLITE_OK&&
            sqlite3_exec(db,"CREATE TABLE IF NOT EXISTS items(path TEXT PRIMARY KEY, identity TEXT, source TEXT,batch TEXT,time REAL)",NULL,NULL,NULL)==SQLITE_OK);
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
    #ifdef SC_STORAGE_TESTING
    if(synthetic&&!result)fprintf(stderr,"Recovery fixture SQLite result: %d (%d)\n",db?sqlite3_errcode(db):-1,db?sqlite3_extended_errcode(db):-1);
#endif
    sqlite3_finalize(q);if(db && sqlite3_close(db)!=SQLITE_OK)result=nil;
    if((source&&(fsync(store.file)||fsync(store.data)))||!RecoveryStoreOK(store,synthetic)||![identity isEqual:RecoveryIdentity(path)]){
#ifdef SC_STORAGE_TESTING
        if(synthetic)fprintf(stderr,"Recovery fixture binding changed.\n");
#endif
        result=nil;
    }
    return result;
}
static NSDictionary *RecoveryEntry(NSString *path,NSString *source,NSString *batch){
    Store store;
    NSString *failure=nil;
    // SQLite itself supplies transaction locking. A second flock on the same
    // database can conflict with its Darwin VFS locks; retain the descriptor
    // and no-follow identity checks but never acquire a second database lock.
    if(!OpenStoreWithLock(source!=nil,"Recovery.sqlite",&store,&failure,NO))return !source&&!failure?@{}:nil;
    NSString *dbPath=[SCCurrentHome() stringByAppendingPathComponent:@"Library/Application Support/SysClean/Recovery.sqlite"];
    NSDictionary *result=RecoveryWithStore(path,source,batch,store,dbPath,NO);
    Close(store);return result;
}
BOOL SCRecoveryRecord(NSString *original,NSString *destination,NSString *batch){
    return JournalPath(original)&&JournalPath(destination)&&[batch isKindOfClass:NSString.class]&&batch.length&&RecoveryEntry(destination,original,batch)!=nil;
}
NSDictionary *SCRecoveryLookup(NSString *destination){return RecoveryEntry(destination,nil,nil);}
#ifdef SC_STORAGE_TESTING
NSDictionary *SCRecoveryInDirectoryForTest(NSString *directory,NSString *path,NSString *source,NSString *batch){
    Store store={-1,-1,-1,-1,-1,-1,-1,"Recovery.sqlite"};
    store.data=open(directory.fileSystemRepresentation,flags);
    if(store.data<0)return nil;
    store.file=openat(store.data,store.name,(source?O_RDWR|O_CREAT:O_RDONLY)|O_NOFOLLOW|O_CLOEXEC,0600);
    NSDictionary *result=nil;
    struct stat fixture;
    if(DirOK(store.data,getuid(),YES)&&!lstat(directory.fileSystemRepresentation,&fixture)&&
       ![directory isEqual:@"/"]&&[path.stringByDeletingLastPathComponent isEqual:directory]&&FileOK(store))
        result=RecoveryWithStore(path,source,batch,store,[directory stringByAppendingPathComponent:@"Recovery.sqlite"],YES);
    Close(store);return result;
}
#endif
