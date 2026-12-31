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
#include "SCStorage+ProtectionStore.inc"
#include "SCStorage+HistoryAndJournal.inc"

#include "SCStorage+HistoryExportAndFileIO.inc"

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
