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
