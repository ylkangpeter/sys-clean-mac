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
