// Bounded, local recovery metadata only. It is not authorization: every
// restoration independently verifies the current account, app tree, policy
// and current system list, after explicit visible-path confirmation.
static NSString * const SCILoginRecoveryKey=@"SCLoginRecoveryV1";
static const NSUInteger SCILoginRecoveryLimit=128;
static NSString *SCILoginFingerprintDigest(NSDictionary *fingerprint){
    if(!fingerprint.count||![NSJSONSerialization isValidJSONObject:fingerprint])return nil;
    NSData *data=[NSJSONSerialization dataWithJSONObject:fingerprint options:NSJSONWritingSortedKeys error:NULL];
    if(!data.length||data.length>16*1024*1024)return nil;
    unsigned char bytes[CC_SHA256_DIGEST_LENGTH];CC_SHA256(data.bytes,(CC_LONG)data.length,bytes);
    NSMutableString *result=[NSMutableString stringWithCapacity:64];
    for(NSUInteger i=0;i<sizeof bytes;i++)[result appendFormat:@"%02x",(unsigned int)bytes[i]];
    return [result copy];
}
static BOOL SCILoginUInt(id number,uint64_t limit){
    if(![number isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)number)==CFBooleanGetTypeID())return NO;
    return [number compare:@0]!=NSOrderedAscending&&[number compare:@(limit)]!=NSOrderedDescending&&
        [number isEqualToNumber:@([number unsignedLongLongValue])];
}
static BOOL SCILoginRecordValid(NSDictionary *record,NSString *home,uid_t uid){
    if(![record isKindOfClass:NSDictionary.class]||record.count!=10||![record[@"schema"] isEqual:@1]||
       ![@[@"pendingRemoval",@"removed",@"pendingRestore"] containsObject:record[@"state"]?:@""])return NO;
    NSString *key=record[@"id"],*path=record[@"path"],*bundle=record[@"bundleID"],*digest=record[@"fingerprint"];
    if(![key isKindOfClass:NSString.class]||key.length!=36||![[NSUUID alloc]initWithUUIDString:key]||
       !SCIValidAbsolutePath(path)||![path.stringByDeletingLastPathComponent isEqual:[home stringByAppendingPathComponent:@"Applications"]]||
       ![path.pathExtension.lowercaseString isEqual:@"app"]||![bundle isKindOfClass:NSString.class]||
       !bundle.length||bundle.length>192||[bundle.lowercaseString hasPrefix:@"com.apple."]||
       [bundle rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"].invertedSet].location!=NSNotFound||
       ![digest isKindOfClass:NSString.class]||digest.length!=64||
       [digest rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"].invertedSet].location!=NSNotFound||
       !SCILoginUInt(record[@"device"],UINT64_MAX)||!SCILoginUInt(record[@"inode"],UINT64_MAX)||
       ![record[@"inode"] unsignedLongLongValue]||!SCILoginUInt(record[@"owner"],UINT32_MAX)||
       [record[@"owner"] unsignedLongLongValue]!=(uint64_t)uid||
       !SCILoginUInt(record[@"removedAt"],UINT64_C(4102444800))||![record[@"removedAt"] unsignedLongLongValue])return NO;
    return YES;
}
static NSArray *SCILoginRecoveryValidate(id raw,NSString *home,uid_t uid){
    if(!home.length||uid==0)return nil;
    if(!raw)return @[];
    if(![raw isKindOfClass:NSArray.class]||[raw count]>SCILoginRecoveryLimit)return nil;
    NSMutableSet *ids=[NSMutableSet set],*paths=[NSMutableSet set];
    for(id item in raw){
        if(!SCILoginRecordValid(item,home,uid))return nil;
        NSString *key=item[@"id"],*path=[item[@"path"] precomposedStringWithCanonicalMapping].lowercaseString;
        if([ids containsObject:key.lowercaseString]||[paths containsObject:path])return nil;
        [ids addObject:key.lowercaseString];[paths addObject:path];
    }
    return [raw copy];
}
// NSUserDefaults persists the bounded journal in the app's local preference
// domain. A pending marker is committed before the OS call. Interrupted or
// ambiguous operations never automatically repeat; the UI points to the OS.
static NSArray *SCILoginRecoveryRead(NSString *home){
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    if(![defaults synchronize])return nil;
    return SCILoginRecoveryValidate([defaults objectForKey:SCILoginRecoveryKey],home,geteuid());
}
static BOOL SCILoginRecoveryWrite(NSArray *records,NSString *home){
    if(!SCILoginRecoveryValidate(records,home,geteuid()))return NO;
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    [defaults setObject:records forKey:SCILoginRecoveryKey];
    return [defaults synchronize]&&[[defaults objectForKey:SCILoginRecoveryKey] isEqual:records];
}
static NSDictionary *SCILoginRecoveryNewRecord(NSDictionary *target,NSString *digest,NSString *home){
    if(!digest)return nil;
    NSDictionary *record=@{@"schema":@1,@"state":@"pendingRemoval",@"id":NSUUID.UUID.UUIDString,
        @"path":target[@"path"]?:@"",@"bundleID":target[@"bundleID"]?:@"",
        @"device":target[@"inspectionDevice"]?:@0,@"inode":target[@"inspectionInode"]?:@0,
        @"owner":target[@"inspectionOwner"]?:@0,@"fingerprint":digest,@"removedAt":@((uint64_t)NSDate.date.timeIntervalSince1970)};
    return SCILoginRecordValid(record,home,geteuid())?record:nil;
}
static NSArray *SCILoginRecoveryRows(NSString *home,NSArray *protect){
    NSArray *records=nil;
    @synchronized(SCILoginRecoveryKey){records=SCILoginRecoveryRead(home);}
    if(!records)return @[SCIRow(SCL(@"inspection.login.recovery_title"),@"",SCCategoryLogin,
        SCL(@"inspection.login.recovery_unreadable"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
    NSMutableArray *rows=[NSMutableArray array];
    for(NSDictionary *record in records){
        if(SCIProtected(record[@"path"],protect)||SCITokenProtected(@"bundle",record[@"bundleID"],protect))continue;
        BOOL removed=[record[@"state"] isEqual:@"removed"];
        NSMutableDictionary *row=SCIRow([record[@"path"] lastPathComponent],record[@"path"],SCCategoryLogin,
            SCL(removed?@"inspection.login.recovery_detail":@"inspection.login.recovery_pending"),
            SCL(removed?@"inspection.login.recovery_removed":@"inspection.unknown"),SCL(@"inspection.unknown"));
        row[@"loginRecoveryID"]=record[@"id"];row[@"loginRecoveryState"]=record[@"state"];
        row[@"modified"]=[NSDate dateWithTimeIntervalSince1970:[record[@"removedAt"] doubleValue]];
        [rows addObject:[row copy]];
    }
    return [rows copy];
}
static NSArray *SCILoginRecoveryChanged(NSArray *records,NSDictionary *expected,NSString *state,NSString *home,uid_t uid){
    if(!records||!SCILoginRecoveryValidate(records,home,uid))return nil;
    NSUInteger index=[records indexOfObject:expected];if(index==NSNotFound)return nil;
    NSString *previous=expected[@"state"];
    if(state&&!(([previous isEqual:@"pendingRemoval"]&&[state isEqual:@"removed"])||
                ([previous isEqual:@"removed"]&&[state isEqual:@"pendingRestore"])))return nil;
    NSMutableArray *updated=[records mutableCopy];
    if(state){NSMutableDictionary *record=[expected mutableCopy];record[@"state"]=state;updated[index]=[record copy];}
    else [updated removeObjectAtIndex:index];
    return SCILoginRecoveryValidate(updated,home,uid);
}
static BOOL SCILoginRecoveryUpdate(NSDictionary *expected,NSString *state,NSString *home){
    NSArray *updated=SCILoginRecoveryChanged(SCILoginRecoveryRead(home),expected,state,home,geteuid());
    return updated&&SCILoginRecoveryWrite(updated,home);
}
BOOL SCInspectionForgetLoginRecoveryRecord(NSDictionary *row,NSArray<NSString *> *protections){
    if(![row[@"category"] isEqual:SCCategoryLogin]||![row[@"loginRecoveryID"] isKindOfClass:NSString.class])return NO;
    NSString *home=SCIHome(nil);if(!home)return NO;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return NO;
    @synchronized(SCILoginRecoveryKey){
        for(NSDictionary *r in SCILoginRecoveryRead(home))
            if([r[@"id"] isEqual:row[@"loginRecoveryID"]]&&[r[@"path"] isEqual:row[@"path"]]&&
               [r[@"state"] isEqual:row[@"loginRecoveryState"]]&&!SCIProtected(r[@"path"],protect)&&
               !SCITokenProtected(@"bundle",r[@"bundleID"],protect))return SCILoginRecoveryUpdate(r,nil,home);
        return NO;
    }
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
BOOL SCInspectionRemoveConfirmedLoginItem(NSDictionary *row,NSArray<NSString *> *protections,SCInspectionProtectionRead readFresh){
    if(!readFresh||![row[@"category"] isEqual:SCCategoryLogin]||![row[@"loginItemID"] isKindOfClass:NSNumber.class]||
       ![row[@"loginSeed"] isKindOfClass:NSNumber.class]||![row[@"loginTarget"] isKindOfClass:NSDictionary.class])return NO;
    NSString *home=SCIHome(nil);if(!home)return NO;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return NO;
    NSDictionary *target=row[@"loginTarget"];
    SCCancellationToken *token=[SCCancellationToken new];
    @synchronized(SCILoginRecoveryKey){
        if(!SCManagementAllowsOrdinaryMigration(token))return NO;
        NSDictionary *fingerprint=SCInspectionUserAppFingerprint(target,protections,token);
        NSString *digest=SCILoginFingerprintDigest(fingerprint);
        if(!digest)return NO;
        NSArray *records=SCILoginRecoveryRead(home);if(!records||records.count>=SCILoginRecoveryLimit)return NO;
        NSDictionary *record=SCILoginRecoveryNewRecord(target,digest,home);if(!record)return NO;
        // Validate before changing the OS. Refuse duplicate/stale journal entries.
        NSArray *pending=[records arrayByAddingObject:record];
        if(!SCILoginRecoveryValidate(pending,home,geteuid()))return NO;
        LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
        if(!list)return NO;
        UInt32 seed=0;CFArrayRef items=LSSharedFileListCopySnapshot(list,&seed);
        BOOL ok=NO;
        if(items&&seed==[row[@"loginSeed"] unsignedIntValue]&&CFArrayGetCount(items)<=(CFIndex)SCIMaxEntries){
            LSSharedFileListItemRef match=NULL;
            for(CFIndex i=0;i<CFArrayGetCount(items);i++){
                LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(items,i);
                if(LSSharedFileListItemGetID(item)==[row[@"loginItemID"] unsignedIntValue]){
                    if(match){match=NULL;break;}match=item;
                }
            }
            if(match){
                CFURLRef resolved=LSSharedFileListItemCopyResolvedURL(match,kLSSharedFileListNoUserInteraction|kLSSharedFileListDoNotMountVolumes,NULL);
                NSURL *url=resolved?CFBridgingRelease(resolved):nil;
                NSDictionary *fresh=url.isFileURL?SCIUserAppRow(url.path,home,protect,token):nil;
                if(fresh&&[fresh[@"path"] isEqual:target[@"path"]]&&[fresh[@"bundleID"] isEqual:target[@"bundleID"]]&&
                   [fresh[@"inspectionInode"] isEqual:target[@"inspectionInode"]]&&[fresh[@"inspectionDevice"] isEqual:target[@"inspectionDevice"]]&&
                   [SCInspectionUserAppFingerprint(fresh,protections,token) isEqual:fingerprint]&&SCILoginRecoveryWrite(pending,home)){
                    // Use exact retained item from a fresh same-seed list.
                    // Persist pending marker first; uncertainty stays pending.
                    BOOL managementClear=SCManagementAllowsOrdinaryMigration(token);
                    UInt32 currentSeed=0;CFArrayRef current=LSSharedFileListCopySnapshot(list,&currentSeed);
                    BOOL stable=current&&currentSeed==seed;if(current)CFRelease(current);
                    if(managementClear&&stable&&[readFresh() isEqual:protections]){
                        ok=LSSharedFileListItemRemove(list,match)==noErr;
                        if(ok){
                            CFArrayRef after=LSSharedFileListCopySnapshot(list,NULL);
                            ok=after&&CFArrayGetCount(after)<=(CFIndex)SCIMaxEntries;
                            if(after){for(CFIndex i=0;ok&&i<CFArrayGetCount(after);i++){
                                LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(after,i);
                                if(LSSharedFileListItemGetID(item)==[row[@"loginItemID"] unsignedIntValue])ok=NO;
                            }CFRelease(after);}
                        }
                    }
                    if(ok)ok=SCILoginRecoveryUpdate(record,@"removed",home);
                }
            }
        }
        if(items)CFRelease(items);CFRelease(list);return ok;
    }
}
// Strictly verify duplicate membership using resolved file URLs with no
// interaction or mounting. Unknown/non-file targets prevent mutation. The
// public API is not an atomic compare-and-insert; verify afterwards, never
// retry automatically, never attempt to undo somebody else's entry.
static BOOL SCILoginSamePath(NSString *a,NSString *b){
    return SCIValidAbsolutePath(a)&&SCIValidAbsolutePath(b)&&SCIUnder(a,b)&&SCIUnder(b,a);
}
static BOOL SCILoginCountCandidate(NSString *candidate,NSString *target,UInt32 identifier,NSUInteger *matching,UInt32 *matchedID){
    if(!identifier||!SCIValidAbsolutePath(candidate))return NO;
    if(SCILoginSamePath(candidate,target)){(*matching)++;*matchedID=identifier;}
    return YES;
}
static BOOL SCILoginSnapshotCount(CFArrayRef items,NSString *path,NSUInteger *matching,UInt32 *matchedID){
    if(!items||CFArrayGetCount(items)>(CFIndex)SCIMaxEntries)return NO;
    *matching=0;*matchedID=0;
    for(CFIndex i=0;i<CFArrayGetCount(items);i++){
        LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(items,i);
        if(!item)return NO;
        CFURLRef ref=LSSharedFileListItemCopyResolvedURL(item,kLSSharedFileListNoUserInteraction|kLSSharedFileListDoNotMountVolumes,NULL);
        NSURL *url=ref?CFBridgingRelease(ref):nil;
        if(!url.isFileURL||!SCILoginCountCandidate(url.path,path,LSSharedFileListItemGetID(item),matching,matchedID))return NO;
    }
    return YES;
}
NSString *SCInspectionRestoreConfirmedLoginItem(NSDictionary *row,NSArray<NSString *> *protections,SCInspectionProtectionRead readFresh){
    NSString *refused=@"inspection.login.restore_refused",*uncertain=@"inspection.login.restore_uncertain";
    if(!readFresh||![row[@"category"] isEqual:SCCategoryLogin]||![row[@"loginRecoveryID"] isKindOfClass:NSString.class])return refused;
    NSString *home=SCIHome(nil);if(!home)return refused;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return refused;
    SCCancellationToken *token=[SCCancellationToken new];
    @synchronized(SCILoginRecoveryKey){
        NSArray *records=SCILoginRecoveryRead(home);NSDictionary *record=nil;
        for(NSDictionary *r in records)if([r[@"id"] isEqual:row[@"loginRecoveryID"]]){record=r;break;}
        if(!record||![record[@"state"] isEqual:@"removed"]||![record[@"path"] isEqual:row[@"path"]]||
           !SCManagementAllowsOrdinaryMigration(token))return refused;
        NSString *path=record[@"path"];
        NSDictionary *target=SCIUserAppRow(path,home,protect,token);
        if(!target||![target[@"bundleID"] isEqual:record[@"bundleID"]]||
           ![target[@"inspectionDevice"] isEqual:record[@"device"]]||![target[@"inspectionInode"] isEqual:record[@"inode"]]||
           ![target[@"inspectionOwner"] isEqual:record[@"owner"]])return refused;
        NSDictionary *fingerprint=SCInspectionUserAppFingerprint(target,protections,token);
        if(![SCILoginFingerprintDigest(fingerprint) isEqual:record[@"fingerprint"]])return refused;
        LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
        if(!list)return refused;
        UInt32 seed=0,matchedID=0;NSUInteger matches=0;
        CFArrayRef items=LSSharedFileListCopySnapshot(list,&seed);
        BOOL known=SCILoginSnapshotCount(items,path,&matches,&matchedID);if(items)CFRelease(items);
        NSString *outcome=refused;
        if(known&&matches==0&&[SCInspectionUserAppFingerprint(target,protections,token) isEqual:fingerprint]&&
           SCILoginRecoveryUpdate(record,@"pendingRestore",home)){
            NSMutableDictionary *pending=[record mutableCopy];pending[@"state"]=@"pendingRestore";
            BOOL managementClear=SCManagementAllowsOrdinaryMigration(token);
            UInt32 currentSeed=0;CFArrayRef current=LSSharedFileListCopySnapshot(list,&currentSeed);
            BOOL stable=currentSeed==seed&&SCILoginSnapshotCount(current,path,&matches,&matchedID)&&matches==0;
            if(current)CFRelease(current);
            // Always a visible normal login entry, at end of current list.
            // No hidden state/position is restored; never execute the app now.
            if(managementClear&&stable&&[readFresh() isEqual:protections]){
                NSDictionary *properties=@{(__bridge NSString *)kLSSharedFileListLoginItemHidden:@NO};
                LSSharedFileListItemRef added=LSSharedFileListInsertItemURL(list,kLSSharedFileListItemLast,NULL,NULL,
                    (__bridge CFURLRef)[NSURL fileURLWithPath:path isDirectory:YES],(__bridge CFDictionaryRef)properties,NULL);
                if(added){
                    UInt32 addedID=LSSharedFileListItemGetID(added);
                    CFArrayRef after=LSSharedFileListCopySnapshot(list,NULL);
                    CFTypeRef hidden=LSSharedFileListItemCopyProperty(added,kLSSharedFileListLoginItemHidden);
                    BOOL visible=!hidden||(CFGetTypeID(hidden)==CFBooleanGetTypeID()&&!CFBooleanGetValue((CFBooleanRef)hidden));
                    if(hidden)CFRelease(hidden);
                    BOOL verified=visible&&addedID&&SCILoginSnapshotCount(after,path,&matches,&matchedID)&&matches==1&&matchedID==addedID;
                    if(after)CFRelease(after);CFRelease(added);
                    if(verified&&SCILoginRecoveryUpdate(pending,nil,home))outcome=@"inspection.login.restore_done";
                    else outcome=uncertain;
                }else outcome=uncertain;
            }else outcome=uncertain;
        }
        CFRelease(list);return outcome;
    }
}
#pragma clang diagnostic pop
