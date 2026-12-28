#import "SCProtectionMatch.h"
#import "SCLanguage.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import "SCScanEngine.h"

#include <sys/stat.h>
#include <unistd.h>
#include <stdint.h>

extern NSDictionary *SCFreezeObservedRow(NSDictionary *, NSArray *, NSString **);
#ifndef SC_TRASH_TESTING
extern NSString *SCMoveReviewedFile(NSDictionary *, NSArray *, NSString *, BOOL (^)(void), NSString **, BOOL *);
#endif


typedef NS_ENUM(NSInteger,SCNativeResult){SCNativeFailed=0,SCNativeMoved=1,SCNativeUncertain=2};
// Shared ordering boundary. Test builds inject only fake blocks; production
// supplies the durably locked journal and normal native move. A failed begin
// never reaches move, and exceptions/missing result records are uncertain.
static SCNativeResult SCJournaledAttempt(BOOL (^begin)(void),SCNativeResult (^move)(void),
    BOOL (^finish)(SCNativeResult),BOOL *began,BOOL *persisted){
    *began=NO;*persisted=NO;
    @try {*began=begin&&begin();} @catch(NSException *exception){(void)exception;}
    if(!*began)return SCNativeFailed;
    SCNativeResult result=SCNativeUncertain;
    @try {if(move)result=move();} @catch(NSException *exception){(void)exception;}
    if(result!=SCNativeFailed&&result!=SCNativeMoved)result=SCNativeUncertain;
    @try {*persisted=finish&&finish(result);} @catch(NSException *exception){(void)exception;}
    return *persisted?result:SCNativeUncertain;
}
#ifdef SC_TRASH_TESTING
NSDictionary *SCTrashTestJournalOrdering(BOOL (^begin)(void),SCTrashSyntheticResult (^move)(void),
    BOOL (^finish)(SCTrashSyntheticResult)){
    BOOL began=NO,persisted=NO;
    SCNativeResult result=SCJournaledAttempt(begin,^SCNativeResult{return (SCNativeResult)move();},
        ^BOOL(SCNativeResult r){return finish((SCTrashSyntheticResult)r);},&began,&persisted);
    return @{@"began":@(began),@"persisted":@(persisted),@"result":@(result)};
}
#endif

static NSUInteger const SCPlanMaxProtections = 256;

typedef BOOL (^SCReviewRow)(NSDictionary *, NSArray<NSString *> *);

static NSDictionary *activePlan;
static NSArray<SCFileIdentity *> *activeIdentities;
static NSDictionary *activeRetained;
static NSDictionary *activeRetainedIdentities;
static uint64_t generation;

static NSObject *PlanLock(void) {
    static NSObject *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSObject new]; });
    return lock;
}

static uint64_t BeginPreview(void) {
    @synchronized (PlanLock()) {
        activePlan = nil;
        activeIdentities = nil;
        activeRetained = nil;
        activeRetainedIdentities = nil;
        return ++generation;
    }
}

void SCTrashInvalidatePreview(void) { (void)BeginPreview(); }

static BOOL SameGeneration(uint64_t expected) {
    @synchronized (PlanLock()) { return generation == expected; }
}

static BOOL Consume(NSDictionary *plan, BOOL synthetic, uint64_t *epoch, NSDictionary **retained, NSDictionary **retainedIDs) {
    @synchronized (PlanLock()) {
        // Membership is object identity, not a caller-supplied UUID, contents,
        // deserialized dictionary, or a claimed "ready" field.
        if (!activePlan || plan != activePlan ||
            [activePlan[@"synthetic"] boolValue] != synthetic) return NO;
        *epoch = generation;
        // The identity models are nominally immutable; maintain a private
        // independent baseline even against accidental KVC changes to the
        // public plan's objects.
        NSArray *rows=activePlan[@"targets"];
        BOOL same=rows.count==activeIdentities.count;
        for (NSUInteger n=0; same&&n<rows.count; n++) {
            SCFileIdentity *current=rows[n][@"identity"];
            same=[activeIdentities[n] matchesSnapshot:current];
        }
        for (NSString *group in activeRetained) {
            SCFileIdentity *current=activeRetained[group][@"identity"];
            if (![activeRetainedIdentities[group] matchesSnapshot:current]) same=NO;
        }
        *retained=activeRetained;
        *retainedIDs=activeRetainedIdentities;
        activeRetained=nil;
        activeRetainedIdentities=nil;
        activePlan = nil; // single shot, including blocked/failed/cancelled calls
        activeIdentities = nil;
        return same;
    }
}

static BOOL SafeText(id text, NSUInteger maximum) {
    return [text isKindOfClass:NSString.class] && [text length] > 0 &&
        [text length] <= maximum &&
        [(NSString *)text rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location == NSNotFound;
}

static BOOL SCTrashValidComponent(id name) {
    if (!SafeText(name, 255) || [name isEqual:@"."] || [name isEqual:@".."] ||
        [name hasPrefix:@"."] || [name containsString:@"/"]) return NO;
    // Keep exactly the deliberately narrow ASCII filename policy of Walker.
    for (NSUInteger i=0; i<[name length]; i++) {
        unichar c=[name characterAtIndex:i];
        if (c<32 || c>126 || c=='/' || c=='\\' || c==':') return NO;
    }
    if ([name hasPrefix:@" "] || [name hasSuffix:@" "] || [name hasSuffix:@"."]) return NO;
    return YES;
}

static BOOL AbsolutePath(id path) {
    return SafeText(path, 4096) && [path hasPrefix:@"/"] &&
        [path isEqual:[path stringByStandardizingPath]];
}

static NSArray<NSString *> *CopyProtections(id values) {
    if (![values isKindOfClass:NSArray.class] || [values count]>SCPlanMaxProtections) return nil;
    NSMutableArray *result=[NSMutableArray array];
    for (id value in values) {
        if (!SafeText(value,4096)) return nil;
        if ([value hasPrefix:@"/"]) {
            if (!AbsolutePath(value)) return nil;
        } else if ([value hasPrefix:@"bundle:"] || [value hasPrefix:@"rule:"] || [value hasPrefix:@"ext:"]) {
            NSString *ident=[value substringFromIndex:[value rangeOfString:@":"].location+1];
            NSCharacterSet *valid=[NSCharacterSet characterSetWithCharactersInString:
                @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
            if (!ident.length || [ident rangeOfCharacterFromSet:valid.invertedSet].location!=NSNotFound)
                return nil;
        } else if(!SCExtraProtectionValid(value))return nil;
        [result addObject:[value copy]];
    }
    return [result copy];
}

static BOOL Prefix(NSString *a, NSString *b) {
    NSArray *ap=a.pathComponents,*bp=b.pathComponents;
    if (ap.count>bp.count) return NO;
    for (NSUInteger i=0;i<ap.count;i++)
        if ([ap[i] caseInsensitiveCompare:bp[i]]!=NSOrderedSame) return NO;
    return YES;
}

static BOOL IsProtected(NSString *path, NSDictionary *rule, NSArray<NSString *> *p) {
    NSString *ruleKey=[@"rule:" stringByAppendingString:rule[@"id"]];
    NSString *bundleKey=[@"bundle:" stringByAppendingString:rule[@"bundle"]];
    for (NSString *s in p) {
        if (SCExtraProtectionMatches(path,s)||([s hasPrefix:@"ext:"]&&[path.lowercaseString hasSuffix:[@"." stringByAppendingString:[[s substringFromIndex:4] lowercaseString]]]) ||
            [s caseInsensitiveCompare:ruleKey]==NSOrderedSame ||
            ([rule[@"bundle"] length] && [s caseInsensitiveCompare:bundleKey]==NSOrderedSame) ||
            ([s hasPrefix:@"/"] && Prefix(s,path))) return YES;
    }
    return NO;
}

static BOOL ArchivedLog(NSString *name) {
    NSString *n=name.lowercaseString;
    return [n hasSuffix:@".gz"] || [n hasSuffix:@".old"] ||
        [n hasSuffix:@".crash"] || [n hasSuffix:@".ips"] ||
        [n hasSuffix:@".diag"] || [n hasSuffix:@".log.1"];
}

static SCFileIdentity *CopyIdentity(SCFileIdentity *i, uid_t uid) {
    if (![i isMemberOfClass:SCFileIdentity.class] || !i.inode || !i.deviceID ||
        i.ownerUID!=uid || !i.linkCount || i.fileFlags!=0 ||
        !((S_ISREG(i.mode)&&i.fileKind==SCFileKindRegular&&i.linkCount==1)||
          (S_ISDIR(i.mode)&&i.fileKind==SCFileKindDirectory))) return nil;
    return [[SCFileIdentity alloc] initWithDeviceID:i.deviceID inode:i.inode
        ownerUID:i.ownerUID mode:i.mode linkCount:i.linkCount logicalBytes:i.logicalBytes
        allocatedBytes:i.allocatedBytes modificationTime:i.modificationTime changeTime:i.changeTime
        birthTime:i.birthTime hasBirthTime:i.hasBirthTime fileFlags:i.fileFlags fileKind:i.fileKind];
}

// Retained files are revealed, not moved, and may have links or flags that
// would disqualify them as trash targets. Preserve their full identity anyway.
static SCFileIdentity *CopyRetainedIdentity(SCFileIdentity *i, uid_t uid) {
    if (![i isMemberOfClass:SCFileIdentity.class] || !i.inode || !i.deviceID ||
        i.ownerUID!=uid || !S_ISREG(i.mode) || i.fileKind!=SCFileKindRegular) return nil;
    return [[SCFileIdentity alloc] initWithDeviceID:i.deviceID inode:i.inode
        ownerUID:i.ownerUID mode:i.mode linkCount:i.linkCount logicalBytes:i.logicalBytes
        allocatedBytes:i.allocatedBytes modificationTime:i.modificationTime changeTime:i.changeTime
        birthTime:i.birthTime hasBirthTime:i.hasBirthTime fileFlags:i.fileFlags fileKind:i.fileKind];
}

// This fixed rule fixture is only used by synthetic test plans.
static NSDictionary *FreezeRow(id row, NSString *home, uid_t uid,
    NSArray<NSDictionary *> *rules, NSArray<NSString *> *protections, NSString **reason) {
    *reason=SCBilingual(@"无效或未知的扫描记录；请重新扫描。",@"Invalid or unknown scan record; scan again.");
    if (![row isKindOfClass:NSDictionary.class] || !AbsolutePath(home) ||
        !SafeText(row[@"id"],128) || !SafeText(row[@"rule"],128) ||
        !SCTrashValidComponent(row[@"name"]) || !AbsolutePath(row[@"path"])) return nil;
    if (![row[@"preview"] isKindOfClass:NSNumber.class] ||
        ![row[@"preview"] isEqualToNumber:@YES]) {
        *reason=SCBilingual(@"此记录不是可预览的候选。",@"This record is not a candidate for preview."); return nil;
    }
    NSDictionary *rule=nil;
    for (NSDictionary *r in rules)
        if ([r[@"id"] isEqual:row[@"rule"]]) {
            if (rule) return nil;
            rule=r;
        }
    if (!rule || !SCTrashValidComponent(rule[@"dir"]) || ![rule[@"bundle"] isKindOfClass:NSString.class]) return nil;
    BOOL cache=[rule[@"root"] isEqual:@"Caches"];
    if (!cache && ![rule[@"root"] isEqual:@"Logs"]) return nil;
    NSString *category=cache?@"缓存":@"日志";
    if (![row[@"category"] isEqual:category]) return nil;
    NSString *dir=[[[home stringByAppendingPathComponent:@"Library"]
        stringByAppendingPathComponent:rule[@"root"]] stringByAppendingPathComponent:rule[@"dir"]];
    NSString *path=[dir stringByAppendingPathComponent:row[@"name"]];
    if (![path isEqual:row[@"path"]]) {
        *reason=SCBilingual(@"路径与固定规则重建结果不一致。",@"The path does not match the reconstructed fixed rule."); return nil;
    }
    if (IsProtected(path,rule,protections)) {
        *reason=SCBilingual(@"命中用户保护或其相交规则。",@"The item matches user protection or an intersecting rule."); return nil;
    }
    SCFileIdentity *i=CopyIdentity(row[@"identity"],uid);
    if (!i || i.fileKind!=SCFileKindRegular || ![row[@"bytes"] isKindOfClass:NSNumber.class] ||
        ![row[@"bytes"] isEqualToNumber:@(i.logicalBytes)]) return nil;
    NSDate *date=SCDateFromFileTimestamp(i.modificationTime);
    NSTimeInterval age=date?-date.timeIntervalSinceNow:-1;
    if (!date || ![rule[@"age"] isKindOfClass:NSNumber.class] ||
        [rule[@"age"] doubleValue]<=0 || !(age>=[rule[@"age"] doubleValue]*86400) ||
        (!cache&&!ArchivedLog(row[@"name"]))) {
        *reason=SCBilingual(@"时间条件或历史日志规则未满足。",@"Age or archived-log requirements are not met."); return nil;
    }
    NSMutableDictionary *out=[@{@"id":[row[@"id"] copy],@"name":[row[@"name"] copy],
        @"rule":[rule[@"id"] copy],@"path":[path copy],@"category":category,
        @"status":SCBilingual(@"可预览",@"Available for preview"),@"risk":@"未知",@"preview":@YES,
        @"detail":SCBilingual(@"符合候选元数据规则；这不是移动授权。",@"Candidate metadata rules are met; this does not authorize a move."),
        @"bytes":@(i.logicalBytes),@"modified":date,@"identity":i} mutableCopy];
    if (i.allocatedBytes) out[@"allocated"]=i.allocatedBytes;
    return [out copy];
}

static NSDictionary *FreezeCandidate(id row, NSString *home, uid_t uid,
    NSArray *rules, NSArray *protections, BOOL synthetic, NSString **reason) {
    *reason=SCBilingual(@"无效或未知的扫描记录；请重新扫描。",@"Invalid or unknown scan record; scan again.");
    NSDictionary *frozen=synthetic ? FreezeRow(row,home,uid,rules,protections,reason) :
        SCFreezeObservedRow(row,protections,reason);
    if (!frozen) return nil;
    SCFileIdentity *identity=CopyIdentity(frozen[@"identity"],uid);
    if (!identity) return nil;
    if(identity.fileKind==SCFileKindDirectory&&
       (synthetic||![frozen[@"directory"] isEqual:@YES]||![frozen[@"bytes"] isKindOfClass:NSNumber.class]||
        ![frozen[@"descendantFiles"] isKindOfClass:NSNumber.class]||
        ![frozen[@"descendantDirectories"] isKindOfClass:NSNumber.class]||row[@"duplicateGroup"]))return nil;
    id group=row[@"duplicateGroup"];
    if (group && !SafeText(group,256)) { *reason=SCBilingual(@"重复组标识无效。",@"Invalid duplicate group identifier."); return nil; }
    if (!synthetic) return frozen;
    NSMutableDictionary *copy=[frozen mutableCopy];
    copy[@"identity"]=identity;
    if (group) copy[@"duplicateGroup"]=[group copy];
    else [copy removeObjectForKey:@"duplicateGroup"];
    return [copy copy];
}

static NSString *IdentityKey(SCFileIdentity *i) {
    return [NSString stringWithFormat:@"%llu:%llu",(unsigned long long)i.deviceID,
        (unsigned long long)i.inode];
}

// Unknown/forged inputs must not be copied wholesale into an audit record.
// Public outcomes only use display data from a verified frozen row.
static NSDictionary *Outcome(NSDictionary *row, NSString *itemID, NSString *code,
    NSString *status, NSString *detail, uint64_t simulatedBytes) {
    return @{@"id":row[@"id"]?:itemID?:@"",@"name":row[@"name"]?:SCBilingual(@"未知项目",@"Unknown item"),
        @"path":row[@"path"]?:@"",@"category":row[@"category"]?:@"清理预览",
        @"status":status,@"detail":detail,@"risk":@"未知",@"outcome":code,
        @"bytes":row[@"bytes"]?:@0,@"movedBytes":@0,@"simulatedBytes":@(simulatedBytes)};
}

static uint64_t Add(uint64_t a,uint64_t b) {return UINT64_MAX-a<b?UINT64_MAX:a+b;}

static NSDictionary *PreviewInternal(NSArray<NSDictionary *> *scanRows, NSSet<NSString *> *selected,
    NSArray<NSString *> *protections, BOOL partial, NSString *home, uid_t uid,
    NSArray<NSDictionary *> *rules, SCReviewRow reviewer, BOOL synthetic, SCCancellationToken *token) {
    uint64_t epoch=BeginPreview();
    NSArray *safeProtections=CopyProtections(protections);
    NSMutableArray *targets=[NSMutableArray array],*skipped=[NSMutableArray array];
    NSMutableSet *byPath=[NSMutableSet set],*byIdentity=[NSMutableSet set];
    NSMutableDictionary *byID=[NSMutableDictionary dictionary];
    NSMutableSet *repeated=[NSMutableSet set],*chosen=[NSMutableSet set];
    NSMutableDictionary *retained=[NSMutableDictionary dictionary];
    BOOL cancelled=NO;
    BOOL valid=[token isMemberOfClass:SCCancellationToken.class] && [scanRows isKindOfClass:NSArray.class] &&
        [selected isKindOfClass:NSSet.class] &&
        safeProtections!=nil && AbsolutePath(home) && reviewer!=nil;
    uint64_t bytes=0;
    if (valid) {
        for (id key in selected) {
            if (token.cancelled || !SameGeneration(epoch)) {cancelled=YES;break;}
            if (!SafeText(key,128)) {valid=NO;break;}
            [chosen addObject:[key copy]];
        }
    }
    if (valid) {
        for (id row in scanRows) {
            if (token.cancelled || !SameGeneration(epoch)) {cancelled=YES;break;}
            if (![row isKindOfClass:NSDictionary.class]) continue;
            id itemID=row[@"id"];
            if (!SafeText(itemID,128) || ![chosen containsObject:itemID]) continue;
            if (byID[itemID]) [repeated addObject:itemID];
            else byID[itemID]=row;
        }
        for (NSString *itemID in [[chosen allObjects] sortedArrayUsingSelector:@selector(compare:)]) @autoreleasepool {
            if (cancelled || token.cancelled || !SameGeneration(epoch)) {cancelled=YES;break;}
            if ([repeated containsObject:itemID] || !byID[itemID]) {
                [skipped addObject:Outcome(nil,itemID,@"invalidSelection",@"已跳过",
                    SCBilingual(@"选择记录丢失或标识重复；必须重新扫描。",@"A selected record is missing or an identifier is duplicated; scan again."),0)]; continue;
            }
            NSString *message=nil;
            NSDictionary *frozen=FreezeCandidate(byID[itemID],home,uid,rules,safeProtections,synthetic,&message);
            if (!frozen) {
                [skipped addObject:Outcome(nil,itemID,@"invalidCandidate",@"已跳过",message,0)];
                continue;
            }
            SCFileIdentity *i=frozen[@"identity"];
            NSString *inodeKey=[NSString stringWithFormat:@"%llu:%llu",
                (unsigned long long)i.deviceID,(unsigned long long)i.inode];
            NSString *pathKey=[frozen[@"path"] lowercaseString];
            if ([byPath containsObject:pathKey] || [byIdentity containsObject:inodeKey]) {
                [skipped addObject:Outcome(nil,itemID,@"duplicate",@"已跳过",
                    SCBilingual(@"多个选择指向同一路径或同一文件。",@"Multiple selections refer to the same path or file."),0)]; continue;
            }
            BOOL overlap=NO;
            for(NSDictionary *other in targets){
                BOOL folder=i.fileKind==SCFileKindDirectory;
                SCFileIdentity *otherIdentity=other[@"identity"];
                overlap=(folder&&Prefix(frozen[@"path"],other[@"path"]))||
                    (otherIdentity.fileKind==SCFileKindDirectory&&Prefix(other[@"path"],frozen[@"path"]));
                if(overlap)break;
            }
            if(overlap){[skipped addObject:Outcome(frozen,itemID,@"overlappingFolder",@"已跳过",
                SCBilingual(@"整目录和其后代不能在同一清理计划中重复选择。",@"A whole folder and its descendants cannot be selected in the same cleanup plan."),0)];continue;}
            [byPath addObject:pathKey]; [byIdentity addObject:inodeKey];
            if (partial) {
                [skipped addObject:Outcome(nil,itemID,@"partial",@"已跳过",
                    SCBilingual(@"扫描不完整；不得执行清理。",@"The scan is incomplete; cleanup cannot proceed."),0)]; continue;
            }
            NSString *reviewReason=nil;
            if (!(synthetic?reviewer(frozen,safeProtections):SCScanRowReview(frozen,safeProtections,token,&reviewReason))) {
                [skipped addObject:Outcome(frozen,itemID,@"stale",@"已跳过",
                    reviewReason?:SCBilingual(@"路径、身份或保护规则不能再次确认。",@"The path, identity or protection rules could not be reverified."),0)]; continue;
            }
            if (token.cancelled || !SameGeneration(epoch)) {cancelled=YES;break;}
            bytes=Add(bytes,[frozen[@"bytes"] unsignedLongLongValue]);
            [targets addObject:frozen];
        }
        // An unselected, independently verified file must remain for every
        // selected duplicate group. Never accept an alias of a selected file.
        NSMutableSet *groups=[NSMutableSet set];
        for (NSDictionary *target in targets) if (target[@"duplicateGroup"]) [groups addObject:target[@"duplicateGroup"]];
        if (!partial && groups.count && !cancelled) {
            for (id row in scanRows) {
                if (token.cancelled || !SameGeneration(epoch)) { cancelled=YES; break; }
                if (![row isKindOfClass:NSDictionary.class]) continue;
                id group=row[@"duplicateGroup"], itemID=row[@"id"];
                if (!SafeText(group,256) || ![groups containsObject:group] || retained[group] ||
                    !SafeText(itemID,128) || [chosen containsObject:itemID]) continue;
                NSString *message=nil;
                NSDictionary *candidate=synthetic ? FreezeCandidate(row,home,uid,rules,@[],YES,&message) : row;
                if (!candidate || !CopyRetainedIdentity(candidate[@"identity"],uid) ||
                    (synthetic&&!AbsolutePath(candidate[@"path"])) || [byIdentity containsObject:IdentityKey(candidate[@"identity"])] ||
                    [byPath containsObject:[candidate[@"path"] lowercaseString]]) continue;
                BOOL withinSelectedFolder=NO;
                for(NSDictionary *selectedTarget in targets){
                    SCFileIdentity *selectedIdentity=selectedTarget[@"identity"];
                    if(selectedIdentity.fileKind==SCFileKindDirectory&&Prefix(selectedTarget[@"path"],candidate[@"path"])){withinSelectedFolder=YES;break;}
                }
                if(withinSelectedFolder)continue;
                BOOL verified=synthetic ? reviewer(candidate,safeProtections) : SCScanRowCanReveal(candidate,safeProtections);
                if (verified) retained[group]=candidate;
            }
            for (NSString *group in groups) if (!retained[group])
                [skipped addObject:Outcome(nil,nil,@"missingRetained",@"已跳过",
                    SCBilingual(@"重复组中没有可验证且未选择保留的独立文件。",@"The duplicate group has no verifiable, unselected independent file to retain."),0)];
        }
    } else {
        [skipped addObject:Outcome(nil,nil,@"invalidInput",@"已拒绝",
            SCBilingual(@"选项、扫描范围、账号或保护配置无效，无法创建清理计划。",@"Invalid options, scan scope, account or protection settings; cannot create a cleanup plan."),0)];
    }
    if (cancelled || token.cancelled || !SameGeneration(epoch)) {
        cancelled=YES;
        [skipped addObject:Outcome(nil,nil,@"cancelled",@"已取消",SCBilingual(@"预览已取消或失效。",@"The preview was cancelled or expired."),0)];
    }
    BOOL ready=valid&&!cancelled&&!partial&&chosen.count>0&&skipped.count==0&&targets.count==chosen.count;
    NSString *detail=ready?SCBilingual(@"所选条目已复核，确认后可移入废纸篓。",@"Selected items were reviewed and can be moved to Trash after confirmation."):
        SCBilingual(@"未形成完整、有效的清理计划；请查看跳过原因。",@"No complete, valid cleanup plan was created; review the reasons for skipped items.");
    NSDictionary *plan=@{@"planID":NSUUID.UUID.UUIDString,@"created":[NSDate date],
        @"selectedCount":@([selected isKindOfClass:NSSet.class]?selected.count:0),
        @"targets":[targets copy],@"skipped":[skipped copy],@"ready":@(ready),
        @"canExecute":@(ready&&!synthetic),@"detail":detail,@"bytes":@(bytes),@"partial":@(partial),
        @"protections":safeProtections?:@[],@"synthetic":@(synthetic)};
    @synchronized (PlanLock()) {
        // A newer preview or explicit invalidation during review wins.
        if (generation==epoch && !cancelled) {
            NSMutableArray *privateIDs=[NSMutableArray array];
            for (NSDictionary *r in targets) {
                SCFileIdentity *copy=CopyIdentity(r[@"identity"],uid);
                if (!copy) break;
                [privateIDs addObject:copy];
            }
            activeIdentities=[privateIDs copy];
            activeRetained=[retained copy];
            NSMutableDictionary *retainedIDs=[NSMutableDictionary dictionary];
            for (NSString *group in retained) retainedIDs[group]=CopyRetainedIdentity(retained[group][@"identity"],uid);
            activeRetainedIdentities=[retainedIDs copy];
            activePlan=plan;
        }
    }
    return plan;
}

NSDictionary *SCTrashPreview(NSArray<NSDictionary *> *scanRows, NSSet<NSString *> *selected,
    NSArray<NSString *> *protections, BOOL partial) {
    return SCTrashPreviewWithToken(scanRows,selected,protections,partial,[SCCancellationToken new]);
}

NSDictionary *SCTrashPreviewWithToken(NSArray<NSDictionary *> *scanRows, NSSet<NSString *> *selected,
    NSArray<NSString *> *protections, BOOL partial, SCCancellationToken *token) {
    return PreviewInternal(scanRows,selected,protections,partial,SCCurrentHome(),getuid(),
        @[],^BOOL(NSDictionary *r,NSArray *p){return SCScanRowCanTrashWithToken(r,p,token);},NO,token);
}

// A synthetic adapter exists solely in a test binary. There is deliberately
// no public production adapter parameter, shell command or unlink fallback.
#ifdef SC_TRASH_TESTING
typedef SCTrashSyntheticMove SCMove;
#else
typedef NSInteger (^SCMove)(NSDictionary *);
#endif

static NSArray<NSDictionary *> *PerformInternal(NSDictionary *plan, NSArray<NSString *> *currentProtections,
    SCCancellationToken *token, NSString *home, uid_t uid, NSArray<NSDictionary *> *rules,
    SCReviewRow reviewer, BOOL synthetic, SCMove move) {
    uint64_t epoch=0;
    NSDictionary *retained=nil, *retainedIDs=nil;
    if (!Consume(plan,synthetic,&epoch,&retained,&retainedIDs)) return @[Outcome(nil,nil,@"invalidPlan",@"已拒绝",
        SCBilingual(@"预览不是当前原始计划，已失效或已经提交。请重新预览。",@"The preview is not the current original plan, has expired or was already submitted. Preview again."),0)];
    NSArray *p=CopyProtections(currentProtections);
    NSMutableArray *out=[NSMutableArray arrayWithArray:plan[@"skipped"]];
    NSArray *targets=plan[@"targets"];
    NSString *blocked=nil;
    NSString *blockedCode=@"invalidPlan";
    if (!p||![p isEqual:plan[@"protections"]]) {
        blocked=SCBilingual(@"保护配置已经改变或无法确认；必须重新扫描、预览。",@"Protection settings changed or could not be verified; scan and preview again.");
        blockedCode=@"protectionsChanged";
    } else if (![plan[@"ready"] boolValue] || [plan[@"partial"] boolValue]) {
        blocked=SCBilingual(@"原计划不完整，未提交任何移动。",@"The original plan is incomplete; no moves were submitted.");
    } else if (![token isMemberOfClass:SCCancellationToken.class] || !reviewer) {
        blocked=SCBilingual(@"缺少可信的取消令牌或复核边界。",@"A trusted cancellation token or review boundary is missing.");
    }
    for (NSDictionary *row in targets) @autoreleasepool {
        if (blocked) {
            [out addObject:Outcome(row,nil,blockedCode,@"已拒绝",blocked,0)];continue;
        }
        if (token.cancelled || !SameGeneration(epoch)) {
            [out addObject:Outcome(row,nil,@"cancelled",@"已取消",SCBilingual(@"用户取消或计划已经失效。",@"The user cancelled or the plan expired."),0)];continue;
        }
        NSString *message=nil;
        NSDictionary *frozen=FreezeCandidate(row,home,uid,rules,p,synthetic,&message);
        NSString *reviewReason=nil;
        if (!frozen || !(synthetic?reviewer(frozen,p):SCScanRowReview(frozen,p,token,&reviewReason))) {
            [out addObject:Outcome(row,nil,@"stale",@"已跳过",
                frozen?(reviewReason?:SCBilingual(@"执行前的路径、身份或规则复核失败。",@"The pre-move path, identity or rule verification failed.")):message,0)];continue;
        }
        NSString *group=frozen[@"duplicateGroup"];
        NSDictionary *keep=group?retained[group]:nil;
        if (group && (!keep || ![retainedIDs[group] matchesSnapshot:keep[@"identity"]] ||
            !(synthetic ? reviewer(keep,p) : SCScanRowCanReveal(keep,p)) ||
            ![retainedIDs[group] matchesSnapshot:keep[@"identity"]])) {
            [out addObject:Outcome(row,nil,@"missingRetained",@"已跳过",SCBilingual(@"保留的重复文件无法再次确认。",@"The retained duplicate file could not be reverified."),0)];continue;
        }
        if (token.cancelled || !SameGeneration(epoch)) {
            [out addObject:Outcome(row,nil,@"cancelled",@"已取消",SCBilingual(@"复核后检测到取消或计划失效。",@"Cancellation or plan expiration was detected after review."),0)];continue;
        }
#ifdef SC_TRASH_TESTING
        if (synthetic && move) {
            SCTrashSyntheticResult result=move(frozen);
            NSString *code=@"simulatedFailure", *status=SCBilingual(@"模拟失败",@"Simulation failed"), *detail=SCBilingual(@"合成适配器拒绝；没有重试或永久删除。",@"The synthetic adapter refused; no retry or permanent deletion was attempted.");
            uint64_t modeled=0;
            if (result==SCTrashSyntheticSucceeded) {
                code=@"simulatedSuccess";status=SCBilingual(@"模拟成功",@"Simulation succeeded");detail=SCBilingual(@"仅模拟，没有实际文件移动。",@"Simulation only; no files were moved.");
                modeled=[row[@"bytes"] unsignedLongLongValue];
            } else if (result==SCTrashSyntheticUncertain) {
                code=@"simulatedUncertain";status=SCBilingual(@"模拟结果不确定",@"Simulation result uncertain");
                detail=SCBilingual(@"未确认结果；没有重试或永久删除。",@"The result was not confirmed; no retry or permanent deletion was attempted.");
            }
            [out addObject:Outcome(row,nil,code,status,detail,modeled)];
            // A confirmed refusal only affects this item. Stop on uncertainty.
            // The failure itself is never counted as reclaimed space.
            if (result==SCTrashSyntheticUncertain) {
                blocked=SCBilingual(@"之前的操作结果不确定；停止剩余操作。",@"An earlier operation had an uncertain result; remaining operations were stopped.");
                blockedCode=@"stopped";
            }
            continue;
        }
#else
        (void)move;
#endif
#ifdef SC_TRASH_TESTING
        // Test binaries never invoke the native Trash operation.
        [out addObject:Outcome(row,nil,@"blocked",SCBilingual(@"未移动",@"Not moved"),SCBilingual(@"测试构建禁止真实移动。",@"Real moves are disabled in test builds."),0)];
#else
        __block NSString *detail=nil, *journalError=nil, *code=@"uncertain";
        __block BOOL indexed=NO;
        __block SCTrashJournalTransaction *journal=nil;
        BOOL began=NO,persisted=NO;
        SCJournaledAttempt(^BOOL{
            NSString *error=nil;journal=SCTrashJournalBegin(plan[@"planID"],row[@"path"],&error);
            journalError=error;return journal!=nil;
        },^SCNativeResult{
            NSString *moveDetail=nil;BOOL recorded=NO;
            code=SCMoveReviewedFile(frozen,p,plan[@"planID"],^BOOL{ return token.cancelled || !SameGeneration(epoch); },&moveDetail,&recorded);
            detail=moveDetail;indexed=recorded;
            return [code isEqual:@"moved"]?SCNativeMoved:[code isEqual:@"uncertain"]?SCNativeUncertain:SCNativeFailed;
        },^BOOL(SCNativeResult result){
            NSString *error=nil;
            BOOL saved=SCTrashJournalFinish(journal,result==SCNativeMoved?@"moved":result==SCNativeUncertain?@"uncertain":@"failed",result==SCNativeMoved?[row[@"bytes"] unsignedLongLongValue]:0,&error);
            journalError=error;return saved;
        },&began,&persisted);
        if(!began){
            NSMutableDictionary *entry=[Outcome(row,nil,@"journalBlocked",SCBilingual(@"未移动",@"Not moved"),journalError?:SCBilingual(@"无法写入待处理记录。",@"Could not persist the pending journal record."),0) mutableCopy];
            entry[@"journalHandled"]=@YES;entry[@"journalPersisted"]=@NO;[out addObject:[entry copy]];
            blocked=SCBilingual(@"日志记录失败，已停止。",@"Journal write failed; remaining operations stopped.");blockedCode=@"stopped";continue;
        }
        if(!persisted){
            NSMutableDictionary *entry=[Outcome(row,nil,@"uncertain",SCBilingual(@"结果不确定",@"Uncertain"),journalError?:SCBilingual(@"无法保存移动结果。",@"Could not persist the move result."),0) mutableCopy];
            entry[@"journalHandled"]=@YES;entry[@"journalPersisted"]=@NO;[out addObject:[entry copy]];
            blocked=SCBilingual(@"日志记录失败，已停止。",@"Journal write failed; remaining operations stopped.");blockedCode=@"stopped";continue;
        }
        if (![code isEqual:@"moved"] && ![code isEqual:@"failed"] &&
            ![code isEqual:@"stale"] && ![code isEqual:@"cancelled"] && ![code isEqual:@"uncertain"])
            code=@"uncertain";
        NSString *status=[code isEqual:@"moved"]?@"已移入废纸篓":
            [code isEqual:@"failed"]?@"移动失败": [code isEqual:@"stale"]?@"已跳过":
            [code isEqual:@"cancelled"]?@"已取消":@"结果不确定";
        NSMutableDictionary *result=[Outcome(row,nil,code,status,detail?:SCBilingual(@"无法确认移动结果。",@"The move result could not be confirmed."),0) mutableCopy];
        result[@"journalHandled"]=@YES; result[@"journalPersisted"]=@YES;
        if ([code isEqual:@"moved"]){
            result[@"movedBytes"]=row[@"bytes"];
            result[@"batch"]=plan[@"planID"];
            result[@"recoveryRecorded"]=@(indexed);
            if(!indexed){
                blocked=SCBilingual(@"上一个项目的恢复记录写入失败，已停止。",@"Stopped because the last recovery record could not be saved.");
                blockedCode=@"stopped";
            }
        }
        [out addObject:[result copy]];
        if ([code isEqual:@"uncertain"]) {
            blocked=SCBilingual(@"之前的移动结果不确定；停止剩余操作。",@"An earlier move had an uncertain result; remaining operations were stopped.");
            blockedCode=@"stopped";
        }
#endif
    }
    if (!out.count) [out addObject:Outcome(nil,nil,@"noSelection",SCBilingual(@"未移动",@"Not moved"),
        SCBilingual(@"没有完整、已选择、可复核的目标。",@"There are no complete, selected and verifiable targets."),0)];
    return [out copy];
}

NSArray<NSDictionary *> *SCTrashPerformPreview(NSDictionary *plan,NSArray<NSString *> *currentProtections,
    SCCancellationToken *token) {
    return PerformInternal(plan,currentProtections,token,SCCurrentHome(),getuid(),@[],
        ^BOOL(NSDictionary *r,NSArray *p){return SCScanRowCanTrashWithToken(r,p,token);},NO,nil);
}

#ifdef SC_TRASH_TESTING
static NSString * const SyntheticHome=@"/__SysCleanSynthetic__/user";
static uid_t const SyntheticUID=501;
static NSArray *SyntheticRules(void) {
    return @[@{@"id":@"cache.fixture",@"root":@"Caches",@"dir":@"Example",
        @"bundle":@"org.example.fixture",@"age":@7},
        @{@"id":@"logs.fixture",@"root":@"Logs",@"dir":@"Example",
        @"bundle":@"org.example.fixture",@"age":@14}];
}
NSDictionary *SCTrashSyntheticPreview(NSArray<NSDictionary *> *scanRows,NSSet<NSString *> *selected,
    NSArray<NSString *> *protections,BOOL partial,SCTrashSyntheticReviewer reviewer) {
    return SCTrashSyntheticPreviewWithToken(scanRows,selected,protections,partial,[SCCancellationToken new],reviewer);
}
NSDictionary *SCTrashSyntheticPreviewWithToken(NSArray<NSDictionary *> *scanRows,NSSet<NSString *> *selected,
    NSArray<NSString *> *protections,BOOL partial,SCCancellationToken *token,SCTrashSyntheticReviewer reviewer) {
    return PreviewInternal(scanRows,selected,protections,partial,SyntheticHome,SyntheticUID,
        SyntheticRules(),reviewer,YES,token);
}
NSArray<NSDictionary *> *SCTrashSyntheticPerform(NSDictionary *plan,NSArray<NSString *> *protections,
    SCCancellationToken *token,SCTrashSyntheticReviewer reviewer,SCTrashSyntheticMove move) {
    return PerformInternal(plan,protections,token,SyntheticHome,SyntheticUID,SyntheticRules(),
        reviewer,YES,move);
}
#endif
