#import "SCLocalization.h"
#import "SCTrashPlan.h"
#import "SCScanEngine.h"
#import "SCMetadataAnalyzer.h"
#import "SCStorage.h"
#include <fcntl.h>
#include <sys/mount.h>
#include <errno.h>
#include <string.h>

#include <sys/stat.h>
#include <unistd.h>
#include <stdint.h>

static NSUInteger const SCPlanMaxRows = 40000;
static NSUInteger const SCPlanMaxProtections = 256;

typedef BOOL (^SCReviewRow)(NSDictionary *, NSArray<NSString *> *);

static NSDictionary *activePlan;
static NSArray<SCFileIdentity *> *activeIdentities;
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
        return ++generation;
    }
}

void SCTrashInvalidatePreview(void) { (void)BeginPreview(); }

static BOOL SameGeneration(uint64_t expected) {
    @synchronized (PlanLock()) { return generation == expected; }
}

static BOOL Consume(NSDictionary *plan, BOOL synthetic, uint64_t *epoch) {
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
    if(!SafeText(path,4096)||![path hasPrefix:@"/"])return NO;
    if([path isEqual:@"/"])return YES;
    NSArray *parts=[path componentsSeparatedByString:@"/"];
    for(NSUInteger n=1;n<parts.count;n++)if(![parts[n] length]||
        [parts[n] isEqual:@"."]||[parts[n] isEqual:@".."])return NO;
    return YES;
}

static NSArray<NSString *> *CopyProtections(id values) {
    if (![values isKindOfClass:NSArray.class] || [values count]>SCPlanMaxProtections) return nil;
    NSMutableArray *result=[NSMutableArray array];
    for (id value in values) {
        if (!SCValidProtection(value)) return nil;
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

static BOOL IsProtected(NSString *dir, NSDictionary *rule, NSArray<NSString *> *p) {
    NSString *ruleKey=[@"rule:" stringByAppendingString:rule[@"id"]];
    NSString *bundleKey=[@"bundle:" stringByAppendingString:rule[@"bundle"]];
    for (NSString *s in p) {
        if ([s caseInsensitiveCompare:ruleKey]==NSOrderedSame ||
            ([rule[@"bundle"] length] && [s caseInsensitiveCompare:bundleKey]==NSOrderedSame) ||
            ([s hasPrefix:@"/"] && (Prefix(s,dir)||Prefix(dir,s)))) return YES;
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
        i.ownerUID!=uid || i.linkCount!=1 || i.fileFlags!=0 ||
        !S_ISREG(i.mode) || i.fileKind!=SCFileKindRegular) return nil;
    return [[SCFileIdentity alloc] initWithDeviceID:i.deviceID inode:i.inode
        ownerUID:i.ownerUID mode:i.mode linkCount:i.linkCount logicalBytes:i.logicalBytes
        allocatedBytes:i.allocatedBytes modificationTime:i.modificationTime changeTime:i.changeTime
        birthTime:i.birthTime hasBirthTime:i.hasBirthTime fileFlags:i.fileFlags fileKind:i.fileKind];
}

// Only fixed in-process rule definitions are provided here; no row fields can
// grant entry into a directory, select a different root, or authorize a move.
static NSDictionary *FreezeRow(id row, NSString *home, uid_t uid,
    NSArray<NSDictionary *> *rules, NSArray<NSString *> *protections, NSString **reason) {
    *reason=SCL(@"execution.invalid.or.unknown.scan.record.scan.again");
    if (![row isKindOfClass:NSDictionary.class] || !AbsolutePath(home) ||
        !SafeText(row[@"id"],128) || !SafeText(row[@"rule"],128) ||
        !SCTrashValidComponent(row[@"name"]) || !AbsolutePath(row[@"path"])) return nil;
    if (![row[@"preview"] isKindOfClass:NSNumber.class] ||
        ![row[@"preview"] isEqualToNumber:@YES]) {
        *reason=SCL(@"execution.this.record.is.not.eligible.for.preview"); return nil;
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
    NSString *category=cache?SCCategoryCache:SCCategoryLog;
    if (![row[@"category"] isEqual:category]) return nil;
    NSString *dir=[[[home stringByAppendingPathComponent:@"Library"]
        stringByAppendingPathComponent:rule[@"root"]] stringByAppendingPathComponent:rule[@"dir"]];
    NSString *path=[dir stringByAppendingPathComponent:row[@"name"]];
    if (![path isEqual:row[@"path"]]) {
        *reason=SCL(@"execution.the.path.does.not.match.the.one"); return nil;
    }
    if (IsProtected(dir,rule,protections)||SCProtectionMatchesExtension(path,protections)) {
        *reason=SCL(@"execution.a.user.protection.or.an.intersecting.rule"); return nil;
    }
    SCFileIdentity *i=CopyIdentity(row[@"identity"],uid);
    if (!i || ![row[@"bytes"] isKindOfClass:NSNumber.class] ||
        ![row[@"bytes"] isEqualToNumber:@(i.logicalBytes)]) return nil;
    NSDate *date=SCDateFromFileTimestamp(i.modificationTime);
    NSTimeInterval age=date?-date.timeIntervalSinceNow:-1;
    if (!date || ![rule[@"age"] isKindOfClass:NSNumber.class] ||
        [rule[@"age"] doubleValue]<=0 || !(age>=[rule[@"age"] doubleValue]*86400) ||
        (!cache&&!ArchivedLog(row[@"name"]))) {
        *reason=SCL(@"execution.the.age.or.historical.log.rule.is"); return nil;
    }
    NSMutableDictionary *out=[@{@"id":[row[@"id"] copy],@"name":[row[@"name"] copy],
        @"rule":[rule[@"id"] copy],@"path":[path copy],@"category":category,
        @"status":SCL(@"execution.previewable.read.only"),@"risk":SCL(@"execution.unknown"),@"preview":@YES,
        @"detail":SCL(@"execution.the.candidate.meets.the.metadata.rule.this"),
        @"bytes":@(i.logicalBytes),@"modified":date,@"identity":i} mutableCopy];
    if (i.allocatedBytes) out[@"allocated"]=i.allocatedBytes;
    return [out copy];
}


static BOOL SCProductionReview(NSDictionary *row,NSArray<NSString *> *p) {
    if([row[@"metadataOnly"] isEqual:@YES])return SCMetadataRowCanReview(row,p);
    return SCScanRowCanTrash(row,p);
}
static NSDictionary *PlanRow(id row,NSString *home,uid_t uid,NSArray *rules,
    NSArray<NSString *> *p,NSString **reason,BOOL synthetic) {
    if(synthetic)return FreezeRow(row,home,uid,rules,p,reason);
    *reason=SCL(@"parity.trash.not.eligible");
    if(![row isKindOfClass:NSDictionary.class]||!SafeText(row[@"id"],128)||
        !AbsolutePath(row[@"path"])||![row[@"preview"] isEqual:@YES])return nil;
    SCFileIdentity *i=CopyIdentity(row[@"identity"],uid);
    if(!i||![row[@"bytes"] isKindOfClass:NSNumber.class]||
        ![row[@"bytes"] isEqualToNumber:@(i.logicalBytes)])return nil;
    // Keep original issued immutable row, never a copied/forged display
    // dictionary (its analyzer maintains independent in-process provenance).
    return row;
}
static NSString *DuplicateKey(NSDictionary *row) {
    if(![row[@"duplicateVerified"] isEqual:@YES]||!row[@"metadataScope"]||
        ![row[@"groupNumber"] isKindOfClass:NSNumber.class])return nil;
    return [NSString stringWithFormat:@"%p:%@",(__bridge void *)row[@"metadataScope"],row[@"groupNumber"]];
}

// Unknown/forged inputs must not be copied wholesale into an audit record.
// Public outcomes only use display data from a verified frozen row.
static NSDictionary *Outcome(NSDictionary *row, NSString *itemID, NSString *code,
    NSString *status, NSString *detail, uint64_t simulatedBytes) {
    return @{@"id":row[@"id"]?:itemID?:@"",@"name":row[@"name"]?:SCL(@"execution.unknown.item"),
        @"path":row[@"path"]?:@"",@"category":row[@"category"]?:SCCategoryPreview,
        @"status":status,@"detail":detail,@"risk":SCL(@"execution.unknown"),@"outcome":code,
        @"bytes":row[@"bytes"]?:@0,@"movedBytes":@0,@"simulatedBytes":@(simulatedBytes)};
}

static uint64_t Add(uint64_t a,uint64_t b) {return UINT64_MAX-a<b?UINT64_MAX:a+b;}

static NSDictionary *PreviewInternal(NSArray<NSDictionary *> *scanRows, NSSet<NSString *> *selected,
    NSArray<NSString *> *protections, BOOL partial, NSString *home, uid_t uid,
    NSArray<NSDictionary *> *rules, SCReviewRow reviewer, BOOL synthetic) {
    uint64_t epoch=BeginPreview();
    NSArray *safeProtections=CopyProtections(protections);
    NSMutableArray *targets=[NSMutableArray array],*skipped=[NSMutableArray array];
    NSMutableSet *byPath=[NSMutableSet set],*byIdentity=[NSMutableSet set];
    NSMutableDictionary *byID=[NSMutableDictionary dictionary];
    NSMutableSet *repeated=[NSMutableSet set],*chosen=[NSMutableSet set];
    BOOL valid=[scanRows isKindOfClass:NSArray.class] && scanRows.count<=SCPlanMaxRows &&
        [selected isKindOfClass:NSSet.class] && selected.count<=SCPlanMaxRows &&
        safeProtections!=nil && AbsolutePath(home) && reviewer!=nil;
    uint64_t bytes=0;
    if (valid) {
        for (id key in selected) {
            if (!SafeText(key,128)) {valid=NO;break;}
            [chosen addObject:[key copy]];
        }
    }
    if (valid) {
        for (id row in scanRows) if ([row isKindOfClass:NSDictionary.class]) {
            id itemID=row[@"id"];
            if (!SafeText(itemID,128) || ![chosen containsObject:itemID]) continue;
            if (byID[itemID]) [repeated addObject:itemID];
            else byID[itemID]=row;
        }
        for (NSString *itemID in [[chosen allObjects] sortedArrayUsingSelector:@selector(compare:)]) @autoreleasepool {
            if ([repeated containsObject:itemID] || !byID[itemID]) {
                [skipped addObject:Outcome(nil,itemID,@"invalidSelection",SCL(@"execution.skipped"),
                    SCL(@"execution.selection.is.missing.or.its.id.is"),0)]; continue;
            }
            NSString *message=nil;
            NSDictionary *frozen=PlanRow(byID[itemID],home,uid,rules,safeProtections,&message,synthetic);
            if (!frozen) {
                [skipped addObject:Outcome(nil,itemID,@"invalidCandidate",SCL(@"execution.skipped"),message,0)];
                continue;
            }
            SCFileIdentity *i=frozen[@"identity"];
            NSString *inodeKey=[NSString stringWithFormat:@"%llu:%llu",
                (unsigned long long)i.deviceID,(unsigned long long)i.inode];
            NSString *pathKey=[frozen[@"path"] lowercaseString];
            if ([byPath containsObject:pathKey] || [byIdentity containsObject:inodeKey]) {
                [skipped addObject:Outcome(nil,itemID,@"duplicate",SCL(@"execution.skipped"),
                    SCL(@"execution.multiple.selections.refer.to.the.same.path"),0)]; continue;
            }
            [byPath addObject:pathKey]; [byIdentity addObject:inodeKey];
            if (partial) {
                [skipped addObject:Outcome(nil,itemID,@"partial",SCL(@"execution.skipped"),
                    SCL(@"execution.the.scan.is.incomplete.cleanup.is.not"),0)]; continue;
            }
            if (!reviewer(frozen,safeProtections)) {
                [skipped addObject:Outcome(nil,itemID,@"stale",SCL(@"execution.skipped"),
                    SCL(@"execution.path.identity.or.protection.rule.could.not"),0)]; continue;
            }
            bytes=Add(bytes,i.logicalBytes);
            [targets addObject:frozen];
        }
    } else {
        [skipped addObject:Outcome(nil,nil,@"invalidInput",SCL(@"execution.rejected"),
            SCL(@"execution.the.options.scan.scope.account.or.protection"),0)];
    }

    NSMutableDictionary *survivors=[NSMutableDictionary dictionary];
    if(!synthetic&&valid&&!partial){
        NSMutableDictionary *groups=[NSMutableDictionary dictionary];
        for(id r in scanRows)if([r isKindOfClass:NSDictionary.class]&&
            SafeText(r[@"id"],128)&&![chosen containsObject:r[@"id"]]){
            NSString *key=DuplicateKey(r);if(!key)continue;
            NSMutableArray *members=groups[key];if(!members){members=[NSMutableArray array];groups[key]=members;}
            [members addObject:r];
        }
        NSMutableDictionary *checked=[NSMutableDictionary dictionary];
        NSMutableArray *validTargets=[NSMutableArray array];bytes=0;
        for(NSDictionary *row in targets){
            NSString *key=DuplicateKey(row);
            if([row[@"category"] isEqual:SCCategoryDuplicate]&&!key){
                [skipped addObject:Outcome(row,nil,@"noSurvivor",SCL(@"execution.skipped"),SCL(@"parity.duplicates.survivor.required"),0)];
                continue;
            }
            if(key){
                NSDictionary *survivor=checked[key];
                if(!survivor){
                    for(NSDictionary *candidate in groups[key])if(SCMetadataRowsAreVerifiedGroup(row,candidate)&&reviewer(candidate,safeProtections)){
                        survivor=candidate;checked[key]=candidate;break;
                    }
                }
                if(!survivor||!SCMetadataRowsAreVerifiedGroup(row,survivor)){
                    [skipped addObject:Outcome(row,nil,@"noSurvivor",SCL(@"execution.skipped"),SCL(@"parity.duplicates.survivor.required"),0)];
                    continue;
                }
                survivors[row[@"id"]]=survivor;
            }
            [validTargets addObject:row];bytes=Add(bytes,[row[@"bytes"] unsignedLongLongValue]);
        }
        targets=validTargets;
    }
    BOOL ready=valid&&!partial&&chosen.count>0&&skipped.count==0&&targets.count==chosen.count;
    NSString *detail=ready?(synthetic?SCL(@"execution.the.selected.items.were.reviewed.actual.movement"):SCL(@"parity.trash.plan.ready")):
        SCL(@"execution.a.complete.valid.cleanup.plan.could.not");
    NSDictionary *plan=@{@"planID":NSUUID.UUID.UUIDString,@"created":[NSDate date],
        @"selectedCount":@([selected isKindOfClass:NSSet.class]?selected.count:0),
        @"targets":[targets copy],@"skipped":[skipped copy],@"ready":@(ready),
        @"canExecute":@(ready&&!synthetic),@"survivors":[survivors copy],@"detail":detail,@"bytes":@(bytes),@"partial":@(partial),
        @"protections":safeProtections?:@[],@"synthetic":@(synthetic)};
    @synchronized (PlanLock()) {
        // A newer preview or explicit invalidation during review wins.
        if (generation==epoch) {
            NSMutableArray *privateIDs=[NSMutableArray array];
            for (NSDictionary *r in targets) {
                SCFileIdentity *copy=CopyIdentity(r[@"identity"],uid);
                if (!copy) break;
                [privateIDs addObject:copy];
            }
            activeIdentities=[privateIDs copy];
            activePlan=plan;
        }
    }
    return plan;
}

NSDictionary *SCTrashPreview(NSArray<NSDictionary *> *scanRows, NSSet<NSString *> *selected,
    NSArray<NSString *> *protections, BOOL partial) {
    return PreviewInternal(scanRows,selected,protections,partial,SCCurrentHome(),getuid(),
        SCReviewedRules(),^BOOL(NSDictionary *r,NSArray *p){return SCProductionReview(r,p);},NO);
}

// A synthetic adapter exists solely in a test binary. There is deliberately
// no public production adapter parameter, shell command or unlink fallback.
#ifdef SC_TRASH_TESTING
typedef SCTrashSyntheticMove SCMove;
#else
typedef NSInteger (^SCMove)(NSDictionary *);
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

#ifndef SC_TRASH_TESTING
@interface SCTrashDirectory : NSObject
@property(nonatomic) int fd;
@property(nonatomic,copy) NSString *leaf;
@property(nonatomic) struct stat identity;
@end
@implementation SCTrashDirectory
- (instancetype)init{if((self=[super init]))_fd=-1;return self;}
- (void)dealloc{if(_fd>=0)close(_fd);}
@end
static BOOL ExactTrashPrefix(NSString *a,NSString *b) {
    NSArray *p=a.pathComponents,*q=b.pathComponents;
    if(!p||!q||p.count>q.count)return NO;
    for(NSUInteger n=0;n<p.count;n++)if(![p[n] isEqual:q[n]])return NO;
    return YES;
}
static BOOL SameNode(struct stat a,struct stat b) {
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid&&a.st_mode==b.st_mode;
}
static BOOL TrashChainStable(NSArray<SCTrashDirectory *> *chain) {
    for(NSUInteger n=0;n<chain.count;n++){
        SCTrashDirectory *d=chain[n];struct stat live,named;
        if(fstat(d.fd,&live)!=0||!SameNode(live,d.identity)||!S_ISDIR(live.st_mode))return NO;
        int rc=n?fstatat(chain[n-1].fd,d.leaf.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW):
            fstatat(AT_FDCWD,"/",&named,AT_SYMLINK_NOFOLLOW);
        if(rc!=0||!SameNode(named,live)||!S_ISDIR(named.st_mode))return NO;
    }
    return YES;
}
static BOOL TrashLocal(int fd,fsid_t *out) {
    struct statfs v;if(fstatfs(fd,&v)!=0||!(v.f_flags&MNT_LOCAL))return NO;
    if(out)*out=v.f_fsid;return YES;
}
static NSMutableArray<SCTrashDirectory *> *TrashOpenParent(NSString *path,NSString *home,fsid_t *fsid) {
    if(!AbsolutePath(path)||!AbsolutePath(home)||!ExactTrashPrefix(home,path)||[path isEqual:home])return nil;
    NSArray *parts=path.pathComponents;NSUInteger homeDepth=home.pathComponents.count;
    if(parts.count>128||parts.count<=homeDepth)return nil;
    int flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
    NSMutableArray<SCTrashDirectory *> *chain=[NSMutableArray array];
    for(NSUInteger n=0;n+1<parts.count;n++){
        if(n&&!TrashChainStable(chain))return nil;
        NSString *part=parts[n];const char *leaf=part.fileSystemRepresentation;
        if(!leaf||(!n&&![part isEqual:@"/"])||(n&&([part isEqual:@"."]||[part isEqual:@".."])))return nil;
        struct stat before,after;
        int parent=n?chain.lastObject.fd:AT_FDCWD;
        if(fstatat(parent,leaf,&before,AT_SYMLINK_NOFOLLOW)!=0||!S_ISDIR(before.st_mode)||
            before.st_uid!=(n<homeDepth-1?0:getuid())||(before.st_mode&0022))return nil;
        int fd=openat(parent,leaf,flags);if(fd<0)return nil;
        SCTrashDirectory *d=[SCTrashDirectory new];d.fd=fd;d.leaf=part;
        fsid_t here;
        if(fstat(fd,&after)!=0||!SameNode(before,after)||!S_ISDIR(after.st_mode)||!TrashLocal(fd,&here))return nil;
        if(n==homeDepth-1)*fsid=here;
        else if(n>homeDepth-1&&memcmp(&here,fsid,sizeof(here)))return nil;
        d.identity=after;[chain addObject:d];
    }
    return TrashChainStable(chain)?chain:nil;
}
static BOOL StatMatchesReview(struct stat s,SCFileIdentity *i,BOOL renamed) {
    if(![i isMemberOfClass:SCFileIdentity.class]||!S_ISREG(s.st_mode)||s.st_nlink!=1||s.st_size<0||
        s.st_uid!=i.ownerUID||s.st_mode!=i.mode||s.st_flags!=i.fileFlags||
        (uint64_t)(uint32_t)s.st_dev!=i.deviceID||(uint64_t)s.st_ino!=i.inode||
        (uint64_t)s.st_size!=i.logicalBytes)return NO;
    SCFileTimestamp mt=SCFileTimestampMake(s.st_mtimespec.tv_sec,(int32_t)s.st_mtimespec.tv_nsec);
    SCFileTimestamp ct=SCFileTimestampMake(s.st_ctimespec.tv_sec,(int32_t)s.st_ctimespec.tv_nsec);
    SCFileTimestamp bt=SCFileTimestampMake(s.st_birthtimespec.tv_sec,(int32_t)s.st_birthtimespec.tv_nsec);
    if(!SCFileTimestampEqual(mt,i.modificationTime)||
        (!renamed&&!SCFileTimestampEqual(ct,i.changeTime))||
        (i.hasBirthTime&&!SCFileTimestampEqual(bt,i.birthTime)))return NO;
    return YES;
}
static BOOL SourceStillMatches(NSArray<SCTrashDirectory *> *chain,int fd,const char *name,SCFileIdentity *i) {
    struct stat openStat,named;
    return TrashChainStable(chain)&&fstat(fd,&openStat)==0&&
        fstatat(chain.lastObject.fd,name,&named,AT_SYMLINK_NOFOLLOW)==0&&
        StatMatchesReview(openStat,i,NO)&&StatMatchesReview(named,i,NO);
}
static SCNativeResult SCNativeTrash(NSDictionary *row,NSDictionary *survivor,NSArray<NSString *> *protections,
    SCCancellationToken *token,uint64_t epoch,SCReviewRow reviewer,NSString **trashPath,NSError **nativeError) {
    *trashPath=nil;*nativeError=nil;
    if(getuid()!=geteuid()||geteuid()==0||token.cancelled||!reviewer(row,protections))return SCNativeFailed;
    NSString *home=SCCurrentHome(),*path=row[@"path"];SCFileIdentity *i=row[@"identity"];
    fsid_t fsid;
    NSMutableArray<SCTrashDirectory *> *chain=TrashOpenParent(path,home,&fsid);
    if(!chain)return SCNativeFailed;
    const char *name=[path lastPathComponent].fileSystemRepresentation;
    if(!name)return SCNativeFailed;
    struct stat before;
    if(fstatat(chain.lastObject.fd,name,&before,AT_SYMLINK_NOFOLLOW)!=0||!StatMatchesReview(before,i,NO))return SCNativeFailed;
    int fd=openat(chain.lastObject.fd,name,O_EVTONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return SCNativeFailed;
    // Directory owner ensures this FD closes on every return path.
    SCTrashDirectory *held=[SCTrashDirectory new];held.fd=fd;
    fsid_t actual;
    if(!TrashLocal(fd,&actual)||memcmp(&actual,&fsid,sizeof(fsid))||
        !SourceStillMatches(chain,held.fd,name,i))return SCNativeFailed;
    if(survivor&&!SCMetadataVerifyPair(row,survivor,protections,token))return SCNativeFailed;
    // Preflight the actual private destination. We never create/repair a
    // missing Trash, accept a symlink, or redirect to another volume.
    fsid_t trashFSID;
    NSString *trashDirectory=[home stringByAppendingPathComponent:@".Trash"];
    NSMutableArray<SCTrashDirectory *> *trashChain=TrashOpenParent(
        [trashDirectory stringByAppendingPathComponent:@"__sysclean_preflight_only__"],home,&trashFSID);
    if(!trashChain||memcmp(&trashFSID,&fsid,sizeof(fsid))||
        (trashChain.lastObject.identity.st_mode&0077))return SCNativeFailed;
    // Last practical checks while original parent/file descriptors are pinned.
    if(token.cancelled||!SameGeneration(epoch)||!reviewer(row,protections)||
        (survivor&&!SCMetadataRowCanReview(survivor,protections))||
        !SourceStillMatches(chain,held.fd,name,i)||!TrashChainStable(trashChain)||
        token.cancelled||!SameGeneration(epoch))return SCNativeFailed;

    // Native Trash is a pathname API, not an atomic compare-inode-and-move.
    // A same-UID racer can substitute after the last check. Do not overclaim;
    // verify the resulting identity and stop on uncertainty. Never unlink,
    // shell out, retry, or perform a permanent-delete fallback.
    NSURL *result=nil;NSError *error=nil;
    BOOL ok=[[NSFileManager defaultManager] trashItemAtURL:[NSURL fileURLWithPath:path]
        resultingItemURL:&result error:&error];
    *nativeError=error;
    if(!ok)return SourceStillMatches(chain,held.fd,name,i)?SCNativeFailed:SCNativeUncertain;
    if(!result.isFileURL||!AbsolutePath(result.path)||
        !ExactTrashPrefix([home stringByAppendingPathComponent:@".Trash"],result.path)||
        [result.path isEqual:[home stringByAppendingPathComponent:@".Trash"]])return SCNativeUncertain;
    struct stat source,post,pinned;
    BOOL sourceGone=fstatat(chain.lastObject.fd,name,&source,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT;
    if(!sourceGone||!TrashChainStable(chain)||!TrashChainStable(trashChain)||fstat(held.fd,&pinned)!=0||
        !StatMatchesReview(pinned,i,YES))return SCNativeUncertain;
    fsid_t destinationFSID;
    NSMutableArray<SCTrashDirectory *> *destination=TrashOpenParent(result.path,home,&destinationFSID);
    if(!destination||memcmp(&destinationFSID,&fsid,sizeof(fsid))||
        fstatat(destination.lastObject.fd,result.path.lastPathComponent.fileSystemRepresentation,&post,AT_SYMLINK_NOFOLLOW)!=0||
        !StatMatchesReview(post,i,YES)||!TrashChainStable(destination))return SCNativeUncertain;
    *trashPath=result.path;
    return SCNativeMoved;
}

#endif // production-only native Trash

static NSArray<NSDictionary *> *PerformInternal(NSDictionary *plan, NSArray<NSString *> *currentProtections,
    SCCancellationToken *token, NSString *home, uid_t uid, NSArray<NSDictionary *> *rules,
    SCReviewRow reviewer, BOOL synthetic, SCMove move) {
    uint64_t epoch=0;
    if (!Consume(plan,synthetic,&epoch)) return @[Outcome(nil,nil,@"invalidPlan",SCL(@"execution.rejected"),
        SCL(@"execution.the.preview.is.not.the.original.current"),0)];
    NSArray *p=CopyProtections(currentProtections);
    NSMutableArray *out=[NSMutableArray arrayWithArray:plan[@"skipped"]];
    NSArray *targets=plan[@"targets"];
    NSString *blocked=nil;
    NSString *blockedCode=@"invalidPlan";
    if (!p||![p isEqual:plan[@"protections"]]) {
        blocked=SCL(@"execution.protection.settings.changed.or.cannot.be.verified");
        blockedCode=@"protectionsChanged";
    } else if (![plan[@"ready"] boolValue] || [plan[@"partial"] boolValue]) {
        blocked=SCL(@"execution.the.original.plan.is.incomplete.nothing.was");
    } else if (![token isMemberOfClass:SCCancellationToken.class] || !reviewer) {
        blocked=SCL(@"execution.a.trusted.cancellation.token.or.review.boundary");
    }
    for (NSDictionary *row in targets) @autoreleasepool {
        if (blocked) {
            [out addObject:Outcome(row,nil,blockedCode,SCL(@"execution.rejected"),blocked,0)];continue;
        }
        if (token.cancelled || !SameGeneration(epoch)) {
            [out addObject:Outcome(row,nil,@"cancelled",SCL(@"execution.canceled"),SCL(@"execution.the.user.canceled.or.the.plan.expired"),0)];continue;
        }
        NSString *message=nil;
        NSDictionary *frozen=PlanRow(row,home,uid,rules,p,&message,synthetic);
        if (!frozen || !reviewer(frozen,p)) {
            [out addObject:Outcome(row,nil,@"stale",SCL(@"execution.skipped"),
                frozen?SCL(@"execution.pre.operation.path.identity.or.rule.verification"):message,0)];continue;
        }
        if (token.cancelled || !SameGeneration(epoch)) {
            [out addObject:Outcome(row,nil,@"cancelled",SCL(@"execution.canceled"),SCL(@"execution.cancellation.or.plan.invalidation.was.detected.after"),0)];continue;
        }
        NSDictionary *survivor=plan[@"survivors"][row[@"id"]];
        if(!synthetic&&[row[@"category"] isEqual:SCCategoryDuplicate]&&
            (!survivor||!SCMetadataRowsAreVerifiedGroup(row,survivor)||
             !SCMetadataRowCanReview(survivor,p))){
            [out addObject:Outcome(row,nil,@"noSurvivor",SCL(@"execution.skipped"),SCL(@"parity.duplicates.survivor.required"),0)];
            continue;
        }
#ifdef SC_TRASH_TESTING
        if (move) {
            if(!synthetic&&survivor&&!SCMetadataVerifyPair(row,survivor,p,token)){
                [out addObject:Outcome(row,nil,@"stale",SCL(@"execution.skipped"),SCL(@"parity.duplicates.unverified"),0)];
                continue;
            }
            if(token.cancelled||!SameGeneration(epoch)){
                [out addObject:Outcome(row,nil,@"cancelled",SCL(@"execution.canceled"),SCL(@"execution.the.user.canceled.or.the.plan.expired"),0)];
                continue;
            }
            SCTrashSyntheticResult result=move(frozen);
            NSString *code=@"simulatedFailure", *status=SCL(@"execution.simulation.failed"), *detail=SCL(@"execution.the.synthetic.adapter.rejected.the.operation.no");
            uint64_t modeled=0;
            if (result==SCTrashSyntheticSucceeded) {
                code=@"simulatedSuccess";status=SCL(@"execution.simulation.succeeded");detail=SCL(@"execution.simulation.only.no.file.was.moved");
                modeled=[row[@"bytes"] unsignedLongLongValue];
            } else if (result==SCTrashSyntheticUncertain) {
                code=@"simulatedUncertain";status=SCL(@"execution.simulation.result.uncertain");
                detail=SCL(@"execution.the.result.could.not.be.confirmed.no");
            }
            [out addObject:Outcome(row,nil,code,status,detail,modeled)];
            // After an uncertain or failed move stop future simulated moves.
            // The failure itself is never counted as reclaimed space.
            if (result!=SCTrashSyntheticSucceeded||(!synthetic&&survivor&&!SCMetadataRowCanReview(survivor,p))) {
                blocked=SCL(@"execution.the.prior.operation.failed.or.had.an");
                blockedCode=@"stopped";
            }
            continue;
        }
#else
        (void)move;
#endif
        if(synthetic||![plan[@"canExecute"] boolValue]){
            [out addObject:Outcome(row,nil,@"blocked",SCL(@"execution.not.moved"),SCL(@"parity.trash.not.eligible"),0)];
            continue;
        }
#ifdef SC_TRASH_TESTING
        // Even accidental use of the production entry point from a default
        // test binary cannot move any file. Optional isolated fixture below
        // has a separate, no-argument native API experiment.
        [out addObject:Outcome(row,nil,@"blocked",SCL(@"execution.not.moved"),SCL(@"parity.trash.not.eligible"),0)];
#else
        // A private durable Pending record must exist before performing the
        // native operation. Its validated history inode remains exclusively
        // locked until the observed result is written, so another process
        // cannot acknowledge an active attempt or clear/prune its intent.
        __block NSString *journalError=nil,*trashPath=nil;
        __block NSError *nativeError=nil;
        __block SCTrashJournalTransaction *journal=nil;
        BOOL began=NO,persisted=NO;
        SCNativeResult result=SCJournaledAttempt(^BOOL{
            NSString *error=nil;journal=SCTrashJournalBegin(plan[@"planID"],row[@"path"],&error);
            journalError=error;return journal!=nil;
        },^SCNativeResult{
            NSString *path=nil;NSError *error=nil;
            SCNativeResult native=SCNativeTrash(row,survivor,p,token,epoch,reviewer,&path,&error);
            trashPath=path;nativeError=error;return native;
        },^BOOL(SCNativeResult native){
            NSString *state=native==SCNativeMoved?@"moved":native==SCNativeUncertain?@"uncertain":@"failed";
            uint64_t observed=native==SCNativeMoved?[row[@"bytes"] unsignedLongLongValue]:0;
            NSString *error=nil;BOOL saved=SCTrashJournalFinish(journal,state,observed,&error);
            journalError=error;return saved;
        },&began,&persisted);
        if(!began){
            NSMutableDictionary *entry=[Outcome(row,nil,@"journalBlocked",SCL(@"execution.not.moved"),
                journalError?:SCL(@"journal.pending_failed"),0) mutableCopy];
            entry[@"journalHandled"]=@YES;entry[@"journalPersisted"]=@NO;[out addObject:[entry copy]];
            blocked=SCL(@"journal.pending_failed");blockedCode=@"stopped";continue;
        }
        if(!persisted){
            NSMutableDictionary *entry=[Outcome(row,nil,@"uncertain",SCL(@"parity.trash.uncertain"),
                journalError?:SCL(@"journal.finish_failed"),0) mutableCopy];
            entry[@"journalHandled"]=@YES;entry[@"journalPersisted"]=@NO;[out addObject:[entry copy]];
            blocked=SCL(@"journal.finish_failed");blockedCode=@"stopped";continue;
        }
        if(result==SCNativeMoved){
            NSMutableDictionary *entry=[Outcome(row,nil,@"moved",SCL(@"parity.trash.moved"),SCL(@"parity.trash.moved.detail"),0) mutableCopy];
            entry[@"movedBytes"]=row[@"bytes"];entry[@"trashPath"]=trashPath;
            entry[@"journalHandled"]=@YES;entry[@"journalPersisted"]=@YES;
            [out addObject:[entry copy]];
            if(survivor&&!SCMetadataRowCanReview(survivor,p)){
                blocked=SCL(@"parity.duplicates.survivor.changed");blockedCode=@"stopped";
            }
        }else{
            NSString *code=result==SCNativeUncertain?@"uncertain":@"failed";
            NSString *detail=SCL(result==SCNativeUncertain?@"parity.trash.uncertain.detail":@"parity.trash.failed.detail");
            if(nativeError)detail=[detail stringByAppendingFormat:@" (%@ %ld)",nativeError.domain,(long)nativeError.code];
            NSMutableDictionary *entry=[Outcome(row,nil,code,SCL(result==SCNativeUncertain?@"parity.trash.uncertain":@"parity.trash.failed"),detail,0) mutableCopy];
            entry[@"journalHandled"]=@YES;entry[@"journalPersisted"]=@YES;[out addObject:[entry copy]];
            blocked=SCL(@"execution.the.prior.operation.failed.or.had.an");blockedCode=@"stopped";
        }
#endif
    }
    if (!out.count) [out addObject:Outcome(nil,nil,@"noSelection",SCL(@"execution.not.moved"),
        SCL(@"execution.there.are.no.complete.selected.reviewable.targets"),0)];
    return [out copy];
}

NSArray<NSDictionary *> *SCTrashPerformPreview(NSDictionary *plan,NSArray<NSString *> *currentProtections,
    SCCancellationToken *token) {
    return PerformInternal(plan,currentProtections,token,SCCurrentHome(),getuid(),SCReviewedRules(),
        ^BOOL(NSDictionary *r,NSArray *p){return SCProductionReview(r,p);},NO,nil);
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
    return PreviewInternal(scanRows,selected,protections,partial,SyntheticHome,SyntheticUID,
        SyntheticRules(),reviewer,YES);
}
NSArray<NSDictionary *> *SCTrashSyntheticPerform(NSDictionary *plan,NSArray<NSString *> *protections,
    SCCancellationToken *token,SCTrashSyntheticReviewer reviewer,SCTrashSyntheticMove move) {
    return PerformInternal(plan,protections,token,SyntheticHome,SyntheticUID,SyntheticRules(),
        reviewer,YES,move);
}
NSDictionary *SCTrashTestBroadPreview(NSArray<NSDictionary *> *scanRows,NSSet<NSString *> *selected,
    NSArray<NSString *> *protections,BOOL partial){
    return PreviewInternal(scanRows,selected,protections,partial,SyntheticHome,getuid(),@[],
        ^BOOL(NSDictionary *r,NSArray *p){return SCMetadataRowCanReview(r,p);},NO);
}
NSArray<NSDictionary *> *SCTrashTestBroadPerform(NSDictionary *plan,NSArray<NSString *> *protections,
    SCCancellationToken *token,SCTrashSyntheticMove move){
    if(!move)return @[];
    return PerformInternal(plan,protections,token,SyntheticHome,getuid(),@[],
        ^BOOL(NSDictionary *r,NSArray *p){return SCMetadataRowCanReview(r,p);},NO,move);
}
#endif

// Native API experiment, isolated from the production binary and default tests.
// Do not define this flag in CI or on a live user account. The native pathname
// operation cannot close a hostile same-UID check/use race. Only a deliberately
// isolated synthetic test environment may opt in. There are no path inputs.
#if defined(SC_TRASH_TESTING) && defined(SC_TRASH_NATIVE_FIXTURE_TEST)
#include <sys/mount.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static BOOL FixtureBinding(int parent,const char *name,int fd) {
    struct stat opened,named;
    return fstat(fd,&opened)==0 && fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)==0 &&
        opened.st_dev==named.st_dev && opened.st_ino==named.st_ino &&
        opened.st_uid==named.st_uid && opened.st_mode==named.st_mode;
}

BOOL SCTrashNativeFixtureTest(void) {
    if (getuid()==0 || getuid()!=geteuid()) return NO;
    char tempReal[PATH_MAX],rootPath[PATH_MAX];
    NSString *temp=NSTemporaryDirectory();
    if (!temp || !realpath(temp.fileSystemRepresentation,tempReal)) return NO;
    int n=snprintf(rootPath,sizeof(rootPath),"%s/sysclean-trash-fixture-XXXXXX",tempReal);
    if (n<0 || (size_t)n>=sizeof(rootPath)) return NO;
    int p=open(tempReal,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (p<0) return NO;
    int d=-1,f=-1;
    BOOL success=NO;

    do {
        struct stat ps,ds,fs,post,source;
        struct statfs volume;
        // Use only the OS-provided private local temporary parent.
        if (fstat(p,&ps)!=0 || ps.st_uid!=getuid() || (ps.st_mode&0022)!=0 ||
            !S_ISDIR(ps.st_mode) || fstatfs(p,&volume)!=0 || !(volume.f_flags&MNT_LOCAL)) break;
        if (!mkdtemp(rootPath)) break;
        const char *rootName=strrchr(rootPath,'/');
        if (!rootName || !rootName[1]) break;
        rootName++;
        d=openat(p,rootName,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (d<0 || fstat(d,&ds)!=0 || ds.st_uid!=getuid() || ds.st_dev!=ps.st_dev ||
            !S_ISDIR(ds.st_mode) || (ds.st_mode&0777)!=0700 ||
            !FixtureBinding(p,rootName,d)) break;
        const char *name="synthetic-empty-file.txt";
        f=openat(d,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if (f<0 || fstat(f,&fs)!=0 || !S_ISREG(fs.st_mode) || fs.st_uid!=getuid() ||
            fs.st_dev!=ds.st_dev || fs.st_nlink!=1 || fs.st_size!=0 || (fs.st_mode&077)!=0 ||
            !FixtureBinding(d,name,f) || !FixtureBinding(p,rootName,d)) break;
        NSString *root=[[NSFileManager defaultManager]
            stringWithFileSystemRepresentation:rootPath length:strlen(rootPath)];
        if (!root) break;
        NSURL *url=[NSURL fileURLWithPath:[root stringByAppendingPathComponent:@"synthetic-empty-file.txt"]];
        NSURL *result=nil;
        NSError *error=nil;
        // The only native operation in this codebase is this test fixture.
        // The OS may refuse Trash access; never use another move or unlink.
        if (![[NSFileManager defaultManager] trashItemAtURL:url resultingItemURL:&result error:&error] ||
            !result.isFileURL || !result.path) break;
        BOOL sourceGone=fstatat(d,name,&source,AT_SYMLINK_NOFOLLOW)!=0 && errno==ENOENT;
        if (!sourceGone || lstat(result.path.fileSystemRepresentation,&post)!=0 ||
            post.st_dev!=fs.st_dev || post.st_ino!=fs.st_ino || post.st_uid!=fs.st_uid ||
            !S_ISREG(post.st_mode)) break;
        success=YES;
    } while (0);

    if (f>=0) close(f);
    if (d>=0) close(d);
    close(p);
    // Never recursively remove or otherwise clean up the fixture/Trash. Leave
    // our empty file or directory for manual review in this isolated account.
    fprintf(stderr,"Native fixture Trash check: %s. No cleanup fallback.\n",
        success?"observed same inode moved":"not confirmed");
    return success;
}
#endif
