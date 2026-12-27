#import "SCLocalization.h"
#import "SCTrashPlan.h"
#import "SCScanEngine.h"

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
        } else if ([value hasPrefix:@"bundle:"] || [value hasPrefix:@"rule:"]) {
            NSString *ident=[value substringFromIndex:[value rangeOfString:@":"].location+1];
            NSCharacterSet *valid=[NSCharacterSet characterSetWithCharactersInString:
                @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
            if (!ident.length || [ident rangeOfCharacterFromSet:valid.invertedSet].location!=NSNotFound)
                return nil;
        } else return nil;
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
    if (IsProtected(dir,rule,protections)) {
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
            NSDictionary *frozen=FreezeRow(byID[itemID],home,uid,rules,safeProtections,&message);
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
    BOOL ready=valid&&!partial&&chosen.count>0&&skipped.count==0&&targets.count==chosen.count;
    NSString *detail=ready?SCL(@"execution.the.selected.items.were.reviewed.actual.movement"):
        SCL(@"execution.a.complete.valid.cleanup.plan.could.not");
    NSDictionary *plan=@{@"planID":NSUUID.UUID.UUIDString,@"created":[NSDate date],
        @"selectedCount":@([selected isKindOfClass:NSSet.class]?selected.count:0),
        @"targets":[targets copy],@"skipped":[skipped copy],@"ready":@(ready),
        @"canExecute":@NO,@"detail":detail,@"bytes":@(bytes),@"partial":@(partial),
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
        SCReviewedRules(),^BOOL(NSDictionary *r,NSArray *p){return SCScanRowCanReveal(r,p);},NO);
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
        NSDictionary *frozen=FreezeRow(row,home,uid,rules,p,&message);
        if (!frozen || !reviewer(frozen,p)) {
            [out addObject:Outcome(row,nil,@"stale",SCL(@"execution.skipped"),
                frozen?SCL(@"execution.pre.operation.path.identity.or.rule.verification"):message,0)];continue;
        }
        if (token.cancelled || !SameGeneration(epoch)) {
            [out addObject:Outcome(row,nil,@"cancelled",SCL(@"execution.canceled"),SCL(@"execution.cancellation.or.plan.invalidation.was.detected.after"),0)];continue;
        }
#ifdef SC_TRASH_TESTING
        if (synthetic && move) {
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
            if (result!=SCTrashSyntheticSucceeded) {
                blocked=SCL(@"execution.the.prior.operation.failed.or.had.an");
                blockedCode=@"stopped";
            }
            continue;
        }
#else
        (void)move;
#endif
        // True activity evidence (including helper processes) and the native
        // pathname API's verification-to-use race remain unresolved. Do not
        // convert a scan or preview into permission, even with user confirmation.
        [out addObject:Outcome(row,nil,@"blocked",SCL(@"execution.not.moved"),
            SCL(@"execution.independent.evidence.for.app.background.inactivity.and"),0)];
    }
    if (!out.count) [out addObject:Outcome(nil,nil,@"noSelection",SCL(@"execution.not.moved"),
        SCL(@"execution.there.are.no.complete.selected.reviewable.targets"),0)];
    return [out copy];
}

NSArray<NSDictionary *> *SCTrashPerformPreview(NSDictionary *plan,NSArray<NSString *> *currentProtections,
    SCCancellationToken *token) {
    return PerformInternal(plan,currentProtections,token,SCCurrentHome(),getuid(),SCReviewedRules(),
        ^BOOL(NSDictionary *r,NSArray *p){return SCScanRowCanReveal(r,p);},NO,nil);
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
