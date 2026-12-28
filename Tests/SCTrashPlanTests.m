#import <Foundation/Foundation.h>
#import "SCTrashPlan.h"
#include <stdio.h>
#include <stdint.h>

static NSUInteger passed,failed;
static void Check(BOOL good,const char *expression,int line) {
    if (good) {passed++;return;}
    failed++; fprintf(stderr,"FAIL: SCTrashPlanTests.m:%d: %s\n",line,expression);
}
#define CHECK(...) Check((__VA_ARGS__),#__VA_ARGS__,__LINE__)

static void JournalOrderingFixture(void){
    NSMutableArray *order=[NSMutableArray array];
    NSDictionary *r=SCTrashTestJournalOrdering(^BOOL{
        [order addObject:@"pending"];return NO;
    },^SCTrashSyntheticResult{
        [order addObject:@"move"];return SCTrashSyntheticSucceeded;
    },^BOOL(SCTrashSyntheticResult result){
        (void)result;[order addObject:@"finish"];return YES;
    });
    CHECK([order isEqual:@[@"pending"]]);CHECK(![r[@"began"] boolValue]&&! [r[@"persisted"] boolValue]);
    [order removeAllObjects];
    r=SCTrashTestJournalOrdering(^BOOL{[order addObject:@"pending"];return YES;},
        ^SCTrashSyntheticResult{[order addObject:@"move"];return SCTrashSyntheticSucceeded;},
        ^BOOL(SCTrashSyntheticResult result){[order addObject:@"finish"];CHECK(result==SCTrashSyntheticSucceeded);return NO;});
    CHECK([order isEqual:@[@"pending",@"move",@"finish"]]);
    CHECK([r[@"began"] boolValue]&&! [r[@"persisted"] boolValue]&&[r[@"result"] integerValue]==SCTrashSyntheticUncertain);
    for(NSNumber *state in @[@(SCTrashSyntheticSucceeded),@(SCTrashSyntheticFailed),@(SCTrashSyntheticUncertain)]){
        [order removeAllObjects];
        r=SCTrashTestJournalOrdering(^BOOL{[order addObject:@"pending"];return YES;},
            ^SCTrashSyntheticResult{[order addObject:@"move"];return (SCTrashSyntheticResult)state.integerValue;},
            ^BOOL(SCTrashSyntheticResult result){[order addObject:@"finish"];CHECK(result==state.integerValue);return YES;});
        CHECK([order isEqual:@[@"pending",@"move",@"finish"]]);
        CHECK([r[@"persisted"] boolValue]&&[r[@"result"] isEqual:state]);
    }
    [order removeAllObjects];
    r=SCTrashTestJournalOrdering(^BOOL{[order addObject:@"pending"];return YES;},
        ^SCTrashSyntheticResult{[order addObject:@"move"];@throw [NSException exceptionWithName:@"fixture" reason:@"fixture" userInfo:nil];},
        ^BOOL(SCTrashSyntheticResult result){[order addObject:@"finish"];CHECK(result==SCTrashSyntheticUncertain);return YES;});
    CHECK([order isEqual:@[@"pending",@"move",@"finish"]]);
    CHECK([r[@"persisted"] boolValue]&&[r[@"result"] integerValue]==SCTrashSyntheticUncertain);
}
static NSMutableDictionary *Row(NSString *ident,NSString *name,NSUInteger inode,BOOL cache,NSUInteger age) {
    int64_t now=(int64_t)[NSDate date].timeIntervalSince1970;
    SCFileTimestamp time=SCFileTimestampMake(now-(int64_t)age*86400-30,0);
    SCFileIdentity *identity=[[SCFileIdentity alloc] initWithDeviceID:1 inode:inode
        ownerUID:501 mode:0100644 linkCount:1 logicalBytes:123 allocatedBytes:@4096
        modificationTime:time changeTime:time birthTime:time hasBirthTime:YES
        fileFlags:0 fileKind:SCFileKindRegular];
    NSString *dir=cache?@"Caches":@"Logs";
    return [@{@"id":ident,@"name":name,
        @"rule":cache?@"cache.fixture":@"logs.fixture",
        @"path":[NSString stringWithFormat:@"/__SysCleanSynthetic__/user/Library/%@/Example/%@",dir,name],
        @"category":cache?@"缓存":@"日志",@"status":@"可预览（只读）",
        @"risk":@"未知",@"detail":@"合成测试",@"preview":@YES,@"bytes":@123,
        @"modified":SCDateFromFileTimestamp(time),@"identity":identity} mutableCopy];
}

static NSSet *Select(NSArray *rows) {
    NSMutableSet *s=[NSMutableSet set];
    for(NSDictionary *r in rows) [s addObject:r[@"id"]];
    return [s copy];
}
static NSString *Code(NSArray *out,NSUInteger index) {
    return index<out.count?out[index][@"outcome"]:nil;
}
static BOOL NoRealMoves(NSArray *out) {
    for (NSDictionary *r in out) if ([r[@"movedBytes"] unsignedLongLongValue]!=0) return NO;
    return YES;
}

int main(void) {
    @autoreleasepool {
        NSMutableDictionary *a=Row(@"a",@"a.bin",10,YES,8);
        NSMutableDictionary *b=Row(@"b",@"b.log.old",11,NO,15);
        NSArray *rows=@[a,b];
        NSSet *selection=Select(rows);
        __block NSUInteger reviews=0,moves=0;
        __block BOOL valid=YES;
        SCTrashSyntheticReviewer review=^BOOL(NSDictionary *r,NSArray *p){
            (void)r;(void)p; reviews++;return valid;
        };
        SCTrashSyntheticMove move=^SCTrashSyntheticResult(NSDictionary *r) {
            (void)r; moves++;return SCTrashSyntheticSucceeded;
        };
        // Explicit selection, stable logical bytes and caller mutation never
        // alter the frozen target values. Production always blocks a test plan.
        NSDictionary *plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
        CHECK([plan[@"ready"] boolValue]); CHECK(![plan[@"canExecute"] boolValue]);
        CHECK([plan[@"targets"] count]==2); CHECK([plan[@"bytes"] integerValue]==246);
        CHECK(reviews==2);
        a[@"name"]=@"changed.bin";
        a[@"path"]=@"/some/forged/location";
        CHECK([plan[@"targets"][0][@"name"] isEqual:@"a.bin"]);
        CHECK([plan[@"targets"][0][@"path"] hasSuffix:@"/Example/a.bin"]);
        NSArray *out=SCTrashPerformPreview(plan,@[],[SCCancellationToken new]);
        CHECK([Code(out,0) isEqual:@"invalidPlan"]); CHECK(NoRealMoves(out));
        // Copy/mutation of a plan is not a valid authorization, nor is replay.
        NSMutableDictionary *fake=[plan mutableCopy];
        fake[@"canExecute"]=@YES;
        out=SCTrashSyntheticPerform(fake,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"invalidPlan"]); CHECK(!moves);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"simulatedSuccess"]); CHECK([Code(out,1) isEqual:@"simulatedSuccess"]);
        CHECK(moves==2); CHECK(reviews==4); CHECK(NoRealMoves(out));
        CHECK([out[0][@"simulatedBytes"] integerValue]==123);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"invalidPlan"]); CHECK(moves==2);
        a=Row(@"a",@"a.bin",10,YES,8); rows=@[a,b];

        // A fresh preview replaces an old one; explicit invalidation kills it.
        plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
        NSDictionary *newer=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"invalidPlan"]); CHECK(moves==2);
        SCTrashInvalidatePreview();
        out=SCTrashSyntheticPerform(newer,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"invalidPlan"]); CHECK(moves==2);

        // Partial scans, protection changes, protected paths, unknown ID,
        // duplicate identifier/identity and forged path never grant permission.
        NSUInteger before=reviews;
        plan=SCTrashSyntheticPreview(rows,selection,@[],YES,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK(reviews==before);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"partial"]); CHECK(NoRealMoves(out)); CHECK(moves==2);

        plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
        out=SCTrashSyntheticPerform(plan,@[@"rule:cache.fixture"],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"protectionsChanged"]); CHECK(NoRealMoves(out)); CHECK(moves==2);
        plan=SCTrashSyntheticPreview(rows,selection,@[@"bundle:ORG.EXAMPLE.FIXTURE"],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);
        plan=SCTrashSyntheticPreview(rows,selection,@[@"/__SysCleanSynthetic__/user/Library/Caches/Example/a.bin"],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==1);
        out=SCTrashSyntheticPerform(plan,plan[@"protections"],[SCCancellationToken new],review,move);
        CHECK(NoRealMoves(out)); CHECK(moves==2); CHECK([out count]==2);
        // A protected sibling does not protect the entire rule directory.
        NSDictionary *sibling=Row(@"sibling",@"sibling.bin",12,YES,8);
        plan=SCTrashSyntheticPreview(@[a,sibling],[NSSet setWithObject:@"sibling"],
            @[@"/__SysCleanSynthetic__/user/Library/Caches/Example/a.bin"],NO,review);
        CHECK([plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==1);
        plan=SCTrashSyntheticPreview(@[a,sibling],[NSSet setWithObject:@"sibling"],
            @[@"/__SysCleanSynthetic__/user/Library/Caches/Example"],NO,review);
        CHECK(![plan[@"ready"] boolValue]);

        SCCancellationToken *previewToken=[SCCancellationToken new];
        [previewToken cancel];
        plan=SCTrashSyntheticPreviewWithToken(rows,selection,@[],NO,previewToken,review);
        CHECK(![plan[@"ready"] boolValue]);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"invalidPlan"]);
        previewToken=[SCCancellationToken new];
        SCCancellationToken *reviewToken=previewToken;
        plan=SCTrashSyntheticPreviewWithToken(rows,selection,@[],NO,previewToken,
            ^BOOL(NSDictionary *r,NSArray *p){ (void)r; (void)p; [reviewToken cancel]; return YES; });
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"invalidPlan"]);
        plan=SCTrashSyntheticPreview(rows,selection,@[@"unknown-protection"],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);
        plan=SCTrashSyntheticPreview(rows,selection,@[@"bundle:bad/path"],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);
        plan=SCTrashSyntheticPreview(rows,[NSSet setWithObject:@"absent"],@[],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);

        plan=SCTrashSyntheticPreview(@[a,a], [NSSet setWithObject:@"a"],@[],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);
        NSDictionary *sameInode=Row(@"c",@"c.bin",10,YES,8);
        plan=SCTrashSyntheticPreview(@[a,sameInode],Select(@[a,sameInode]),@[],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==1);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK(moves==2); CHECK(NoRealMoves(out));

        a[@"path"]=@"/__SysCleanSynthetic__/user/Documents/secret";
        plan=SCTrashSyntheticPreview(@[a],Select(@[a]),@[],NO,review);
        CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);
        CHECK([plan[@"skipped"][0][@"path"] length]==0);
        a=Row(@"a",@"a.bin",10,YES,8); rows=@[a,b];
        NSMutableDictionary *tooNew=Row(@"new",@"new.bin",22,YES,0);
        NSMutableDictionary *plainLog=Row(@"log",@"current.log",23,NO,30);
        for (NSDictionary *bad in @[tooNew,plainLog]) {
            plan=SCTrashSyntheticPreview(@[bad],Select(@[bad]),@[],NO,review);
            CHECK(![plan[@"ready"] boolValue]); CHECK([plan[@"targets"] count]==0);
        }
        // Stale filesystem identity at perform time cannot trigger adapter.
        plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
        valid=NO;
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,move);
        CHECK([Code(out,0) isEqual:@"stale"]); CHECK([Code(out,1) isEqual:@"stale"]);
        CHECK(NoRealMoves(out)); CHECK(moves==2);
        valid=YES;

        // Cancellation before or during revalidation must skip all not-yet-moved entries.
        plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
        SCCancellationToken *token=[SCCancellationToken new];[token cancel];
        out=SCTrashSyntheticPerform(plan,@[],token,review,move);
        CHECK([Code(out,0) isEqual:@"cancelled"]); CHECK([Code(out,1) isEqual:@"cancelled"]); CHECK(moves==2);
        plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
        SCCancellationToken *during=[SCCancellationToken new];
        out=SCTrashSyntheticPerform(plan,@[],during,^BOOL(NSDictionary *r,NSArray *p){
            (void)r;(void)p;[during cancel];return YES;
        },move);
        CHECK([Code(out,0) isEqual:@"cancelled"]); CHECK([Code(out,1) isEqual:@"cancelled"]); CHECK(moves==2);

        // A confirmed failure allows the next item. Uncertainty stops the plan.
        for (NSNumber *result in @[@(SCTrashSyntheticFailed),@(SCTrashSyntheticUncertain)]) {
            plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
            __block NSInteger attempts=0;
            out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,
                ^SCTrashSyntheticResult(NSDictionary *r){
                    (void)r;attempts++;return (SCTrashSyntheticResult)result.integerValue;
                });
            BOOL uncertain=result.integerValue==SCTrashSyntheticUncertain;
            CHECK(attempts==(uncertain?1:2));
            CHECK([Code(out,1) isEqual:(uncertain?@"stopped":@"simulatedFailure")]);CHECK(NoRealMoves(out));
            if (result.integerValue==SCTrashSyntheticFailed) CHECK([Code(out,0) isEqual:@"simulatedFailure"]);
            else CHECK([Code(out,0) isEqual:@"simulatedUncertain"]);
        }

        // Duplicate groups must retain a verified unselected distinct file.
        NSMutableDictionary *dupe=Row(@"dupe",@"dupe.bin",40,YES,8);
        NSMutableDictionary *keep=Row(@"keep",@"keep.bin",41,YES,8);
        dupe[@"duplicateGroup"] = @"group-1"; keep[@"duplicateGroup"] = @"group-1";
        NSSet *onlyDupe=[NSSet setWithObject:@"dupe"];
        NSArray *duplicateRows=@[dupe,keep];
        NSArray *keepProtection=@[keep[@"path"]];
        plan=SCTrashSyntheticPreview(duplicateRows,onlyDupe,keepProtection,NO,review);
        CHECK([plan[@"ready"] boolValue]);
        __block BOOL keepValid=YES;
        SCTrashSyntheticReviewer duplicateReview=^BOOL(NSDictionary *r,NSArray *p) {
            (void)p; return ![r[@"id"] isEqual:@"keep"] || keepValid;
        };
        plan=SCTrashSyntheticPreview(duplicateRows,onlyDupe,@[],NO,duplicateReview);
        CHECK([plan[@"ready"] boolValue]);
        keepValid=NO;
        __block NSUInteger duplicateMoves=0;
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],duplicateReview,
            ^SCTrashSyntheticResult(NSDictionary *r) { (void)r; duplicateMoves++; return SCTrashSyntheticSucceeded; });
        CHECK([Code(out,0) isEqual:@"missingRetained"]); CHECK(duplicateMoves==0);
        plan=SCTrashSyntheticPreview(duplicateRows,onlyDupe,@[],NO,duplicateReview);
        CHECK(![plan[@"ready"] boolValue]);
        keepValid=YES;
        plan=SCTrashSyntheticPreview(duplicateRows,Select(duplicateRows),@[],NO,duplicateReview);
        CHECK(![plan[@"ready"] boolValue]);
        NSMutableDictionary *alias=Row(@"alias",@"alias.bin",40,YES,8);
        alias[@"duplicateGroup"] = @"group-1";
        plan=SCTrashSyntheticPreview(@[dupe,alias],onlyDupe,@[],NO,duplicateReview);
        CHECK(![plan[@"ready"] boolValue]);
        plan=SCTrashSyntheticPreview(duplicateRows,onlyDupe,@[],NO,duplicateReview);
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],duplicateReview,
            ^SCTrashSyntheticResult(NSDictionary *r) { (void)r; duplicateMoves++; return SCTrashSyntheticSucceeded; });
        CHECK([Code(out,0) isEqual:@"simulatedSuccess"]); CHECK(duplicateMoves==1);

        NSMutableDictionary *dupe2=Row(@"dupe2",@"dupe2.bin",42,YES,8);
        dupe2[@"duplicateGroup"] = @"group-1";
        plan=SCTrashSyntheticPreview(@[dupe,dupe2,keep],
            [NSSet setWithArray:@[@"dupe",@"dupe2"]],@[],NO,duplicateReview);
        CHECK([plan[@"ready"] boolValue]); duplicateMoves=0;
        out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],duplicateReview,
            ^SCTrashSyntheticResult(NSDictionary *r) {
                (void)r; duplicateMoves++; keepValid=NO; return SCTrashSyntheticSucceeded;
            });
        CHECK(duplicateMoves==1); CHECK([Code(out,1) isEqual:@"missingRetained"]);

        // A real entry point never accepts forged synthetic path/rules or
        // invokes the injected adapter. It only sees the fixed production rules.
        NSDictionary *prod=SCTrashPreview(@[Row(@"forged",@"fake.bin",123,YES,15)],
            [NSSet setWithObject:@"forged"],@[],YES);
        CHECK(![prod[@"ready"] boolValue]);
        out=SCTrashPerformPreview(prod,@[],[SCCancellationToken new]);
        CHECK(NoRealMoves(out)); CHECK(moves==2);
        JournalOrderingFixture();
        const char *scope="synthetic suite, no native trash calls";
        printf("SCTrashPlanTests: %lu passed, %lu failed (%s)\n",
            (unsigned long)passed,(unsigned long)failed,scope);
    }
    return failed?1:0;
}
