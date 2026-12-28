#import "SCLocalization.h"
#import <Foundation/Foundation.h>
#import "SCTrashPlan.h"
#import "SCMetadataAnalyzer.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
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
        @"category":cache?SCCategoryCache:SCCategoryLog,@"status":SCL(@"execution.previewable.read.only"),
        @"risk":SCL(@"common.unknown"),@"detail":@"合成测试",@"preview":@YES,@"bytes":@123,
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


#ifdef SC_METADATA_TESTING
static void VerifiedSurvivorFixture(void) {
    // This fixture is created fresh under the OS-provided local temporary
    // directory, never an arbitrary supplied path; no actual native Trash.
    char temp[PATH_MAX],canonical[PATH_MAX],fixture[PATH_MAX];
    size_t n=confstr(_CS_DARWIN_USER_TEMP_DIR,temp,sizeof temp);
    if(n<=1||n>sizeof temp||!realpath(temp,canonical)){CHECK(NO);return;}
    int len=snprintf(fixture,sizeof fixture,"%s/sysclean-verified-plan-XXXXXX",canonical);
    if(len<=0||(size_t)len>=sizeof fixture||!mkdtemp(fixture)){CHECK(NO);return;}
    int root=open(fixture,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(root<0){CHECK(NO);return;}
    struct stat rootIdentity;
    if(fstat(root,&rootIdentity)!=0||rootIdentity.st_uid!=getuid()||
        (rootIdentity.st_mode&0777)!=0700||mkdirat(root,"Documents",0700)!=0){CHECK(NO);close(root);return;}
    int docs=openat(root,"Documents",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(docs<0){CHECK(NO);close(root);return;}
    int files[3]={-1,-1,-1};const char *names[]={"a.bin","b.bin","c.bin"};BOOL setup=YES;
    for(NSUInteger i=0;i<3;i++){
        files[i]=openat(docs,names[i],O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_WRONLY,0600);
        if(files[i]<0||write(files[i],"fixture",7)!=7){setup=NO;break;}
    }
    if(setup){
        NSString *home=[NSString stringWithUTF8String:fixture];
        NSURL *url=[NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents"] isDirectory:YES];
        NSDictionary *scan=SCMetadataTestVerifiedDuplicates(url,home,[SCCancellationToken new],0,YES,^(NSString *m){(void)m;});
        NSArray *rows=scan[@"rows"];CHECK(rows.count==3);CHECK(![scan[@"partial"] boolValue]);
        if(rows.count==3){
            NSMutableDictionary *named=[NSMutableDictionary dictionary];
            for(NSDictionary *r in rows)named[r[@"name"]]=r;
            NSDictionary *a=named[@"a.bin"],*b=named[@"b.bin"],*c=named[@"c.bin"];
            __block NSUInteger attempts=0;
            SCTrashSyntheticMove move=^SCTrashSyntheticResult(NSDictionary *r){(void)r;attempts++;return SCTrashSyntheticSucceeded;};
            NSDictionary *plan=SCTrashTestBroadPreview(rows,Select(rows),@[],NO);
            CHECK(![plan[@"ready"] boolValue]);CHECK(![plan[@"canExecute"] boolValue]);
            NSArray *out=SCTrashTestBroadPerform(plan,@[],[SCCancellationToken new],move);
            CHECK(!attempts&&NoRealMoves(out));CHECK([Code(out,0) isEqual:@"noSurvivor"]);

            NSSet *two=Select(@[a,b]);
            plan=SCTrashTestBroadPreview(rows,two,@[],NO);
            CHECK([plan[@"ready"] boolValue]&&[plan[@"canExecute"] boolValue]);
            CHECK(plan[@"survivors"][a[@"id"]]==c&&plan[@"survivors"][b[@"id"]]==c);
            out=SCTrashTestBroadPerform(plan,@[],[SCCancellationToken new],move);
            CHECK(attempts==2&&NoRealMoves(out));CHECK([Code(out,0) isEqual:@"simulatedSuccess"]);
            out=SCTrashTestBroadPerform(plan,@[],[SCCancellationToken new],move);
            CHECK(attempts==2&&[Code(out,0) isEqual:@"invalidPlan"]);

            plan=SCTrashTestBroadPreview(rows,two,@[],YES);
            CHECK(![plan[@"ready"] boolValue]);CHECK(![plan[@"canExecute"] boolValue]);
            plan=SCTrashTestBroadPreview(rows,two,@[@"ext:bin"],NO);
            CHECK(![plan[@"ready"] boolValue]);CHECK(![plan[@"canExecute"] boolValue]);

            NSMutableDictionary *forged=[a mutableCopy];
            plan=SCTrashTestBroadPreview(@[forged,b,c],Select(@[forged]),@[],NO);
            CHECK(![plan[@"ready"] boolValue]);CHECK(![plan[@"canExecute"] boolValue]);

            // Even if the app entry is accidentally called from this test
            // binary, real native moves are compiled out.
            plan=SCTrashTestBroadPreview(rows,two,@[],NO);
            CHECK([plan[@"ready"] boolValue]&&[plan[@"canExecute"] boolValue]);
            out=SCTrashPerformPreview(plan,@[],[SCCancellationToken new]);
            CHECK(NoRealMoves(out));CHECK([Code(out,0) isEqual:@"blocked"]);

            plan=SCTrashTestBroadPreview(rows,two,@[],NO);
            CHECK([plan[@"ready"] boolValue]);
            CHECK(ftruncate(files[2],8)==0); // only our own fixture survivor
            out=SCTrashTestBroadPerform(plan,@[],[SCCancellationToken new],move);
            CHECK(attempts==2&&NoRealMoves(out));CHECK([Code(out,0) isEqual:@"noSurvivor"]);
            struct stat st;for(NSUInteger i=0;i<3;i++)
                CHECK(fstatat(docs,names[i],&st,AT_SYMLINK_NOFOLLOW)==0&&S_ISREG(st.st_mode));
        }
    }else CHECK(NO);
    for(NSUInteger i=0;i<3;i++)if(files[i]>=0)close(files[i]);
    close(docs);close(root);
    fprintf(stderr,"Private verified-plan synthetic fixture retained.\n");
}
#endif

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

        // Fail/uncertain results never retry or permanently delete and stop
        // the remaining mock operations. Zero actual moved bytes even on success.
        for (NSNumber *result in @[@(SCTrashSyntheticFailed),@(SCTrashSyntheticUncertain)]) {
            plan=SCTrashSyntheticPreview(rows,selection,@[],NO,review);
            __block NSInteger attempts=0;
            out=SCTrashSyntheticPerform(plan,@[],[SCCancellationToken new],review,
                ^SCTrashSyntheticResult(NSDictionary *r){
                    (void)r;attempts++;return (SCTrashSyntheticResult)result.integerValue;
                });
            CHECK(attempts==1);CHECK([Code(out,1) isEqual:@"stopped"]);CHECK(NoRealMoves(out));
            if (result.integerValue==SCTrashSyntheticFailed) CHECK([Code(out,0) isEqual:@"simulatedFailure"]);
            else CHECK([Code(out,0) isEqual:@"simulatedUncertain"]);
        }

        // A real entry point never accepts forged synthetic path/rules or
        // invokes the injected adapter. It only sees the fixed production rules.
        NSDictionary *prod=SCTrashPreview(@[Row(@"forged",@"fake.bin",123,YES,15)],
            [NSSet setWithObject:@"forged"],@[],YES);
        CHECK(![prod[@"ready"] boolValue]);
        out=SCTrashPerformPreview(prod,@[],[SCCancellationToken new]);
        CHECK(NoRealMoves(out)); CHECK(moves==2);
        JournalOrderingFixture();
#ifdef SC_METADATA_TESTING
        VerifiedSurvivorFixture();
#endif
#ifdef SC_TRASH_NATIVE_FIXTURE_TEST
        CHECK(SCTrashNativeFixtureTest());
        const char *scope="includes deliberately isolated native synthetic fixture experiment";
#else
        const char *scope="synthetic suite, no native trash calls";
#endif
        printf("SCTrashPlanTests: %lu passed, %lu failed (%s)\n",
            (unsigned long)passed,(unsigned long)failed,scope);
    }
    return failed?1:0;
}
