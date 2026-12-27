#import "SCReadOnlyWalker.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifdef SC_WALKER_SYNTHETIC_TEST
int SCWalkSyntheticFault=0;
#endif
static int failed;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); ++failed; } } while (0)
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"SETUP line %d: %s\n",__LINE__,#x); ++failed; return; } } while (0)

static const int directoryFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
static const char unicodeName[]="\xe4\xb8\xad.bin";

// Only this test process creates this fixture. No path parameter,
// environment override, general recursive cleanup or link traversal.
static int tmp=-1, box=-1, root=-1, app=-1, cache=-1, nested=-1;
static char leaf[80];
static BOOL movedCache=NO, movedRoot=NO;

static BOOL sameBinding(int parent, const char *name, int fd) {
    struct stat a,b;
    return fd>=0 && fstat(fd,&a)==0 &&
        fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)==0 &&
        S_ISDIR(a.st_mode) && S_ISDIR(b.st_mode) &&
        a.st_dev==b.st_dev && a.st_ino==b.st_ino &&
        b.st_uid==geteuid();
}

static int newDir(int parent, const char *name) {
    if (mkdirat(parent,name,0700)!=0) return -1;
    int fd=openat(parent,name,directoryFlags);
    struct stat p,d;
    if (!sameBinding(parent,name,fd) || fstat(parent,&p)!=0 ||
        fstat(fd,&d)!=0 || p.st_dev!=d.st_dev || (d.st_mode&0077)) {
        if (fd>=0) close(fd);
        return -1;
    }
    return fd;
}

static BOOL newFile(int dir, const char *name) {
    int fd=openat(dir,name,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return NO;
    BOOL ok=write(fd,"abc",3)==3;
    return close(fd)==0 && ok;
}

static void setup(void) {
    REQUIRE(getuid()==geteuid() && geteuid()!=0);
    char path[PATH_MAX];
    size_t len=confstr(_CS_DARWIN_USER_TEMP_DIR,path,sizeof path);
    REQUIRE(len>1 && len<=sizeof path && path[0]=='/');
    while (len>2 && path[len-2]=='/') path[--len-1]=0;
    tmp=open(path,directoryFlags);
    struct stat st;
    struct statfs v;
    REQUIRE(tmp>=0 && fstat(tmp,&st)==0 && st.st_uid==geteuid());
    REQUIRE(!(st.st_mode&0022) && fstatfs(tmp,&v)==0 && (v.f_flags&MNT_LOCAL));
    snprintf(leaf,sizeof leaf,"sysclean-%08x%08x%08x%08x",
        arc4random(),arc4random(),arc4random(),arc4random());
    box=newDir(tmp,leaf);
    REQUIRE(box>=0);
    root=newDir(box,"Caches");
    REQUIRE(root>=0);
    app=newDir(root,"App");
    REQUIRE(app>=0);
    cache=newDir(app,"Cache");
    REQUIRE(cache>=0);
    nested=newDir(cache,"Sub");
    REQUIRE(nested>=0);
    REQUIRE(newFile(cache,"ok.bin"));
    REQUIRE(newFile(nested,"child.bin"));
    REQUIRE(newFile(cache,"Private"));
    REQUIRE(newFile(cache,"UserHold"));
    REQUIRE(newFile(cache,"pairA"));
    REQUIRE(linkat(cache,"pairA",cache,"pairB",0)==0);
    REQUIRE(newFile(cache,unicodeName));
    REQUIRE(newFile(cache,"bad:name"));
    REQUIRE(symlinkat("ok.bin",cache,"alias")==0);
    REQUIRE(symlinkat("..",cache,"loop")==0);
    REQUIRE(symlinkat("Cache",app,"AliasDir")==0);

    REQUIRE(newFile(app,"CacheBackup"));
}

// No production code references these routines. Only fixed fixture names
// are unlinked. Unexpected names are left behind; no recursive fallback.
static void eraseFixtureName(int fd, const char *name) {
    if (unlinkat(fd,name,0)!=0 && errno!=ENOENT) {
        fprintf(stderr,"fixture cleanup failed: %s\n",name);
        ++failed;
    }
}

static void finishDir(int parent, const char *name, int fd) {
    if (fd<0) return;
    CHECK(sameBinding(parent,name,fd) && unlinkat(parent,name,AT_REMOVEDIR)==0);
    close(fd);
}

static void cleanup(void) {
    if (box<0) { if (tmp>=0) close(tmp); return; }
    const char *r=movedRoot ? "SavedCaches" : "Caches";
    const char *c=movedCache ? "SavedCache" : "Cache";
    // Refuse to clean if any pinned directory has been rebound.
    if (!sameBinding(tmp,leaf,box) ||
        (root>=0 && !sameBinding(box,r,root)) ||
        (app>=0 && !sameBinding(root,"App",app)) ||
        (cache>=0 && !sameBinding(app,c,cache)) ||
        (nested>=0 && !sameBinding(cache,"Sub",nested))) {
        fprintf(stderr,"Fixture binding changed; refusing cleanup\n");
        ++failed;
        return;
    }
    if (nested>=0) eraseFixtureName(nested,"child.bin");
    finishDir(cache,"Sub",nested);
    if (cache>=0) {
        const char *names[]={"ok.bin","Private","UserHold","pairA","pairB",
            unicodeName,"bad:name","alias","loop","late"};
        for (size_t i=0;i<sizeof names/sizeof names[0];++i) eraseFixtureName(cache,names[i]);
    }
    finishDir(app,c,cache);
    if (app>=0) {
        eraseFixtureName(app,"AliasDir");
        eraseFixtureName(app,"CacheBackup");
    }
    finishDir(root,"App",app);
    finishDir(box,r,root);
    finishDir(tmp,leaf,box);
    close(tmp);
}

static NSArray *dirs(void) {
    return @[@[@"App",@"Cache"],@[@"App",@"Cache",@"Sub"]];
}
static SCReadOnlyWalker *make(int rootFD, NSString *key, NSArray *allowed,
    NSArray *base, SCProtectionEvidence b, NSArray *user, SCProtectionEvidence u,
    NSError **error) {
    return [[SCReadOnlyWalker alloc] initWithParentFD:box rootFD:rootFD
        rootID:key registeredDirectories:allowed builtInProtections:base
        builtInEvidence:b userProtections:user userEvidence:u error:error];
}
static NSArray *basePaths(void) { return @[@[@"App",@"Cache",@"Private"]]; }
static NSArray *userPaths(void) { return @[@[@"App",@"Cache",@"UserHold"]]; }
static SCReadOnlyWalker *walker(NSArray *paths) {
    NSError *e=nil;
    SCReadOnlyWalker *w=make(root,SCPathRootUserCaches,paths,basePaths(),
        SCProtectionEvidenceVerified,userPaths(),SCProtectionEvidenceVerified,&e);
    if (!w) fprintf(stderr,"walker init failed: %s\n",e.description.UTF8String);
    return w;
}

@interface FakeToken : SCCancellationToken
@end
@implementation FakeToken
- (BOOL)isCancelled { return NO; }
@end

static void tests(void) {
    SCProtectionEvidence yes=SCProtectionEvidenceVerified, no=SCProtectionEvidenceUnknown;
    NSString *key=SCPathRootUserCaches;
    NSError *e=nil;
    CHECK(!make(root,key,dirs(),basePaths(),no,userPaths(),yes,&e));
    CHECK([e.userInfo[SCErrorReasonKey] integerValue]==SCReasonProtectionUnavailable);
    CHECK(!make(root,key,dirs(),basePaths(),yes,@[],no,NULL));
    CHECK(!make(root,key,dirs(),@[],yes,@[],yes,NULL));
    CHECK(make(root,key,dirs(),basePaths(),yes,@[],yes,NULL)!=nil);
    CHECK(!make(root,@"other",dirs(),basePaths(),yes,@[],yes,NULL));
    CHECK(!make(app,key,dirs(),basePaths(),yes,@[],yes,NULL));
    CHECK(!make(root,SCPathRootUserLogs,dirs(),basePaths(),yes,@[],yes,NULL));
    CHECK(!make(root,key,dirs(),@[@[@"App"]],yes,@[],yes,NULL));
    unichar nul[]={'a',0,'b'};
    for (NSString *s in @[@"",@".",@"..",@"a/b",@"/",@"a\\b",@"中文",
            [NSString stringWithCharacters:nul length:3]]) {
        CHECK(!make(root,key,@[@[@"App",s]],basePaths(),yes,@[],yes,NULL));
    }
    void (^quiet)(NSString *,SCScanIssue *)=^(NSString *label, SCScanIssue *issue) {
        CHECK(label.length>0 && issue.message.length>0);
    };
    NSMutableString *name=[NSMutableString stringWithString:@"Cache"];
    NSMutableArray *input=[@[@[@"App",name],@[@"App",name,@"Sub"]] mutableCopy];
    SCReadOnlyWalker *w=walker(input);
    REQUIRE(w);
    [name setString:@"CacheBackup"];
    [input removeAllObjects];
    NSMutableDictionary *reasons=[NSMutableDictionary dictionary];
    __block NSUInteger bad=0;
    e=nil;
    NSDictionary *result=[w walkWithToken:[SCCancellationToken new]
        onSkip:^(NSString *label,SCScanIssue *issue) {
            reasons[label]=@(issue.reasonCode);
            if (issue.reasonCode==SCReasonInvalidPath) ++bad;
        } error:&e];
    if (!result) fprintf(stderr,"walk failed: %s\n",e.description.UTF8String);
    CHECK(result.count==2 && !e);
    SCFileIdentity *file=result[@[@"App",@"Cache",@"ok.bin"]];
    CHECK(file && file.logicalBytes==3 && file.linkCount==1);
    CHECK([file isMemberOfClass:SCFileIdentity.class]);
    CHECK((result[@[@"App",@"Cache",@"Sub",@"child.bin"]]!=nil));
    CHECK([reasons[@"App/Cache/alias"] integerValue]==SCReasonSymbolicLink);
    CHECK([reasons[@"App/Cache/loop"] integerValue]==SCReasonSymbolicLink);
    CHECK([reasons[@"App/Cache/pairA"] integerValue]==SCReasonHardLink);
    CHECK([reasons[@"App/Cache/pairB"] integerValue]==SCReasonHardLink);
    CHECK([reasons[@"App/Cache/Private"] integerValue]==SCReasonProtectedPath);
    CHECK([reasons[@"App/Cache/UserHold"] integerValue]==SCReasonProtectedPath);

    CHECK([reasons[@"App/CacheBackup"] integerValue]==SCReasonUnknownRule);
    CHECK(bad>=2);
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    CHECK(e.code==SCErrorInvalidState);
    CHECK(sameBinding(box,"Caches",root)); // borrowed handles remain usable

    w=walker(@[@[@"App",@"AliasDir"]]);
    REQUIRE(w);
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    CHECK([e.userInfo[SCErrorReasonKey] integerValue]==SCReasonSymbolicLink);
    w=walker(@[@[@"App",@"cache"]]);
    REQUIRE(w);
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    w=walker(dirs());
    REQUIRE(w);
    CHECK(![w walkWithToken:[FakeToken new] onSkip:quiet error:&e]);
    SCCancellationToken *cancel=[SCCancellationToken new];
    [cancel cancel];
    w=walker(dirs());
    REQUIRE(w);
    CHECK(![w walkWithToken:cancel onSkip:quiet error:&e]);
    CHECK(e.code==SCErrorCancelled);

#ifdef SC_WALKER_SYNTHETIC_TEST
    // mkfifoat is unavailable on Catalina. Simulate only the mode bits
    // of a special file on a test-local observation of ok.bin.
    w=walker(dirs());
    REQUIRE(w);
    SCWalkSyntheticFault=3;
    __block BOOL sawFIFO=NO;
    NSDictionary *special=[w walkWithToken:[SCCancellationToken new]
        onSkip:^(NSString *s,SCScanIssue *issue) {
            if ([s isEqualToString:@"App/Cache/ok.bin"] &&
                issue.reasonCode==SCReasonUnsupportedFileType) sawFIFO=YES;
        } error:NULL];
    SCWalkSyntheticFault=0;
    CHECK(sawFIFO && special.count==1);
    for (int fault=1;fault<=2;++fault) {
        w=walker(dirs());
        REQUIRE(w);
        SCWalkSyntheticFault=fault;
        e=nil;
        CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
        SCWalkSyntheticFault=0;
        CHECK([e.userInfo[SCErrorReasonKey] integerValue]==
            (fault==1 ? SCReasonCrossVolume : SCReasonIdentityChanged));
    }
#endif

    // Force a directory modification while its descriptor is pinned.
    w=walker(dirs());
    REQUIRE(w);
    __block BOOL changed=NO;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:^(NSString *s,SCScanIssue *issue) {
        (void)issue;
        if (!changed && [s isEqualToString:@"App/Cache/Private"])
            changed=newFile(cache,"late");
    } error:&e]);
    CHECK(changed && [e.userInfo[SCErrorReasonKey] integerValue]==SCReasonParentChanged);

    // Rename only within this fixture. Do not restore by following any link.
    w=walker(dirs());
    REQUIRE(w);
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:^(NSString *s,SCScanIssue *issue) {
        (void)issue;
        if (!movedCache && [s isEqualToString:@"App/Cache/Private"])
            movedCache=renameat(app,"Cache",app,"SavedCache")==0;
    } error:&e]);
    CHECK(movedCache && [e.userInfo[SCErrorReasonKey] integerValue]==SCReasonParentChanged);
    w=walker(dirs());
    REQUIRE(w);
    movedRoot=renameat(box,"Caches",box,"SavedCaches")==0;
    REQUIRE(movedRoot);
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    CHECK([e.userInfo[SCErrorReasonKey] integerValue]==SCReasonParentChanged);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc!=1) { fprintf(stderr,"No arguments accepted\n"); return 2; }
    @autoreleasepool {
        @try {
            setup();
            if (!failed) tests();
        } @finally {
            cleanup();
        }
    }
    printf("Failures: %d\n",failed);
    return failed ? 1 : 0;
}
