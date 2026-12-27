#import "SCLocalization.h"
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
#include <dirent.h>

#ifdef SC_WALKER_SYNTHETIC_TEST
int SCWalkSyntheticFault=0;
#endif
static int failed;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); ++failed; } } while (0)
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"SETUP line %d: %s\n",__LINE__,#x); ++failed; return; } } while (0)

static const int directoryFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
static const char unicodeName[]="\xe4\xb8\xad.bin";
static const char controlName[]="control\x01.bin";

// Only this test process creates this fixture. No path parameter,
// environment override, general recursive cleanup or link traversal.
static int tmp=-1, box=-1, root=-1, app=-1, cache=-1, nested=-1;
static char leaf[80];
static BOOL movedCache=NO, movedRoot=NO;
static struct stat originalOK;

static BOOL sameBinding(int parent, const char *name, int fd) {
    struct stat a,b;
    return fd>=0 && fstat(fd,&a)==0 &&
        fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)==0 &&
        S_ISDIR(a.st_mode) && S_ISDIR(b.st_mode) &&
        a.st_dev==b.st_dev && a.st_ino==b.st_ino &&
        b.st_uid==geteuid();
}

static int newDir(int parent, const char *name) {
    struct stat before;
    if (fstat(parent,&before)<0 || !S_ISDIR(before.st_mode) ||
        before.st_uid!=geteuid() || (before.st_mode&0022)) return -1;
    if (mkdirat(parent,name,0700)!=0) return -1;
    int fd=openat(parent,name,directoryFlags);
    struct stat p,d;
    if (!sameBinding(parent,name,fd) || fstat(parent,&p)!=0 ||
        fstat(fd,&d)!=0 || p.st_dev!=d.st_dev || (d.st_mode&0077) ||
        p.st_dev!=before.st_dev || p.st_ino!=before.st_ino ||
        p.st_uid!=before.st_uid || p.st_mode!=before.st_mode) {
        if (fd>=0) close(fd);
        return -1;
    }
    return fd;
}

static BOOL newFileWithIdentity(int dir, const char *name, struct stat *identity) {
    int fd=openat(dir,name,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return NO;
    BOOL ok=write(fd,"abc",3)==3;
    if (identity && fstat(fd,identity)<0) ok=NO;
    return close(fd)==0 && ok;
}
static BOOL newFile(int dir, const char *name) { return newFileWithIdentity(dir,name,NULL); }

static void setup(void) {
    movedCache=NO; movedRoot=NO;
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
    REQUIRE(newFileWithIdentity(cache,"ok.bin",&originalOK));
    REQUIRE(newFile(nested,"child.bin"));
    REQUIRE(newFile(cache,"Private"));
    REQUIRE(newFile(cache,"UserHold"));
    REQUIRE(newFile(cache,"pairA"));
    REQUIRE(linkat(cache,"pairA",cache,"pairB",0)==0);
    REQUIRE(newFile(cache,unicodeName));
    REQUIRE(newFile(cache,"bad:name"));
    REQUIRE(newFile(cache,controlName));
    REQUIRE(symlinkat("ok.bin",cache,"alias")==0);
    REQUIRE(symlinkat("..",cache,"loop")==0);
    REQUIRE(symlinkat("Cache",app,"AliasDir")==0);

    int protectedDir=newDir(nested,"Shield");
    REQUIRE(protectedDir>=0);
    BOOL madeProtected=newFile(protectedDir,"secret-fixture.bin");
    BOOL closedProtected=close(protectedDir)==0;
    REQUIRE(madeProtected && closedProtected);

    REQUIRE(newFile(app,"CacheBackup"));
}

// Strict mode: retain the private synthetic fixture rather than race on unlinkat.
// No test recursively deletes paths or unlinks any name after a separate check.
static void cleanup(void) {
    for (int fdIndex=0; fdIndex<6; ++fdIndex) {
        int fds[]={nested,cache,app,root,box,tmp};
        if (fds[fdIndex]>=0) CHECK(close(fds[fdIndex])==0);
    }
    if (box>=0) fprintf(stderr,"Private synthetic fixture retained: %s\n",leaf);
    tmp=box=root=app=cache=nested=-1;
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
static NSArray *basePaths(void) { return @[@[@"App",@"Cache",@"Private"],@[@"App",@"Cache",@"Sub",@"shield"]]; }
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

static void checkError(NSError *e, SCErrorCode code, SCReasonCode reason, int posix) {
    CHECK(e!=nil && [e.domain isEqualToString:SCErrorDomain]);
    CHECK(e.code==code && [e.userInfo[SCErrorReasonKey] integerValue]==reason);
    NSError *under=e.userInfo[NSUnderlyingErrorKey];
    if (posix) CHECK([under.domain isEqualToString:NSPOSIXErrorDomain] && under.code==posix);
    else CHECK(!under);
}

static NSUInteger fdCount(void) {
    NSUInteger count=0;
    for (int fd=0;fd<512;++fd) {
        errno=0;
        if (fcntl(fd,F_GETFD)>=0 || errno!=EBADF) ++count;
    }
    return count;
}

#ifdef SC_WALKER_SYNTHETIC_TEST
// Test-only hooks. Never receive scanner descriptors or names. All writes
// are confined to fixture handles made by setup(), with fixed names.
static int mutationKind;
static BOOL mutationDone;
static BOOL fixtureBound(void) {
    return sameBinding(tmp,leaf,box) && sameBinding(box,"Caches",root) &&
        sameBinding(root,"App",app) && sameBinding(app,"Cache",cache);
}
static BOOL originalFileBound(void) {
    struct stat now;
    return fixtureBound() && fstatat(cache,"ok.bin",&now,AT_SYMLINK_NOFOLLOW)==0 &&
        S_ISREG(now.st_mode) && now.st_uid==geteuid() && now.st_nlink==1 &&
        now.st_dev==originalOK.st_dev && now.st_ino==originalOK.st_ino && now.st_gen==originalOK.st_gen;
}
void SCWalkSyntheticBeforeFileOpen(void) {
    if (mutationDone || !originalFileBound()) return;
    if (mutationKind==1) {
        // Rename a known fixture file only; create a replacement only if the
        // original still had its expected private regular-file identity.
        struct stat st;
        if (fstatat(cache,"ok.bin",&st,AT_SYMLINK_NOFOLLOW)==0 &&
            S_ISREG(st.st_mode) && st.st_uid==geteuid() && st.st_nlink==1 &&
            renameatx_np(cache,"ok.bin",cache,"original-fixture.bin",RENAME_EXCL)==0)
            mutationDone=newFile(cache,"ok.bin");
    } else if (mutationKind==2) {
        mutationDone=linkat(cache,"ok.bin",cache,"extra-fixture-link",0)==0;
    }
}
void SCWalkSyntheticAfterObservation(void) {
    if (mutationDone || !originalFileBound()) return;
    int fd=openat(cache,"ok.bin",O_WRONLY|O_APPEND|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return;
    struct stat opened,bound;
    BOOL known=fstat(fd,&opened)==0 && fstatat(cache,"ok.bin",&bound,AT_SYMLINK_NOFOLLOW)==0 &&
        S_ISREG(opened.st_mode) && opened.st_nlink==1 && opened.st_uid==geteuid() &&
        opened.st_size==3 && opened.st_dev==bound.st_dev && opened.st_ino==bound.st_ino &&
        opened.st_dev==originalOK.st_dev && opened.st_ino==originalOK.st_ino && opened.st_gen==originalOK.st_gen;
    if (known && write(fd,"more",4)==4) mutationDone=YES;
    if (close(fd)!=0) mutationDone=NO;
}
#endif

static void tests(void) {
    SCProtectionEvidence yes=SCProtectionEvidenceVerified, no=SCProtectionEvidenceUnknown;
    NSString *key=SCPathRootUserCaches;
    NSError *e=nil;
    CHECK(!make(root,key,dirs(),basePaths(),no,userPaths(),yes,&e));
    checkError(e,SCErrorSafetyRejected,SCReasonProtectionUnavailable,0);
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
    NSMutableDictionary *details=[NSMutableDictionary dictionary];
    e=nil;
    NSDictionary *result=[w walkWithToken:[SCCancellationToken new]
        onSkip:^(NSString *label,SCScanIssue *issue) {
            reasons[label]=@(issue.reasonCode);
            details[label]=issue.message;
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
    CHECK([reasons[@"App/Cache/Sub/Shield"] integerValue]==SCReasonProtectedPath);
    CHECK(!reasons[@"App/Cache/Sub/Shield/secret-fixture.bin"]);

    CHECK([reasons[@"App/CacheBackup"] integerValue]==SCReasonUnknownRule);
    CHECK([reasons[@"App/Cache/raw-hex:E4B8AD2E62696E"] integerValue]==SCReasonInvalidPath);
    CHECK([details[@"App/Cache/raw-hex:E4B8AD2E62696E"] containsString:SCL(@"walker.name.contains.non.ascii.bytes")]);
    CHECK([reasons[@"App/Cache/raw-hex:6261643A6E616D65"] integerValue]==SCReasonInvalidPath);
    CHECK([details[@"App/Cache/raw-hex:6261643A6E616D65"] containsString:SCL(@"walker.name.contains.invalid.characters.or.an.unsupported")]);
    CHECK([reasons[@"App/Cache/raw-hex:636F6E74726F6C012E62696E"] integerValue]==SCReasonInvalidPath);
    CHECK([details[@"App/Cache/raw-hex:636F6E74726F6C012E62696E"] containsString:SCL(@"walker.name.contains.control.characters")]);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    checkError(e,SCErrorInvalidState,SCReasonUnknown,0);
    CHECK(sameBinding(box,"Caches",root)); // borrowed handles remain usable

    // A registered directory authorizes only its own direct files. The
    // same Sub directory must be skipped if its full route is not registered.
    // Use a protected sibling, not a protected descendant of Sub, so
    // the policy reports the unregistered-rule reason instead of protection.
    e=nil;
    w=make(root,key,@[@[@"App",@"Cache"]],@[@[@"App",@"Cache",@"Private"]],
        yes,userPaths(),yes,&e);
    REQUIRE(w);
    __block BOOL skippedSub=NO;
    e=nil;
    NSDictionary *directOnly=[w walkWithToken:[SCCancellationToken new]
        onSkip:^(NSString *label,SCScanIssue *issue) {
            if ([label isEqualToString:@"App/Cache/Sub"] && issue.reasonCode==SCReasonUnknownRule)
                skippedSub=YES;
        } error:&e];
    CHECK(directOnly.count==1 && !e && skippedSub);
    CHECK((directOnly[@[@"App",@"Cache",@"ok.bin"]]!=nil));
    CHECK((directOnly[@[@"App",@"Cache",@"Sub",@"child.bin"]]==nil));

    // The same unregistered Sub with a protected descendant must stay
    // outside the result as well; protection takes diagnostic precedence.
    w=walker(@[@[@"App",@"Cache"]]);
    REQUIRE(w);
    __block BOOL protectedSub=NO;
    e=nil;
    NSDictionary *protectedDirect=[w walkWithToken:[SCCancellationToken new]
        onSkip:^(NSString *label,SCScanIssue *issue) {
            if ([label isEqualToString:@"App/Cache/Sub"] && issue.reasonCode==SCReasonProtectedPath)
                protectedSub=YES;
        } error:&e];
    CHECK(protectedDirect.count==1 && !e && protectedSub);
    CHECK((protectedDirect[@[@"App",@"Cache",@"Sub",@"child.bin"]]==nil));

    // A route ancestor may be traversed but is not itself a registered
    // candidate directory. Only the deepest explicitly registered leaf counts.
    w=walker(@[@[@"App",@"Cache",@"Sub"]]);
    REQUIRE(w);
    __block BOOL skippedAncestorFile=NO;
    e=nil;
    NSDictionary *leafOnly=[w walkWithToken:[SCCancellationToken new]
        onSkip:^(NSString *label,SCScanIssue *issue) {
            if ([label isEqualToString:@"App/Cache/ok.bin"] && issue.reasonCode==SCReasonUnknownRule)
                skippedAncestorFile=YES;
        } error:&e];
    CHECK(leafOnly.count==1 && !e && skippedAncestorFile);
    CHECK((leafOnly[@[@"App",@"Cache",@"Sub",@"child.bin"]]!=nil));
    CHECK((leafOnly[@[@"App",@"Cache",@"ok.bin"]]==nil));

    w=walker(@[@[@"App",@"AliasDir"]]);
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    checkError(e,SCErrorSafetyRejected,SCReasonSymbolicLink,0);
    w=walker(@[@[@"App",@"AliasDir",@"Sub"]]);
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    checkError(e,SCErrorSafetyRejected,SCReasonSymbolicLink,0);
    w=walker(@[@[@"App",@"CacheBackup"]]);
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    checkError(e,SCErrorSafetyRejected,SCReasonUnsupportedFileType,0);
    w=walker(@[@[@"App",@"cache"]]);
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    checkError(e,SCErrorSafetyRejected,SCReasonFileMissing,0);
    w=walker(dirs());
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:[FakeToken new] onSkip:quiet error:&e]);
    checkError(e,SCErrorSafetyRejected,SCReasonUnknown,0);
    SCCancellationToken *cancel=[SCCancellationToken new];
    [cancel cancel];
    w=walker(dirs());
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:cancel onSkip:quiet error:&e]);
    checkError(e,SCErrorCancelled,SCReasonCancelled,0);

    // Shared borrowed capability: each walker opens a new directory
    // description; caller's previously advanced enumeration is preserved.
    int callerFD=fcntl(root,F_DUPFD_CLOEXEC,3);
    REQUIRE(callerFD>=0);
    DIR *caller=fdopendir(callerFD);
    if (!caller) close(callerFD);
    REQUIRE(caller);
    CHECK(readdir(caller)!=NULL);
    long callerOffset=telldir(caller);
    off_t kernelOffset=lseek(root,0,SEEK_CUR);
    for (int i=0;i<2;++i) {
        w=walker(dirs());
        CHECK(w!=nil);
        e=nil;
        NSDictionary *again=[w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e];
        CHECK(again.count==result.count && e==nil);
        for (NSArray *path in result) CHECK([result[path] matchesSnapshot:again[path]]);
        CHECK(telldir(caller)==callerOffset);
        if (kernelOffset>=0) CHECK(lseek(root,0,SEEK_CUR)==kernelOffset);
    }
    CHECK(closedir(caller)==0);

    // Changing caller-provided protection arrays must not unprotect a
    // path already registered in this immutable test capability.
    NSMutableString *held=[NSMutableString stringWithString:@"UserHold"];
    NSMutableArray *mutableProtection=[@[@[@"App",@"Cache",held]] mutableCopy];
    e=nil;
    w=make(root,key,dirs(),basePaths(),yes,mutableProtection,yes,&e);
    REQUIRE(w);
    [held setString:@"Different"];
    [mutableProtection removeAllObjects];
    __block BOOL sawHeld=NO;
    NSDictionary *heldResult=[w walkWithToken:[SCCancellationToken new]
        onSkip:^(NSString *label,SCScanIssue *issue) {
            if ([label isEqualToString:@"App/Cache/UserHold"] && issue.reasonCode==SCReasonProtectedPath)
                sawHeld=YES;
        } error:&e];
    CHECK(sawHeld && heldResult.count==2 && !e);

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
    NSUInteger beforeFaultFDs=fdCount();
    for (int fault=1;fault<=2;++fault) {
        w=walker(dirs());
        REQUIRE(w);
        SCWalkSyntheticFault=fault;
        e=nil;
        CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
        SCWalkSyntheticFault=0;
        checkError(e,fault==1 ? SCErrorSafetyRejected : SCErrorIdentityChanged,
            fault==1 ? SCReasonCrossVolume : SCReasonIdentityChanged,0);
        CHECK(fdCount()==beforeFaultFDs);
    }
    const struct {int fault; SCErrorCode code; SCReasonCode reason; int posix;} injected[]={
        {4,SCErrorPermissionDenied,SCReasonPermissionDenied,EACCES},
        {5,SCErrorFileSystem,SCReasonMetadataUnavailable,EIO},
        {6,SCErrorFileSystem,SCReasonFileMissing,ENOENT},
        {7,SCErrorFileSystem,SCReasonMetadataUnavailable,EIO},
        {8,SCErrorFileSystem,SCReasonIOError,EIO},
        {10,SCErrorResourceLimit,SCReasonResourceLimit,0},
        {12,SCErrorCancelled,SCReasonCancelled,0}
    };
    for (NSUInteger i=0;i<sizeof injected/sizeof injected[0];++i) {
        e=nil;
        w=walker(dirs());
        REQUIRE(w);
        SCWalkSyntheticFault=injected[i].fault;
        NSDictionary *faultResult=[w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e];
        SCWalkSyntheticFault=0;
        CHECK(!faultResult);
        checkError(e,injected[i].code,injected[i].reason,injected[i].posix);
        CHECK(fdCount()==beforeFaultFDs);
    }
    for (int kind=0;kind<2;++kind) {
        w=walker(dirs());
        REQUIRE(w);
        e=nil;
        __block BOOL sawFlag=NO;
        SCWalkSyntheticFault=kind==0 ? 9 : 13;
        NSDictionary *flagResult=[w walkWithToken:[SCCancellationToken new]
            onSkip:^(NSString *label,SCScanIssue *issue) {
                if ([label isEqualToString:@"App/Cache/ok.bin"] &&
                    issue.reasonCode==(kind==0 ? SCReasonMetadataUnavailable : SCReasonLockedFile) &&
                    [issue.message containsString:@"0x"]) sawFlag=YES;
            } error:&e];
        SCWalkSyntheticFault=0;
        CHECK(sawFlag && flagResult.count==1 && !e);
    }
    w=walker(dirs());
    REQUIRE(w);
    e=nil;
    CHECK([w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e].count==2 && !e);
#endif
}

static void mutationTests(void) {
    void (^quiet)(NSString *,SCScanIssue *)=^(NSString *label,SCScanIssue *issue) {
        CHECK(label.length>0 && issue.message.length>0);
    };
    // Independent private fixture per scenario; no automatic deletion or
    // restoration after moving a file. Same-UID hostile interference is not
    // claimed preventable by a sequence of metadata and mutation operations.
    cleanup(); setup(); if (failed) return;
    SCReadOnlyWalker *w=walker(dirs());
    REQUIRE(w);
    NSError *e=nil;
    __block BOOL changed=NO;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:^(NSString *s,SCScanIssue *issue) {
        (void)issue;
        if (!changed && [s isEqualToString:@"App/Cache/Private"] && sameBinding(app,"Cache",cache))
            changed=newFile(cache,"late");
    } error:&e]);
    CHECK(changed);
    checkError(e,SCErrorIdentityChanged,SCReasonParentChanged,0);

    cleanup(); setup(); if (failed) return;
    // Rename within this fixture, disallow replacing any existing target.
    w=walker(dirs());
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:^(NSString *s,SCScanIssue *issue) {
        (void)issue;
        if (!movedCache && [s isEqualToString:@"App/Cache/Private"] && sameBinding(app,"Cache",cache)) {
            movedCache=renameatx_np(app,"Cache",app,"SavedCache",RENAME_EXCL)==0;
            if (movedCache) {
                int replacement=newDir(app,"Cache");
                CHECK(replacement>=0);
                if (replacement>=0) CHECK(close(replacement)==0);
            }
        }
    } error:&e]);
    CHECK(movedCache);
    checkError(e,SCErrorIdentityChanged,SCReasonParentChanged,0);

    cleanup(); setup(); if (failed) return;
    w=walker(dirs());
    REQUIRE(w);
    movedRoot=sameBinding(box,"Caches",root) && renameatx_np(box,"Caches",box,"SavedCaches",RENAME_EXCL)==0;
    REQUIRE(movedRoot);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    SCReasonCode rootReason=[e.userInfo[SCErrorReasonKey] integerValue];
    // Rename may change directory metadata itself before binding is queried.
    if (rootReason==SCReasonFileMissing) checkError(e,SCErrorFileSystem,SCReasonFileMissing,ENOENT);
    else checkError(e,SCErrorIdentityChanged,SCReasonParentChanged,0);

    cleanup(); setup(); if (failed) return;
    int denied=newDir(app,"Denied");
    REQUIRE(denied>=0);
    BOOL didDeny=sameBinding(app,"Denied",denied) && fchmod(denied,0000)==0;
    BOOL deniedClosed=close(denied)==0;
    REQUIRE(didDeny && deniedClosed);
    w=walker(@[@[@"App",@"Denied"]]);
    REQUIRE(w);
    e=nil;
    CHECK(![w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e]);
    checkError(e,SCErrorPermissionDenied,SCReasonPermissionDenied,EACCES);

#ifdef SC_WALKER_SYNTHETIC_TEST
    for (int kind=1;kind<=2;++kind) {
        cleanup(); setup(); if (failed) return;
        w=walker(dirs());
        REQUIRE(w);
        e=nil; mutationKind=kind; mutationDone=NO;
        SCWalkSyntheticFault=11;
        NSDictionary *changedResult=[w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e];
        SCWalkSyntheticFault=0;
        CHECK(mutationDone && !changedResult);
        checkError(e,SCErrorIdentityChanged,SCReasonIdentityChanged,0);
    }
    // A completed observation is historical, not an atomic tree snapshot.
    // Change bytes of a previously read file without changing its parent
    // directory entries, then compare the published observation to disk.
    cleanup(); setup(); if (failed) return;
    w=walker(dirs());
    REQUIRE(w);
    e=nil; mutationDone=NO;
    SCWalkSyntheticFault=14;
    NSDictionary *historical=[w walkWithToken:[SCCancellationToken new] onSkip:quiet error:&e];
    SCWalkSyntheticFault=0;
    struct stat now;
    CHECK(mutationDone && historical.count==2 && !e);
    SCFileIdentity *observed=historical[@[@"App",@"Cache",@"ok.bin"]];
    CHECK(observed.logicalBytes==3);
    CHECK(fstatat(cache,"ok.bin",&now,AT_SYMLINK_NOFOLLOW)==0 && now.st_size==7);
#endif
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc!=1) { fprintf(stderr,"No arguments accepted\n"); return 2; }
    @autoreleasepool {
        @try {
            setup();
            if (!failed) tests();
            if (!failed) mutationTests();
        } @finally {
            cleanup();
        }
    }
    printf("Failures: %d\n",failed);
    return failed ? 1 : 0;
}
