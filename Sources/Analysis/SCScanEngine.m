#import "SCLocalization.h"
#import "SCScanEngine.h"
#import "SCReadOnlyWalker.h"
#import "SCStorage.h"
#ifdef SC_SCAN_TESTING
#import <CommonCrypto/CommonDigest.h>
#endif
#import <AppKit/AppKit.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <dirent.h>
#include <unistd.h>
#include <fcntl.h>
#include <pwd.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>

static const int dirFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;

// Rules are intentionally narrow. Only explicitly reviewed user cache/log
// rules may offer manual Trash; unknown/background services remain read-only.
// Unknown subdirectories are
// never enumerated. No externally configurable path can grant access.
NSArray<NSDictionary *> *SCReviewedRules(void) {
    static NSArray *rules; static dispatch_once_t once;
    dispatch_once(&once,^{
        rules=@[
          @{@"id":@"cache.helpd", @"root":@"Caches", @"dir":@"com.apple.helpd", @"bundle":@"com.apple.helpd", @"age":@7},
          @{@"id":@"cache.appstore", @"root":@"Caches", @"dir":@"com.apple.appstore", @"bundle":@"com.apple.AppStore", @"age":@7},
          @{@"id":@"cache.softwareupdate", @"root":@"Caches", @"dir":@"com.apple.SoftwareUpdate", @"bundle":@"com.apple.SoftwareUpdate", @"age":@7},
          @{@"id":@"cache.xcode", @"root":@"Caches", @"dir":@"com.apple.dt.Xcode", @"bundle":@"com.apple.dt.Xcode", @"age":@7},
          @{@"id":@"cache.fonts", @"root":@"Caches", @"dir":@"com.apple.FontRegistry", @"bundle":@"com.apple.FontRegistry", @"age":@7},
          @{@"id":@"logs.diagnostic", @"root":@"Logs", @"dir":@"DiagnosticReports", @"bundle":@"", @"age":@14},
          @{@"id":@"logs.xcode", @"root":@"Logs", @"dir":@"Xcode", @"bundle":@"com.apple.dt.Xcode", @"age":@14}
        ];
    }); return rules;
}

#ifdef SC_SCAN_TESTING
// Translation-unit-private test seams. Never compiled into app builds and
// cannot be set via argv, environment, preferences or external callbacks.
static NSString *SCTestBase;
static NSString *SCTestHome;
static NSArray<NSString *> *SCTestProtections;
#endif
// A caller's arrays are not proof of registration. Compare with the locally
// loaded protection snapshot, rejecting missing/malformed/stale lists.
// Synthetic tests have a translation-unit-private replacement only.
static BOOL ProtectionSnapshotMatches(NSArray<NSString *> *supplied) {
    if (![supplied isKindOfClass:NSArray.class] || supplied.count>256) return NO;
    for (id entry in supplied) if (!SCValidProtection(entry)) return NO;
    NSArray<NSString *> *current;
#ifdef SC_SCAN_TESTING
    if (SCTestBase) current=SCTestProtections;
    else
#endif
    current=SCLoadProtections();
    return current!=nil && [current isEqualToArray:supplied];
}
static uid_t TrustedAncestorOwner(void) {
#ifdef SC_SCAN_TESTING
    if(SCTestBase) return getuid();
#endif
    return 0;
}
NSString *SCCurrentHome(void) {
#ifdef SC_SCAN_TESTING
    if(SCTestHome) return SCTestHome;
#endif
    if (getuid()==0 || getuid()!=geteuid()) return nil;
    struct passwd pw,*result=NULL; char buffer[65536];
    if(getpwuid_r(getuid(),&pw,buffer,sizeof buffer,&result)!=0 || !result || !pw.pw_dir) return nil;
    NSString *home=[NSString stringWithUTF8String:pw.pw_dir];
    NSArray *parts=home.pathComponents;
    if(parts.count!=3 || ![parts[0] isEqual:@"/"] || ![parts[1] isEqual:@"Users"] ||
        ![parts[2] length] || [parts[2] hasPrefix:@"."] || ![home isEqual:home.stringByStandardizingPath]) return nil;
    return home;
}
static BOOL Prefix(NSString *a, NSString *b) {
    NSArray *ap=[a pathComponents], *bp=[b pathComponents];
    if(ap.count>bp.count) return NO;
    for(NSUInteger i=0;i<ap.count;i++) if([ap[i] caseInsensitiveCompare:bp[i]]!=NSOrderedSame) return NO;
    return YES;
}
BOOL SCPathIsProtected(NSString *path, NSArray<NSString *> *protections) {
    for(id p in protections){
        if(![p isKindOfClass:NSString.class]) return YES;
        if([p hasPrefix:@"/"] && (Prefix(p,path) || Prefix(path,p))) return YES;
    }
    return NO;
}
static BOOL ProtectedRule(NSDictionary *r, NSArray<NSString *> *p) {
    for(NSString *s in p){
        if([s caseInsensitiveCompare:[@"rule:" stringByAppendingString:r[@"id"]]]==NSOrderedSame ||
           ([r[@"bundle"] length] && [s caseInsensitiveCompare:[@"bundle:" stringByAppendingString:r[@"bundle"]]]==NSOrderedSame)) return YES;
    }
    NSString *home=SCCurrentHome();
    return !home || SCPathIsProtected([[[home stringByAppendingPathComponent:@"Library"] stringByAppendingPathComponent:r[@"root"]] stringByAppendingPathComponent:r[@"dir"]],p);
}
static BOOL Local(int fd, fsid_t *expected) {
    struct statfs s;
    return fstatfs(fd,&s)==0 && (s.f_flags&MNT_LOCAL) &&
        (!expected || memcmp(expected,&s.f_fsid,sizeof s.f_fsid)==0);
}
static BOOL SafeDir(int fd, uid_t owner) {
    struct stat s;
    return fstat(fd,&s)==0 && S_ISDIR(s.st_mode) && s.st_uid==owner &&
        !(s.st_mode&0022) && s.st_ino && s.st_nlink && Local(fd,NULL);
}
static BOOL Bound(int parent,const char *name,int fd) {
    struct stat a,b;
    return fstat(fd,&a)==0 && fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)==0 &&
        a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode &&
        a.st_uid==b.st_uid && a.st_gid==b.st_gid;
}
static BOOL SameFS(int a,int b) {
    struct statfs s;
    return fstatfs(a,&s)==0 && Local(b,&s.f_fsid);
}
typedef struct {int base,users,home,library,root; } Roots;
static Roots EmptyRoots(void){return (Roots){-1,-1,-1,-1,-1};}
static void CloseRoots(Roots r) {
    int f[]={r.root,r.library,r.home,r.users,r.base}; for(int i=0;i<5;i++) if(f[i]>=0) close(f[i]);
}
static BOOL RootsBound(Roots r,NSString *home,NSString *root) {
    return home.length && root.length && SafeDir(r.base,TrustedAncestorOwner()) && SafeDir(r.users,TrustedAncestorOwner()) && Bound(r.base,"Users",r.users) &&
        SafeDir(r.home,getuid()) && Bound(r.users,home.lastPathComponent.fileSystemRepresentation,r.home) &&
        SafeDir(r.library,getuid()) && Bound(r.home,"Library",r.library) && SameFS(r.home,r.library) &&
        SafeDir(r.root,getuid()) && Bound(r.library,root.fileSystemRepresentation,r.root) &&
        SameFS(r.library,r.root);
}
static BOOL OpenRoots(NSString *home,NSString *root,Roots *out,SCIssueSink issue) {
    Roots r=EmptyRoots(); NSNumber *internal=nil;
    if(!home || !([root isEqual:@"Caches"]||[root isEqual:@"Logs"])) goto fail;
    // Internal volume metadata does not replace descriptor identity checks.
    const char *basePath="/";
#ifdef SC_SCAN_TESTING
    if(SCTestBase) basePath=SCTestBase.fileSystemRepresentation;
#endif
    r.base=open(basePath,dirFlags);
    if(r.base<0 || !SafeDir(r.base,TrustedAncestorOwner())) goto fail;
    r.users=openat(r.base,"Users",dirFlags);
    if(r.users<0 || !SafeDir(r.users,TrustedAncestorOwner()) || !Bound(r.base,"Users",r.users)) goto fail;
    r.home=openat(r.users,home.lastPathComponent.fileSystemRepresentation,dirFlags);
    if(r.home<0 || !SafeDir(r.home,getuid()) || !Bound(r.users,home.lastPathComponent.fileSystemRepresentation,r.home)) goto fail;
    r.library=openat(r.home,"Library",dirFlags);
    if(r.library<0 || !SafeDir(r.library,getuid()) || !Bound(r.home,"Library",r.library) || !SameFS(r.home,r.library)) goto fail;
    r.root=openat(r.library,root.fileSystemRepresentation,dirFlags);
    if(r.root<0 || !RootsBound(r,home,root)) goto fail;
#ifdef SC_SCAN_TESTING
    if(!SCTestBase)
#endif
    if(![[NSURL fileURLWithPath:home] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL] || !internal.boolValue || !RootsBound(r,home,root)) goto fail;
    *out=r; return YES;
fail:
    if(issue) issue(SCIncompleteIssue([NSString stringWithFormat:SCL(@"analysis.could.not.verify.the.current.account.internal"),root?:SCL(@"analysis.root.directory"),errno]));
    CloseRoots(r); return NO;
}

static NSArray *BuiltIns(void) {
    return @[@[@"com.apple.Safari"],@[@"com.google.Chrome"],@[@"org.mozilla.firefox"],
      @[@"com.apple.mail"],@[@"com.apple.Photos"],@[@"com.apple.iCloud"],
      @[@"com.apple.Messages"],@[@"com.apple.CloudDocs"]];
}
static SCFileTimestamp Stamp(struct timespec t) {return SCFileTimestampMake(t.tv_sec,(int32_t)t.tv_nsec);}
static SCFileIdentity *Snapshot(struct stat s) {
    if(!S_ISREG(s.st_mode)||s.st_nlink!=1||s.st_uid!=getuid()||s.st_size<0||
        s.st_blocks<0||(uint64_t)s.st_blocks>UINT64_MAX/512||s.st_flags!=0) return nil;
    return [[SCFileIdentity alloc] initWithDeviceID:(uint64_t)(uint32_t)s.st_dev inode:s.st_ino
        ownerUID:s.st_uid mode:s.st_mode linkCount:s.st_nlink logicalBytes:s.st_size
        allocatedBytes:@((uint64_t)s.st_blocks*512) modificationTime:Stamp(s.st_mtimespec)
        changeTime:Stamp(s.st_ctimespec) birthTime:Stamp(s.st_birthtimespec)
        hasBirthTime:(s.st_birthtimespec.tv_sec!=0||s.st_birthtimespec.tv_nsec!=0)
        fileFlags:s.st_flags fileKind:SCFileKindRegular];
}
static BOOL EqualSnapshot(struct stat s, SCFileIdentity *old) {
    SCFileIdentity *now=Snapshot(s); return now && [now matchesSnapshot:old];
}
static NSDictionary *RuleForRow(NSDictionary *row) {
    for(NSDictionary *r in SCReviewedRules()) if([r[@"id"] isEqual:row[@"rule"]]) return r;
    return nil;
}

typedef struct {Roots roots; int dir,fd;} OpenFile;
static void ReleaseFile(OpenFile f) {if(f.fd>=0)close(f.fd); if(f.dir>=0)close(f.dir); CloseRoots(f.roots);}
static BOOL FileStable(OpenFile f, NSDictionary *row,NSDictionary *rule,NSString *home) {
    struct stat s;
    return RootsBound(f.roots,home,rule[@"root"]) &&
       SafeDir(f.dir,getuid()) && SameFS(f.roots.root,f.dir) &&
       Bound(f.roots.root,[rule[@"dir"] fileSystemRepresentation],f.dir) &&
       Local(f.fd,NULL) && SameFS(f.dir,f.fd) && Bound(f.dir,[row[@"name"] fileSystemRepresentation],f.fd) &&
       fstat(f.fd,&s)==0 && EqualSnapshot(s,row[@"identity"]);
}
static BOOL OpenObserved(NSDictionary *row,NSArray *protections,BOOL content,OpenFile *out) {
#ifndef SC_SCAN_TESTING
    if(content)return NO; // Production never opens candidate filesystem content.
#endif
    if (!ProtectionSnapshotMatches(protections)) return NO;
    NSDictionary *r=RuleForRow(row); NSString *home=SCCurrentHome();
    NSString *name=row[@"name"]; SCFileIdentity *identity=row[@"identity"];
    if(!r || !home || ![name isKindOfClass:NSString.class] || !name.length ||
       [name containsString:@"/"]||[name isEqual:@"."]||[name isEqual:@".."]||
       ![identity isMemberOfClass:SCFileIdentity.class] || ProtectedRule(r,protections) ||
       (content && ![r[@"root"] isEqual:@"Caches"])) return NO;
    NSString *expected=[[[[home stringByAppendingPathComponent:@"Library"] stringByAppendingPathComponent:r[@"root"]] stringByAppendingPathComponent:r[@"dir"]] stringByAppendingPathComponent:name];
    if(![expected isEqual:row[@"path"]]||SCPathIsProtected(expected,protections)||
        SCProtectionMatchesExtension(expected,protections)) return NO;
    OpenFile f={EmptyRoots(),-1,-1}; struct stat s;
    if(!OpenRoots(home,r[@"root"],&f.roots,nil)) return NO;
    f.dir=openat(f.roots.root,[r[@"dir"] fileSystemRepresentation],dirFlags);
    if(f.dir<0 || !SafeDir(f.dir,getuid()) || !SameFS(f.roots.root,f.dir) ||
       !Bound(f.roots.root,[r[@"dir"] fileSystemRepresentation],f.dir)) goto fail;
    if(fstatat(f.dir,name.fileSystemRepresentation,&s,AT_SYMLINK_NOFOLLOW)!=0 || !EqualSnapshot(s,identity)) goto fail;
    f.fd=openat(f.dir,name.fileSystemRepresentation,(content?O_RDONLY:O_EVTONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(f.fd<0 || !FileStable(f,row,r,home) || !ProtectionSnapshotMatches(protections)) goto fail;
    *out=f; return YES;
fail: ReleaseFile(f); return NO;
}
static NSDictionary *ExpandedRuleForRow(NSDictionary *row);
static BOOL ExpandedReview(NSDictionary *row,NSArray *protections,BOOL eligible);
BOOL SCScanRowCanReveal(NSDictionary *row,NSArray<NSString *> *protections) {
    if(ExpandedRuleForRow(row))return ExpandedReview(row,protections,NO);
    OpenFile f; if(!OpenObserved(row,protections,NO,&f)) return NO;
    ReleaseFile(f); return YES;
}
static BOOL LogArchive(NSString *name) {
    NSString *n=name.lowercaseString;
    return [n hasSuffix:@".gz"]||[n hasSuffix:@".old"]||[n hasSuffix:@".crash"]||[n hasSuffix:@".ips"]||[n hasSuffix:@".diag"]||[n hasSuffix:@".log.1"];
}
static NSSet<NSString *> *ObservedRunningBundleIDs(void) {
#ifdef SC_SCAN_TESTING
    if(SCTestBase) return [NSSet set];
#endif
    __block NSMutableSet *ids=nil;
    void (^snapshot)(void)=^{
        @try {
            NSArray *applications=NSWorkspace.sharedWorkspace.runningApplications;
            if(!applications)return;
            ids=[NSMutableSet set];
            for(NSRunningApplication *app in applications)
                if(app.bundleIdentifier.length&&!app.terminated) [ids addObject:app.bundleIdentifier.lowercaseString];
        } @catch(NSException *e) {(void)e;ids=nil;}
    };
    if(NSThread.isMainThread) snapshot(); else dispatch_sync(dispatch_get_main_queue(),snapshot);
    return [ids copy];
}

static NSMapTable<NSDictionary *,SCFileIdentity *> *IssuedCleanupRows(void) {
    static NSMapTable *table;static dispatch_once_t once;
    dispatch_once(&once,^{table=[NSMapTable mapTableWithKeyOptions:
        NSPointerFunctionsWeakMemory|NSPointerFunctionsObjectPointerPersonality valueOptions:NSPointerFunctionsStrongMemory];});
    return table;
}
static SCFileIdentity *CleanupIdentityCopy(SCFileIdentity *i) {
    return [[SCFileIdentity alloc]initWithDeviceID:i.deviceID inode:i.inode
        ownerUID:i.ownerUID mode:i.mode linkCount:i.linkCount logicalBytes:i.logicalBytes
        allocatedBytes:i.allocatedBytes modificationTime:i.modificationTime changeTime:i.changeTime
        birthTime:i.birthTime hasBirthTime:i.hasBirthTime fileFlags:i.fileFlags fileKind:i.fileKind];
}
static BOOL AppReportedRunning(NSString *bundle,NSSet<NSString *> *running) {
    if(!bundle.length)return NO;
    NSString *lower=bundle.lowercaseString;
    NSString *prefix=[lower stringByAppendingString:@"."];
    for(NSString *item in running)if([item isEqual:lower]||[item hasPrefix:prefix])return YES;
    return NO;
}
static BOOL FixedTrashCandidate(NSDictionary *r,NSString *name,SCFileIdentity *identity,NSSet<NSString *> *running) {
    if(!r||!identity||identity.ownerUID!=getuid()||identity.linkCount!=1||identity.fileFlags!=0||
        identity.fileKind!=SCFileKindRegular||(identity.mode&07133))return NO;
    NSDate *date=SCDateFromFileTimestamp(identity.modificationTime);
    if(!date||!(-date.timeIntervalSinceNow>=[r[@"age"] doubleValue]*86400))return NO;
    if([r[@"id"] isEqual:@"logs.diagnostic"]){
        NSString *n=name.lowercaseString;
        // Completed historical user crash/diagnostic artifacts only, not active logs.
        return [n hasSuffix:@".crash"]||[n hasSuffix:@".ips"]||[n hasSuffix:@".diag"];
    }
    if(![@[@"cache.appstore",@"cache.xcode",@"logs.xcode"] containsObject:r[@"id"]])return NO;
    if(!running||AppReportedRunning(r[@"bundle"],running))return NO;
    if([r[@"root"] isEqual:@"Logs"]&&!LogArchive(name))return NO;
    // This is bounded user cache/archive eligibility, not proof that all
    // helpers are inactive. The review/confirmation explicitly warns about
    // unobserved activity and requires closing the associated applications.
    return YES;
}
// Expanded registry: exact current-account cache roots and recognized leaf
// layouts. No external paths, process arguments, file contents or delete calls.
// Even if a cache is rebuildable, removing it may require network/rebuild work.
static NSArray<NSDictionary *> *ExpandedRules(void) {
    static NSArray *rules;static dispatch_once_t once;
    dispatch_once(&once,^{
        NSMutableArray *r=[NSMutableArray array];
        void (^add)(NSString *,NSString *,NSString *,NSString *,NSArray *,BOOL)=
        ^(NSString *key,NSString *relative,NSString *shape,NSString *bundle,NSArray *processes,BOOL developer){
            [r addObject:@{@"id":[@"cache.expanded." stringByAppendingString:key],
                @"relative":[relative componentsSeparatedByString:@"/"],@"shape":shape,
                @"bundle":bundle,@"processes":processes,@"developer":@(developer),@"age":@30}];
        };
        add(@"npm",@".npm/_cacache/content-v2/sha512",@"npm",@"",@[@"node",@"npm",@"npx",@"yarn",@"pnpm",@"bun"],YES);
        add(@"pip", @"Library/Caches/pip/wheels",@"pip",@"",@[@"python",@"pip",@"uv",@"conda",@"pypy"],YES);
        add(@"yarn",@".yarn/berry/cache",@"zip",@"",@[@"node",@"npm",@"npx",@"yarn",@"pnpm",@"bun"],YES);
        add(@"gradle",@".gradle/caches/modules-2/files-2.1",@"gradle",@"",@[@"java",@"gradle",@"kotlin",@"studio",@"idea"],YES);
        add(@"go", @"Library/Caches/go-build",@"go",@"",@[@"go",@"compile",@"link",@"cgo",@"gopls"],YES);
        for(NSString *profile in @[@"Default",@"Profile 1",@"Profile 2",@"Profile 3",@"Profile 4",@"Profile 5"]){
            NSString *suffix=[profile stringByReplacingOccurrencesOfString:@" " withString:@"_"];
            for(NSString *scope in @[@"Cache/Cache_Data",@"Code Cache/js",@"Code Cache/wasm"]){
                NSString *kind=[scope stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
                kind=[kind stringByReplacingOccurrencesOfString:@" " withString:@"_"];
                add([NSString stringWithFormat:@"chrome.%@.%@",suffix,kind],
                    [NSString stringWithFormat:@"Library/Caches/Google/Chrome/%@/%@",profile,scope],
                    @"simple",@"com.google.Chrome",@[@"chrome",@"google chrome",@"chromium",@"crashpad"],NO);
                add([NSString stringWithFormat:@"edge.%@.%@",suffix,kind],
                    [NSString stringWithFormat:@"Library/Caches/Microsoft Edge/%@/%@",profile,scope],
                    @"simple",@"com.microsoft.edgemac",@[@"microsoft edge",@"msedge",@"edge",@"crashpad"],NO);
            }
        }
        // Electron's simple cache files only; do not enumerate extensions,
        // application workspace data, histories, storage or session databases.
        for(NSString *scope in @[@"Cache/Cache_Data",@"Code Cache/js",@"Code Cache/wasm"]){
            NSString *kind=[scope stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
            kind=[kind stringByReplacingOccurrencesOfString:@" " withString:@"_"];
            add([@"vscode." stringByAppendingString:kind],
                [@"Library/Application Support/Code/" stringByAppendingString:scope],
                @"simple",@"com.microsoft.VSCode",@[@"code",@"visual studio",@"electron",@"node",@"crashpad"],YES);
        }
        rules=[r copy];
    });return rules;
}
static NSDictionary *ExpandedRuleForRow(NSDictionary *row) {
    for(NSDictionary *r in ExpandedRules())if([r[@"id"] isEqual:row[@"rule"]])return r;
    return nil;
}
static BOOL CacheHex(NSString *s,NSUInteger n){
    if(s.length!=n)return NO;
    for(NSUInteger k=0;k<n;k++){
        unichar c=[s characterAtIndex:k];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))return NO;
    }return YES;
}
static BOOL CachePart(NSString *s){
    if(!s.length||s.length>255||[s hasPrefix:@"."]||[s hasSuffix:@"."])return NO;
    for(NSUInteger k=0;k<s.length;k++){
        unichar c=[s characterAtIndex:k];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='z')||(c>='A'&&c<='Z')||
            c=='.'||c=='_'||c=='-'||c=='+'||c=='@'))return NO;
    }return YES;
}
// Prefix test used before opening any descendant directory. Tail paths must
// have exactly the recognized depth and filename shape to become candidates.
static BOOL CacheTail(NSDictionary *rule,NSArray<NSString *> *tail,BOOL leaf){
    NSString *shape=rule[@"shape"];NSUInteger count=tail.count;
    NSUInteger depth=[shape isEqual:@"npm"]?2:[shape isEqual:@"pip"]?4:
        [shape isEqual:@"gradle"]?4:[shape isEqual:@"go"]?1:0;
    if(count>(leaf?depth+1:depth)||(leaf&&count!=depth+1))return NO;
    for(NSUInteger k=0;k<count;k++){
        NSString *s=tail[k];if(!CachePart(s))return NO;
        if(k<depth){
            if([shape isEqual:@"npm"]||[shape isEqual:@"go"]){if(!CacheHex(s,2))return NO;}
            if([shape isEqual:@"pip"]&& !CacheHex(s,k<3?2:56))return NO;
            if([shape isEqual:@"gradle"]&&k==3&&!CacheHex(s,40))return NO;
            // Do not traverse any dot-prefixed, private, unrecognized filename.
            continue;
        }
        if([shape isEqual:@"npm"])return CacheHex(s,124);
        if([shape isEqual:@"pip"])return [s hasSuffix:@".whl"];
        if([shape isEqual:@"zip"])return [s hasSuffix:@".zip"];
        if([shape isEqual:@"gradle"])return [@[@"jar",@"aar",@"pom",@"module",@"zip"] containsObject:s.pathExtension.lowercaseString];
        if([shape isEqual:@"go"])return s.length==66&&CacheHex([s substringToIndex:64],64)&&
            ([s hasSuffix:@"-a"]||[s hasSuffix:@"-d"]);
        if([shape isEqual:@"simple"])return s.length==18&&CacheHex([s substringToIndex:16],16)&&
            ([s hasSuffix:@"_0"]||[s hasSuffix:@"_1"]||[s hasSuffix:@"_s"]);
        return NO;
    }return !leaf;
}
static BOOL ExpandedProtected(NSDictionary *rule,NSString *rootPath,NSArray *protections){
    for(NSString *p in protections){
        if([p caseInsensitiveCompare:[@"rule:" stringByAppendingString:rule[@"id"]]]==NSOrderedSame||
            ([rule[@"bundle"] length]&&[p caseInsensitiveCompare:[@"bundle:" stringByAppendingString:rule[@"bundle"]]]==NSOrderedSame))return YES;
    }return SCPathIsProtected(rootPath,protections);
}
#ifdef SC_SCAN_TESTING
// Default synthetic coverage has a known empty process view. Tests can inject
// an active process or unknown evidence; production has no override seam.
static BOOL SCTestExpandedProcessUnknown=NO;
static NSSet<NSString *> *SCTestExpandedProcesses;
#endif
// Use bounded process-name/UID metadata, not command-lines or process
// contents. This catches CLIs and helpers that NSWorkspace cannot observe.
static NSSet<NSString *> *ExpandedProcessNames(void){
#ifdef SC_SCAN_TESTING
    if(SCTestBase)return SCTestExpandedProcessUnknown?nil:SCTestExpandedProcesses?:[NSSet set];
#endif
    int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0};size_t cap=0;
    if(sysctl(mib,4,NULL,&cap,NULL,0)!=0||!cap||cap>32*1024*1024)return nil;
    // Process count may grow between the sizing and read calls.
    if(cap>32*1024*1024-65536)return nil;cap+=65536;
    struct kinfo_proc *list=malloc(cap);if(!list)return nil;
    size_t size=cap;NSMutableSet *names=[NSMutableSet set];
    if(sysctl(mib,4,list,&size,NULL,0)!=0||size>cap||size%sizeof(*list)||!size){free(list);return nil;}
    for(size_t k=0;k<size/sizeof(*list);k++){
        struct kinfo_proc *p=&list[k];
        if(p->kp_eproc.e_pcred.p_ruid!=getuid()&&p->kp_eproc.e_ucred.cr_uid!=getuid())continue;
        size_t n=strnlen(p->kp_proc.p_comm,sizeof p->kp_proc.p_comm);
        NSString *name=n?[[NSString alloc]initWithBytes:p->kp_proc.p_comm length:n encoding:NSUTF8StringEncoding]:nil;
        if(!name.length){free(list);return nil;}
        [names addObject:name.lowercaseString];
    }
    free(list);return [names copy];
}
static BOOL ExpandedInactive(NSDictionary *rule,NSSet *running,NSSet *processes){
    if(!running||!processes||AppReportedRunning(rule[@"bundle"],running))return NO;
    for(NSString *name in processes)for(NSString *prefix in rule[@"processes"]){
        // Darwin can truncate p_comm. Treat short matching prefixes,
        // helper names and ambiguous matches conservatively.
        if([name isEqual:prefix]||[name hasPrefix:prefix]||
            (prefix.length>=4&&[name containsString:prefix])||([name length]>=4&&[prefix hasPrefix:name]))return NO;
    }return YES;
}
@interface SCCacheFrame : NSObject
@property(nonatomic) int fd;
@property(nonatomic) struct stat identity;
@property(nonatomic,copy) NSString *leaf;
@end
@implementation SCCacheFrame
- (instancetype)init{if((self=[super init]))_fd=-1;return self;}
- (void)dealloc{if(_fd>=0)close(_fd);}
@end
static BOOL CacheNodeSame(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&
        a.st_uid==b.st_uid&&a.st_gid==b.st_gid&&a.st_flags==b.st_flags&&a.st_gen==b.st_gen;
}
static BOOL CacheChainStable(NSArray<SCCacheFrame *> *chain){
    if(chain.count<3)return NO;
    for(NSUInteger n=0;n<chain.count;n++){
        SCCacheFrame *f=chain[n];struct stat live;
        uid_t owner=n<2?TrustedAncestorOwner():getuid();
        if(fstat(f.fd,&live)!=0||!CacheNodeSame(f.identity,live)||!SafeDir(f.fd,owner))return NO;
        if(n&&(!Bound(chain[n-1].fd,f.leaf.fileSystemRepresentation,f.fd)||
            (n>2&&!SameFS(chain[2].fd,f.fd))))return NO;
    }return YES;
}
static SCCacheFrame *CacheOpenFrame(int parent,NSString *name,uid_t owner){
    SCCacheFrame *f=[SCCacheFrame new];struct stat before,after;
    const char *s=name.fileSystemRepresentation;if(!s)return nil;
    if(fstatat(parent,s,&before,AT_SYMLINK_NOFOLLOW)!=0)return nil;
    if(!S_ISDIR(before.st_mode)||before.st_uid!=owner||(before.st_mode&0022)){errno=EPERM;return nil;}
    f.fd=openat(parent,s,dirFlags);if(f.fd<0)return nil;
    if(!SafeDir(f.fd,owner)||fstat(f.fd,&after)!=0||!CacheNodeSame(before,after)||!Bound(parent,s,f.fd)){errno=EPERM;return nil;}
    f.identity=after;f.leaf=name;return f;
}
static NSMutableArray<SCCacheFrame *> *CacheOpenRoot(NSString *home,NSDictionary *rule,BOOL *missing){
    *missing=NO;NSString *base=@"/";
#ifdef SC_SCAN_TESTING
    if(SCTestBase)base=SCTestBase;
#endif
    if(!home.length)return nil;
    NSMutableArray *chain=[NSMutableArray array];NSArray *parts=[@[base,@"Users",home.lastPathComponent] arrayByAddingObjectsFromArray:rule[@"relative"]];
    for(NSUInteger n=0;n<parts.count;n++){
        SCCacheFrame *f=CacheOpenFrame(n?[(SCCacheFrame *)chain.lastObject fd]:AT_FDCWD,parts[n],n<2?TrustedAncestorOwner():getuid());
        if(!f){if(n>=3&&errno==ENOENT)*missing=YES;return nil;}
        [chain addObject:f];
        if(n>=2&&!CacheChainStable(chain)){errno=EPERM;return nil;}
    }
#ifdef SC_SCAN_TESTING
    if(!SCTestBase)
#endif
    {
        NSNumber *internal=nil;
        if(![[NSURL fileURLWithPath:home] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]||!internal.boolValue||
            !CacheChainStable(chain))return nil;
    }
    return chain;
}
static BOOL CacheReviewIdentity(NSArray<SCCacheFrame *> *chain,NSString *name,SCFileIdentity *i){
    if(!CacheChainStable(chain))return NO;
    int parent=chain.lastObject.fd;const char *s=name.fileSystemRepresentation;struct stat st;
    if(!s||fstatat(parent,s,&st,AT_SYMLINK_NOFOLLOW)!=0||!EqualSnapshot(st,i))return NO;
    int fd=openat(parent,s,O_EVTONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);if(fd<0)return NO;
    BOOL ok=SameFS(parent,fd)&&Bound(parent,s,fd)&&fstat(fd,&st)==0&&EqualSnapshot(st,i)&&CacheChainStable(chain);
    close(fd);return ok;
}
static BOOL ExpandedEligible(NSDictionary *rule,SCFileIdentity *i,NSSet *running,NSSet *processes){
    if(!i||i.ownerUID!=getuid()||i.linkCount!=1||i.fileFlags||i.fileKind!=SCFileKindRegular||(i.mode&07133))return NO;
    NSDate *date=SCDateFromFileTimestamp(i.modificationTime);
    return date&&-date.timeIntervalSinceNow>=[rule[@"age"] doubleValue]*86400&&ExpandedInactive(rule,running,processes);
}
static BOOL ExpandedReview(NSDictionary *row,NSArray *protections,BOOL eligible){
    NSDictionary *rule=ExpandedRuleForRow(row);NSString *home=SCCurrentHome();
    if(!rule||!home||!ProtectionSnapshotMatches(protections))return NO;
    NSString *root=[home stringByAppendingPathComponent:[rule[@"relative"] componentsJoinedByString:@"/"]];
    NSArray *tail=row[@"cacheTail"];if(![tail isKindOfClass:NSArray.class])return NO;
    for(id p in tail)if(![p isKindOfClass:NSString.class])return NO;
    if(!CacheTail(rule,tail,YES)||![tail.lastObject isEqual:row[@"name"]])return NO;
    NSString *path=[root stringByAppendingPathComponent:[tail componentsJoinedByString:@"/"]];
    SCFileIdentity *identity=row[@"identity"];
    if(![identity isMemberOfClass:SCFileIdentity.class]||![path isEqual:row[@"path"]]||
        ExpandedProtected(rule,root,protections)||SCPathIsProtected(path,protections)||SCProtectionMatchesExtension(path,protections)||
        (eligible&&!ExpandedEligible(rule,identity,ObservedRunningBundleIDs(),ExpandedProcessNames())))return NO;
    BOOL missing=NO;NSMutableArray<SCCacheFrame *> *chain=CacheOpenRoot(home,rule,&missing);
    if(!chain)return NO;
    for(NSUInteger n=0;n+1<tail.count;n++){
        SCCacheFrame *d=CacheOpenFrame(chain.lastObject.fd,tail[n],getuid());
        if(!d)return NO;[chain addObject:d];
        if(!CacheChainStable(chain))return NO;
    }
    return CacheReviewIdentity(chain,tail.lastObject,identity)&&ProtectionSnapshotMatches(protections);
}
typedef struct {NSUInteger entries,rows;BOOL capped;} SCCacheBudget;
static void ExpandedWalk(NSDictionary *rule,NSString *root,NSMutableArray<SCCacheFrame *> *chain,NSArray<NSString *> *tail,
    NSArray *protections,NSSet *running,NSSet *processes,SCCancellationToken *token,
    NSMutableArray *rows,SCCacheBudget *budget,SCIssueSink issue){
    if(token.cancelled||budget->capped)return;
    if(!CacheChainStable(chain)||!ProtectionSnapshotMatches(protections)){
        issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));return;
    }
    // Each opened directory stream owns an independent descriptor.
    int fd=openat(chain.lastObject.fd,".",dirFlags);DIR *d=fd>=0?fdopendir(fd):NULL;
    if(!d){if(fd>=0)close(fd);issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));return;}
    while(!token.cancelled&&!budget->capped) @autoreleasepool {
        errno=0;struct dirent *ent=readdir(d);
        if(!ent){if(errno)issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));break;}
        if(!strcmp(ent->d_name,".")||!strcmp(ent->d_name,".."))continue;
        if(++budget->entries>100000||budget->rows>=10000){budget->capped=YES;issue(SCIncompleteIssue(SCL(@"cache.expanded.limit")));break;}
        NSString *name=[[NSString alloc]initWithBytes:ent->d_name length:ent->d_namlen encoding:NSUTF8StringEncoding];
        if(!name||!CachePart(name))continue;
        NSArray *next=[tail arrayByAddingObject:name];
        BOOL possibleDir=CacheTail(rule,next,NO),possibleFile=CacheTail(rule,next,YES);
        if(!possibleDir&&!possibleFile)continue;
        NSString *path=[root stringByAppendingPathComponent:[next componentsJoinedByString:@"/"]];
        if(SCPathIsProtected(path,protections)||(!possibleDir&&SCProtectionMatchesExtension(path,protections)))continue;
        if(!CacheChainStable(chain)){issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));break;}
        struct stat st;if(fstatat(chain.lastObject.fd,ent->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0){
            issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));continue;}
        if(S_ISDIR(st.st_mode)&&possibleDir){
            SCCacheFrame *f=CacheOpenFrame(chain.lastObject.fd,name,getuid());
            if(!f){issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));continue;}
            [chain addObject:f];ExpandedWalk(rule,root,chain,next,protections,running,processes,token,rows,budget,issue);
            [chain removeLastObject];continue;
        }
        if(!possibleFile||!S_ISREG(st.st_mode))continue;
        SCFileIdentity *i=Snapshot(st);
        if(!i||!CacheReviewIdentity(chain,name,i))continue;
        if(SCProtectionMatchesExtension(path,protections))continue;
        BOOL eligible=ExpandedEligible(rule,i,running,processes);
        NSDate *date=SCDateFromFileTimestamp(i.modificationTime);
        NSString *status=SCL(eligible?@"cache.expanded.eligible":@"cache.expanded.blocked");
        NSMutableDictionary *row=[@{@"id":NSUUID.UUID.UUIDString,@"rule":rule[@"id"],@"name":name,
            @"path":path,@"cacheTail":next,@"category":SCCategoryCache,@"status":status,
            @"detail":SCL(eligible?@"cache.expanded.detail":@"cache.expanded.blocked_detail"),
            @"risk":SCL(@"analysis.unknown"),@"preview":@(eligible),@"bytes":@(i.logicalBytes),@"identity":i} mutableCopy];
        if(i.allocatedBytes)row[@"allocated"]=i.allocatedBytes;if(date)row[@"modified"]=date;
        NSDictionary *frozen=[row copy];[rows addObject:frozen];budget->rows++;
        if(eligible){NSMapTable *issued=IssuedCleanupRows();@synchronized(issued){[issued setObject:CleanupIdentityCopy(i) forKey:frozen];}}
    }
    if(closedir(d)!=0||!CacheChainStable(chain))issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));
}
static NSArray *CollectExpanded(BOOL developer,SCCancellationToken *token,NSArray *protections,SCIssueSink issue){
    NSString *home=SCCurrentHome();if(!home)return @[];
    NSSet *running=ObservedRunningBundleIDs(),*processes=ExpandedProcessNames();
    NSMutableArray *rows=[NSMutableArray array];SCCacheBudget budget={0,0,NO};
    for(NSDictionary *rule in ExpandedRules()) @autoreleasepool{
        if(token.cancelled||budget.capped)break;
        if(developer&&![rule[@"developer"] boolValue])continue;
        if(!ProtectionSnapshotMatches(protections)){issue(SCIncompleteIssue(SCL(@"cache.expanded.changed")));break;}
        NSString *root=[home stringByAppendingPathComponent:[rule[@"relative"] componentsJoinedByString:@"/"]];
        if(ExpandedProtected(rule,root,protections))continue;
        BOOL missing=NO;NSMutableArray *chain=CacheOpenRoot(home,rule,&missing);
        if(!chain){if(!missing)issue(SCIncompleteIssue([NSString stringWithFormat:SCL(@"cache.expanded.root_unverified"),rule[@"id"]]));continue;}
        ExpandedWalk(rule,root,chain,@[],protections,running,processes,token,rows,&budget,issue);
    }
    return [rows copy];
}

BOOL SCScanRowCanTrash(NSDictionary *row,NSArray<NSString *> *protections) {
    if(getuid()!=geteuid()||geteuid()==0||![row isKindOfClass:NSDictionary.class]||
        ![row[@"preview"] isEqual:@YES]||!ProtectionSnapshotMatches(protections))return NO;
    NSMapTable *issued=IssuedCleanupRows();SCFileIdentity *baseline=nil;
    @synchronized(issued){baseline=[issued objectForKey:row];}
    if(!baseline||![baseline matchesSnapshot:row[@"identity"]])return NO;
    if(ExpandedRuleForRow(row))return ExpandedReview(row,protections,YES);
    NSDictionary *rule=RuleForRow(row);
    if(!FixedTrashCandidate(rule,row[@"name"],baseline,ObservedRunningBundleIDs()))return NO;
    return SCScanRowCanReveal(row,protections);
}

static NSArray<NSDictionary *> *Collect(SCCancellationToken *token,NSArray *protections,SCIssueSink issue) {
    NSMutableArray *rows=[NSMutableArray array]; NSString *home=SCCurrentHome();
    if(!home){issue(SCIncompleteIssue(SCL(@"analysis.the.current.account.is.not.a.supported")));return @[];}
    NSSet *running=ObservedRunningBundleIDs();
    for(NSString *root in @[@"Caches",@"Logs"]) {
        if(token.isCancelled)break;
        if(!ProtectionSnapshotMatches(protections)){issue(SCIncompleteIssue(SCL(@"analysis.the.protection.list.changed.or.could.not")));return @[];}
        Roots f;
        if(!OpenRoots(home,root,&f,issue))continue;
        NSMutableArray *allowed=[NSMutableArray array]; NSMutableDictionary *rules=[NSMutableDictionary dictionary];
        for(NSDictionary *rule in SCReviewedRules()){
            if(![rule[@"root"] isEqual:root])continue;
            if(ProtectedRule(rule,protections)){issue([NSString stringWithFormat:SCL(@"analysis.protected.scope.not.read"),root,rule[@"dir"]]);continue;}
            struct stat s;
            if(fstatat(f.root,[rule[@"dir"] fileSystemRepresentation],&s,AT_SYMLINK_NOFOLLOW)!=0){
                if(errno!=ENOENT)issue(SCIncompleteIssue([NSString stringWithFormat:SCL(@"analysis.query.failed.errno.d"),root,rule[@"dir"],errno]));
                continue;
            }
            if(!S_ISDIR(s.st_mode)){issue([NSString stringWithFormat:SCL(@"analysis.not.a.regular.directory.not.read"),root,rule[@"dir"]]);continue;}
            [allowed addObject:@[rule[@"dir"]]]; rules[rule[@"dir"]]=rule;
        }
        if(!allowed.count){CloseRoots(f);continue;}
        NSError *error=nil;
        // Built-ins immutable and compiled in. User protections are applied
        // more conservatively by excluding entire intersecting rules.
        SCReadOnlyWalker *walker=[[SCReadOnlyWalker alloc] initWithParentFD:f.library rootFD:f.root
            rootID:[root isEqual:@"Caches"]?SCPathRootUserCaches:SCPathRootUserLogs
            registeredDirectories:allowed builtInProtections:BuiltIns()
            builtInEvidence:SCProtectionEvidenceVerified userProtections:@[]
            userEvidence:SCProtectionEvidenceVerified error:&error];
        NSDictionary *observed=walker?[walker walkWithToken:token onSkip:^(NSString *name,SCScanIssue *i){
            BOOL uncertain=i.reasonCode==SCReasonPermissionDenied||i.reasonCode==SCReasonIOError||
                i.reasonCode==SCReasonMetadataUnavailable||i.reasonCode==SCReasonParentChanged||
                i.reasonCode==SCReasonIdentityChanged||i.reasonCode==SCReasonResourceLimit;
            NSString *message=[NSString stringWithFormat:SCL(@"analysis.skip_detail"),root,name,i.message];issue(uncertain?SCIncompleteIssue(message):message);
        } error:&error]:nil;
        BOOL stable=RootsBound(f,home,root); CloseRoots(f);
        if(token.isCancelled)break;
        if(!observed||!stable){issue(SCIncompleteIssue([NSString stringWithFormat:SCL(@"analysis.observations.for.this.root.discarded"),root,error.localizedDescription?:SCL(@"analysis.directory.binding.changed")]));continue;}
        NSString *rootPath=[[[home stringByAppendingPathComponent:@"Library"] stringByAppendingPathComponent:root] copy];
        for(NSArray *part in observed) @autoreleasepool {
            if(token.isCancelled)break;
            SCFileIdentity *i=observed[part]; NSDictionary *r=rules[part.firstObject];
            if(part.count!=2||!r)continue;
            NSString *path=[rootPath stringByAppendingPathComponent:[part componentsJoinedByString:@"/"]];
            if(SCPathIsProtected(path,protections)||SCProtectionMatchesExtension(path,protections))continue;
            NSDate *date=SCDateFromFileTimestamp(i.modificationTime);
            NSTimeInterval age=date ? -date.timeIntervalSinceNow : -1;
            BOOL cache=[root isEqual:@"Caches"];
            BOOL old=age>=[r[@"age"] doubleValue]*86400 && (cache || LogArchive(part.lastObject));
            NSString *bundle=r[@"bundle"];
            BOOL appRunning=AppReportedRunning(bundle,running);
            BOOL eligible=old&&!appRunning&&FixedTrashCandidate(r,part.lastObject,i,running);
            NSString *status=appRunning?SCL(@"analysis.application.running.read.only"):(eligible?SCL(@"parity.cache.preview"):(old?SCL(@"parity.cache.blocked"):SCL(@"analysis.skipped.cleanup.preview")));
            NSString *detail=appRunning?SCL(@"analysis.the.system.reports.that.the.associated.application"):(eligible?SCL(@"parity.cache.preview.detail"):(old?SCL(@"parity.cache.blocked.detail"):SCL(@"analysis.the.age.threshold.was.not.reached.the")));
            NSMutableDictionary *row=[@{@"id":NSUUID.UUID.UUIDString,@"rule":r[@"id"],@"name":part.lastObject,
                @"path":path,@"category":cache?SCCategoryCache:SCCategoryLog,@"status":status,@"detail":detail,
                @"risk":SCL(@"analysis.unknown"),@"preview":@(eligible),@"bytes":@(i.logicalBytes),@"identity":i} mutableCopy];
            if(i.allocatedBytes)row[@"allocated"]=i.allocatedBytes;
            if(date)row[@"modified"]=date;
            NSDictionary *frozen=[row copy];[rows addObject:frozen];
            if(eligible){NSMapTable *issued=IssuedCleanupRows();
                @synchronized(issued){[issued setObject:CleanupIdentityCopy(i) forKey:frozen];}}
        }
    }
    return [rows copy];
}
#ifdef SC_SCAN_TESTING
static uint64_t AddSaturating(uint64_t a,uint64_t b) {return UINT64_MAX-a<b?UINT64_MAX:a+b;}
static NSArray *SpaceRows(NSArray *files) {
    NSMutableDictionary *by=[NSMutableDictionary dictionary];
    for(NSDictionary *r in files){
        NSString *p=[r[@"path"] stringByDeletingLastPathComponent]; NSMutableDictionary *d=by[p];
        if(!d){d=[@{@"name":p.lastPathComponent,@"path":p,@"category":SCCategoryDirectory,
            @"status":SCL(@"analysis.read.only"),@"risk":@"—",@"bytes":@0,@"allocated":@0,@"count":@0} mutableCopy]; by[p]=d;}
        d[@"bytes"]=@(AddSaturating([d[@"bytes"] unsignedLongLongValue],[r[@"bytes"] unsignedLongLongValue]));
        d[@"allocated"]=@(AddSaturating([d[@"allocated"] unsignedLongLongValue],[r[@"allocated"] unsignedLongLongValue]));
        d[@"count"]=@([d[@"count"] unsignedIntegerValue]+1);
    }
    NSMutableArray *out=[NSMutableArray array];
    for(NSMutableDictionary *r in by.allValues){r[@"detail"]=[NSString stringWithFormat:SCL(@"analysis.observed.direct.regular.files.the.estimate.does"),r[@"count"]];[out addObject:[r copy]];}
    return out;
}
static NSData *Digest(NSDictionary *row,NSArray *protection,SCCancellationToken *token) {
    OpenFile file;
    if(!OpenObserved(row,protection,YES,&file))return nil;
    NSData *out=nil;
    unsigned char *buffer=malloc(1024*1024); if(!buffer){ReleaseFile(file);return nil;}
    CC_SHA256_CTX ctx; CC_SHA256_Init(&ctx); uint64_t total=0;
    while(!token.isCancelled){
        ssize_t n=read(file.fd,buffer,1024*1024);
        if(n<0 && errno==EINTR)continue;
        if(n<0)break;
        if(n==0){
            if(total==[row[@"bytes"] unsignedLongLongValue] && FileStable(file,row,RuleForRow(row),SCCurrentHome())){
                unsigned char hash[CC_SHA256_DIGEST_LENGTH]; CC_SHA256_Final(hash,&ctx);
                out=[NSData dataWithBytes:hash length:sizeof hash];
            }break;
        }
        total+=n; if(total>[row[@"bytes"] unsignedLongLongValue])break;
        CC_SHA256_Update(&ctx,buffer,(CC_LONG)n);
    }
    free(buffer); ReleaseFile(file); return token.isCancelled?nil:out;
}
static ssize_t ReadBlock(int fd,unsigned char *b,size_t cap) {
    size_t done=0; while(done<cap){ssize_t n=read(fd,b+done,cap-done);
        if(n<0&&errno==EINTR)continue; if(n<0)return -1; if(n==0)break; done+=(size_t)n;}
    return (ssize_t)done;
}
static BOOL EqualFiles(NSDictionary *a,NSDictionary *b,NSArray *protection,SCCancellationToken *token) {
    OpenFile left,right;
    if(!OpenObserved(a,protection,YES,&left))return NO;
    if(!OpenObserved(b,protection,YES,&right)){ReleaseFile(left);return NO;}
    unsigned char *x=malloc(1024*1024),*y=malloc(1024*1024); BOOL same=NO;
    uint64_t total=0;
    if(x&&y)while(!token.isCancelled){
        ssize_t n=ReadBlock(left.fd,x,1024*1024),m=ReadBlock(right.fd,y,1024*1024);
        if(n<0||n!=m||memcmp(x,y,(size_t)n))break;
        if(n==0){same=total==[a[@"bytes"] unsignedLongLongValue] &&
            FileStable(left,a,RuleForRow(a),SCCurrentHome()) && FileStable(right,b,RuleForRow(b),SCCurrentHome());break;}
        total+=n; if(total>[a[@"bytes"] unsignedLongLongValue])break;
    }
    free(x); free(y); ReleaseFile(left);ReleaseFile(right);return same&&!token.isCancelled;
}
static NSArray *Duplicates(NSArray *rows,NSArray *protection,NSUInteger minMB,SCCancellationToken *token,SCIssueSink issue){
    NSMutableDictionary *groups=[NSMutableDictionary dictionary]; NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in rows){
        if(![r[@"category"] isEqual:SCCategoryCache] || [r[@"bytes"] unsignedLongLongValue]<(uint64_t)minMB*1024*1024)continue;
        NSMutableArray *group=groups[r[@"bytes"]]; if(!group)groups[r[@"bytes"]]=group=[NSMutableArray array];[group addObject:r];
    }
    NSUInteger groupNumber=0;
    for(NSArray *group in groups.allValues){
        if(group.count<2||token.isCancelled)continue;
        NSMutableDictionary *hashes=[NSMutableDictionary dictionary];
        for(NSDictionary *row in group) @autoreleasepool{
            if(token.isCancelled)break;
            NSData *d=Digest(row,protection,token);
            if(!d){issue(SCIncompleteIssue(SCL(@"analysis.duplicate.analysis.a.file.changed.was.unreadable")));continue;}
            NSMutableArray *g=hashes[d];if(!g)hashes[d]=g=[NSMutableArray array];[g addObject:row];
        }
        for(NSArray *maybe in hashes.allValues){
            NSMutableArray *remaining=[maybe mutableCopy];
            while(remaining.count>1&&!token.isCancelled){
                NSDictionary *first=remaining.firstObject;[remaining removeObjectAtIndex:0];
                NSMutableArray *confirmed=[NSMutableArray arrayWithObject:first];
                for(NSDictionary *other in [remaining copy])if(EqualFiles(first,other,protection,token)){
                    [confirmed addObject:other];[remaining removeObject:other];
                }
                if(confirmed.count<2||token.isCancelled)continue;
                NSMutableArray *stable=[NSMutableArray array];
                for(NSDictionary *r in confirmed)if(SCScanRowCanReveal(r,protection))[stable addObject:r];
                if(stable.count<2)continue;
                ++groupNumber;
                for(NSDictionary *r in stable){NSMutableDictionary *copy=[r mutableCopy];
                    copy[@"category"]=SCCategoryDuplicate;copy[@"groupNumber"]=@(groupNumber);
                    copy[@"status"]=SCL(@"analysis.matching.content.observed.read.only");copy[@"preview"]=@NO;
                    copy[@"detail"]=SCL(@"analysis.size.full.sha.256.and.byte.by");
                    [out addObject:[copy copy]];}
            }
        }
    }
    return out;
}
#endif // SC_SCAN_TESTING
NSArray<NSDictionary *> *SCAnalyze(NSString *page,SCCancellationToken *token,NSArray<NSString *> *protections,NSUInteger largeMB,NSUInteger dupMB,SCIssueSink issue){
    NSCParameterAssert(issue);
    if(!ProtectionSnapshotMatches(protections)){issue(SCIncompleteIssue(SCL(@"analysis.the.protection.list.failed.the.current.registration")));return @[];}
    if(largeMB<1||largeMB>102400||dupMB<1||dupMB>102400){issue(SCIncompleteIssue(SCL(@"analysis.analysis.threshold.is.out.of.range")));return @[];}
#ifndef SC_SCAN_TESTING
    if(![page isEqual:SCPageCleanup]&&![page isEqual:SCPageDeveloper])return @[];
#endif
    __block BOOL incomplete=NO;
    SCIssueSink observe=^(NSString *m){if(SCIsIncompleteIssue(m))incomplete=YES;issue(m);};
    BOOL developer=[page isEqual:SCPageDeveloper];
    NSArray *rows=developer?@[]:Collect(token,protections,observe);
    if([page isEqual:SCPageCleanup]||developer)rows=[rows arrayByAddingObjectsFromArray:CollectExpanded(developer,token,protections,observe)];
    if(incomplete||token.isCancelled||!ProtectionSnapshotMatches(protections)){
        NSMapTable *issued=IssuedCleanupRows();
        @synchronized(issued){for(NSDictionary *r in rows)[issued removeObjectForKey:r];}
    }
    if(token.isCancelled)return @[];
    NSArray *result=rows;
#ifdef SC_SCAN_TESTING
    if([page isEqual:SCPageSpace])result=SpaceRows(rows);
    else if([page isEqual:SCPageLarge]){
        NSMutableArray *big=[NSMutableArray array];
        for(NSDictionary *r in rows) if([r[@"bytes"] unsignedLongLongValue]>=(uint64_t)largeMB*1024*1024)[big addObject:r];result=big;
    }else if([page isEqual:SCPageDuplicates])result=Duplicates(rows,protections,dupMB,token,issue);
    if(!ProtectionSnapshotMatches(protections)){issue(SCIncompleteIssue(SCL(@"analysis.the.protection.list.changed.or.could.not")));return @[];}
    if([page isEqual:SCPageDuplicates])return result;
#endif
    return [result sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return [b[@"bytes"] compare:a[@"bytes"]];}];
}
