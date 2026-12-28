#import "SCProtectionMatch.h"
#import "SCLanguage.h"
#import "SCLocalization.h"
#import "SCMetadataAnalyzer.h"
#import "SCScanEngine.h"
#include <sys/file.h>
#include <sys/sysctl.h>
#import "SCStorage.h"
#import "SCRecovery.h"
#import <CommonCrypto/CommonDigest.h>
#import <AppKit/AppKit.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <unistd.h>
#include <fcntl.h>
#include <pwd.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>

static const int dirFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;

// Legacy names keep existing protection IDs working across upgrades.
static NSString *ProtectionID(NSString *kind,NSString *name) {
    static NSDictionary *aliases;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        aliases=@{@"cache/com.apple.helpd":@"cache.helpd",
                  @"cache/com.apple.appstore":@"cache.appstore",
                  @"cache/com.apple.softwareupdate":@"cache.softwareupdate",
                  @"cache/com.apple.dt.xcode":@"cache.xcode",
                  @"cache/com.apple.fontregistry":@"cache.fonts",
                  @"logs/diagnosticreports":@"logs.diagnostic",
                  @"logs/xcode":@"logs.xcode"};
    });
    return aliases[[kind stringByAppendingFormat:@"/%@",name.lowercaseString]]?:kind;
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
        if(SCExtraProtectionMatches(path,p))return YES;
        if([p hasPrefix:@"ext:"]&&[path.lowercaseString hasSuffix:[@"." stringByAppendingString:[[p substringFromIndex:4] lowercaseString]]])return YES;
        if(![p hasPrefix:@"/"])continue;
        NSString *entry=p;
        // The picker and Darwin may expose different names for the same mount.
        if(Prefix(@"/System/Volumes/Data",entry))entry=[entry substringFromIndex:[@"/System/Volumes/Data" length]];
        if(Prefix(@"/tmp",entry)||Prefix(@"/var",entry))entry=[@"/private" stringByAppendingString:entry];
        if(!entry.length||Prefix(entry,path)||Prefix(path,entry))return YES;
    }
    return NO;
}
static BOOL ProtectedRule(NSDictionary *r, NSArray<NSString *> *p) {
    for(NSString *s in p){
        if([s caseInsensitiveCompare:[@"rule:" stringByAppendingString:r[@"id"]]]==NSOrderedSame ||
           ([r[@"bundle"] length] && [s caseInsensitiveCompare:[@"bundle:" stringByAppendingString:r[@"bundle"]]]==NSOrderedSame)) return YES;
    }
    return NO;
}
static BOOL Local(int fd, fsid_t *expected) {
    struct statfs s;
    return fstatfs(fd,&s)==0 && (s.f_flags&MNT_LOCAL) &&
        (!expected || memcmp(expected,&s.f_fsid,sizeof s.f_fsid)==0);
}
#ifdef SC_SCAN_TESTING
static BOOL SafeDir(int fd, uid_t owner) {
    struct stat s;
    return fstat(fd,&s)==0 && S_ISDIR(s.st_mode) && s.st_uid==owner &&
        !(s.st_mode&0022) && s.st_ino && s.st_nlink && Local(fd,NULL);
}
#endif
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
// Keep a private binding to the immutable row issued by the scanner. Display
// fields copied into a new dictionary never prove a file was observed.
@interface SCObservation : NSObject
@property(nonatomic,weak) NSDictionary *issued;
@property(nonatomic) struct stat original;
@end
@implementation SCObservation
@end

static NSDictionary *IssueRow(NSMutableDictionary *fields,struct stat original) {
    SCObservation *observation=[SCObservation new];
    observation.original=original;
    fields[@"observation"]=observation;
    NSDictionary *row=[fields copy];
    observation.issued=row;
    return row;
}
static BOOL Issued(NSDictionary *row) {
    if(![row isKindOfClass:NSDictionary.class])return NO;
    SCObservation *observation=row[@"observation"];
    return [observation isMemberOfClass:SCObservation.class]&&observation.issued==row&&
        EqualSnapshot(observation.original,row[@"identity"]);
}

static NSString *UserTemporaryDirectory(void) {
#ifdef SC_SCAN_TESTING
    if(SCTestBase)return [SCTestHome stringByAppendingPathComponent:@"Temp"];
#endif
    static NSString *temp;static dispatch_once_t once;
    dispatch_once(&once,^{
        char raw[PATH_MAX],canonical[PATH_MAX];
        size_t n=confstr(_CS_DARWIN_USER_TEMP_DIR,raw,sizeof raw);
        struct stat st;
        if(n>1&&n<=sizeof raw&&realpath(raw,canonical)&&lstat(canonical,&st)==0&&
           S_ISDIR(st.st_mode)&&st.st_uid==getuid()&&!(st.st_mode&0022))
            temp=[NSString stringWithUTF8String:canonical];
    });
    return temp;
}
static BOOL ValidComponent(NSString *name){
    return name.length&&![name isEqual:@"."]&&![name isEqual:@".."]&&![name containsString:@"/"]&&
        [name rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}
static BOOL Package(NSString *name){
    static NSSet *extensions;static dispatch_once_t once;
    dispatch_once(&once,^{extensions=[NSSet setWithArray:@[@"app",@"bundle",@"framework",@"photoslibrary",
        @"photolibrary",@"mailbundle",@"sparsebundle",@"kext",@"plugin",@"appex",@"xpc",@"systemextension"]];});
    return [extensions containsObject:name.pathExtension.lowercaseString];
}
static BOOL Internal(NSString *path){
#ifdef SC_SCAN_TESTING
    if(SCTestBase)return Prefix(SCTestBase,path);
#endif
    NSNumber *internal=nil;
    return [[NSURL fileURLWithPath:path isDirectory:YES] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]&&internal.boolValue;
}
static BOOL DirectoryAllowed(NSString *path,NSString *home,NSString *temp){
#ifdef SC_SCAN_TESTING
    if(SCTestBase&&!Prefix(SCTestBase,path))return NO;
#endif
    if(!path.isAbsolutePath||!home||![path isEqual:[NSString pathWithComponents:path.pathComponents]])return NO;
    for(NSString *part in path.pathComponents){
        if([part isEqual:@"/"])continue;
        if(!ValidComponent(part)||Package(part)||[@[@".trash",@".trashes",@".ssh",@".gnupg",@".aws",@".keychains",@".documentrevisions-v100"] containsObject:part.lowercaseString])return NO;
    }
    if(temp&&Prefix(temp,path))return YES;
#ifdef SC_SCAN_TESTING
    if(SCTestBase)return Prefix(SCTestBase,path);
#endif
    if(Prefix(@"/Users",path)&&path.pathComponents.count>2&&!Prefix(home,path)&&!Prefix(@"/Users/Shared",path))return NO;
    for(NSString *root in @[@"/dev",@"/Network",@"/net",@"/System/Volumes",@"/private/var/db",@"/private/var/folders"])
        if(Prefix(root,path))return NO;
    NSString *library=[home stringByAppendingPathComponent:@"Library"];
    if(Prefix(library,path)){
        for(NSString *name in @[@"Keychains",@"Mail",@"Messages",@"Safari",@"Accounts",@"Calendars",
            @"Application Support/SysClean",@"Application Support/AddressBook",@"Application Support/MobileSync"])
            if(Prefix([library stringByAppendingPathComponent:name],path))return NO;
    }
    return YES;
}
// System trees can be inventoried without granting permission to modify them.
static BOOL SystemProtected(NSString *path,NSString *home,NSString *temp){
    if([path.lastPathComponent hasPrefix:@"."]||Package(path.lastPathComponent))return YES;
    if((temp&&Prefix(temp,path))||Prefix(@"/Library/Caches",path)||Prefix(@"/Library/Logs",path)||
       Prefix(@"/private/tmp",path))return NO;
#ifdef SC_SCAN_TESTING
    if(!SCTestBase||!Prefix(SCTestBase,path))
#endif
    for(NSString *root in @[@"/System",@"/bin",@"/sbin",@"/usr",@"/etc",@"/private",@"/var",
        @"/Library",@"/Applications",@"/cores",@"/dev",@"/opt/homebrew",@"/Network"])
        if(Prefix(root,path))return YES;
    NSString *library=[home stringByAppendingPathComponent:@"Library"];
    for(NSString *name in @[@"Preferences",@"LaunchAgents",@"Containers",@"Group Containers",
        @"Application Support",@"Saved Application State",@"CloudStorage",@"Mobile Documents"]){
        if(Prefix([library stringByAppendingPathComponent:name],path))return YES;
    }
    return NO;
}
static int OpenDirectory(NSString *path){
    if(!DirectoryAllowed(path,SCCurrentHome(),UserTemporaryDirectory()))return -1;
    NSArray *parts=path.pathComponents;
    int fd=-1;
    NSUInteger start=1;
#ifdef SC_SCAN_TESTING
    if(SCTestBase){fd=open(SCTestBase.fileSystemRepresentation,dirFlags);start=SCTestBase.pathComponents.count;}
    else
#endif
    fd=open("/",dirFlags);
    for(NSUInteger i=start;fd>=0&&i<parts.count;i++){
        const char *part=[parts[i] fileSystemRepresentation];
        int child=openat(fd,part,dirFlags);
        if(child<0||!Bound(fd,part,child)||!Local(child,NULL)){
            if(child>=0)close(child);
            close(fd);return -1;
        }
        close(fd);fd=child;
    }
    return fd;
}
static BOOL DirectoryBound(int dir,NSString *path){
    int fresh=OpenDirectory(path);
    if(fresh<0)return NO;
    struct stat a,b;
    BOOL ok=fstat(fresh,&a)==0&&fstat(dir,&b)==0&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino;
    close(fresh);return ok;
}
typedef struct {int dir,fd;} OpenFile;
static void ReleaseFile(OpenFile f){if(f.fd>=0)close(f.fd);if(f.dir>=0)close(f.dir);}
static BOOL FileStable(OpenFile f,NSDictionary *row){
    struct stat s;
    return DirectoryBound(f.dir,[row[@"path"] stringByDeletingLastPathComponent])&&
        Bound(f.dir,[row[@"name"] fileSystemRepresentation],f.fd)&&SameFS(f.dir,f.fd)&&
        fstat(f.fd,&s)==0&&EqualSnapshot(s,row[@"identity"]);
}
static BOOL OpenObserved(NSDictionary *row,NSArray *protections,BOOL content,OpenFile *out){
    if(!Issued(row)||!ProtectionSnapshotMatches(protections))return NO;
    NSString *path=row[@"path"],*parent=path.stringByDeletingLastPathComponent;
    if(![path.lastPathComponent isEqual:row[@"name"]]||!ValidComponent(path.lastPathComponent))return NO;
    OpenFile f={OpenDirectory(parent),-1};
    struct stat st;const char *name=[row[@"name"] fileSystemRepresentation];
    if(f.dir>=0&&fstatat(f.dir,name,&st,AT_SYMLINK_NOFOLLOW)==0&&EqualSnapshot(st,row[@"identity"])){
        f.fd=openat(f.dir,name,(content?O_RDONLY:O_EVTONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(f.fd>=0&&FileStable(f,row)){*out=f;return YES;}
    }
    ReleaseFile(f);return NO;
}

BOOL SCScanRowCanReveal(NSDictionary *row,NSArray<NSString *> *protections) {
    OpenFile f;if(!OpenObserved(row,protections,NO,&f))return NO;
    ReleaseFile(f);return YES;
}
static BOOL LogArchive(NSString *name) {
    NSString *n=name.lowercaseString;
    return [n hasSuffix:@".gz"]||[n hasSuffix:@".old"]||[n hasSuffix:@".crash"]||[n hasSuffix:@".ips"]||[n hasSuffix:@".diag"]||[n hasSuffix:@".log.1"];
}
static NSSet<NSString *> *ObservedRunningBundleIDs(void) {
#ifdef SC_SCAN_TESTING
    if(SCTestBase) return [NSSet set];
#endif
    __block NSMutableSet *ids=[NSMutableSet set];
    void (^snapshot)(void)=^{
        for(NSRunningApplication *app in NSWorkspace.sharedWorkspace.runningApplications)
            if(app.bundleIdentifier.length&&!app.terminated) [ids addObject:app.bundleIdentifier.lowercaseString];
    };
    if(NSThread.isMainThread) snapshot(); else dispatch_sync(dispatch_get_main_queue(),snapshot);
    return [ids copy];
}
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
    if(!running||!processes||([rule[@"bundle"] length]&&[running containsObject:[rule[@"bundle"] lowercaseString]]))return NO;
    for(NSString *name in processes)for(NSString *prefix in rule[@"processes"]){
        // Darwin can truncate p_comm. Treat short matching prefixes,
        // helper names and ambiguous matches conservatively.
        if([name isEqual:prefix]||[name hasPrefix:prefix]||
            (prefix.length>=4&&[name containsString:prefix])||([name length]>=4&&[prefix hasPrefix:name]))return NO;
    }
    return YES;
}

NSDictionary *SCFreezeObservedRow(NSDictionary *row,NSArray *protections,NSString **reason){
    if(!Issued(row)||![row[@"preview"] isEqual:@YES]){
        *reason=SCBilingual(@"不是本次扫描可操作的原始文件记录。",@"This is not an actionable original file record from this scan.");return nil;
    }
    NSString *path=row[@"path"],*home=SCCurrentHome();
    if(!home||SystemProtected(path,home,UserTemporaryDirectory())||
       SCPathIsProtected(path,protections)||ProtectedRule(@{@"id":row[@"rule"],@"bundle":row[@"bundle"]},protections)){
        *reason=SCBilingual(@"系统或用户保护禁止清理。",@"System or user protection prevents cleanup.");return nil;
    }
    if(ProtectedRule(@{@"id":row[@"baseRule"]?:@"",@"bundle":row[@"baseBundle"]?:@""},protections)){*reason=SCBilingual(@"用户保护禁止清理。",@"User protection prevents cleanup.");return nil;}
    if([row[@"legacyRule"] length]){
        for(NSString *entry in protections)if([entry caseInsensitiveCompare:row[@"legacyRule"]]==NSOrderedSame){
            *reason=SCBilingual(@"用户保护禁止清理。",@"User protection prevents cleanup.");return nil;
        }
    }
    NSDictionary *expanded=ExpandedRuleForRow(row);
    if(expanded&&![row[@"personal"] boolValue]&&!ExpandedInactive(expanded,ObservedRunningBundleIDs(),ExpandedProcessNames())){*reason=SCBilingual(@"关联进程正在运行或状态未知。",@"Associated process is running or its state is unknown.");return nil;}
    return row;
}
BOOL SCScanRowCanTrash(NSDictionary *row,NSArray *protections) {
    NSString *reason=nil;
    if(!SCFreezeObservedRow(row,protections,&reason))return NO;
    NSString *bundle=row[@"bundle"];
    if(bundle.length&&[ObservedRunningBundleIDs() containsObject:bundle.lowercaseString])return NO;
    return SCScanRowCanReveal(row,protections);
}

#if !defined(SC_SCAN_TESTING) && !defined(SC_TRASH_TESTING)
// Keep the verified source open across Finder's path-based Trash operation.
NSString *SCMoveReviewedFile(NSDictionary *row,NSArray *protections,NSString *batch,BOOL (^cancelled)(void),NSString **detail,BOOL *indexed) {
    *indexed=NO;
    NSString *path=row[@"path"];
    NSURL *source=[NSURL fileURLWithPath:path isDirectory:NO], *destination=nil;
    NSError *error=nil;
    OpenFile f;
    if(!SCFreezeObservedRow(row,protections,detail)||!OpenObserved(row,protections,YES,&f)){
        *detail=SCBilingual(@"关联应用正在运行、保护已变化或文件无法复核。",@"The associated app is running, protection has changed, or the file cannot be verified.");return @"stale";
    }
    @try {
        if(flock(f.fd,LOCK_EX|LOCK_NB)!=0){
            *detail=SCBilingual(@"文件被锁定或无法取得锁，跳过。",@"The file is locked or cannot be locked; skipped.");return @"stale";
        }
        NSString *bundle=row[@"bundle"];
        if(bundle.length&&[ObservedRunningBundleIDs() containsObject:bundle.lowercaseString]){
            *detail=SCBilingual(@"关联应用正在运行。",@"The associated app is running.");return @"stale";
        }
        if(!ProtectionSnapshotMatches(protections)||!FileStable(f,row)){
            *detail=SCBilingual(@"文件或保护已变化。",@"The file or protection has changed.");return @"stale";
        }
        if(cancelled()){*detail=SCBilingual(@"已取消。",@"Cancelled.");return @"cancelled";}
        // Check the full pathname once more after the slower preferences and
        // process checks. The OS does not provide an atomic compare-and-trash.
        struct stat named;
        if(lstat(path.fileSystemRepresentation,&named)!=0||!EqualSnapshot(named,row[@"identity"])){
            *detail=SCBilingual(@"原路径已变化。",@"The original path has changed.");return @"stale";
        }
        BOOL moved=[NSFileManager.defaultManager trashItemAtURL:source resultingItemURL:&destination error:&error];
        struct stat old,current,post;
        BOOL gone=fstatat(f.dir,[row[@"name"] fileSystemRepresentation],&current,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
        if(moved&&gone&&destination.isFileURL&&destination.path.length&&fstat(f.fd,&old)==0&&
           lstat(destination.path.fileSystemRepresentation,&post)==0&&S_ISREG(post.st_mode)&&
           old.st_dev==post.st_dev&&old.st_ino==post.st_ino&&post.st_uid==getuid()){
            *indexed=SCRecoveryRecord(source.path,destination.path,batch);
            if(!*indexed){
                *detail=SCBilingual(@"文件已移入废纸篓，但未保存原位置，后续移动已停止。请在 Finder 中检查。",@"Moved to Trash, but the original location could not be saved. Further moves stopped. Check Finder.");
                return @"moved";
            }
            *detail=SCBilingual(@"可在 Finder 废纸篓中恢复。",@"You can restore it from the Trash in Finder.");return @"moved";
        }
        if(!moved&&FileStable(f,row)){
            *detail=error.localizedDescription?:SCBilingual(@"系统拒绝移动，原文件仍在。",@"The system refused the move; the original file remains.");return @"failed";
        }
        *detail=SCBilingual(@"无法确认移动结果，已停止。请检查原位置和废纸篓。",@"The move result could not be confirmed. Check the original location and Trash.");return @"uncertain";
    } @catch(NSException *exception) {
        (void)exception;
        *detail=SCBilingual(@"系统移动时发生异常，已停止。请检查原位置和废纸篓。",@"An exception occurred during the move. Check the original location and Trash.");return @"uncertain";
    } @finally { ReleaseFile(f); }
}
#endif

static uint64_t AddSaturating(uint64_t a,uint64_t b) {return UINT64_MAX-a<b?UINT64_MAX:a+b;}
static NSArray *SpaceRows(NSArray *files) {
    NSMutableDictionary *by=[NSMutableDictionary dictionary];
    for(NSDictionary *r in files){
        NSString *p=[r[@"path"] stringByDeletingLastPathComponent]; NSMutableDictionary *d=by[p];
        if(!d){d=[@{@"name":p.lastPathComponent,@"path":p,@"category":[r[@"personal"] boolValue]?@"自选目录":@"默认目录",
            @"status":@"只读",@"risk":@"—",@"bytes":@0,@"allocated":@0,@"count":@0} mutableCopy]; by[p]=d;}
        d[@"bytes"]=@(AddSaturating([d[@"bytes"] unsignedLongLongValue],[r[@"bytes"] unsignedLongLongValue]));
        d[@"allocated"]=@(AddSaturating([d[@"allocated"] unsignedLongLongValue],[r[@"allocated"] unsignedLongLongValue]));
        d[@"count"]=@([d[@"count"] unsignedIntegerValue]+1);
    }
    NSMutableArray *out=[NSMutableArray array];
    for(NSMutableDictionary *r in by.allValues){r[@"detail"]=[NSString stringWithFormat:SCBilingual(@"%@ 个已观察的直接普通文件；估算不代表全目录或可释放空间。",@"%@ observed direct regular files; the estimate does not represent the entire directory or reclaimable space."),r[@"count"]];[out addObject:[r copy]];}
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
            if(total==[row[@"bytes"] unsignedLongLongValue] && FileStable(file,row)){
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
typedef NS_ENUM(NSInteger, SCComparison) { SCCompareError=-1, SCDifferent=0, SCEqual=1 };
static SCComparison EqualFiles(NSDictionary *a,NSDictionary *b,NSArray *protection,SCCancellationToken *token) {
    OpenFile left,right;
    if(!OpenObserved(a,protection,YES,&left))return SCCompareError;
    if(!OpenObserved(b,protection,YES,&right)){ReleaseFile(left);return SCCompareError;}
    unsigned char *x=malloc(1024*1024),*y=malloc(1024*1024); SCComparison result=SCCompareError;
    uint64_t total=0;
    if(x&&y)while(!token.isCancelled){
        ssize_t n=ReadBlock(left.fd,x,1024*1024),m=ReadBlock(right.fd,y,1024*1024);
        if(n<0||m<0||n!=m)break;
        if(memcmp(x,y,(size_t)n)){
            if(FileStable(left,a) && FileStable(right,b))result=SCDifferent;
            break;
        }
        if(n==0){
            if(total==[a[@"bytes"] unsignedLongLongValue] &&
               FileStable(left,a) && FileStable(right,b))result=SCEqual;
            break;
        }
        total+=n; if(total>[a[@"bytes"] unsignedLongLongValue])break;
    }
    free(x); free(y); ReleaseFile(left);ReleaseFile(right);return token.isCancelled?SCCompareError:result;
}
static NSArray *Duplicates(NSArray *rows,NSArray *protection,NSUInteger minMB,SCCancellationToken *token,SCIssueSink issue){
    NSMutableDictionary *groups=[NSMutableDictionary dictionary]; NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in rows){
        if(token.isCancelled)return @[];
        if(![r[@"compare"] boolValue] || [r[@"bytes"] unsignedLongLongValue]<(uint64_t)minMB*1024*1024)continue;
        NSMutableArray *group=groups[r[@"bytes"]]; if(!group)groups[r[@"bytes"]]=group=[NSMutableArray array];[group addObject:r];
    }
    NSUInteger groupNumber=0;
    for(NSArray *group in groups.allValues){
        if(group.count<2||token.isCancelled)continue;
        NSMutableDictionary *hashes=[NSMutableDictionary dictionary];
        for(NSDictionary *row in group) @autoreleasepool{
            if(token.isCancelled)break;
            NSData *d=Digest(row,protection,token);
            if(!d){issue(SCBilingual(@"[不完整] 重复文件分析：有文件状态改变、不可读取或任务取消，未归组。",@"[不完整] Duplicate analysis: a file changed, could not be read, or the task was cancelled; it was not grouped."));continue;}
            NSMutableArray *g=hashes[d];if(!g)hashes[d]=g=[NSMutableArray array];[g addObject:row];
        }
        for(NSArray *maybe in hashes.allValues){
            NSMutableArray *remaining=[maybe mutableCopy];
            while(remaining.count>1&&!token.isCancelled){
                NSDictionary *first=remaining.firstObject;[remaining removeObjectAtIndex:0];
                NSMutableArray *confirmed=[NSMutableArray arrayWithObject:first];
                NSArray *candidates=remaining;
                remaining=[NSMutableArray array];
                for(NSDictionary *other in candidates)@autoreleasepool{
                    if(token.isCancelled)break;
                    SCComparison comparison=EqualFiles(first,other,protection,token);
                    if(comparison==SCCompareError)issue(SCBilingual(@"[不完整] 重复文件逐字节比较失败，文件可能已变化。",@"[不完整] Byte-by-byte comparison failed; a file may have changed."));
                    if(comparison==SCEqual)[confirmed addObject:other];
                    else [remaining addObject:other];
                }
                if(confirmed.count<2||token.isCancelled)continue;
                NSMutableArray *stable=[NSMutableArray array];
                for(NSDictionary *r in confirmed)@autoreleasepool{
                    if(token.isCancelled)return @[];
                    if(SCScanRowCanReveal(r,protection))[stable addObject:r];
                    else issue(SCBilingual(@"[不完整] 重复文件最终身份复核失败。",@"[不完整] Final identity verification for duplicate files failed."));
                }
                if(stable.count<2)continue;
                ++groupNumber;
                NSString *groupID=NSUUID.UUID.UUIDString;
                for(NSDictionary *r in stable){NSMutableDictionary *copy=[r mutableCopy];
                    copy[@"category"]=[NSString stringWithFormat:@"重复组 %lu",(unsigned long)groupNumber];
                    copy[@"duplicateGroup"]=groupID;
                    if([r[@"preview"] boolValue])copy[@"status"]=@"内容一致，可勾选";
                    copy[@"detail"]=[r[@"detail"] stringByAppendingString:SCBilingual(@" 完整内容比对一致，每组至少保留一个文件。",@" Full contents match; retain at least one file in each group.")];
                    SCObservation *obs=r[@"observation"];
                    [out addObject:IssueRow(copy,obs.original)];
                }
            }
        }
    }
    return out;
}
@interface SCFileScan : NSObject
@property(nonatomic,copy) NSString *home,*temp,*cache,*logs,*page;
@property(nonatomic,copy) NSArray *protections;
@property(nonatomic,copy) NSSet *running;
@property(nonatomic,strong) SCCancellationToken *token;
@property(nonatomic,copy) SCIssueSink issue;
@property(nonatomic,strong) NSMutableArray *files,*notes;
@property(nonatomic) BOOL manual,recursive;
@property(nonatomic,copy) NSSet *processes;
@property(nonatomic,copy) NSString *onlyName;
@property(nonatomic,copy) NSDictionary *developer;
@end
@implementation SCFileScan
@end

NSDictionary<NSString *,NSString *> *SCDeveloperRoots(NSString *home){
    if(!home)return @{};
    NSDictionary *relative=@{@"npm":@".npm/_cacache",@"pip":@"Library/Caches/pip",@"Yarn":@"Library/Caches/Yarn",
        @"Homebrew":@"Library/Caches/Homebrew",@"CocoaPods":@"Library/Caches/CocoaPods",
        @"Gradle":@".gradle/caches",@"Go":@"Library/Caches/go-build",
        @"Xcode DerivedData":@"Library/Developer/Xcode/DerivedData",
        @"SwiftPM":@"Library/Caches/org.swift.swiftpm",@"uv":@".cache/uv"};
    NSMutableDictionary *roots=[NSMutableDictionary dictionary];
    for(NSString *name in relative)roots[name]=[home stringByAppendingPathComponent:relative[name]];
    return [roots copy];
}
// Known names are aliases for existing protection settings, never admission
// criteria. Every other subtree gets the same file-level review.
static NSDictionary *BaseClassification(SCFileScan *scan,NSString *path){
    for(NSString *tool in scan.developer){
        NSString *root=scan.developer[tool];
        if([path rangeOfString:root options:NSAnchoredSearch|NSCaseInsensitiveSearch].location==0&&Prefix(root,path)){
            BOOL xcode=[tool hasPrefix:@"Xcode"];
            return @{@"id":xcode?@"cache.xcode":[@"dev." stringByAppendingString:tool.lowercaseString],
                     @"category":tool,@"bundle":xcode?@"com.apple.dt.Xcode":([tool isEqual:@"SwiftPM"]?@"org.swift.swiftpm":@""),@"age":@7};
        }
    }
    NSString *root=nil,*kind=nil,*category=nil;
    if(Prefix(scan.cache,path)){root=scan.cache;kind=@"cache";category=@"缓存";}
    else if(Prefix(scan.logs,path)){root=scan.logs;kind=@"logs";category=@"日志";}
    else if(scan.temp&&Prefix(scan.temp,path)){root=scan.temp;kind=@"temp";category=@"临时文件";}
    else if(Prefix(@"/Library/Caches",path)){root=@"/Library/Caches";kind=@"cache";category=@"缓存";}
    else if(Prefix(@"/Library/Logs",path)){root=@"/Library/Logs";kind=@"logs";category=@"日志";}
    else if(Prefix(@"/private/tmp",path)){root=@"/private/tmp";kind=@"temp";category=@"临时文件";}
    else return @{@"id":@"personal",@"category":@"个人文件",@"bundle":@"",@"age":@0};
    NSArray *parts=path.pathComponents;NSUInteger index=root.pathComponents.count;
    NSString *name=parts.count>index+1?parts[index]:@"";
    NSString *identifier=ProtectionID(kind,name);
    NSString *bundle=[name containsString:@"."]?name:@"";
    if([identifier isEqual:@"logs.xcode"])bundle=@"com.apple.dt.Xcode";
    if([name caseInsensitiveCompare:@"Google"]==NSOrderedSame&&parts.count>index+2&&
       [parts[index+1] caseInsensitiveCompare:@"Chrome"]==NSOrderedSame)bundle=@"com.google.Chrome";
    if([name caseInsensitiveCompare:@"Firefox"]==NSOrderedSame)bundle=@"org.mozilla.firefox";
    return @{@"id":identifier,@"category":category,@"bundle":bundle,@"age":[kind isEqual:@"logs"]?@14:@7};
}
static NSDictionary *Classification(SCFileScan *scan,NSString *path){
    NSDictionary *base=BaseClassification(scan,path);
    if(!scan.home)return base;
    for(NSDictionary *rule in ExpandedRules()){
        NSString *root=[scan.home stringByAppendingPathComponent:[NSString pathWithComponents:rule[@"relative"]]];
        if(!Prefix(root,path))continue;
        NSMutableDictionary *result=[base mutableCopy];
        result[@"expanded"]=rule;result[@"expandedRoot"]=root;
        result[@"id"]=rule[@"id"];result[@"bundle"]=rule[@"bundle"];
        result[@"age"]=rule[@"age"];result[@"baseID"]=base[@"id"];
        result[@"baseBundle"]=base[@"bundle"];
        return result;
    }
    return base;
}
static BOOL ExpandedAliasesProtected(NSDictionary *classification,NSArray *protections){
    if(!classification[@"expanded"])return NO;
    return ProtectedRule(@{@"id":classification[@"baseID"]?:@"",@"bundle":classification[@"baseBundle"]?:@""},protections);
}
BOOL SCOriginalIsProtected(NSString *path,NSArray *protections){
    NSString *home=SCCurrentHome();if(!home||!path.isAbsolutePath||!protections)return YES;
    SCFileScan *scan=[SCFileScan new];scan.home=home;
    scan.cache=[home stringByAppendingPathComponent:@"Library/Caches"];
    scan.logs=[home stringByAppendingPathComponent:@"Library/Logs"];
    scan.temp=UserTemporaryDirectory();scan.developer=SCDeveloperRoots(home);
    NSDictionary *rule=Classification(scan,path);
    if(scan.developer[rule[@"category"]]){
        NSString *legacy=Prefix(scan.cache,path)?@"rule:cache":@"rule:personal";
        for(NSString *entry in protections)if([entry caseInsensitiveCompare:legacy]==NSOrderedSame)return YES;
    }
    return ProtectedRule(rule,protections)||ExpandedAliasesProtected(rule,protections)||SCPathIsProtected(path,protections);
}
static void Note(SCFileScan *scan,NSString *path,NSString *reason){
    scan.issue([NSString stringWithFormat:@"%@：%@",path,reason]);
    if(([scan.page isEqual:@"开发工具"]||[scan.page isEqual:@"系统清理"])&&scan.notes.count<5000)
        [scan.notes addObject:@{@"name":path.lastPathComponent,@"path":path,@"category":@"范围提示",
            @"status":@"仅查看",@"preview":@NO,@"detail":reason}];
}
static void Observe(SCFileScan *scan,NSString *path,struct stat st) {
    SCFileIdentity *identity=Snapshot(st);
    if(!identity){
        // Files without move authority still contribute visible metadata.
        NSString *reason=st.st_uid!=getuid()?SCBilingual(@"非当前用户所有",@"Not owned by the current user"):SCBilingual(@"多重硬链接或文件标记受限",@"Multiple hard links or restricted file flags");
        if(st.st_size<0||st.st_blocks<0||st.st_nlink>1){Note(scan,path,reason);return;}
        [scan.files addObject:@{@"name":path.lastPathComponent,@"path":path,@"category":@"普通文件",
            @"status":@"仅查看",@"preview":@NO,@"detail":reason,@"personal":@(scan.manual),
            @"bytes":@(st.st_size),@"allocated":@((uint64_t)st.st_blocks*512)}];
        return;
    }
    NSDictionary *rule=Classification(scan,path);
    NSString *bundle=rule[@"bundle"];
    BOOL protected=SCPathIsProtected(path,scan.protections)||ProtectedRule(rule,scan.protections)||ExpandedAliasesProtected(rule,scan.protections);
    // Keep generic protections in force when a tool gets a more specific rule.
    NSString *legacy=nil;
    if(scan.developer[rule[@"category"]]){
        legacy=Prefix(scan.cache,path)?@"rule:cache":@"rule:personal";
        for(NSString *entry in scan.protections)if([entry caseInsensitiveCompare:legacy]==NSOrderedSame){protected=YES;break;}
    }
    BOOL system=SystemProtected(path,scan.home,scan.temp);
    BOOL running=bundle.length&&[scan.running containsObject:bundle.lowercaseString];
    NSDate *date=SCDateFromFileTimestamp(identity.modificationTime);
    BOOL old=date&&-date.timeIntervalSinceNow>=[rule[@"age"] doubleValue]*86400;
    BOOL log=[rule[@"category"] isEqual:@"日志"];
    BOOL recommended=!scan.manual&&old&&(!log||LogArchive(path.lastPathComponent));
    if(rule[@"expanded"]&&!scan.manual){
        NSUInteger n=[rule[@"expandedRoot"] pathComponents].count;
        NSArray *parts=path.pathComponents;
        NSArray *tail=parts.count>=n?[parts subarrayWithRange:NSMakeRange(n,parts.count-n)]:@[];
        recommended=recommended&&CacheTail(rule[@"expanded"],tail,YES)&&ExpandedInactive(rule[@"expanded"],scan.running,scan.processes);
    }
    BOOL manual=scan.manual||[scan.page isEqual:@"大文件"]||[scan.page isEqual:@"重复文件"];
    BOOL preview=!system&&!protected&&!running&&(manual||recommended);
    NSString *status=@"可勾选",*detail=SCBilingual(@"按位置和时间筛选，请先确认关联应用不再需要此文件。",@"Selected by location and age; first confirm the associated app no longer needs this file.");
    if(protected){status=@"已保护";detail=SCBilingual(@"允许查看和分析，禁止清理。",@"Viewing and analysis are allowed; cleanup is prohibited.");}
    else if(system){status=@"系统保护";detail=SCBilingual(@"系统、应用数据或隐藏文件，仅供查看。",@"System, application data or hidden file; view only.");}
    else if(running){status=@"应用运行中";detail=SCBilingual(@"退出关联应用后重新扫描。",@"Quit the associated app and scan again.");}
    else if(manual){status=@"手动选择";detail=SCBilingual(@"所选项目可能包含个人文件或近期文件。请核对用途和路径，移入废纸篓会改变原位置。",@"Selected items may contain personal or recent files. Check their purpose and paths; moving to Trash changes their original location.");}
    else if(!recommended){status=@"近期或活跃文件";detail=SCBilingual(@"默认扫描保留近期文件和非归档日志。可选择目录进行手动检查。",@"The default scan keeps recent files and non-archived logs. Choose a directory for manual review.");}
    NSMutableDictionary *row=[@{@"id":NSUUID.UUID.UUIDString,@"name":path.lastPathComponent,@"path":path,
        @"category":rule[@"category"],@"rule":rule[@"id"],@"bundle":bundle,@"personal":@(scan.manual),
        @"protected":@(protected),@"preview":@(preview),@"bytes":@(identity.logicalBytes),@"identity":identity,
        @"status":status,@"detail":detail,@"risk":manual?@"高":@"需核对",
        @"compare":@(!system&&(scan.manual||!log))} mutableCopy];
    if(legacy)row[@"legacyRule"]=legacy;
    if(rule[@"expanded"]){row[@"baseRule"]=rule[@"baseID"];row[@"baseBundle"]=rule[@"baseBundle"];}
    if(identity.allocatedBytes)row[@"allocated"]=identity.allocatedBytes;
    if(date)row[@"modified"]=date;
    [scan.files addObject:IssueRow(row,st)];
}

// Takes ownership of fd. Walk only verified children, never targets of links.
static void Walk(SCFileScan *scan,int fd,NSString *path,NSUInteger depth){
    DIR *stream=fdopendir(fd);
    if(!stream){close(fd);Note(scan,path,SCBilingual(@"无法枚举目录",@"Cannot enumerate directory"));return;}
    NSUInteger first=scan.files.count;
    struct stat parent;
    if(fstat(fd,&parent)!=0){closedir(stream);Note(scan,path,SCBilingual(@"无法读取目录身份",@"Cannot read directory identity"));return;}
    while(!scan.token.isCancelled)@autoreleasepool{
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){if(errno)Note(scan,path,SCBilingual(@"枚举中断",@"Directory enumeration interrupted"));break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        NSString *name=[NSString stringWithUTF8String:entry->d_name];
        if(scan.onlyName&&![scan.onlyName isEqual:name])continue;
        if(!ValidComponent(name)){Note(scan,path,SCBilingual(@"跳过无法安全显示的名称",@"Skipped a name that cannot be displayed safely"));continue;}
        NSString *child=[path stringByAppendingPathComponent:name];
        struct stat st;
        if(fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0){
            Note(scan,child,SCBilingual(@"文件状态不可读取",@"Cannot read file status"));continue;
        }
        if(S_ISLNK(st.st_mode)){Note(scan,child,SCBilingual(@"不跟随符号链接",@"Symbolic link not followed"));continue;}
        NSNumber *ubiquitous=nil;
        if([[NSURL fileURLWithPath:child] getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:NULL] && ubiquitous.boolValue){
            Note(scan,child,SCBilingual(@"云项目未展开或读取",@"Cloud item not expanded or read"));continue;
        }
        if(S_ISDIR(st.st_mode)){
            if(!scan.recursive)continue;
            if(Prefix(@"/private/tmp",child)&&st.st_uid!=getuid()){
                Note(scan,child,SCBilingual(@"其他用户的临时目录，未展开",@"Another user’s temporary directory was not expanded"));continue;
            }
            if(!DirectoryAllowed(child,scan.home,scan.temp)){
                Note(scan,child,SCBilingual(@"应用包或受限目录，未展开",@"Application package or restricted directory was not expanded"));continue;
            }
            // The system volume can cross a firmlink into Data at the top level.
            if(st.st_dev!=parent.st_dev&&![path isEqual:@"/"]){Note(scan,child,SCBilingual(@"跳过挂载点",@"Mount point skipped"));continue;}
            int sub=openat(fd,entry->d_name,dirFlags);
            if(sub<0||!Bound(fd,entry->d_name,sub)||!Local(sub,NULL)||
               (st.st_dev!=parent.st_dev&&!Internal(child))){
                if(sub>=0)close(sub);
                Note(scan,child,SCBilingual(@"无权限或目录身份无法确认",@"Permission denied or directory identity could not be verified"));continue;
            }
            Walk(scan,sub,child,depth+1);
        }else if(st.st_dev==parent.st_dev&&S_ISREG(st.st_mode)){
            Observe(scan,child,st);
        }else Note(scan,child,SCBilingual(@"不支持跨卷或特殊文件",@"Cross-volume or special file not supported"));
    }
    struct stat now;
    if(lstat(path.fileSystemRepresentation,&now)!=0||now.st_dev!=parent.st_dev||now.st_ino!=parent.st_ino){
        [scan.files removeObjectsInRange:NSMakeRange(first,scan.files.count-first)];
        Note(scan,path,SCBilingual(@"目录身份变化，已丢弃本目录观察",@"Directory identity changed; observations from this directory were discarded"));
    }
    closedir(stream);
}

static NSArray *AnalyzeRoots(NSURL *folder,NSString *onlyName,BOOL recursive,NSString *page,SCCancellationToken *token,NSArray *protections,
                             NSUInteger largeMB,NSUInteger dupMB,SCIssueSink issue){
    NSDictionary *pageAliases=@{SCPageSpace:@"空间分析",SCPageLarge:@"大文件",SCPageDuplicates:@"重复文件",SCPageCleanup:@"系统清理",SCPageDeveloper:@"开发工具"};
    page=pageAliases[page]?:page;
    if(![@[@"空间分析",@"大文件",@"重复文件",@"系统清理",@"开发工具"] containsObject:page]||
       !largeMB||!dupMB||largeMB>102400||dupMB>102400||!ProtectionSnapshotMatches(protections)){
        issue(SCBilingual(@"[不完整] 无效的分析参数或保护设置。",@"[不完整] Invalid analysis parameters or protection settings."));return @[];
    }
    SCFileScan *scan=[SCFileScan new];
    scan.home=SCCurrentHome();
    if(!scan.home){issue(SCBilingual(@"[不完整] 无法确认当前账户。",@"[不完整] Cannot verify the current account."));return @[];}
    scan.temp=UserTemporaryDirectory();
    scan.cache=[scan.home stringByAppendingPathComponent:@"Library/Caches"];
    scan.logs=[scan.home stringByAppendingPathComponent:@"Library/Logs"];
    scan.onlyName=onlyName;scan.recursive=recursive;scan.manual=folder!=nil;scan.token=token;scan.page=page;scan.protections=protections;
    scan.issue=issue;scan.running=ObservedRunningBundleIDs();scan.processes=ExpandedProcessNames();
    scan.files=[NSMutableArray array];scan.notes=[NSMutableArray array];
    scan.developer=SCDeveloperRoots(scan.home);
    NSMutableArray *roots=[NSMutableArray array];
    if(folder)[roots addObject:folder.path];
    else if([page isEqual:@"开发工具"]){
        for(NSString *tool in [scan.developer.allKeys sortedArrayUsingSelector:@selector(compare:)])
            [roots addObject:scan.developer[tool]];
    }else {
        [roots addObjectsFromArray:@[scan.logs,scan.cache]];
        if(scan.temp)[roots addObject:scan.temp];
#ifndef SC_SCAN_TESTING
        [roots addObjectsFromArray:@[@"/Library/Caches",@"/Library/Logs",@"/private/tmp"]];
#endif
    }
    if(!folder){
        for(NSDictionary *rule in ExpandedRules()){
            if([page isEqual:@"开发工具"]&&![rule[@"developer"] boolValue])continue;
            NSString *root=[scan.home stringByAppendingPathComponent:[NSString pathWithComponents:rule[@"relative"]]];
            BOOL covered=NO;for(NSString *existing in roots)if(Prefix(existing,root)){covered=YES;break;}
            if(!covered)[roots addObject:root];
        }
    }
    for(NSString *path in roots){
        if(token.isCancelled)return @[];
        int fd=OpenDirectory(path);
        if(fd<0||(!folder&&!Internal(path))){
            if(fd>=0)close(fd);
            Note(scan,path,SCBilingual(@"目录不存在、受保护、非本地卷或没有访问权限",@"Directory is missing, protected, on a non-local volume, or inaccessible"));continue;
        }
        Walk(scan,fd,path,0);
    }
    if(token.isCancelled)return @[];
    if(scan.notes.count>=5000)issue(SCBilingual(@"范围提示最多显示 5000 条。",@"At most 5,000 scope notices are shown."));
    NSArray *result=scan.files;
    if([page isEqual:@"重复文件"])result=Duplicates(result,protections,dupMB,token,issue);
    else{
        if([page isEqual:@"空间分析"])result=SpaceRows(result);
        else if([page isEqual:@"大文件"]){
            NSPredicate *big=[NSPredicate predicateWithBlock:^BOOL(NSDictionary *row,NSDictionary *bindings){
                (void)bindings;return [row[@"bytes"] unsignedLongLongValue]>=(uint64_t)largeMB*1024*1024;
            }];
            result=[result filteredArrayUsingPredicate:big];
        }
        result=[result sortedArrayUsingDescriptors:@[[NSSortDescriptor sortDescriptorWithKey:@"bytes" ascending:NO]]];
    }
    if(!ProtectionSnapshotMatches(protections)){
        issue(SCBilingual(@"[不完整] 保护已发生变化，已丢弃本次扫描。",@"[不完整] Protection changed; scan results were discarded."));return @[];
    }
    if(token.isCancelled)return @[];
    return scan.notes.count?[result arrayByAddingObjectsFromArray:scan.notes]:result;
}
NSArray<NSDictionary *> *SCAnalyze(NSString *page,SCCancellationToken *token,NSArray *protections,
                                  NSUInteger largeMB,NSUInteger dupMB,SCIssueSink issue){
    return AnalyzeRoots(nil,nil,YES,page,token,protections,largeMB,dupMB,issue);
}
NSArray<NSDictionary *> *SCAnalyzeDirectory(NSURL *directory,NSString *page,SCCancellationToken *token,
    NSArray *protections,NSUInteger largeMB,NSUInteger dupMB,SCIssueSink issue){
    if(!directory.isFileURL||!directory.path.length){issue(SCBilingual(@"[不完整] 请选择本地目录。",@"[不完整] Choose a local directory."));return @[];}
    return AnalyzeRoots(directory,nil,YES,page,token,protections,largeMB,dupMB,issue);
}

NSArray<NSDictionary *> *SCAnalyzeFile(NSURL *file,SCCancellationToken *token,NSArray *protections,SCIssueSink issue){
    if(!file.isFileURL||!file.path.isAbsolutePath||!ValidComponent(file.lastPathComponent)){
        issue(SCBilingual(@"[不完整] 文件路径无效。",@"[不完整] Invalid file path."));return @[];
    }
    return AnalyzeRoots(file.URLByDeletingLastPathComponent,file.lastPathComponent,NO,@"系统清理",token,protections,1,1,issue);
}
NSArray<NSDictionary *> *SCAnalyzeRule(NSURL *directory,BOOL recursive,SCCancellationToken *token,
    NSArray *protections,SCIssueSink issue){
    if(!directory.isFileURL||!directory.path.length){issue(SCBilingual(@"[不完整] 规则目录无效。",@"[不完整] The rule directory is invalid."));return @[];}
    return AnalyzeRoots(directory,nil,recursive,@"系统清理",token,protections,1,1,issue);
}

// A metadata row is only a provisional selection. Issue a new observation for
// the same file, keeping the scanner's own provenance and current safeguards.
static NSDictionary *ObserveMetadataRow(NSDictionary *metadata, NSArray *protections,
                                        SCCancellationToken *token) {
    if (token.cancelled || !SCMetadataRowCanReview(metadata,protections)) return nil;
    NSString *path=metadata[@"path"];
    if (![path isKindOfClass:NSString.class] || !path.isAbsolutePath) return nil;
    NSArray *rows=SCAnalyzeFile([NSURL fileURLWithPath:path],token,protections,^(NSString *issue){(void)issue;});
    for (NSDictionary *row in rows) {
        SCFileIdentity *identity=row[@"identity"];
        if ([row[@"path"] isEqual:path] && [identity isMemberOfClass:SCFileIdentity.class] &&
            [identity matchesSnapshot:metadata[@"identity"]] && SCScanRowCanTrash(row,protections) &&
            SCMetadataRowCanReview(metadata,protections)) return row;
    }
    return nil;
}

NSArray<NSDictionary *> *SCObserveMetadataSelection(NSArray<NSDictionary *> *rows,
    NSSet<NSString *> *selected, NSArray<NSString *> *protections, SCCancellationToken *token) {
    if (![rows isKindOfClass:NSArray.class] || ![selected isKindOfClass:NSSet.class] ||
        !selected.count || ![token isMemberOfClass:SCCancellationToken.class] || token.cancelled) return nil;
    NSMutableDictionary *byID=[NSMutableDictionary dictionary];
    for (id row in rows) {
        if (![row isKindOfClass:NSDictionary.class]) continue;
        id ident=row[@"id"];
        if (![ident isKindOfClass:NSString.class] || ![selected containsObject:ident]) continue;
        if (byID[ident]) return nil;
        byID[ident]=row;
    }
    if (byID.count!=selected.count) return nil;
    NSMutableArray *observations=[NSMutableArray array];
    for (NSString *ident in selected) {
        if (![ident isKindOfClass:NSString.class] || token.cancelled) return nil;
        NSDictionary *metadata=byID[ident];
        NSDictionary *target=ObserveMetadataRow(metadata,protections,token);
        if (!target) return nil;
        NSString *group=nil;
        NSDictionary *retained=nil;
        if ([metadata[@"duplicateVerified"] isEqual:@YES]) {
            for (id candidate in rows) {
                if (token.cancelled) return nil;
                if (![candidate isKindOfClass:NSDictionary.class] ||
                    ![candidate[@"id"] isKindOfClass:NSString.class] ||
                    [selected containsObject:candidate[@"id"]] ||
                    !SCMetadataRowsAreVerifiedGroup(metadata,candidate) ||
                    !SCMetadataVerifyPair(metadata,candidate,protections,token)) continue;
                retained=ObserveMetadataRow(candidate,protections,token);
                if (retained && SCMetadataRowCanReview(metadata,protections) &&
                    SCMetadataRowCanReview(candidate,protections)) break;
                retained=nil;
            }
            if (!retained) return nil;
            group=NSUUID.UUID.UUIDString;
        }
        NSMutableDictionary *fields=[target mutableCopy];
        fields[@"id"]=ident;
        if (group) fields[@"duplicateGroup"]=group;
        SCObservation *observation=target[@"observation"];
        [observations addObject:IssueRow(fields,observation.original)];
        if (retained) {
            NSMutableDictionary *keep=[retained mutableCopy];
            keep[@"id"]=NSUUID.UUID.UUIDString;keep[@"duplicateGroup"]=group;
            SCObservation *keepObservation=retained[@"observation"];
            [observations addObject:IssueRow(keep,keepObservation.original)];
        }
    }
    return token.cancelled?nil:[observations copy];
}
