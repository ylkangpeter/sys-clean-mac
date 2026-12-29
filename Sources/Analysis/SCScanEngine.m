#import "SCProtectionMatch.h"
#import "SCCloudMetadata.h"
#import "SCLanguage.h"
#import "SCLocalization.h"
#import "SCMetadataAnalyzer.h"
#import "SCScanEngine.h"
#include <sys/file.h>
#include <sys/acl.h>
#include <membership.h>
#include <uuid/uuid.h>
#include <sys/sysctl.h>
#import "SCStorage.h"
#import "SCRecovery.h"
#import <CommonCrypto/CommonDigest.h>
#import <AppKit/AppKit.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/resource.h>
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
static NSString *ProtectionAlias(NSString *path) {
    // Map both the observed and configured spellings, including firmlinks.
    // Never confuse the empty suffix of the Data volume itself with no path.
    if(Prefix(@"/System/Volumes/Data",path)){
        path=[path substringFromIndex:[@"/System/Volumes/Data" length]];
        if(!path.length)path=@"/";
    }
    if(Prefix(@"/tmp",path)||Prefix(@"/var",path)||Prefix(@"/etc",path))
        path=[@"/private" stringByAppendingString:path];
    return path;
}
BOOL SCPathIsProtected(NSString *path, NSArray<NSString *> *protections) {
    if(![path isKindOfClass:NSString.class]||!path.isAbsolutePath||![protections isKindOfClass:NSArray.class])return YES;
    NSString *normalized=ProtectionAlias(path);
    for(id p in protections){
        if(![p isKindOfClass:NSString.class]) return YES;
        if(SCExtraProtectionMatches(path,p))return YES;
        if([p hasPrefix:@"ext:"]&&[path.lowercaseString hasSuffix:[@"." stringByAppendingString:[[p substringFromIndex:4] lowercaseString]]])return YES;
        if(![p hasPrefix:@"/"])continue;
        NSString *entry=ProtectionAlias(p);
        if(!entry.length||Prefix(entry,normalized)||Prefix(normalized,entry))return YES;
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
static SCFileIdentity *ObservedIdentity(struct stat s) {
    if((!S_ISREG(s.st_mode)&&!S_ISDIR(s.st_mode))||!s.st_ino||!s.st_nlink||s.st_size<0||
        s.st_blocks<0||(uint64_t)s.st_blocks>UINT64_MAX/512) return nil;
    return [[SCFileIdentity alloc] initWithDeviceID:(uint64_t)(uint32_t)s.st_dev inode:s.st_ino
        ownerUID:s.st_uid mode:s.st_mode linkCount:s.st_nlink logicalBytes:s.st_size
        allocatedBytes:@((uint64_t)s.st_blocks*512) modificationTime:Stamp(s.st_mtimespec)
        changeTime:Stamp(s.st_ctimespec) birthTime:Stamp(s.st_birthtimespec)
        hasBirthTime:(s.st_birthtimespec.tv_sec!=0||s.st_birthtimespec.tv_nsec!=0)
        fileFlags:s.st_flags fileKind:S_ISDIR(s.st_mode)?SCFileKindDirectory:SCFileKindRegular];
}
static SCFileIdentity *Snapshot(struct stat s) {
    if(!S_ISREG(s.st_mode)||s.st_nlink!=1||s.st_uid!=getuid()||s.st_flags!=0)return nil;
    return ObservedIdentity(s);
}
static BOOL EqualSnapshot(struct stat s, SCFileIdentity *old) {
    SCFileIdentity *now=Snapshot(s); return now && [now matchesSnapshot:old];
}
// Keep a private binding to the immutable row issued by the scanner. Display
// fields copied into a new dictionary never prove a file was observed.
@interface SCObservation : NSObject
@property(nonatomic,weak) NSDictionary *issued;
@property(nonatomic) struct stat original;
@property(nonatomic,copy) NSDictionary *folderManifest;
@end
@implementation SCObservation
@end

static NSDictionary *IssueRowWithManifest(NSMutableDictionary *fields,struct stat original,NSDictionary *manifest) {
    SCObservation *observation=[SCObservation new];
    observation.original=original;observation.folderManifest=manifest;
    fields[@"observation"]=observation;
    NSDictionary *row=[fields copy];
    observation.issued=row;
    return row;
}
static NSDictionary *IssueRow(NSMutableDictionary *fields,struct stat original) {
    return IssueRowWithManifest(fields,original,nil);
}
static BOOL Issued(NSDictionary *row) {
    if(![row isKindOfClass:NSDictionary.class])return NO;
    SCObservation *observation=row[@"observation"];
    return [observation isMemberOfClass:SCObservation.class]&&observation.issued==row&&
        [ObservedIdentity(observation.original) matchesSnapshot:row[@"identity"]];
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
static BOOL OrdinaryLocalMetadata(NSString *path){
#ifdef SC_SCAN_TESTING
    if(SCTestBase)return Prefix(SCTestBase,path);
#endif
    return SCOrdinaryCloudMetadataAtPath(path);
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
static BOOL OpenObservedCore(NSDictionary *row,NSArray *protections,BOOL content,BOOL checkPolicy,OpenFile *out){
    if(!Issued(row)||(checkPolicy&&!ProtectionSnapshotMatches(protections)))return NO;
    NSString *path=row[@"path"],*parent=path.stringByDeletingLastPathComponent;
    if(![path.lastPathComponent isEqual:row[@"name"]]||!ValidComponent(path.lastPathComponent)||
       (content&&!OrdinaryLocalMetadata(path)))return NO;
    OpenFile f={OpenDirectory(parent),-1};
    struct stat st;const char *name=[row[@"name"] fileSystemRepresentation];
    if(f.dir>=0&&fstatat(f.dir,name,&st,AT_SYMLINK_NOFOLLOW)==0&&EqualSnapshot(st,row[@"identity"])){
        f.fd=openat(f.dir,name,(content?O_RDONLY:O_EVTONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(f.fd>=0&&FileStable(f,row)){*out=f;return YES;}
    }
    ReleaseFile(f);return NO;
}
static BOOL OpenObserved(NSDictionary *row,NSArray *protections,BOOL content,OpenFile *out){
    return OpenObservedCore(row,protections,content,YES,out);
}

// Read-only visibility must not silently grant the stronger content/move
// authority of OpenObserved. Verify a fresh descriptor and named identity.
BOOL SCScanRowCanReveal(NSDictionary *row,NSArray<NSString *> *protections) {
    if(!Issued(row)||!ProtectionSnapshotMatches(protections))return NO;
    SCFileIdentity *identity=row[@"identity"];
    if(identity.fileKind==SCFileKindRegular&&Snapshot(((SCObservation *)row[@"observation"]).original)){
        OpenFile f;if(!OpenObservedCore(row,protections,NO,NO,&f))return NO;
        ReleaseFile(f);return YES;
    }
    NSString *path=row[@"path"],*parent=path.stringByDeletingLastPathComponent;
    if(![path.lastPathComponent isEqual:row[@"name"]]||!ValidComponent(row[@"name"]))return NO;
    int dir=OpenDirectory(parent);if(dir<0)return NO;
    int flags=identity.fileKind==SCFileKindDirectory?dirFlags:O_EVTONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
    int fd=openat(dir,[row[@"name"] fileSystemRepresentation],flags);
    struct stat st;
    BOOL ok=fd>=0&&fstat(fd,&st)==0&&[ObservedIdentity(st) matchesSnapshot:identity]&&
        SameFS(dir,fd)&&DirectoryBound(dir,parent)&&Bound(dir,[row[@"name"] fileSystemRepresentation],fd);
    if(fd>=0)close(fd);close(dir);return ok;
}
NSData *SCScanRowReadBoundedData(NSDictionary *row,NSArray<NSString *> *protections,
    NSUInteger maxBytes,SCCancellationToken *token) {
    if(!maxBytes||token.isCancelled||![row isKindOfClass:NSDictionary.class]||![row[@"compare"] boolValue])return nil;
    NSNumber *sizeNumber=row[@"bytes"];
    if(![sizeNumber isKindOfClass:NSNumber.class])return nil;
    uint64_t expected=sizeNumber.unsignedLongLongValue;
    if(!expected||expected>maxBytes)return nil;
    OpenFile file;
    if(!OpenObserved(row,protections,YES,&file))return nil;
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)expected];
    NSUInteger offset=0;BOOL ok=data!=nil;
    while(ok&&offset<data.length&&!token.isCancelled){
        size_t chunk=(size_t)MIN((NSUInteger)65536,data.length-offset);
        ssize_t n=pread(file.fd,(unsigned char *)data.mutableBytes+offset,chunk,(off_t)offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){ok=NO;break;}
        offset+=(NSUInteger)n;
    }
    if(ok&&!token.isCancelled){
        unsigned char extra=0;ssize_t trailing=0;
        do{trailing=pread(file.fd,&extra,1,(off_t)offset);}while(trailing<0&&errno==EINTR);
        ok=trailing==0&&offset==data.length&&FileStable(file,row)&&ProtectionSnapshotMatches(protections);
    }else ok=NO;
    ReleaseFile(file);
    return ok?[data copy]:nil;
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

static NSData *FolderACLSignature(int fd,BOOL *foreignWrite);
static BOOL FolderParentSafe(int fd,NSString **reason);
static BOOL FolderReviewCurrent(NSDictionary *row,NSArray *protections,BOOL (^cancelled)(void),OpenFile *held,NSString **reason);
static BOOL FolderContentsMatchAfterMove(NSDictionary *row,int fd,NSString *path,NSArray *protections,BOOL (^cancelled)(void));
NSDictionary *SCFreezeObservedRow(NSDictionary *row,NSArray *protections,NSString **reason){
    if(!Issued(row)||![row[@"preview"] isEqual:@YES]){
        *reason=SCBilingual(@"不是本次扫描可操作的原始文件记录。",@"This is not an actionable original file record from this scan.");return nil;
    }
    NSString *path=row[@"path"],*home=SCCurrentHome();
    if([row[@"identity"] fileKind]==SCFileKindDirectory) {
        SCObservation *observation=row[@"observation"];
        if(!observation.folderManifest||!home||SystemProtected(path,home,UserTemporaryDirectory())||
           SCOriginalIsProtected(path,protections)||!ProtectionSnapshotMatches(protections)){
            *reason=SCBilingual(@"整目录的保护或原始清单无法核验。",@"The whole-folder protection or original manifest could not be verified.");return nil;
        }
        return row;
    }
    if(!home||SystemProtected(path,home,UserTemporaryDirectory())||
       !OrdinaryLocalMetadata(path)||SCPathIsProtected(path,protections)||ProtectedRule(@{@"id":row[@"rule"],@"bundle":row[@"bundle"]},protections)){
        *reason=SCBilingual(@"系统或用户保护、云端或未知本地状态禁止清理。",@"System or user protection, cloud or unknown local status prevents cleanup.");return nil;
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
BOOL SCScanRowReview(NSDictionary *row,NSArray *protections,SCCancellationToken *token,NSString **reason) {
    if(token.cancelled){*reason=SCBilingual(@"已取消。",@"Cancelled.");return NO;}
    if(!SCFreezeObservedRow(row,protections,reason))return NO;
    if([row[@"identity"] fileKind]==SCFileKindDirectory)
        return FolderReviewCurrent(row,protections,^BOOL{return token.cancelled;},NULL,reason);
    NSString *bundle=row[@"bundle"];
    if(bundle.length&&[ObservedRunningBundleIDs() containsObject:bundle.lowercaseString]){
        *reason=SCBilingual(@"关联应用正在运行。",@"The associated app is running.");return NO;
    }
    OpenFile f;if(!OpenObserved(row,protections,YES,&f)){
        *reason=SCBilingual(@"文件不可读取、保护已变或身份无法确认。",@"The file is unreadable, its protection changed, or identity could not be verified.");return NO;
    }
    ReleaseFile(f);return YES;
}
BOOL SCScanRowCanTrashWithToken(NSDictionary *row,NSArray *protections,SCCancellationToken *token) {
    NSString *reason=nil;return SCScanRowReview(row,protections,token,&reason);
}
BOOL SCScanRowCanTrash(NSDictionary *row,NSArray *protections) {
    return SCScanRowCanTrashWithToken(row,protections,nil);
}

#if !defined(SC_SCAN_TESTING) && !defined(SC_TRASH_TESTING)
// Keep the verified source open across Finder's path-based Trash operation.
NSString *SCMoveReviewedFile(NSDictionary *row,NSArray *protections,NSString *batch,BOOL (^cancelled)(void),NSString **detail,BOOL *indexed) {
    *indexed=NO;
    NSString *path=row[@"path"];
    BOOL directory=[row[@"identity"] fileKind]==SCFileKindDirectory;
    NSURL *source=[NSURL fileURLWithPath:path isDirectory:directory], *destination=nil;
    NSError *error=nil;
    OpenFile f;
    if(!SCFreezeObservedRow(row,protections,detail)||
       !(directory?FolderReviewCurrent(row,protections,cancelled,&f,detail):OpenObserved(row,protections,YES,&f))){
        if(!*detail)*detail=SCBilingual(@"关联应用正在运行、保护已变化或文件无法复核。",@"The associated app is running, protection has changed, or the file cannot be verified.");return @"stale";
    }
    @try {
        if(flock(f.fd,LOCK_EX|LOCK_NB)!=0){
            *detail=SCBilingual(@"文件被锁定或无法取得锁，跳过。",@"The file is locked or cannot be locked; skipped.");return @"stale";
        }
        NSString *bundle=row[@"bundle"];
        if(bundle.length&&[ObservedRunningBundleIDs() containsObject:bundle.lowercaseString]){
            *detail=SCBilingual(@"关联应用正在运行。",@"The associated app is running.");return @"stale";
        }
        // The folder review above traversed every descendant using the held
        // source descriptor. Revalidate its root binding after acquiring the
        // advisory lock and immediately before the path-based system call.
        struct stat currentRoot;
        BOOL stable=directory?(DirectoryBound(f.dir,path.stringByDeletingLastPathComponent)&&
            Bound(f.dir,path.lastPathComponent.fileSystemRepresentation,f.fd)&&SameFS(f.dir,f.fd)&&
            fstat(f.fd,&currentRoot)==0&&[ObservedIdentity(currentRoot) matchesSnapshot:row[@"identity"]]):FileStable(f,row);
        if(directory&&stable){
            SCObservation *observation=row[@"observation"];
            NSData *acl=FolderACLSignature(f.fd,NULL);
            if(!acl||![acl isEqual:observation.folderManifest[@""][2]]){
                *detail=SCBilingual(@"整目录的扩展 ACL 已变化或无法复核。",@"The whole folder's extended ACL changed or could not be verified.");
                stable=NO;
            }else stable=FolderParentSafe(f.dir,detail)&&fstat(f.fd,&currentRoot)==0&&
                [ObservedIdentity(currentRoot) matchesSnapshot:row[@"identity"]];
        }
        if(!ProtectionSnapshotMatches(protections)||!stable){
            if(!*detail)*detail=SCBilingual(@"文件或保护已变化。",@"The file or protection has changed.");return @"stale";
        }
        if(cancelled()){*detail=SCBilingual(@"已取消。",@"Cancelled.");return @"cancelled";}
        // Check the full pathname once more after the slower preferences and
        // process checks. The OS does not provide an atomic compare-and-trash.
        struct stat named;
        if(lstat(path.fileSystemRepresentation,&named)!=0||![ObservedIdentity(named) matchesSnapshot:row[@"identity"]]){
            *detail=SCBilingual(@"原路径已变化。",@"The original path has changed.");return @"stale";
        }
        BOOL moved=[NSFileManager.defaultManager trashItemAtURL:source resultingItemURL:&destination error:&error];
        struct stat old,current,post;
        BOOL gone=fstatat(f.dir,[row[@"name"] fileSystemRepresentation],&current,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
        if(moved&&gone&&destination.isFileURL&&destination.path.length&&fstat(f.fd,&old)==0&&
           lstat(destination.path.fileSystemRepresentation,&post)==0&&(directory?S_ISDIR(post.st_mode):S_ISREG(post.st_mode))&&
           old.st_dev==post.st_dev&&old.st_ino==post.st_ino&&post.st_uid==getuid()&&
           (!directory||FolderContentsMatchAfterMove(row,f.fd,destination.path,protections,^BOOL{return NO;}))){
            *indexed=SCRecoveryRecord(source.path,destination.path,batch);
            if(!*indexed){
                *detail=SCBilingual(@"文件已移入废纸篓，但未保存原位置，后续移动已停止。请在 Finder 中检查。",@"Moved to Trash, but the original location could not be saved. Further moves stopped. Check Finder.");
                return @"moved";
            }
            *detail=SCBilingual(@"可在 Finder 废纸篓中恢复。",@"You can restore it from the Trash in Finder.");return @"moved";
        }
        if(!moved&&(directory?FolderReviewCurrent(row,protections,^BOOL{return NO;},NULL,detail):FileStable(f,row))){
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
@property(nonatomic) BOOL manual,recursive,fileLimitHit;
@property(nonatomic) NSUInteger visited,maxDepth;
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
static BOOL OriginalRuleProtected(SCFileScan *scan,NSString *path,NSArray *protections){
    NSDictionary *rule=Classification(scan,path);
    if(scan.developer[rule[@"category"]]){
        NSString *legacy=Prefix(scan.cache,path)?@"rule:cache":@"rule:personal";
        for(NSString *entry in protections)if([entry caseInsensitiveCompare:legacy]==NSOrderedSame)return YES;
    }
    return ProtectedRule(rule,protections)||ExpandedAliasesProtected(rule,protections)||SCPathIsProtected(path,protections);
}
static SCFileScan *FolderPolicy(NSArray *protections){
    NSString *home=SCCurrentHome();if(!home)return nil;
    SCFileScan *scan=[SCFileScan new];scan.home=home;
    scan.cache=[home stringByAppendingPathComponent:@"Library/Caches"];
    scan.logs=[home stringByAppendingPathComponent:@"Library/Logs"];
    scan.temp=UserTemporaryDirectory();scan.developer=SCDeveloperRoots(home);scan.protections=protections;
    return scan;
}
BOOL SCOriginalIsProtected(NSString *path,NSArray *protections){
    SCFileScan *scan=FolderPolicy(protections);
    if(!scan||!path.isAbsolutePath||!protections)return YES;
    return OriginalRuleProtected(scan,path,protections);
}

// Whole-folder operations are an explicit manual workflow, never a default
// cache recommendation. Exclude account roots, standard personal folders
// themselves and OS mount namespaces; their ordinary subfolders may be reviewed.
static BOOL OrdinaryFolderRoot(NSString *path,SCFileScan *scan) {
    if(!path.isAbsolutePath||path.pathComponents.count<2||!DirectoryAllowed(path,scan.home,scan.temp))return NO;
    for(NSString *root in @[@"/Users",@"/Users/Shared",@"/Volumes",@"/private/tmp",@"/Library/Caches",@"/Library/Logs",scan.home])
        if([path caseInsensitiveCompare:root]==NSOrderedSame)return NO;
    if(path.pathComponents.count==3&&Prefix(@"/Volumes",path))return NO;
    for(NSString *name in @[@"Desktop",@"Documents",@"Downloads",@"Pictures",@"Movies",@"Music",@"Public",@"Library",@"Applications"])
        if([path caseInsensitiveCompare:[scan.home stringByAppendingPathComponent:name]]==NSOrderedSame)return NO;
    return YES;
}
static BOOL FolderPathAllowed(SCFileScan *scan,NSString *path,BOOL directory) {
    if(!DirectoryAllowed(directory?path:path.stringByDeletingLastPathComponent,scan.home,scan.temp)||
       SystemProtected(path,scan.home,scan.temp)||OriginalRuleProtected(scan,path,scan.protections))return NO;
    NSDictionary *rule=Classification(scan,path);
    NSString *bundle=rule[@"bundle"];
    // Do not bypass existing application/process running checks by bundling
    // otherwise protected contents under a parent folder.
    if(bundle.length&&[scan.running containsObject:bundle.lowercaseString])return NO;
    if(rule[@"expanded"]&&!ExpandedInactive(rule[@"expanded"],scan.running,scan.processes))return NO;
    return YES;
}
@interface SCFolderManifest : NSObject
@property(nonatomic,copy) NSString *source;
@property(nonatomic,copy) NSString *actual;
@property(nonatomic,strong) SCFileScan *policy;
@property(nonatomic,strong) NSMutableDictionary<NSString *,NSArray *> *records;
@property(nonatomic,copy) BOOL (^cancelled)(void);
@property(nonatomic) dev_t device;
@property(nonatomic) fsid_t fsid;
@property(nonatomic) uint64_t bytes,allocated;
@property(nonatomic) NSUInteger fileCount,folderCount;
@property(nonatomic,copy) NSString *error;
@end
@implementation SCFolderManifest
@end
static const NSUInteger FolderMaxNodes=50000,FolderMaxDepth=128;
static BOOL FolderFail(SCFolderManifest *m,NSString *relative,NSString *reason) {
    if(!m.error)m.error=[NSString stringWithFormat:@"%@ — %@",relative.length?relative:m.source,reason];
    return NO;
}
static NSString *FolderRelativePath(NSString *root,NSString *relative){
    return relative.length?[root stringByAppendingPathComponent:relative]:root;
}
// POSIX mode bits alone do not describe macOS access: an extended ACE
// can grant add/write/delete or permission-changing rights without changing
// those bits. Read ACLs through the already-open nofollow descriptor. Only
// explicitly known non-mutating permissions, denies, and grants to the
// current user's exact UUID can pass; never rely on ACE ordering, group
// membership guesses or inheritance flags to dismiss a possible grant.
// The digest freezes the entire binary ACL, including flags, without
// displaying, persisting or resolving other users' names/ACE payloads.
static NSData *FolderACLSignature(int fd,BOOL *foreignWrite) {
    if(foreignWrite)*foreignWrite=NO;
    errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!acl){
        // Native Darwin reports absent extended ACL as ENOENT/ENOATTR.
        // Actual descriptor/namespace identity is independently checked.
        return (errno==ENOENT||errno==ENOATTR)?[NSData data]:nil;
    }
    NSData *digest=nil;
    if(acl_valid(acl)!=0)goto finished;
    const acl_permset_mask_t readOnly=ACL_READ_DATA|ACL_EXECUTE|ACL_READ_ATTRIBUTES|
        ACL_READ_EXTATTRIBUTES|ACL_READ_SECURITY|ACL_SYNCHRONIZE;
    const acl_permset_mask_t writeRights=ACL_WRITE_DATA|ACL_APPEND_DATA|ACL_DELETE|
        ACL_DELETE_CHILD|ACL_WRITE_ATTRIBUTES|ACL_WRITE_EXTATTRIBUTES|ACL_WRITE_SECURITY|ACL_CHANGE_OWNER;
    BOOL ownerUUIDLoaded=NO;
    uuid_t ownerUUID;
    for(NSUInteger index=0;index<=ACL_MAX_ENTRIES;index++){
        acl_entry_t entry=NULL;errno=0;
        // Darwin's documented integer-index extension returns EINVAL
        // after the last entry. acl_valid already checked the kernel snapshot.
        if(acl_get_entry(acl,(int)index,&entry)!=0){
            if(errno!=EINVAL)goto finished;
            break;
        }
        if(index==ACL_MAX_ENTRIES||!entry)goto finished;
        acl_tag_t tag;acl_permset_mask_t mask=0;
        if(acl_get_tag_type(entry,&tag)!=0||(tag!=ACL_EXTENDED_ALLOW&&tag!=ACL_EXTENDED_DENY)||
           acl_get_permset_mask_np(entry,&mask)!=0||(mask&~(readOnly|writeRights)))goto finished;
        void *principal=acl_get_qualifier(entry);
        if(!principal)goto finished;
        BOOL mutatingGrant=tag==ACL_EXTENDED_ALLOW&&(mask&writeRights)!=0;
        BOOL own=NO;
        if(mutatingGrant){
            if(!ownerUUIDLoaded){
                if(mbr_uid_to_uuid(getuid(),ownerUUID)!=0){acl_free(principal);goto finished;}
                ownerUUIDLoaded=YES;
            }
            own=memcmp(principal,ownerUUID,sizeof ownerUUID)==0;
        }
        acl_free(principal);
        if(mutatingGrant&&!own){if(foreignWrite)*foreignWrite=YES;goto finished;}
    }
    // acl_size and acl_copy_ext export one bounded, zero-initialized,
    // portable binary snapshot. No ACL text or principal is emitted.
    {
        ssize_t size=acl_size(acl);
        if(size<=0||size>65536)goto finished;
        NSMutableData *exported=[NSMutableData dataWithLength:(NSUInteger)size];
        if(!exported||acl_copy_ext(exported.mutableBytes,acl,size)!=size)goto finished;
        unsigned char bytes[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(exported.bytes,(CC_LONG)exported.length,bytes);
        digest=[NSData dataWithBytes:bytes length:sizeof bytes];
        memset(exported.mutableBytes,0,exported.length);
    }
finished:
    acl_free(acl);return digest;
}
static BOOL FolderParentSafe(int fd,NSString **reason){
    struct stat before,after;
    if(fstat(fd,&before)!=0||!S_ISDIR(before.st_mode)||
       (before.st_uid!=getuid()&&before.st_uid!=0)||(before.st_mode&0022)){
        if(reason)*reason=SCBilingual(@"父目录身份不明或可被其他用户写入；不能整体移动。",@"The parent directory has unknown ownership or is other-user-writable; cannot move the whole folder.");
        return NO;
    }
    BOOL foreignWrite=NO;
    NSData *acl=FolderACLSignature(fd,&foreignWrite);
    if(!acl||fstat(fd,&after)!=0||before.st_gid!=after.st_gid||
       ![ObservedIdentity(after) matchesSnapshot:ObservedIdentity(before)]){
        if(reason)*reason=foreignWrite?SCBilingual(@"父目录 ACL 允许其他用户修改路径；不能整体移动。",@"Parent ACL permits another principal to modify the path; cannot move the whole folder."):
            SCBilingual(@"父目录 ACL 无法核验或已变化；不能整体移动。",@"Parent ACL could not be verified or changed; cannot move the whole folder.");
        return NO;
    }
    return YES;
}
static BOOL FolderNode(SCFolderManifest *m,int fd,NSString *relative,NSUInteger depth) {
    if(m.cancelled&&m.cancelled())return FolderFail(m,relative,SCBilingual(@"已取消。",@"Cancelled."));
    if(depth>FolderMaxDepth||m.records.count>=FolderMaxNodes)
        return FolderFail(m,relative,SCBilingual(@"清单超过安全上限（50,000 项或 128 层）。",@"Manifest exceeds the safe limit (50,000 entries or 128 levels)."));
    struct stat st;fsid_t fsid=m.fsid;
    if(fstat(fd,&st)!=0||st.st_dev!=m.device||!Local(fd,&fsid))
        return FolderFail(m,relative,SCBilingual(@"无法核验本地同卷身份。",@"Could not verify local same-volume identity."));
    BOOL directory=S_ISDIR(st.st_mode);
    SCFileIdentity *identity=ObservedIdentity(st);
    if(!identity||st.st_uid!=getuid()||st.st_flags||(!directory&&st.st_nlink!=1)||
       (st.st_mode&0022))
        return FolderFail(m,relative,SCBilingual(@"含非普通、非当前用户、硬链接、标记受限或可被其他用户写入的项目。",@"Contains a non-ordinary, non-owned, multiply linked, flagged or other-user-writable item."));
    BOOL foreignWrite=NO;
    NSData *acl=FolderACLSignature(fd,&foreignWrite);
    if(!acl)return FolderFail(m,relative,foreignWrite?
        SCBilingual(@"扩展 ACL 授予其他用户或组修改、删除或更改权限的权利。",@"Extended ACL grants another user or group modification, deletion or permission-changing rights."):
        SCBilingual(@"无法可靠读取或解释扩展 ACL。",@"Extended ACL could not be reliably read or interpreted."));
    NSString *path=FolderRelativePath(m.source,relative);
    if(!FolderPathAllowed(m.policy,path,directory))
        return FolderFail(m,relative,SCBilingual(@"含受保护、风险用途或关联程序正在运行的项目。",@"Contains a protected, risky-purpose or associated running-app item."));
    if(!OrdinaryLocalMetadata(FolderRelativePath(m.actual,relative)))
        return FolderFail(m,relative,SCBilingual(@"云状态不能确认为本地普通项目。",@"Cloud state cannot be verified as an ordinary local item."));
    if(m.records[relative])return FolderFail(m,relative,SCBilingual(@"清单名称冲突。",@"Manifest name collision."));
    m.records[relative]=@[identity,@(st.st_gid),acl];
    if(!directory){
        if(UINT64_MAX-m.bytes<identity.logicalBytes||UINT64_MAX-m.allocated<identity.allocatedBytes.unsignedLongLongValue)
            return FolderFail(m,relative,SCBilingual(@"大小超出统计上限。",@"Size exceeds the accounting limit."));
        m.bytes+=identity.logicalBytes;m.allocated+=identity.allocatedBytes.unsignedLongLongValue;m.fileCount++;return YES;
    }
    if(relative.length)m.folderCount++;
    // A fresh descriptor of "." is needed: dup(fd) shares the readdir offset
    // with the held source descriptor and could hide descendants on recheck.
    int enumeration=openat(fd,".",dirFlags);
    if(enumeration<0)return FolderFail(m,relative,SCBilingual(@"目录不可读取。",@"Directory is unreadable."));
    struct stat opened;
    if(fstat(enumeration,&opened)!=0||![ObservedIdentity(opened) matchesSnapshot:identity]){
        close(enumeration);return FolderFail(m,relative,SCBilingual(@"目录身份变化。",@"Directory identity changed."));
    }
    DIR *stream=fdopendir(enumeration);
    if(!stream){close(enumeration);return FolderFail(m,relative,SCBilingual(@"目录不可枚举。",@"Directory cannot be enumerated."));}
    BOOL ok=YES;
    for(;;)@autoreleasepool{
        if(m.cancelled&&m.cancelled()){ok=FolderFail(m,relative,SCBilingual(@"已取消。",@"Cancelled."));break;}
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){if(errno)ok=FolderFail(m,relative,SCBilingual(@"目录枚举失败。",@"Directory enumeration failed."));break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        NSString *name=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)];
        if(!ValidComponent(name)){ok=FolderFail(m,relative,SCBilingual(@"含无法安全显示的名称。",@"Contains a name that cannot be safely displayed."));break;}
        NSString *child=relative.length?[relative stringByAppendingPathComponent:name]:name;
        struct stat named,current;
        if(fstatat(fd,entry->d_name,&named,AT_SYMLINK_NOFOLLOW)!=0||named.st_dev!=m.device||
           (!S_ISREG(named.st_mode)&&!S_ISDIR(named.st_mode))){
            ok=FolderFail(m,child,SCBilingual(@"含不可读取项目、链接、特殊文件或挂载点。",@"Contains an unreadable entry, link, special file or mount point."));break;
        }
        // Confirm the filesystem spelling before relying on a string path.
        // Do not reconstruct names with a different Unicode byte sequence.
        const char *encoded=name.fileSystemRepresentation;
        if(!encoded||strcmp(encoded,entry->d_name)){
            ok=FolderFail(m,child,SCBilingual(@"文件名无法无损复核。",@"File name cannot be verified losslessly."));break;
        }
        // Policy and cloud metadata checks happen before opening a regular
        // child read-only, to avoid opening a protected or cloud-only object.
        if(!FolderPathAllowed(m.policy,FolderRelativePath(m.source,child),S_ISDIR(named.st_mode))||
           !OrdinaryLocalMetadata(FolderRelativePath(m.actual,child))||named.st_uid!=getuid()||
           named.st_flags||(!S_ISDIR(named.st_mode)&&named.st_nlink!=1)){
            ok=FolderFail(m,child,SCBilingual(@"含受保护、非本地、关联程序运行中或身份受限的内容。",@"Contains protected, non-local, associated running-app or identity-restricted content."));break;
        }
        int childFD=openat(fd,entry->d_name,S_ISDIR(named.st_mode)?dirFlags:O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
        SCFileIdentity *original=ObservedIdentity(named);
        if(childFD<0||!original||!Bound(fd,entry->d_name,childFD)||fstat(childFD,&current)!=0||
           current.st_gid!=named.st_gid||![ObservedIdentity(current) matchesSnapshot:original]){
            if(childFD>=0)close(childFD);
            ok=FolderFail(m,child,SCBilingual(@"项目不可读取或身份已变。",@"Entry is unreadable or its identity changed."));break;
        }
        ok=FolderNode(m,childFD,child,depth+1);
        struct stat final;
        if(ok){
            NSData *currentACL=FolderACLSignature(childFD,NULL);
            if(!currentACL||![currentACL isEqual:m.records[child][2]]||!Bound(fd,entry->d_name,childFD)||
               fstat(childFD,&final)!=0||final.st_gid!=named.st_gid||![ObservedIdentity(final) matchesSnapshot:original])
                ok=FolderFail(m,child,SCBilingual(@"子项目身份或 ACL 在复核中变化。",@"A descendant's identity or ACL changed during review."));
        }
        close(childFD);if(!ok)break;
    }
    closedir(stream);
    struct stat after;
    if(ok){
        NSData *currentACL=FolderACLSignature(fd,NULL);
        if(!currentACL||![currentACL isEqual:acl]||fstat(fd,&after)!=0||after.st_gid!=st.st_gid||
           ![ObservedIdentity(after) matchesSnapshot:identity])
            ok=FolderFail(m,relative,SCBilingual(@"目录身份或 ACL 在复核中变化。",@"Directory identity or ACL changed during review."));
    }
    return ok;
}
static SCFolderManifest *ReadFolderManifest(int fd,NSString *source,NSString *actual,
        NSArray *protections,BOOL (^cancelled)(void)) {
    SCFolderManifest *m=[SCFolderManifest new];m.source=source;m.actual=actual;m.cancelled=cancelled;
    m.policy=FolderPolicy(protections);m.records=[NSMutableDictionary dictionary];
    struct stat st;struct statfs fs;
    if(!m.policy||!ProtectionSnapshotMatches(protections)||!OrdinaryFolderRoot(source,m.policy)||
       fstat(fd,&st)!=0||!S_ISDIR(st.st_mode)||fstatfs(fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL)||
       (fs.f_flags&MNT_RDONLY)
#ifdef MNT_IGNORE_OWNERSHIP
       ||(fs.f_flags&MNT_IGNORE_OWNERSHIP)
#endif
       ){
        FolderFail(m,@"",SCBilingual(@"所选路径不是可复核的普通目录根。",@"The selected path is not a reviewable ordinary folder root."));return m;
    }
    m.device=st.st_dev;m.fsid=fs.f_fsid;
    m.policy.running=ObservedRunningBundleIDs();m.policy.processes=ExpandedProcessNames();
    if(!FolderNode(m,fd,@"",0)||!ProtectionSnapshotMatches(protections)){
        if(!m.error)FolderFail(m,@"",SCBilingual(@"保护配置已变化。",@"Protection settings changed."));
    }
    return m;
}
static BOOL FolderManifestMatches(NSDictionary *expected,NSDictionary *actual,BOOL rootMoved) {
    if(!expected||expected.count!=actual.count)return NO;
    for(NSString *key in expected){
        NSArray *a=expected[key],*b=actual[key];
        if(a.count!=3||b.count!=3||![a[1] isEqual:b[1]]||![a[2] isEqual:b[2]])return NO;
        SCFileIdentity *left=a[0],*right=b[0];
        // A same-volume system rename changes the root directory ctime.
        // Descendants must still match the full reviewed metadata identities.
        if(rootMoved&&!key.length){
            if(![left isSameFileAsIdentity:right]||left.mode!=right.mode||
               left.ownerUID!=right.ownerUID||left.fileFlags!=right.fileFlags||
               left.linkCount!=right.linkCount||left.fileKind!=right.fileKind||
               left.logicalBytes!=right.logicalBytes||
               !SCFileTimestampEqual(left.modificationTime,right.modificationTime)||
               left.hasBirthTime!=right.hasBirthTime||
               (left.hasBirthTime&&!SCFileTimestampEqual(left.birthTime,right.birthTime)))return NO;
        }else if(![left matchesSnapshot:right])return NO;
    }
    return YES;
}
static BOOL OpenFolderRoot(NSString *path,OpenFile *out,struct stat *st,NSString **reason) {
    NSString *parent=path.stringByDeletingLastPathComponent,*name=path.lastPathComponent;
    if(!ValidComponent(name)||[path isEqual:parent])return NO;
    OpenFile f={OpenDirectory(parent),-1};
    if(f.dir>=0&&FolderParentSafe(f.dir,reason))f.fd=openat(f.dir,name.fileSystemRepresentation,dirFlags);
    BOOL ok=f.fd>=0&&fstat(f.fd,st)==0&&S_ISDIR(st->st_mode)&&Bound(f.dir,name.fileSystemRepresentation,f.fd)&&
        SameFS(f.dir,f.fd)&&DirectoryBound(f.dir,parent);
    if(ok){*out=f;return YES;}ReleaseFile(f);return NO;
}
static BOOL FolderReviewCurrent(NSDictionary *row,NSArray *protections,BOOL (^cancelled)(void),OpenFile *held,NSString **reason) {
    if(!Issued(row)||![row[@"preview"] boolValue]||!ProtectionSnapshotMatches(protections))return NO;
    SCObservation *observation=row[@"observation"];
    if(!observation.folderManifest)return NO;
    NSString *path=row[@"path"];
    OpenFile f;struct stat st;
    if(!OpenFolderRoot(path,&f,&st,reason)){
        if(!*reason)*reason=SCBilingual(@"目录身份不可确认、不可读取或跨卷。",@"Folder identity is unverified, unreadable or cross-volume.");return NO;
    }
    SCFolderManifest *m=ReadFolderManifest(f.fd,path,path,protections,cancelled);
    struct stat final;
    BOOL ok=!m.error&&FolderManifestMatches(observation.folderManifest,m.records,NO)&&
        DirectoryBound(f.dir,path.stringByDeletingLastPathComponent)&&Bound(f.dir,path.lastPathComponent.fileSystemRepresentation,f.fd)&&
        FolderParentSafe(f.dir,reason)&&fstat(f.fd,&final)==0&&[ObservedIdentity(final) matchesSnapshot:row[@"identity"]]&&
        !(cancelled&&cancelled());
    if(ok&&held){*held=f;return YES;}
    ReleaseFile(f);
    if(!ok&&!*reason)*reason=m.error?:SCBilingual(@"目录或后代自扫描以来变化，请重新核对。",@"The folder or a descendant changed since scanning; review again.");
    return ok;
}
static BOOL FolderContentsMatchAfterMove(NSDictionary *row,int fd,NSString *path,NSArray *protections,BOOL (^cancelled)(void)) {
    SCObservation *observation=row[@"observation"];
    SCFolderManifest *m=ReadFolderManifest(fd,row[@"path"],path,protections,cancelled);
    struct stat held,named;
    return !m.error&&FolderManifestMatches(observation.folderManifest,m.records,YES)&&
        fstat(fd,&held)==0&&lstat(path.fileSystemRepresentation,&named)==0&&
        held.st_dev==named.st_dev&&held.st_ino==named.st_ino&&S_ISDIR(named.st_mode)&&named.st_uid==getuid();
}
static void Note(SCFileScan *scan,NSString *path,NSString *reason){
    scan.issue([NSString stringWithFormat:@"%@：%@",path,reason]);
    if(([scan.page isEqual:@"开发工具"]||[scan.page isEqual:@"系统清理"])&&scan.notes.count<5000)
        [scan.notes addObject:@{@"name":path.lastPathComponent,@"path":path,@"category":@"范围提示",
            @"status":@"仅查看",@"preview":@NO,@"detail":reason}];
}
// Mark with SCIncompleteIssue() so SCIsIncompleteIssue() reliably marks the scan partial.
static void IncompleteNote(SCFileScan *scan,NSString *path,NSString *reason){
    scan.issue(SCIncompleteIssue([NSString stringWithFormat:@"%@：%@",path,reason]));
    if(([scan.page isEqual:@"开发工具"]||[scan.page isEqual:@"系统清理"])&&scan.notes.count<5000)
        [scan.notes addObject:@{@"name":path.lastPathComponent,@"path":path,@"category":@"范围提示",
            @"status":@"仅查看",@"preview":@NO,@"detail":reason}];
}
static void Observe(SCFileScan *scan,NSString *path,struct stat st) {
    SCFileIdentity *identity=Snapshot(st);
    if(!identity){
        // Files without move authority still contribute visible metadata.
        NSString *reason=st.st_uid!=getuid()?SCBilingual(@"非当前用户所有",@"Not owned by the current user"):SCBilingual(@"多重硬链接或文件标记受限",@"Multiple hard links or restricted file flags");
        SCFileIdentity *readOnly=ObservedIdentity(st);
        if(!readOnly||(st.st_nlink>1&&![scan.page isEqual:@"系统清理"])){Note(scan,path,reason);return;}
        NSDictionary *classification=Classification(scan,path);
        BOOL protected=OriginalRuleProtected(scan,path,scan.protections)||SystemProtected(path,scan.home,scan.temp);
        NSMutableDictionary *row=[@{@"name":path.lastPathComponent,@"path":path,@"category":classification[@"category"],
            @"status":protected?@"已保护":@"仅查看",@"preview":@NO,@"detail":reason,@"personal":@(scan.manual),
            @"protected":@(protected),@"identity":readOnly,@"bytes":@(st.st_size),@"allocated":@(readOnly.allocatedBytes.unsignedLongLongValue)} mutableCopy];
        NSDate *date=SCDateFromFileTimestamp(readOnly.modificationTime);if(date)row[@"modified"]=date;
        [scan.files addObject:IssueRow(row,st)];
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

static const NSUInteger SCScanMaxDepth=128,SCScanMaxVisited=500000,SCScanMaxFiles=200000;
static NSUInteger ScanWalkDepthLimit(void){
    struct rlimit rl;
    if(getrlimit(RLIMIT_NOFILE,&rl)!=0)return 64;
    rlim_t avail=rl.rlim_cur>64?rl.rlim_cur-48:16;
    if(avail<1)avail=1;
    return avail<(rlim_t)SCScanMaxDepth?(NSUInteger)avail:SCScanMaxDepth;
}
// Takes ownership of fd. Walk only verified children, never targets of links.
static void Walk(SCFileScan *scan,int fd,NSString *path,NSUInteger depth){
    NSUInteger maxDepth=scan.maxDepth?:ScanWalkDepthLimit();
    if(depth>maxDepth){
        close(fd);
        IncompleteNote(scan,path,SCBilingual(@"目录层级超过安全深度上限，未继续展开",@"Directory nesting exceeds the safe depth limit; not expanded further"));
        return;
    }
    DIR *stream=fdopendir(fd);
    if(!stream){
        int err=errno;close(fd);
        if(err==EMFILE||err==ENFILE)IncompleteNote(scan,path,SCBilingual(@"文件描述符已达系统上限，无法枚举目录",@"File descriptor limit reached; cannot enumerate directory"));
        else Note(scan,path,SCBilingual(@"无法枚举目录",@"Cannot enumerate directory"));
        return;
    }
    NSUInteger first=scan.files.count;
    struct stat parent;
    if(fstat(fd,&parent)!=0){closedir(stream);Note(scan,path,SCBilingual(@"无法读取目录身份",@"Cannot read directory identity"));return;}
    while(!scan.token.isCancelled)@autoreleasepool{
        if(scan.fileLimitHit||scan.visited>SCScanMaxVisited)break;
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){
            if(errno==EMFILE||errno==ENFILE)IncompleteNote(scan,path,SCBilingual(@"文件描述符已达系统上限，枚举中断",@"File descriptor limit reached; directory enumeration interrupted"));
            else if(errno)Note(scan,path,SCBilingual(@"枚举中断",@"Directory enumeration interrupted"));
            break;
        }
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        if(scan.visited>=SCScanMaxVisited){
            scan.visited=SCScanMaxVisited+1;
            IncompleteNote(scan,path,SCBilingual(@"扫描条目数超过上限，结果不完整",@"Scanned entry count exceeded the safety limit; results are incomplete"));
            break;
        }
        scan.visited++;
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
            if(depth>=maxDepth){
                IncompleteNote(scan,child,SCBilingual(@"目录层级超过安全深度上限，未继续展开",@"Directory nesting exceeds the safe depth limit; not expanded further"));continue;
            }
            errno=0;
            int sub=openat(fd,entry->d_name,dirFlags);
            if(sub<0&&(errno==EMFILE||errno==ENFILE)){
                IncompleteNote(scan,child,SCBilingual(@"文件描述符已达系统上限，目录未展开",@"File descriptor limit reached; directory was not expanded"));continue;
            }
            if(sub<0||!Bound(fd,entry->d_name,sub)||!Local(sub,NULL)||
               (st.st_dev!=parent.st_dev&&!Internal(child))){
                if(sub>=0)close(sub);
                Note(scan,child,SCBilingual(@"无权限或目录身份无法确认",@"Permission denied or directory identity could not be verified"));continue;
            }
            Walk(scan,sub,child,depth+1);
        }else if(st.st_dev==parent.st_dev&&S_ISREG(st.st_mode)){
            if(scan.files.count>=SCScanMaxFiles){
                if(!scan.fileLimitHit){
                    scan.fileLimitHit=YES;
                    IncompleteNote(scan,child,SCBilingual(@"已观察文件数超过上限，结果不完整",@"Observed file count exceeded the safety limit; results are incomplete"));
                }
                break;
            }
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
    scan.visited=0;scan.maxDepth=ScanWalkDepthLimit();scan.fileLimitHit=NO;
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
        if(scan.fileLimitHit||scan.visited>SCScanMaxVisited)break;
        errno=0;
        int fd=OpenDirectory(path);
        if(fd<0&&(errno==EMFILE||errno==ENFILE)){
            IncompleteNote(scan,path,SCBilingual(@"文件描述符已达系统上限，目录未扫描",@"File descriptor limit reached; directory was not scanned"));continue;
        }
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
NSArray<NSDictionary *> *SCAnalyzeItem(NSURL *item,SCCancellationToken *token,NSArray *protections,SCIssueSink issue){
    NSString *path=item.path;
    // NSString standardizingPath can change the spelling of /private/tmp
    // or /var on Darwin. Use exact lexical components here; the later
    // descriptor traversal rejects links and verifies the current binding.
    NSArray *components=path.pathComponents;
    BOOL lexical=path.isAbsolutePath&&[path isEqual:[NSString pathWithComponents:components]];
    for(NSString *part in components)
        if(![part isEqual:@"/"]&&!ValidComponent(part)){lexical=NO;break;}
    if(!item.isFileURL||!lexical||!ValidComponent(path.lastPathComponent)||
       !ProtectionSnapshotMatches(protections)||!token||token.cancelled){
        issue(SCBilingual(@"[不完整] 无效的项目或保护设置。",@"[不完整] Invalid item or protection settings."));return @[];
    }
    int parent=OpenDirectory(path.stringByDeletingLastPathComponent);struct stat named;
    if(parent<0||fstatat(parent,path.lastPathComponent.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW)!=0){
        if(parent>=0)close(parent);
        issue(SCBilingual(@"[不完整] 无法查看指定项目。",@"[不完整] The selected item could not be inspected."));return @[];
    }
    close(parent);
    if(S_ISREG(named.st_mode))return SCAnalyzeFile(item,token,protections,issue);
    if(!S_ISDIR(named.st_mode)){
        issue(SCBilingual(@"[不完整] 链接和特殊文件不支持清理。",@"[不完整] Links and special files are not supported for cleanup."));return @[];
    }
    SCFileIdentity *identity=ObservedIdentity(named);
    if(!identity){issue(SCBilingual(@"[不完整] 目录身份无效。",@"[不完整] Invalid directory identity."));return @[];}
    OpenFile f;struct stat root;
    NSString *parentIssue=nil;
    BOOL opened=OpenFolderRoot(path,&f,&root,&parentIssue);
    SCFolderManifest *m=opened?ReadFolderManifest(f.fd,path,path,protections,^BOOL{return token.cancelled;}):nil;
    struct stat final;
    BOOL eligible=opened&&m&&!m.error&&[ObservedIdentity(root) matchesSnapshot:identity]&&
        DirectoryBound(f.dir,path.stringByDeletingLastPathComponent)&&Bound(f.dir,path.lastPathComponent.fileSystemRepresentation,f.fd)&&
        FolderParentSafe(f.dir,&parentIssue)&&fstat(f.fd,&final)==0&&[ObservedIdentity(final) matchesSnapshot:identity]&&
        ProtectionSnapshotMatches(protections)&&!token.cancelled;
    if(opened)ReleaseFile(f);
    if(token.cancelled)return @[];
    NSString *reason=eligible?[NSString stringWithFormat:SCBilingual(@"整目录：%lu 个后代文件、%lu 个子目录，逻辑大小 %@；高风险，移动会改变全部后代的原位置。",@"Whole folder: %lu descendant files, %lu descendant directories, %@ logical size; high risk, moving changes every descendant's original location."),
        (unsigned long)m.fileCount,(unsigned long)m.folderCount,[NSByteCountFormatter stringFromByteCount:(int64_t)MIN(m.bytes,(uint64_t)INT64_MAX) countStyle:NSByteCountFormatterCountStyleFile]]:
        (parentIssue?:m.error?:SCBilingual(@"目录身份不可确认、不可读取或跨卷，不能整体移动。",@"Folder identity unverified, unreadable or cross-volume; cannot move the whole folder."));
    if(!eligible)reason=[reason stringByAppendingString:SCBilingual(@" 可改为扫描目录中的单个文件。",@" Instead, scan the individual files in the folder.")];
    NSMutableDictionary *fields=[@{@"id":NSUUID.UUID.UUIDString,@"name":path.lastPathComponent,@"path":path,
        @"category":SCBilingual(@"整目录",@"Whole folder"),@"rule":@"personal",@"bundle":@"",@"personal":@YES,
        @"protected":@(!eligible),@"preview":@(eligible),@"status":eligible?SCBilingual(@"手动选择",@"Manual selection"):SCBilingual(@"仅查看",@"View only"),
        @"detail":reason,@"risk":SCBilingual(@"高",@"High"),@"identity":identity,@"directory":@YES,
        @"compare":@NO} mutableCopy];
    if(eligible){
        fields[@"bytes"]=@(m.bytes);fields[@"allocated"]=@(m.allocated);
        fields[@"descendantFiles"]=@(m.fileCount);fields[@"descendantDirectories"]=@(m.folderCount);
    }else if(issue)issue(reason);
    NSDate *date=SCDateFromFileTimestamp(identity.modificationTime);if(date)fields[@"modified"]=date;
    return @[IssueRowWithManifest(fields,named,eligible?[m.records copy]:nil)];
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
