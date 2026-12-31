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
#include "SCScanEngine+CleanupRules.inc"

#include "SCScanEngine+ReviewAndTrash.inc"

#include "SCScanEngine+SpaceAndDuplicates.inc"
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

#include "SCScanEngine+FolderManifest.inc"
#include "SCScanEngine+Traversal.inc"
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
