#import "SCRecovery.h"
#import "SCLocalization.h"
#import "SCProtectionMatch.h"
#import "SCLanguage.h"
#import <IOKit/IOKitLib.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#import "SCInspection.h"
#import "SCManagementInspector.h"
#import <AppKit/AppKit.h>
#import <CoreServices/CoreServices.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <Security/Security.h>
#import <Security/SecTrustSettings.h>
#import <OpenDirectory/OpenDirectory.h>
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <sys/acl.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <sys/param.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <unistd.h>
#include <stdint.h>
#include <limits.h>
#import <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

// Scope is independent of cleanup eligibility. Never interpret plist data as
// commands; never open arbitrary targets or follow symbolic links. Only fixed
// app bundle and launch job metadata, plus public read-only security APIs, are inspected. File counts are
// bounded logical sizes. All observations may become stale.
static const NSUInteger SCIMaxEntries=10000;
static const NSUInteger SCIMaxFileBytes=1024*1024;
static const NSUInteger SCIMaxAppEntries=16000;
static const NSUInteger SCIMaxTotalAppEntries=120000;
static const NSUInteger SCIMaxDepth=24;

typedef void (^SCIIssue)(NSString *);
static void SCIReport(SCIIssue issue, NSString *message) { if(issue) issue(message); }
static NSString *SCIError(NSString *path, NSString *action, int e) {
    NSString *reason=SCPOSIXErrorDescription(e);
    return [NSString stringWithFormat:SCL(@"inspection.error_format"), path,action,reason,e];
}
static BOOL SCIComponent(NSString *part) {
    if (![part isKindOfClass:[NSString class]] || !part.length || part.length>NAME_MAX ||
        [part isEqualToString:@"."] || [part isEqualToString:@".."] ||
        [part rangeOfString:@"/"].location!=NSNotFound ||
        [part rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound) return NO;
    const char *raw=part.fileSystemRepresentation;
    return raw && strlen(raw)<=NAME_MAX;
}
static NSString *SCIName(const struct dirent *entry) {
    NSString *name=[[NSString alloc] initWithBytes:entry->d_name length:strlen(entry->d_name) encoding:NSUTF8StringEncoding];
    return SCIComponent(name) ? name : nil;
}
static BOOL SCIUnder(NSString *candidate, NSString *ancestor) {
    // Compare complete components, with conservative canonical equivalence
    // and case insensitivity. Never rely on string prefix for authorization.
    NSArray<NSString *> *a=candidate.pathComponents, *b=ancestor.pathComponents;
    if(a.count<b.count) return NO;
    for(NSUInteger i=0;i<b.count;i++) {
        if([a[i].precomposedStringWithCanonicalMapping caseInsensitiveCompare:b[i].precomposedStringWithCanonicalMapping]!=NSOrderedSame) return NO;
    }
    return YES;
}
static BOOL SCIProtected(NSString *path, NSArray<NSString *> *protections) {
    for(NSString *p in protections) if(SCExtraProtectionMatches(path,p)||([p hasPrefix:@"/"]&&SCIUnder(path,p))||([p hasPrefix:@"ext:"]&&[path.lastPathComponent.lowercaseString hasSuffix:[@"." stringByAppendingString:[p substringFromIndex:4]]])) return YES;
    return NO;
}
static BOOL SCITokenProtected(NSString *type,NSString *value,NSArray<NSString *> *protections) {
    if(![value isKindOfClass:[NSString class]]||!value.length)return NO;
    NSString *tok=[NSString stringWithFormat:@"%@:%@",type,value];
    for(NSString *p in protections)if([p caseInsensitiveCompare:tok]==NSOrderedSame)return YES;
    return NO;
}
static NSString *SCIHome(SCIIssue issue) {
    uid_t u=geteuid(); if(u==0 || getuid()!=u) { SCIReport(issue,SCL(@"inspection.user.inspection.is.refused.when.running.as")); return nil; }
    long n=sysconf(_SC_GETPW_R_SIZE_MAX); size_t cap=n>0?(size_t)n:16384;
    if(cap>1024*1024) cap=1024*1024;
    char *buf=malloc(cap); if(!buf) { SCIReport(issue,SCL(@"inspection.could.not.allocate.a.buffer.to.look")); return nil; }
    struct passwd pw, *out=NULL;
    int result=getpwuid_r(u,&pw,buf,cap,&out);
    NSString *home=(result==0&&out&&out->pw_dir)?[[NSString alloc] initWithUTF8String:out->pw_dir]:nil;
    free(buf);
    NSArray *parts=home.pathComponents;
    if(parts.count!=3 || ![parts[0] isEqualToString:@"/"] || ![parts[1] isEqualToString:@"Users"] || !SCIComponent(parts[2]) || ![home isEqualToString:[NSString pathWithComponents:parts]]) {
        SCIReport(issue,SCL(@"inspection.could.not.verify.the.fixed.local.home")); return nil;
    }
    return home;
}
static NSArray<NSString *> *SCIPolicy(NSArray<NSString *> *protections, NSString *home, SCIIssue issue) {
    if(![protections isKindOfClass:[NSArray class]]) { SCIReport(issue,SCL(@"inspection.the.protection.list.is.unavailable.inspection.stopped"));return nil; }
    NSMutableArray<NSString *> *resolved=[NSMutableArray array];
    for(id v in protections) {
        if(![v isKindOfClass:[NSString class]]) { SCIReport(issue,SCL(@"inspection.the.protection.list.contains.an.unrecognized.entry"));return nil; }
        NSString *p=v;
        NSString *lower=p.lowercaseString;
        if(SCExtraProtectionValid(p)){[resolved addObject:p];continue;}
        if([lower hasPrefix:@"ext:"]){
            NSString *part=[p substringFromIndex:4];
            NSCharacterSet *allowed=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyz0123456789_-"];
            if(![p hasPrefix:@"ext:"]||!part.length||part.length>32||[part rangeOfCharacterFromSet:allowed.invertedSet].location!=NSNotFound){
                SCIReport(issue,SCL(@"inspection.parity.invalid_extension"));return nil;
            }
            [resolved addObject:p];continue;
        }
        if([lower hasPrefix:@"bundle:"]||[lower hasPrefix:@"rule:"]){
            NSString *part=[p substringFromIndex:[p rangeOfString:@":"].location+1];
            if(!SCIComponent(part)||[part rangeOfCharacterFromSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].location!=NSNotFound){SCIReport(issue,SCL(@"inspection.the.protection.list.contains.an.invalid.app"));return nil;}
            [resolved addObject:p];continue;
        }
        if([p hasPrefix:@"~/"]) p=[home stringByAppendingString:[p substringFromIndex:1]];
        if([p isEqualToString:@"~"]) p=home;
        if(![p hasPrefix:@"/"]) { SCIReport(issue,SCL(@"inspection.protection.list.paths.must.be.absolute.inspection"));return nil; }
        // Preserve semantics; reject traversal syntax rather than standardize
        // an untrusted path. Redundant slashes/trailing slash are harmless.
        NSArray *raw=[p componentsSeparatedByString:@"/"];
        for(NSString *part in raw) if(part.length&&!SCIComponent(part)) { SCIReport(issue,SCL(@"inspection.the.protection.list.contains.invalid.path.components"));return nil; }
        [resolved addObject:[p stringByStandardizingPath]];
    }
    // Built-in protections in every inspection, regardless of user config.
    [resolved addObjectsFromArray:@[@"/System",@"/Library",@"/private",@"/Volumes",
        [home stringByAppendingPathComponent:@"Documents"], [home stringByAppendingPathComponent:@"Desktop"],
        [home stringByAppendingPathComponent:@"Downloads"], [home stringByAppendingPathComponent:@"Pictures"],
        [home stringByAppendingPathComponent:@"Movies"], [home stringByAppendingPathComponent:@"Music"],
        [home stringByAppendingPathComponent:@".Trash"], [home stringByAppendingPathComponent:@"Library/Mail"],
        [home stringByAppendingPathComponent:@"Library/Application Support"], [home stringByAppendingPathComponent:@"Library/Containers"],
        [home stringByAppendingPathComponent:@"Library/Group Containers"], [home stringByAppendingPathComponent:@"Library/Preferences"]]];
    return [resolved copy];
}
// Open only fixed read-only inventory roots. Remove precisely the built-in
// broad protection entry, preserving any identical explicit user protection.
// This list is never passed to reveal or cleanup authorization.
static NSArray<NSString *> *SCIFixedInventoryPolicy(NSArray<NSString *> *protect,NSString *builtIn){
    NSMutableArray *p=[protect mutableCopy];
    for(NSUInteger i=p.count;i>0;--i)if([p[i-1] isEqual:builtIn]){[p removeObjectAtIndex:i-1];break;}
    return [p copy];
}
static BOOL SCISameIdentity(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_uid==b->st_uid&&((a->st_mode&S_IFMT)==(b->st_mode&S_IFMT));
}
static BOOL SCISameSnapshot(const struct stat *a,const struct stat *b) {
    return SCISameIdentity(a,b)&&a->st_size==b->st_size&&a->st_mode==b->st_mode&&
        a->st_nlink==b->st_nlink&&a->st_flags==b->st_flags&&
        a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec&&a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec&&
        a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec&&a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec;
}
static BOOL SCIAllowedVolume(int fd, struct statfs *output) {
    struct statfs fs; if(fstatfs(fd,&fs)!=0 || !(fs.f_flags&MNT_LOCAL)) return NO;
    // Catalina's root and APFS Data mount are the only trusted mount names.
    // This mount-only filter is intentionally separate from the physical
    // internal-volume validation used by production roots (synthetic tests
    // can exercise the bounded file reader without making that assertion).
    if(strcmp(fs.f_mntonname,"/")!=0 && strcmp(fs.f_mntonname,"/System/Volumes/Data")!=0) return NO;
    if(output) *output=fs;
    return YES;
}
static BOOL SCISameMount(const struct statfs *a,const struct statfs *b) {
    return memcmp(&a->f_fsid,&b->f_fsid,sizeof(a->f_fsid))==0&&
        strcmp(a->f_mntonname,b->f_mntonname)==0;
}
static BOOL SCIDirectoryPermissions(NSString *path,const struct stat *st,uid_t uid) {
    if(!S_ISDIR(st->st_mode)||(st->st_mode&S_IWOTH))return NO;
    if([path isEqual:@"/"]||[path isEqual:@"/Users"])
        return st->st_uid==0&&!(st->st_mode&S_IWGRP);
    if(SCIUnder(path,@"/Users"))
        return st->st_uid==uid&&!(st->st_mode&S_IWGRP);
    // macOS's built-in admin group is gid 80. Permit the normal root/admin
    // group-writable Applications directory, and admin-group-writable app
    // directories owned by root or the current user. Other group-writable
    // directories and unknown owners are not trusted for reading metadata.
    if(SCIUnder(path,@"/System")||SCIUnder(path,@"/Library"))
        return st->st_uid==0&&(!(st->st_mode&S_IWGRP)||st->st_gid==80);
    if(SCIUnder(path,@"/Applications"))
        return (st->st_uid==0||st->st_uid==uid)&&(!(st->st_mode&S_IWGRP)||st->st_gid==80);
    return NO;
}
static BOOL SCIPhysicalInternal(int fd,NSString *displayPath,SCIIssue issue) {
    // F_GETPATH is a descriptor-derived name, not a second traversal
    // capability. Verify its binding and mount before/after the resource
    // query. NSURLVolumeIsInternalKey must explicitly report true.
    // The path-based resource query is still not atomic with validation.
    char resolved[MAXPATHLEN]={0};
    struct stat original,beforePath,afterPath,afterFD;
    struct statfs originalMount,beforeMount,afterMount,afterFDMount;
    if(fstat(fd,&original)!=0||!SCIAllowedVolume(fd,&originalMount)||
        fcntl(fd,F_GETPATH,resolved)!=0||!resolved[0]||
        lstat(resolved,&beforePath)!=0||!SCISameIdentity(&original,&beforePath)||
        statfs(resolved,&beforeMount)!=0||!SCISameMount(&originalMount,&beforeMount)){
        SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.could.not.verify.directory.identity.and.internal"),displayPath]);return NO;
    }
    NSString *resolvedPath=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:resolved length:strlen(resolved)];
    id internal=nil;
    NSURL *url=resolvedPath.length?[NSURL fileURLWithPath:resolvedPath isDirectory:YES]:nil;
    BOOL verified=url&&[url getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]&&
        [internal isKindOfClass:[NSNumber class]]&&[internal boolValue];
    if(!verified||fstat(fd,&afterFD)!=0||lstat(resolved,&afterPath)!=0||
        !SCISameIdentity(&original,&afterFD)||!SCISameIdentity(&original,&afterPath)||
        !SCIAllowedVolume(fd,&afterFDMount)||statfs(resolved,&afterMount)!=0||
        !SCISameMount(&originalMount,&afterFDMount)||!SCISameMount(&originalMount,&afterMount)){
        SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.the.directory.is.not.on.a.verified"),displayPath]);return NO;
    }
    return YES;
}
static int SCIOpenDirectoryChild(int parent,NSString *part,NSString *path,NSArray<NSString *> *protections,BOOL sameDevice,SCIIssue issue,BOOL missingOK) {
    if(!SCIComponent(part)||SCIProtected(path,protections)) { SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.skipped.a.protected.or.uncertain.directory"),path]);return -1; }
    struct stat p,b,a,again; struct statfs parentMount,childMount; const char *name=part.fileSystemRepresentation;
    if(fstat(parent,&p)!=0) {SCIReport(issue,SCIError(path,SCL(@"inspection.could.not.read.parent.directory.identity"),errno));return -1;}
    if(fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)!=0){int e=errno;if(!(missingOK&&e==ENOENT))SCIReport(issue,SCIError(path,SCL(@"inspection.directory.inspection.failed"),e));return -1;}
    if(!SCIDirectoryPermissions(path,&b,geteuid())|| (sameDevice&&b.st_dev!=p.st_dev)) {SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.skipped.a.symlink.unsafe.permissions.non.directory"),path]);return -1;}
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0){SCIReport(issue,SCIError(path,SCL(@"inspection.could.not.open.directory"),errno));return -1;}
    if(fstat(fd,&a)!=0||fstatat(parent,name,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameIdentity(&b,&a)||!SCISameIdentity(&again,&a)||!SCIDirectoryPermissions(path,&a,geteuid())||
        !SCIDirectoryPermissions(path,&again,geteuid())||!SCIAllowedVolume(fd,&childMount)||
        (sameDevice&&(!SCIAllowedVolume(parent,&parentMount)||!SCISameMount(&parentMount,&childMount)))) {
        close(fd);SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.could.not.verify.directory.identity.or.volume"),path]);return -1;
    }
    return fd;
}
static int SCIOpenRoot(NSString *path,NSArray<NSString *> *protections,SCIIssue issue,BOOL missingOK) {
    if(!path||SCIProtected(path,protections)) {SCIReport(issue,SCL(@"inspection.the.inspection.root.is.protected.or.unavailable"));return -1;}
    NSArray<NSString *> *parts=path.pathComponents;
    if(parts.count<2 || ![parts[0] isEqualToString:@"/"]) return -1;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0){SCIReport(issue,SCIError(@"/",SCL(@"inspection.could.not.open.filesystem.root"),errno));return -1;}
    struct stat rootStat;
    if(fstat(fd,&rootStat)!=0||!SCIDirectoryPermissions(@"/",&rootStat,geteuid())||!SCIPhysicalInternal(fd,@"/",issue)){
        close(fd);SCIReport(issue,SCL(@"inspection.could.not.verify.root.ownership.permissions.or"));return -1;
    }
    NSString *current=@"/";
    for(NSUInteger i=1;i<parts.count;i++) {
        current=[current stringByAppendingPathComponent:parts[i]];
        // Catalina APFS firmlink can cross from the root volume into Data at
        // /Users or /Applications. Subsequent components cannot cross again.
        int child=SCIOpenDirectoryChild(fd,parts[i],current,protections,i>1,issue,missingOK);
        close(fd); if(child<0)return -1; fd=child;
        // Catalina permits the initial system/Data firmlink crossing only.
        // Authenticate it before proceeding, and authenticate the final root.
        if((i==1||i==parts.count-1)&&!SCIPhysicalInternal(fd,current,issue)){close(fd);return -1;}
    }
    return fd;
}
static BOOL SCIBinding(int parent,NSString *name,int fd) {
    struct stat a,b;
    return fstat(fd,&a)==0 && fstatat(parent,name.fileSystemRepresentation,&b,AT_SYMLINK_NOFOLLOW)==0 && SCISameIdentity(&a,&b);
}
static int SCIOpenRegular(int parent, NSString *name, NSString *path, NSArray<NSString *> *protections, struct stat *saved, SCIIssue issue) {
    if(!SCIComponent(name)||SCIProtected(path,protections)){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.skipped.a.protected.or.uncertain.file"),path]);return -1;}
    struct stat p,b,a,again;struct statfs parentMount,childMount;const char *raw=name.fileSystemRepresentation;
    if(fstat(parent,&p)!=0||fstatat(parent,raw,&b,AT_SYMLINK_NOFOLLOW)!=0) {SCIReport(issue,SCIError(path,SCL(@"inspection.could.not.read.file.metadata"),errno));return -1;}
    if(!S_ISREG(b.st_mode)||b.st_nlink!=1||b.st_dev!=p.st_dev||b.st_size<0){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.skipped.a.file.that.is.not.an"),path]);return -1;}
    // Nonblocking avoids waiting on a FIFO if the same UID swaps the name.
    // Revalidation is not atomic with open; ordinary local users cannot create
    // device nodes. This inspection makes no mutation or execution calls.
    int fd=openat(parent,raw,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0){SCIReport(issue,SCIError(path,SCL(@"inspection.could.not.read.file"),errno));return -1;}
    if(fstat(fd,&a)!=0||fstatat(parent,raw,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameSnapshot(&a,&b)||!SCISameSnapshot(&a,&again)||!SCIAllowedVolume(fd,&childMount)||
        !SCIAllowedVolume(parent,&parentMount)||!SCISameMount(&parentMount,&childMount)){
        close(fd);SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.file.identity.or.volume.changed"),path]);return -1;
    }
    if(saved)*saved=a;return fd;
}
static NSData *SCIRead(int parent,NSString *name,NSString *path,NSArray<NSString *> *protections,NSUInteger limit,BOOL prefix,SCCancellationToken *token,SCIIssue issue,struct stat *metadata) {
    if(token.isCancelled)return nil;
    struct stat saved,after,again;
    int fd=SCIOpenRegular(parent,name,path,protections,&saved,issue);if(fd<0)return nil;
    if(!prefix&&(uint64_t)saved.st_size>limit){close(fd);SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.file.exceeds.the.metadata.reading.limit"),path]);return nil;}
    size_t wanted=(size_t)MIN((uint64_t)saved.st_size,(uint64_t)limit);
    NSMutableData *data=[NSMutableData dataWithLength:wanted];
    size_t done=0;BOOL success=YES;
    while(done<wanted&&!token.isCancelled){ssize_t n=read(fd,(char *)data.mutableBytes+done,wanted-done);if(n<0&&errno==EINTR)continue;if(n<=0){success=NO;break;}done+=(size_t)n;}
    if(token.isCancelled||done!=wanted||fstat(fd,&after)!=0||fstatat(parent,name.fileSystemRepresentation,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameSnapshot(&saved,&after)||!SCISameSnapshot(&saved,&again))success=NO;
    if(close(fd)!=0)success=NO;
    if(!success){if(!token.isCancelled)SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.file.changed.while.reading.or.an.i"),path]);return nil;}
    if(metadata)*metadata=saved;return [data copy];
}
static NSDictionary *SCIPlist(int parent,NSString *name,NSString *path,NSArray<NSString *> *protections,SCCancellationToken *token,SCIIssue issue,struct stat *metadata) {
    NSData *data=SCIRead(parent,name,path,protections,SCIMaxFileBytes,NO,token,issue,metadata);
    if(!data)return nil;
    NSError *error=nil;
    id obj=[NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:&error];
    if(![obj isKindOfClass:[NSDictionary class]]){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.the.metadata.is.not.a.parseable.plist"),path]);return nil;}
    return obj;
}
static NSString *SCIRawText(id obj) {
    if(![obj isKindOfClass:[NSString class]] || ![obj length])return nil;
    NSString *s=obj;
    if(s.length>512)s=[[s substringToIndex:512]stringByAppendingString:@"…"];
    return [[s componentsSeparatedByCharactersInSet:NSCharacterSet.controlCharacterSet] componentsJoinedByString:@" "];
}
static NSString *SCIText(id obj) { return SCIRawText(obj)?:SCL(@"common.unknown"); }
static NSMutableDictionary *SCIRow(NSString *name,NSString *path,NSString *category,NSString *detail,NSString *status,NSString *risk) {
    return [@{@"name":name?:SCL(@"inspection.unknown"),@"path":path?:@"",@"category":category,@"detail":detail,@"status":status,@"risk":risk} mutableCopy];
}
static NSDate *SCIModified(const struct stat *s) {return [NSDate dateWithTimeIntervalSince1970:s->st_mtimespec.tv_sec+(double)s->st_mtimespec.tv_nsec/1e9];}
static uint32_t SCIU32(const unsigned char *p,BOOL big) {
    return big?((uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3]):((uint32_t)p[3]<<24|(uint32_t)p[2]<<16|(uint32_t)p[1]<<8|p[0]);
}
static uint64_t SCIU64(const unsigned char *p,BOOL big) {
    return big?(((uint64_t)SCIU32(p,YES)<<32)|SCIU32(p+4,YES)):(((uint64_t)SCIU32(p+4,NO)<<32)|SCIU32(p,NO));
}
enum { SCIIntel64=1, SCIARM64=2, SCIIntel32=4, SCIOther=8 };
static unsigned SCIArchBit(uint32_t t){if(t==0x01000007)return SCIIntel64;if(t==0x0100000c)return SCIARM64;if(t==7)return SCIIntel32;return SCIOther;}
// Mach-O classification reads only a bounded header; never launches binaries.
static unsigned SCIArchitecture(NSData *data,uint64_t fileSize) {
    if(data.length<8)return 0;
    const unsigned char *p=data.bytes;uint32_t magic=SCIU32(p,YES);BOOL big=YES;
    if(magic==0xfeedface||magic==0xfeedfacf||magic==0xcefaedfe||magic==0xcffaedfe){
        big=(magic==0xfeedface||magic==0xfeedfacf);NSUInteger min=(magic==0xfeedfacf||magic==0xcffaedfe)?32:28;
        return data.length>=min?SCIArchBit(SCIU32(p+4,big)):0;
    }
    BOOL wide=magic==0xcafebabf||magic==0xbfbafeca;
    if(magic!=0xcafebabe&&magic!=0xbebafeca&&!wide)return 0;
    big=(magic==0xcafebabe||magic==0xcafebabf);
    uint32_t count=SCIU32(p+4,big);NSUInteger stride=wide?32:20;
    if(!count||count>64||data.length<8+count*stride)return 0;
    unsigned arch=0;NSUInteger header=8+count*stride;
    for(uint32_t i=0;i<count;i++){
        const unsigned char *entry=p+8+i*stride;
        uint64_t offset=wide?SCIU64(entry+8,big):SCIU32(entry+8,big);
        uint64_t size=wide?SCIU64(entry+16,big):SCIU32(entry+12,big);
        if(offset<header||size<28||offset>fileSize||size>fileSize-offset)return 0;
        arch|=SCIArchBit(SCIU32(entry,big));
    }return arch;
}
static NSString *SCIArchText(unsigned bits){
    NSMutableArray *a=[NSMutableArray array];if(bits&SCIIntel64)[a addObject:SCBilingual(@"Intel 64 位",@"Intel 64-bit")];if(bits&SCIARM64)[a addObject:SCBilingual(@"ARM 64 位",@"ARM 64-bit")];if(bits&SCIIntel32)[a addObject:SCBilingual(@"Intel 32 位",@"Intel 32-bit")];if(bits&SCIOther)[a addObject:SCBilingual(@"其他",@"Other")];
    if(!a.count)return SCBilingual(@"未知",@"Unknown");
    return bits==(SCIIntel64|SCIARM64)?SCBilingual(@"Universal（Intel 64 位、ARM 64 位）",@"Universal (Intel 64-bit, ARM 64-bit)"):[a componentsJoinedByString:@" / "];
}
static NSString *SCICompatibility(unsigned bits,NSString *minimum,unsigned native,NSOperatingSystemVersion current) {
    if(!bits || !(native==SCIIntel64 || native==SCIARM64))return SCBilingual(@"兼容性未知",@"Compatibility unknown");
    if(!(bits&native))return native==SCIARM64 && (bits&SCIIntel64)?SCBilingual(@"无原生 ARM 架构；Intel 版本可能需要 Rosetta，未验证。",@"No native ARM architecture; Intel version may require Rosetta, which was not verified."):SCBilingual(@"未发现本机架构；不兼容。",@"Native architecture not found; incompatible.");
    if(![minimum isKindOfClass:NSString.class])return SCBilingual(@"存在本机架构；最低系统版本未知。",@"Native architecture present; minimum system version unknown.");
    NSArray<NSString *> *v=[minimum componentsSeparatedByString:@"."];
    if(v.count==0||v.count>3)return SCBilingual(@"最低系统版本未知。",@"Minimum system version unknown.");
    NSInteger nums[3]={0};NSCharacterSet *bad=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    for(NSUInteger i=0;i<v.count;i++){
        if(!v[i].length||v[i].length>5||[v[i] rangeOfCharacterFromSet:bad].location!=NSNotFound)return SCBilingual(@"最低系统版本未知。",@"Minimum system version unknown.");
        nums[i]=v[i].integerValue;
    }
    BOOL higher=nums[0]>current.majorVersion||(nums[0]==current.majorVersion&&(nums[1]>current.minorVersion||(nums[1]==current.minorVersion&&nums[2]>current.patchVersion)));
    return higher?SCBilingual(@"声明的最低系统版本高于当前系统。",@"Declared minimum system version exceeds the current system."):SCBilingual(@"本机架构及声明的最低系统版本符合当前系统；未运行验证。",@"Native architecture and declared minimum match the current system; not tested by running.");
}
static unsigned SCINativeArchitecture(void){
    int arm=0;size_t len=sizeof(arm);if(sysctlbyname("hw.optional.arm64",&arm,&len,NULL,0)==0 && arm)return SCIARM64;
#if defined(__x86_64__)
    return SCIIntel64;
#elif defined(__arm64__)
    return SCIARM64;
#else
    return 0;
#endif
}
static BOOL SCIRootStable(int fd, NSString *path,NSArray<NSString *> *protect,SCIIssue issue) {
    int fresh=SCIOpenRoot(path,protect,issue,NO);if(fresh<0)return NO;
    struct stat a,b; BOOL same=fstat(fd,&a)==0&&fstat(fresh,&b)==0&&SCISameIdentity(&a,&b);
    if(close(fresh)!=0)same=NO;
    if(!same)SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.the.inspection.root.binding.changed"),path]);
    return same;
}
static DIR *SCIStream(int fd,NSString *path,SCIIssue issue) {
    int streamFD=openat(fd,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(streamFD<0){SCIReport(issue,SCIError(path,SCL(@"inspection.could.not.open.directory.stream"),errno));return NULL;}
    DIR *d=fdopendir(streamFD);
    if(!d){int e=errno;close(streamFD);SCIReport(issue,SCIError(path,SCL(@"inspection.could.not.create.directory.stream"),e));}
    return d;
}
static void SCIRecordIdentity(NSMutableDictionary *row,const struct stat *s) {
    row[@"inspectionDevice"]=@((uint64_t)s->st_dev);row[@"inspectionInode"]=@((uint64_t)s->st_ino);
    row[@"inspectionKind"]=S_ISDIR(s->st_mode)?@"directory":@"regular";
    row[@"inspectionOwner"]=@((uint64_t)s->st_uid);
    row[@"modified"]=SCIModified(s);
}
static BOOL SCIRowIdentity(NSDictionary *row,const struct stat *s) {
    return [row[@"inspectionDevice"] isKindOfClass:[NSNumber class]]&&[row[@"inspectionInode"] isKindOfClass:[NSNumber class]]&&
        [row[@"inspectionOwner"] isKindOfClass:[NSNumber class]]&&
        [row[@"inspectionDevice"] unsignedLongLongValue]==(uint64_t)s->st_dev&&
        [row[@"inspectionInode"] unsignedLongLongValue]==(uint64_t)s->st_ino&&
        [row[@"inspectionOwner"] unsignedLongLongValue]==(uint64_t)s->st_uid&&
        (([row[@"inspectionKind"] isEqual:@"directory"]&&S_ISDIR(s->st_mode))||([row[@"inspectionKind"] isEqual:@"regular"]&&S_ISREG(s->st_mode)&&s->st_nlink==1));
}
#include "SCInspection+Applications.inc"
#include "SCInspection+StartupItems.inc"
#include "SCInspection+SystemDiagnostics.inc"
// Public folder names and NSWorkspace observations are evidence only. No
// launch arguments, private databases or executable contents are inspected.
static NSMutableDictionary *SCIObservation(NSString *name,NSString *path,NSString *category,NSString *detail) {
    NSMutableDictionary *row=SCIRow(name,path,category,detail,SCBilingual(@"未知（只读）",@"Unknown (read only)"),SCBilingual(@"未知",@"Unknown"));
    row[@"readOnlyObservation"]=@YES;return row;
}
static void SCIObserveFolder(NSMutableArray *rows,NSString *path,NSString *category,NSArray *extensions,NSArray *protect,SCCancellationToken *token,SCIIssue issue) {
    int fd=SCIOpenRoot(path,protect,issue,YES);if(fd<0)return;
    DIR *dir=fdopendir(fd);if(!dir){close(fd);return;}struct dirent *entry;NSUInteger count=0;
    while(!token.cancelled&&(entry=readdir(dir))){
        if(++count>SCIMaxEntries){SCIReport(issue,SCBilingual(@"目录条目超出检查上限。",@"Directory entry limit reached."));break;}
        NSString *name=SCIName(entry);if(!name||![extensions containsObject:name.pathExtension.lowercaseString]||SCIProtected([path stringByAppendingPathComponent:name],protect))continue;
        struct stat st;if(fstatat(dirfd(dir),name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)||S_ISLNK(st.st_mode))continue;
        [rows addObject:SCIObservation(name,[path stringByAppendingPathComponent:name],category,SCBilingual(@"仅发现文件或插件；启用、加载和运行状态未知。",@"File or plug-in observed; enabled, loaded and running states are unknown."))];
    }
    closedir(dir);
}
static void SCIExtraObservations(NSMutableArray *rows,NSString *home,BOOL startup,NSArray *protect,SCCancellationToken *token,SCIIssue issue) {
    if(startup){
        [rows addObject:SCIObservation(SCBilingual(@"后台服务状态",@"Background service state"),@"",SCBilingual(@"后台服务",@"Background services"),SCBilingual(@"仅以当前启动命名空间的有限名称匹配观察运行状态；文件存在性不代表服务已注册或启用。",@"Running state is a limited label match in the current bootstrap namespace; file presence does not prove registration or enablement."))];
    }else{
        for(NSString *path in @[@"/Library/Internet Plug-Ins",@"/Library/Audio/Plug-Ins/Components",@"/Library/Audio/Plug-Ins/VST",@"/Library/Audio/Plug-Ins/VST3",@"/Library/Extensions",[home stringByAppendingPathComponent:@"Library/Internet Plug-Ins"],[home stringByAppendingPathComponent:@"Library/Audio/Plug-Ins/Components"],[home stringByAppendingPathComponent:@"Library/Audio/Plug-Ins/VST"],[home stringByAppendingPathComponent:@"Library/Audio/Plug-Ins/VST3"]]){if(token.cancelled)break;SCIObserveFolder(rows,path,SCBilingual(@"插件与扩展",@"Plug-ins and extensions"),@[@"plugin",@"component",@"vst",@"vst3",@"kext"],protect,token,issue);}
        for(NSRunningApplication *app in NSWorkspace.sharedWorkspace.runningApplications){
            if(token.cancelled)break;
            NSString *name=SCIText(app.localizedName?:app.bundleIdentifier);
            NSMutableDictionary *r=SCIObservation(name,@"",SCBilingual(@"运行中的应用",@"Running application"),SCBilingual(@"NSWorkspace 报告此应用正在运行；后台服务状态未知。",@"NSWorkspace reports this application running; background service state is unknown."));
            r[@"status"]=SCBilingual(@"运行中（只读）",@"Running (read only)");[rows addObject:r];
        }
    }
}
static BOOL SCIProtectsPackage(NSString *path, NSArray<NSString *> *policy);
static BOOL SCIRowProtected(NSDictionary *row, NSArray<NSString *> *policy) {
    NSString *path=row[@"path"], *target=row[@"targetPath"];
    if(([path isKindOfClass:NSString.class]&&path.length&&(SCIProtected(path,policy)||SCITokenProtected(@"ext",path.pathExtension,policy)))||
       ([target isKindOfClass:NSString.class]&&target.length&&(SCIProtected(target,policy)||SCITokenProtected(@"ext",target.pathExtension,policy)))||
       SCITokenProtected(@"bundle",row[@"targetBundle"],policy)||SCITokenProtected(@"bundle",row[@"bundleID"],policy)||
       SCITokenProtected(@"rule",row[@"ruleID"],policy))return YES;
    // Merged older snapshots/tests used display labels instead of stable IDs.
    // Accept those labels only for the protective predicate; execution still
    // requires the stable category and a freshly verified app identity.
    NSString *category=row[@"category"];
    BOOL app=[category isEqual:SCCategoryApplication]||[category isEqual:@"应用"]||[category isEqual:@"App"]||[category isEqual:@"Application"];
    if([path isKindOfClass:NSString.class]&&[path.pathExtension.lowercaseString isEqual:@"app"])app=YES;
    return app&&[path isKindOfClass:NSString.class]&&path.length&&SCIProtectsPackage(path,policy);
}

NSArray<NSDictionary *> *SCInspect(NSString *page,SCCancellationToken *token,NSArray<NSString *> *protections,void (^issue)(NSString *)) {
    if(![token isMemberOfClass:[SCCancellationToken class]]||token.isCancelled)return @[];
    if([page isEqual:@"应用管理"])page=SCPageApplications;
    else if([page isEqual:@"启动项"])page=SCPageStartup;
    else if([page isEqual:@"系统检查"])page=SCPageSystem;
    if(![page isEqual:SCPageApplications]&&![page isEqual:SCPageStartup]&&![page isEqual:SCPageSystem]){SCIReport(issue,SCL(@"inspection.unknown.inspection.page"));return @[];}
    NSString *home=SCIHome(issue);if(!home)return @[];
    // User protections govern moves only. Keep the built-in read exclusions.
    NSArray<NSString *> *policy=SCIPolicy(protections,home,issue);if(!policy)return @[];
    NSArray<NSString *> *protect=SCIPolicy(@[],home,issue);if(!protect)return @[];
    NSArray<NSDictionary *> *rows;
    if([page isEqual:SCPageApplications])rows=SCIApplications(home,protect,token,issue);
    else if([page isEqual:SCPageStartup])rows=SCIStartup(home,protect,token,issue);
    else rows=SCISystem(home,protect,token,issue);
    if(![page isEqual:SCPageSystem]){NSMutableArray *expanded=[rows mutableCopy];SCIExtraObservations(expanded,home,[page isEqual:SCPageStartup],protect,token,issue);rows=expanded;}
    if(token.isCancelled){SCIReport(issue,SCBilingual(@"检查已取消，观察结果未提交。",@"Inspection cancelled; observations were discarded."));return @[];}
    NSMutableArray *result=[NSMutableArray arrayWithCapacity:rows.count];
    for(NSDictionary *row in rows){
        BOOL guarded=SCIRowProtected(row,policy);
        if(!guarded){[result addObject:row];continue;}
        NSMutableDictionary *copy=[row mutableCopy];
        copy[@"protected"]=@YES;
        copy[@"status"]=@"已保护（只读）";
        [result addObject:[copy copy]];
    }
    return [result copy];
}
BOOL SCInspectionRowCanReveal(NSDictionary *row,NSArray<NSString *> *protections) {
    if([row[@"readOnlyObservation"] boolValue])return NO;
    // Finder itself resolves paths after this check; no atomic assurance is
    // possible. This boolean is only for enabling user-initiated reveal.
    NSString *home=SCIHome(nil);if(!home)return NO;
    if(!SCIPolicy(protections,home,nil))return NO;
    NSArray<NSString *> *protect=SCIPolicy(@[],home,nil);if(!protect)return NO;
    if(![row isKindOfClass:[NSDictionary class]])return NO;
    NSString *path=row[@"path"],*category=row[@"category"];
    if(![category isKindOfClass:[NSString class]])return NO;
    if(!SCIValidAbsolutePath(path)||SCIProtected(path,protect)||SCITokenProtected(@"bundle",row[@"bundleID"],protect)||SCITokenProtected(@"rule",row[@"ruleID"],protect))return NO;
    NSString *parent=path.stringByDeletingLastPathComponent,*name=path.lastPathComponent;
    BOOL directory=NO;
    if([category isEqual:SCCategoryApplication]&&[name.pathExtension.lowercaseString isEqual:@"app"]&&([parent isEqual:@"/Applications"]||[parent isEqual:@"/Applications/Utilities"]||[parent isEqual:[home stringByAppendingPathComponent:@"Applications"]]))directory=YES;
    else if([category isEqual:SCCategoryResidual] && (([parent isEqual:[home stringByAppendingPathComponent:@"Library/Caches"]]&&[name isEqual:@"com.apple.dt.Xcode"])||([parent isEqual:[home stringByAppendingPathComponent:@"Library/Logs"]]&&[name isEqual:@"Xcode"])))directory=YES;
    else if(!([category isEqual:SCCategoryLaunchAgent]&&[parent isEqual:[home stringByAppendingPathComponent:@"Library/LaunchAgents"]]&&[name.pathExtension.lowercaseString isEqual:@"plist"]))return NO;
    int fd=SCIOpenRoot(parent,protect,nil,NO);if(fd<0)return NO;
    struct stat saved={0},parentStat;
    BOOL result=NO;
    int child=directory?SCIOpenDirectoryChild(fd,name,path,protect,YES,nil,NO):SCIOpenRegular(fd,name,path,protect,&saved,nil);
    if(child>=0){
        result=fstat(child,&saved)==0&&fstat(fd,&parentStat)==0&&saved.st_dev==parentStat.st_dev&&SCIRowIdentity(row,&saved)&&SCIBinding(fd,name,child)&&SCIRootStable(fd,parent,protect,nil);
        SCCancellationToken *token=[SCCancellationToken new];
        if(result&&[category isEqual:SCCategoryApplication]){
            NSString *cp=[path stringByAppendingPathComponent:@"Contents"];
            int contentFD=SCIOpenDirectoryChild(child,@"Contents",cp,protect,YES,nil,NO);
            result=NO;
            if(contentFD>=0){
                NSDictionary *info=SCIPlist(contentFD,@"Info.plist",[cp stringByAppendingPathComponent:@"Info.plist"],protect,token,nil,NULL);
                NSString *bid=[info[@"CFBundleIdentifier"] isKindOfClass:[NSString class]]?info[@"CFBundleIdentifier"]:nil;
                result=bid.length&&[bid isEqual:row[@"bundleID"]]&&!SCITokenProtected(@"bundle",bid,protect)&&SCIBinding(child,@"Contents",contentFD);
                if(result&&row[@"version"])result=[SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]) isEqual:row[@"version"]];
                if(close(contentFD)!=0)result=NO;
            }
        }else if(result&&[category isEqual:SCCategoryResidual]){
            NSString *rule=[name isEqual:@"Xcode"]?@"logs.xcode":@"cache.xcode";
            result=!SCITokenProtected(@"bundle",@"com.apple.dt.Xcode",protect)&&!SCITokenProtected(@"rule",rule,protect);
        }else if(result&&[category isEqual:SCCategoryLaunchAgent]){
            NSDictionary *info=SCIPlist(fd,name,path,protect,token,nil,NULL);
            NSString *label=[info[@"Label"] isKindOfClass:[NSString class]]?info[@"Label"]:nil;
            result=info!=nil&&SCIRawText(label).length&&[SCIRawText(label) isEqual:row[@"bundleID"]]&&!SCITokenProtected(@"bundle",label,protect)&&!SCITokenProtected(@"bundle",name.stringByDeletingPathExtension,protect);
            if(result&&row[@"targetPath"]){
                NSArray *args=[info[@"ProgramArguments"] isKindOfClass:NSArray.class]?info[@"ProgramArguments"]:nil;
                NSString *program=[info[@"Program"] isKindOfClass:NSString.class]?info[@"Program"]:nil;
                if(!program&&args.count&&[args[0] isKindOfClass:NSString.class])program=args[0];
                result=[program isEqual:row[@"targetPath"]];
            }
        }
        if(result)result=SCIBinding(fd,name,child)&&SCIRootStable(fd,parent,protect,nil);
        if(close(child)!=0)result=NO;
    }
    if(close(fd)!=0)result=NO;
    return result;
}

static BOOL SCIProtectsPackage(NSString *path, NSArray<NSString *> *policy) {
    BOOL names=NO;
    NSMutableArray *suffixes=[NSMutableArray array];
    for(NSString *entry in policy){
        if([entry hasPrefix:@"name:"])names=YES;
        if([entry.lowercaseString hasPrefix:@"ext:"])
            [suffixes addObject:[@"." stringByAppendingString:[entry.lowercaseString substringFromIndex:4]]];
        if([entry hasPrefix:@"/"]&&SCIUnder(entry,path))return YES;
    }
    if(!suffixes.count&&!names)return NO;
    __block BOOL failed=NO;
    NSDirectoryEnumerator *files=[NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:path isDirectory:YES]
        includingPropertiesForKeys:nil options:0 errorHandler:^BOOL(NSURL *url,NSError *error){
            (void)url;(void)error;failed=YES;return NO;
        }];
    if(!files)return YES;
    NSUInteger count=0;
    for(NSURL *file in files)@autoreleasepool{
        if(++count>100000||!file.lastPathComponent.length)return YES;
        if(names)for(NSString *rule in policy)if([rule hasPrefix:@"name:"]&&SCExtraProtectionMatches(file.path,rule))return YES;
        NSString *name=file.lastPathComponent.lowercaseString;
        for(NSString *suffix in suffixes)if([name hasSuffix:suffix])return YES;
    }
    return failed;
}
BOOL SCInspectionRowCanManage(NSDictionary *row, NSArray<NSString *> *protections) {
    if([row[@"readOnlyObservation"] boolValue])return NO;
    NSString *home=SCIHome(nil);
    NSArray *policy=home?SCIPolicy(protections,home,nil):nil;
    if(!policy||![row isKindOfClass:NSDictionary.class]||[row[@"protected"] boolValue])return NO;
    NSString *path=row[@"path"];
    if(![path isKindOfClass:NSString.class]||SCIRowProtected(row,policy))return NO;
    return SCInspectionRowCanReveal(row,protections);
}
BOOL SCInspectionRowCanGuideUninstall(NSDictionary *row,NSArray<NSString *> *protections){
    if(![row isKindOfClass:NSDictionary.class]||![row[@"category"] isEqual:SCCategoryApplication]||
       ![row[@"inspectionOwner"] isKindOfClass:NSNumber.class]||[row[@"inspectionOwner"] unsignedLongLongValue]!=(uint64_t)geteuid())return NO;
    NSString *bid=row[@"bundleID"];
    if(![bid isKindOfClass:NSString.class]||!bid.length||[bid.lowercaseString hasPrefix:@"com.apple."])return NO;
    return SCInspectionRowCanReveal(row,protections);
}

#include "SCInspection+AppRemoval.inc"
#include "SCInspection+LoginItemRecovery.inc"
