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
typedef struct { NSUInteger entries; NSUInteger *global; uint64_t total; BOOL partial; } SCISize;
static void SCISizeTree(int fd, NSString *path,NSArray<NSString *> *protection,NSUInteger depth,SCISize *state,SCCancellationToken *token) {
    if(depth>=SCIMaxDepth||state->entries>=SCIMaxAppEntries||*state->global>=SCIMaxTotalAppEntries||token.isCancelled){state->partial=YES;return;}
    DIR *d=SCIStream(fd,path,nil);if(!d){state->partial=YES;return;}
    struct stat parent;if(fstat(fd,&parent)!=0){closedir(d);state->partial=YES;return;}
    int err=0;
    while(!token.isCancelled&&state->entries<SCIMaxAppEntries&&*state->global<SCIMaxTotalAppEntries){
        @autoreleasepool {
            errno=0;struct dirent *entry=readdir(d);
            if(!entry){err=errno;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            state->entries++;(*state->global)++;
            NSString *name=SCIName(entry);if(!name){state->partial=YES;continue;}
            NSString *child=[path stringByAppendingPathComponent:name];if(SCIProtected(child,protection)){state->partial=YES;continue;}
            struct stat b;if(fstatat(fd,name.fileSystemRepresentation,&b,AT_SYMLINK_NOFOLLOW)!=0||b.st_dev!=parent.st_dev){state->partial=YES;continue;}
            if(S_ISDIR(b.st_mode)){
                int sub=SCIOpenDirectoryChild(fd,name,child,protection,YES,nil,NO);
                if(sub<0){state->partial=YES;continue;}
                SCISizeTree(sub,child,protection,depth+1,state,token);
                if(!SCIBinding(fd,name,sub))state->partial=YES;
                if(close(sub)!=0)state->partial=YES;
            } else if(S_ISREG(b.st_mode)&&b.st_nlink==1&&b.st_size>=0){
                if(UINT64_MAX-state->total<(uint64_t)b.st_size){state->partial=YES;state->total=UINT64_MAX;}else state->total+=(uint64_t)b.st_size;
            }else state->partial=YES;
        }
    }
    if(err||token.isCancelled||state->entries>=SCIMaxAppEntries||*state->global>=SCIMaxTotalAppEntries)state->partial=YES;
    if(closedir(d)!=0)state->partial=YES;
}
static unsigned SCIAppArch(int contents,NSString *contentsPath,NSDictionary *info,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSString *executable=[info[@"CFBundleExecutable"] isKindOfClass:[NSString class]]?info[@"CFBundleExecutable"]:nil;
    if(!SCIComponent(executable)){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.the.startup.file.name.could.not.be"),contentsPath]);return 0;}
    NSString *mp=[contentsPath stringByAppendingPathComponent:@"MacOS"];
    int macOS=SCIOpenDirectoryChild(contents,@"MacOS",mp,protect,YES,issue,NO);if(macOS<0)return 0;
    struct stat st={0};NSString *ep=[mp stringByAppendingPathComponent:executable];
    NSData *data=SCIRead(macOS,executable,ep,protect,4096,YES,token,issue,&st);
    BOOL bound=SCIBinding(contents,@"MacOS",macOS);
    if(close(macOS)!=0)bound=NO;
    if(!bound){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.executable.directory.identity.changed"),mp]);return 0;}
    return data?SCIArchitecture(data,(uint64_t)st.st_size):0;
}
static NSArray<NSMutableDictionary *> *SCIApps(NSString *root,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue,NSUInteger *totalEntries,BOOL *complete) {
    NSMutableArray<NSMutableDictionary *> *rows=[NSMutableArray array];
    int rootFD=SCIOpenRoot(root,protect,issue,YES);
    if(rootFD<0){*complete=NO;return rows;}
    DIR *stream=SCIStream(rootFD,root,issue);
    if(!stream){close(rootFD);*complete=NO;return rows;}
    int err=0;NSUInteger count=0;
    // NSWorkspace's running-app list is advisory and not proof of app inactivity.
    __block NSArray<NSRunningApplication *> *running=nil;
    // The app UI uses an asynchronous worker, so get the AppKit snapshot on
    // the main thread and only use copies of the name/path there.
    __block NSArray<NSDictionary *> *runningMetadata=nil;
    void (^capture)(void)=^{
        running=NSWorkspace.sharedWorkspace.runningApplications;
        NSMutableArray *snapshot=[NSMutableArray array];
        for(NSRunningApplication *a in running)[snapshot addObject:@{@"path":a.bundleURL.path?:@"",@"bundle":a.bundleIdentifier?:@""}];
        runningMetadata=[snapshot copy];running=nil;
    };
    if(NSThread.isMainThread)capture();else dispatch_sync(dispatch_get_main_queue(),capture);
    while(!token.isCancelled&&count<SCIMaxEntries){
        @autoreleasepool {
            errno=0;struct dirent *entry=readdir(stream);if(!entry){err=errno;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            count++;
            NSString *name=SCIName(entry);
            if(!name){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.could.not.interpret.directory.entry.name.skipped"),root]);*complete=NO;continue;}
            if(![name.pathExtension.lowercaseString isEqual:@"app"])continue;
            NSString *path=[root stringByAppendingPathComponent:name];
            if(!SCIRootStable(rootFD,root,protect,issue)){*complete=NO;[rows removeAllObjects];break;}
            int bundle=SCIOpenDirectoryChild(rootFD,name,path,protect,YES,issue,NO);
            if(bundle<0){*complete=NO;continue;}
            struct stat bundleStat;
            if(fstat(bundle,&bundleStat)!=0){close(bundle);*complete=NO;continue;}
            NSString *contentsPath=[path stringByAppendingPathComponent:@"Contents"];
            int contents=SCIOpenDirectoryChild(bundle,@"Contents",contentsPath,protect,YES,issue,NO);
            NSDictionary *info=nil;unsigned arch=0;BOOL bound=YES;
            if(contents>=0){
                NSString *infoPath=[contentsPath stringByAppendingPathComponent:@"Info.plist"];
                info=SCIPlist(contents,@"Info.plist",infoPath,protect,token,issue,NULL);
                NSString *bid=[info[@"CFBundleIdentifier"] isKindOfClass:[NSString class]]?info[@"CFBundleIdentifier"]:nil;
                if(SCITokenProtected(@"bundle",bid,protect)){
                    close(contents);close(bundle);*complete=NO;SCIReport(issue,SCL(@"inspection.skipped.a.protected.application"));continue;
                }
                if(info)arch=SCIAppArch(contents,contentsPath,info,protect,token,issue);
                bound=SCIBinding(bundle,@"Contents",contents);
                if(close(contents)!=0)bound=NO;
            }
            if(!info)*complete=NO;
            if(token.isCancelled){close(bundle);break;}
            if(!bound||!SCIBinding(rootFD,name,bundle)||!SCIRootStable(rootFD,root,protect,issue)){close(bundle);*complete=NO;SCIReport(issue,SCL(@"inspection.application.directory.identity.changed.observation.skipped"));continue;}
            SCISize size={.global=totalEntries};
            SCISizeTree(bundle,path,protect,0,&size,token);
            if(!SCIBinding(rootFD,name,bundle)||!SCIRootStable(rootFD,root,protect,issue)){close(bundle);*complete=NO;SCIReport(issue,SCL(@"inspection.application.directory.identity.changed.observation.skipped"));continue;}
            if(close(bundle)!=0){SCIReport(issue,SCL(@"inspection.could.not.close.application.directory"));*complete=NO;continue;}
            if(token.isCancelled)break;
            NSString *bid=SCIRawText(info[@"CFBundleIdentifier"])?:@"", *version=SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]);
            NSDictionary *archMinimum=[info[@"LSMinimumSystemVersionByArchitecture"] isKindOfClass:[NSDictionary class]]?info[@"LSMinimumSystemVersionByArchitecture"]:nil;
            NSString *minVersion=SCIText(info[@"LSMinimumSystemVersion"]);
            NSString *intelMinimum=SCIText(archMinimum[@"x86_64"]?:info[@"LSMinimumSystemVersion"]);
            NSString *armMinimum=SCIText(archMinimum[@"arm64"]?:info[@"LSMinimumSystemVersion"]);
            NSString *display=SCIText(info[@"CFBundleDisplayName"]?:info[@"CFBundleName"]?:name.stringByDeletingPathExtension);
            BOOL observedRunning=NO,sameBundleRunning=NO;
            for(NSDictionary *a in runningMetadata){
                if([a[@"path"] isEqualToString:path])observedRunning=YES;
                if(bid.length&&[a[@"bundle"] isEqual:bid])sameBundleRunning=YES;
            }
            NSString *runningText=observedRunning?SCL(@"inspection.running.instance.found.in.the.system.application"):SCL(@"inspection.no.running.instance.observed.background.state.unknown");
            NSString *detail=[NSString stringWithFormat:SCL(@"inspection.bundle.id.version.architecture.minimum.os"),SCIText(bid),version,SCIArchText(arch),minVersion,SCICompatibility(arch,SCINativeArchitecture()==SCIARM64?armMinimum:intelMinimum,SCINativeArchitecture(),NSProcessInfo.processInfo.operatingSystemVersion),runningText,size.partial?SCL(@"inspection.logical.size.includes.only.verified.regular.files"):SCL(@"inspection.logical.size.estimate.not.reclaimable.space")];
            NSMutableDictionary *row=SCIRow(display,path,SCCategoryApplication,detail,SCL(@"inspection.read.only"),SCL(@"inspection.unknown"));
            if(sameBundleRunning&&!observedRunning)row[@"detail"]=[row[@"detail"] stringByAppendingString:SCBilingual(@"；另一路径有同 Bundle ID 的运行实例。",@"; a matching Bundle ID is running at another path.")];
            row[@"appRunningExactPath"]=@(observedRunning);row[@"appRunningSameBundle"]=@(sameBundleRunning);
            row[@"bundleID"]=bid;row[@"version"]=version;row[@"architecture"]=SCIArchText(arch);row[@"bytes"]=@(size.total);NSDate *lastAccess=nil;[[NSURL fileURLWithPath:path] getResourceValue:&lastAccess forKey:NSURLContentAccessDateKey error:NULL]; if([lastAccess isKindOfClass:NSDate.class])row[@"lastAccess"]=lastAccess;SCIRecordIdentity(row,&bundleStat);[rows addObject:row];
        }
    }
    if(err){*complete=NO;SCIReport(issue,SCIError(root,SCL(@"inspection.enumeration.failed"),err));}
    if(count>=SCIMaxEntries){*complete=NO;SCIReport(issue,SCL(@"inspection.application.enumeration.reached.its.entry.limit"));}
    if(closedir(stream)!=0)*complete=NO;
    if(!SCIRootStable(rootFD,root,protect,issue)){*complete=NO;[rows removeAllObjects];}
    if(close(rootFD)!=0)*complete=NO;
    return rows;
}
typedef struct {const char *directory;const char *bundle;const char *rule;BOOL logs;} SCIResidualRule;
// Same finite rule declarations as the readonly cleanup scanner. No generic
// enumeration of Application Support, preferences, containers or documents.
static const SCIResidualRule SCIResiduals[]={
    {"com.apple.helpd","com.apple.helpd","cache.helpd",NO},
    {"com.apple.appstore","com.apple.AppStore","cache.appstore",NO},
    {"com.apple.SoftwareUpdate","com.apple.SoftwareUpdate","cache.softwareupdate",NO},
    {"com.apple.dt.Xcode","com.apple.dt.Xcode","cache.xcode",NO},
    {"com.apple.FontRegistry","com.apple.FontRegistry","cache.fonts",NO},
    {"Xcode","com.apple.dt.Xcode","logs.xcode",YES}
};
static NSArray<NSDictionary *> *SCIResidualCandidates(NSString *home,NSArray<NSString *> *protect,NSSet<NSString *> *installed,BOOL appsComplete,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray *rows=[NSMutableArray array];
    for(NSUInteger i=0;i<sizeof(SCIResiduals)/sizeof(SCIResiduals[0]);i++){
        if(token.isCancelled)break;
        SCIResidualRule r=SCIResiduals[i];
        NSString *bid=[NSString stringWithUTF8String:r.bundle],*rule=[NSString stringWithUTF8String:r.rule];
        // System services may be present outside the approved inventory.
        // Only Xcode is a third-party-inventory-comparable app here; the other
        // known Apple services are not represented as uninstalled candidates.
        if(![bid isEqual:@"com.apple.dt.Xcode"]||[installed containsObject:bid.lowercaseString]||SCITokenProtected(@"bundle",bid,protect)||SCITokenProtected(@"rule",rule,protect))continue;
        NSString *root=[home stringByAppendingPathComponent:r.logs?@"Library/Logs":@"Library/Caches"];
        int fd=SCIOpenRoot(root,protect,issue,YES);if(fd<0)continue;
        NSString *name=[NSString stringWithUTF8String:r.directory],*path=[root stringByAppendingPathComponent:name];
        int child=SCIOpenDirectoryChild(fd,name,path,protect,YES,issue,YES);
        if(child>=0){
            struct stat st;
            if(fstat(child,&st)==0&&SCIBinding(fd,name,child)&&SCIRootStable(fd,root,protect,issue)){
                NSString *detail=[NSString stringWithFormat:SCL(@"inspection.known.rule.was.not.found.in.the"),rule,bid,appsComplete?SCL(@"inspection.visible.directories.are.limited"):SCL(@"inspection.application.inventory.is.incomplete")];
                NSMutableDictionary *row=SCIRow(name,path,SCCategoryResidual,detail,SCL(@"inspection.possible.leftover.read.only"),SCL(@"inspection.unknown"));
                row[@"bundleID"]=bid;row[@"ruleID"]=rule;SCIRecordIdentity(row,&st);[rows addObject:row];
            }
            close(child);
        }
        close(fd);
    }return [rows copy];
}
// Only an exact Bundle ID directory in the user's Caches is associated.
// Names are evidence of a possible relationship, not proof of ownership.
static void SCIAssociateCaches(NSArray<NSMutableDictionary *> *apps,NSString *home,NSArray *protect,SCCancellationToken *token,NSUInteger *total) {
    NSString *root=[home stringByAppendingPathComponent:@"Library/Caches"];
    int parent=SCIOpenRoot(root,protect,nil,YES); if(parent<0)return;
    for(NSMutableDictionary *row in apps) {
        if(token.cancelled)break;
        NSString *bid=row[@"bundleID"];
        if(!SCIComponent(bid) || [bid isEqual:@"未知"] || SCITokenProtected(@"bundle",bid,protect) || SCITokenProtected(@"rule",@"cache",protect))continue;
        NSString *path=[root stringByAppendingPathComponent:bid];
        int fd=SCIOpenDirectoryChild(parent,bid,path,protect,YES,nil,YES); if(fd<0)continue;
        struct stat st; SCISize size={.global=total};
        if(fstat(fd,&st)==0 && st.st_uid==geteuid()) {
            SCISizeTree(fd,path,protect,0,&size,token);
            if(!token.cancelled && SCIBinding(parent,bid,fd) && SCIRootStable(parent,root,protect,nil)) {
                row[@"associatedCachePath"]=path; row[@"associatedCacheBytes"]=@(size.total);
                row[@"associatedCachePartial"]=@(size.partial);
                row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCBilingual(@"；同 Bundle ID 缓存：%llu 字节%@（名称匹配，仅供复核）",@"; exact Bundle ID cache: %llu bytes%@ (name match, review required)"),(unsigned long long)size.total,size.partial?SCBilingual(@"，不完整",@", incomplete"):@""];
            }
        }
        close(fd);
    }
    close(parent);
}
static BOOL SCIReverseDomain(NSString *name){
    NSArray *parts=[name componentsSeparatedByString:@"."];if(parts.count<3)return NO;
    NSCharacterSet *bad=[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"] invertedSet];
    for(NSString *part in parts)if(!part.length||[part rangeOfCharacterFromSet:bad].location!=NSNotFound)return NO;
    return YES;
}
// Observe directory names and metadata only; a name match never proves ownership.
static NSDictionary *SCIAssociationIDs(NSArray *apps){
    NSMutableDictionary *ids=[NSMutableDictionary dictionary];
    for(NSDictionary *app in apps){
        NSString *bid=app[@"bundleID"];if(!SCIReverseDomain(bid))continue;
        if(!ids[bid])ids[bid]=[NSMutableArray array];
        [ids[bid] addObject:app];
    }
    return ids;
}
static NSArray *SCIAppAssociations(NSString *home,NSArray *apps,NSArray *protect,SCCancellationToken *token,SCIIssue issue){
    NSDictionary *ids=SCIAssociationIDs(apps);
    NSMutableArray *rows=[NSMutableArray array];NSUInteger count=0,total=0;
    for(NSString *relative in @[@"Library/Caches",@"Library/Application Support",@"Library/Containers",@"Library/Preferences",@"Library/Logs"]){
        if(token.cancelled)break;NSString *root=[home stringByAppendingPathComponent:relative];
        int fd=SCIOpenRoot(root,protect,issue,YES);if(fd<0)continue;
        DIR *dir=SCIStream(fd,root,issue);if(!dir){close(fd);continue;}
        struct dirent *entry;
        while(!token.cancelled&&(entry=readdir(dir))){
            if(++count>SCIMaxEntries)break;NSString *name=SCIName(entry);if(!name)continue;
            NSString *bid=[name.pathExtension.lowercaseString isEqual:@"plist"]?name.stringByDeletingPathExtension:name;
            if(!SCIReverseDomain(bid))continue;
            struct stat item;if(fstatat(fd,name.fileSystemRepresentation,&item,AT_SYMLINK_NOFOLLOW)||S_ISLNK(item.st_mode))continue;
            NSArray *matches=ids[bid];NSString *app=[matches.firstObject objectForKey:@"name"],*path=[root stringByAppendingPathComponent:name];
            if(SCIProtected(path,protect)||SCITokenProtected(@"bundle",bid,protect))continue;
            NSString *detail=matches.count==1?[NSString stringWithFormat:SCBilingual(@"与 %@ 的 Bundle ID 名称完全匹配；归属未验证。",@"Exact Bundle ID name match for %@; ownership unverified."),app?:bid]:
              (matches.count>1?[NSString stringWithFormat:SCBilingual(@"与 %@ 个可见安装的 Bundle ID 名称完全匹配；可能共享，不能自动移除。",@"Exact Bundle ID name match for %@ visible installations; may be shared, no automatic removal."),@(matches.count)]:SCBilingual(@"未在已检查的应用目录中匹配；可能来自其他位置或系统组件，归属未知。",@"No match in inspected app folders; may belong to an app elsewhere or a system component. Ownership unknown."));
            NSMutableDictionary *row=SCIRow(name,path,matches.count?SCBilingual(@"应用关联",@"App association"):SCBilingual(@"疑似残留",@"Possible leftover"),detail,SCBilingual(@"只读，归属未知",@"Read only; ownership unknown"),SCBilingual(@"未知",@"Unknown"));
            row[@"readOnlyObservation"]=@YES;row[@"bundleID"]=bid;row[@"associatedInstallations"]=@(matches.count);
            if(S_ISREG(item.st_mode)&&item.st_size>=0)row[@"bytes"]=@(item.st_size);
            else if(S_ISDIR(item.st_mode)&&total<SCIMaxTotalAppEntries){
                int child=SCIOpenDirectoryChild(fd,name,path,protect,YES,nil,YES);struct stat opened;
                if(child>=0&&fstat(child,&opened)==0&&opened.st_dev==item.st_dev&&opened.st_ino==item.st_ino){
                    SCISize size={.global=&total};SCISizeTree(child,path,protect,0,&size,token);
                    if(!token.cancelled&&SCIBinding(fd,name,child)&&SCIRootStable(fd,root,protect,nil)){
                        row[@"bytes"]=@(size.total);
                        row[@"detail"]=[detail stringByAppendingString:size.partial?SCBilingual(@"；部分逻辑大小，仅供复核。",@"; partial logical size, review only."):SCBilingual(@"；逻辑大小，仅供复核。",@"; logical size, review only.")];
                    }
                }
                if(child>=0)close(child);
                if(!row[@"bytes"])row[@"detail"]=[detail stringByAppendingString:SCBilingual(@" 大小未知。",@" Size unknown.")];
            }else row[@"detail"]=[detail stringByAppendingString:SCBilingual(@" 大小未知。",@" Size unknown.")];
            [rows addObject:row];
        }
        closedir(dir);close(fd);if(count>SCIMaxEntries){SCIReport(issue,SCBilingual(@"关联目录条目达到上限。",@"Association entry limit reached."));break;}
    }return rows;
}
// Strict dotted numeric versions only. Unknown/vendor prerelease versions
// cannot be ranked; ordering is among visible installations, not releases.
static NSArray<NSNumber *> *SCIVersionParts(id v){
    if(![v isKindOfClass:NSString.class]||![v length]||[v length]>40)return nil;
    NSArray *parts=[v componentsSeparatedByString:@"."];
    if(parts.count>4)return nil;
    NSMutableArray *result=[NSMutableArray array];
    NSCharacterSet *bad=[NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet;
    for(NSString *part in parts){
        if(!part.length||part.length>9||[part rangeOfCharacterFromSet:bad].location!=NSNotFound)return nil;
        [result addObject:@(part.integerValue)];
    }
    while(result.count<4)[result addObject:@0];
    return [result copy];
}
static NSComparisonResult SCIVersionCompare(NSArray<NSNumber *> *a,NSArray<NSNumber *> *b){
    for(NSUInteger i=0;i<4;i++){NSComparisonResult order=[a[i] compare:b[i]];if(order!=NSOrderedSame)return order;}
    return NSOrderedSame;
}
static void SCIGroupAppVersions(NSArray<NSMutableDictionary *> *tracked){
    NSMutableDictionary<NSString *,NSMutableArray *> *groups=[NSMutableDictionary dictionary];
    for(NSMutableDictionary *row in tracked){
        NSString *idstr=[row[@"bundleID"] lowercaseString];
        if(!idstr.length)continue;
        if(!groups[idstr])groups[idstr]=[NSMutableArray array];
        [groups[idstr] addObject:row];
    }
    for(NSArray *group in groups.allValues){
        if(group.count<2)continue;
        NSArray *latest=nil;
        BOOL allKnown=YES;
        for(NSDictionary *row in group){
            NSArray *version=SCIVersionParts(row[@"version"]);
            if(!version){allKnown=NO;break;}
            if(!latest||SCIVersionCompare(version,latest)==NSOrderedDescending)latest=version;
        }
        NSUInteger latestCount=0;
        if(allKnown)for(NSDictionary *row in group)if(SCIVersionCompare(SCIVersionParts(row[@"version"]),latest)==NSOrderedSame)latestCount++;
        for(NSMutableDictionary *row in group){
            NSString *key=@"inspection.parity.version_unknown";
            if(allKnown){
                NSComparisonResult order=SCIVersionCompare(SCIVersionParts(row[@"version"]),latest);
                if(order==NSOrderedAscending){
                    key=@"inspection.parity.version_older";
                    for(NSDictionary *peer in group)if(SCIVersionCompare(SCIVersionParts(peer[@"version"]),latest)==NSOrderedSame&&[peer[@"path"] isKindOfClass:NSString.class]){
                        row[@"newerPeerPath"]=peer[@"path"];break;
                    }
                }
                else if(latestCount>1)key=@"inspection.parity.version_parallel";
                else key=@"inspection.parity.version_latest";
            }
            row[@"versionGroupCount"]=@(group.count);
            row[@"versionGroupStatus"]=key;
            row[@"status"]=SCL(key);
            row[@"detail"]=[row[@"detail"] stringByAppendingFormat:@" %@",SCL(@"inspection.parity.version_group_caution")];
        }
    }
}
// A verified nested package provides containment evidence, not proof that the
// corresponding extension is installed, loaded, enabled, or safe to delete.
static NSString *SCIEmbeddedKind(NSString *area,NSString *ext){
    if([area isEqual:@"PlugIns"]&&[@[@"appex",@"plugin",@"bundle"] containsObject:ext])return @"plugin";
    if([area isEqual:@"Library/SystemExtensions"]&&[ext isEqual:@"systemextension"])return @"systemextension";
    if([area isEqual:@"Library/LoginItems"]&&[ext isEqual:@"app"])return @"loginhelper";
    if([area isEqual:@"XPCServices"]&&[ext isEqual:@"xpc"])return @"xpc";
    return nil;
}
static NSArray *SCIEmbeddedRows(NSArray *apps,NSArray *protect,SCCancellationToken *token,SCIIssue issue){
    NSMutableArray *rows=[NSMutableArray array];NSUInteger count=0;
    for(NSDictionary *app in apps){
        if(token.cancelled||count>=SCIMaxEntries)break;
        NSString *path=app[@"path"];if(![path isKindOfClass:NSString.class]||!path.length)continue;
        NSArray *readPolicy=SCIUnder(path,@"/System")?SCIFixedInventoryPolicy(protect,@"/System"):protect;
        int package=SCIOpenRoot(path,readPolicy,nil,NO);struct stat pkg;
        if(package<0||fstat(package,&pkg)||!SCIRowIdentity(app,&pkg)){if(package>=0)close(package);continue;}
        for(NSString *area in @[@"PlugIns",@"Library/SystemExtensions",@"Library/LoginItems",@"XPCServices"]){
            if(token.cancelled||count>=SCIMaxEntries)break;
            NSString *folder=[path stringByAppendingPathComponent:[@"Contents" stringByAppendingPathComponent:area]];
            int parent=SCIOpenRoot(folder,readPolicy,nil,YES);struct stat parentStat;
            if(parent<0)continue;
            if(fstat(parent,&parentStat)||parentStat.st_dev!=pkg.st_dev){close(parent);continue;}
            DIR *stream=SCIStream(parent,folder,nil);if(!stream){close(parent);continue;}
            struct dirent *entry;NSMutableArray *local=[NSMutableArray array];
            while(!token.cancelled&&count<SCIMaxEntries&&(entry=readdir(stream))){
                if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;count++;
                NSString *name=SCIName(entry);if(!name)continue;
                NSString *kind=SCIEmbeddedKind(area,name.pathExtension.lowercaseString);if(!kind)continue;
                NSString *childPath=[folder stringByAppendingPathComponent:name];int child=SCIOpenDirectoryChild(parent,name,childPath,readPolicy,YES,nil,NO);
                if(child<0)continue;
                NSString *contentsPath=[childPath stringByAppendingPathComponent:@"Contents"];
                int contents=SCIOpenDirectoryChild(child,@"Contents",contentsPath,readPolicy,YES,nil,YES);
                NSDictionary *info=contents>=0?SCIPlist(contents,@"Info.plist",[contentsPath stringByAppendingPathComponent:@"Info.plist"],readPolicy,token,nil,NULL):nil;
                BOOL stable=contents<0||SCIBinding(child,@"Contents",contents);if(contents>=0)close(contents);
                struct stat childStat;
                if(stable&&fstat(child,&childStat)==0&&SCIBinding(parent,name,child)){
                    NSString *bid=SCIRawText(info[@"CFBundleIdentifier"]),*version=SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]);
                    NSString *detail=[NSString stringWithFormat:SCBilingual(@"位于 %@ 的应用包中（父 Bundle ID %@）；子 Bundle ID %@，版本 %@。仅证实包内关系，不代表已注册、加载或运行。请使用应用自身设置、厂商卸载工具或系统设置。",@"Nested in %@ (parent Bundle ID %@); child Bundle ID %@, version %@. Containment only, not registration, loading or running evidence. Use app settings, vendor uninstaller or System Settings."),app[@"name"]?:app[@"path"],SCIText(app[@"bundleID"]),SCIText(bid),version];
                    NSMutableDictionary *r=SCIRow(name,childPath,SCBilingual(@"应用内嵌组件",@"Embedded app component"),detail,SCBilingual(@"运行状态未知（只读）",@"Running state unknown (read only)"),SCL(@"inspection.unknown"));
                    r[@"readOnlyObservation"]=@YES;r[@"embeddedKind"]=kind;r[@"targetBundle"]=app[@"bundleID"]?:@"";r[@"targetPath"]=path;if(bid)r[@"bundleID"]=bid;
                    SCIRecordIdentity(r,&childStat);[local addObject:r];
                }
                close(child);
            }
            closedir(stream);
            if(SCIRootStable(parent,folder,readPolicy,nil)&&SCIRootStable(package,path,readPolicy,nil)&&!token.cancelled)[rows addObjectsFromArray:local];
            close(parent);
        }
        close(package);
    }
    if(count>=SCIMaxEntries)SCIReport(issue,SCBilingual(@"内嵌组件明细达到上限。",@"Embedded component inventory limit reached."));
    return rows;
}
static NSArray<NSDictionary *> *SCIApplications(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSUInteger total=0;BOOL complete=YES;NSMutableArray<NSMutableDictionary *> *tracked=[NSMutableArray array];
    [tracked addObjectsFromArray:SCIApps(@"/Applications",protect,token,issue,&total,&complete)];
    if(!token.isCancelled)[tracked addObjectsFromArray:SCIApps([home stringByAppendingPathComponent:@"Applications"],protect,token,issue,&total,&complete)];
    NSArray *systemInventory=SCIFixedInventoryPolicy(protect,@"/System");
    for(NSString *root in @[@"/Applications/Utilities",@"/System/Applications",@"/System/Applications/Utilities"]){
        if(token.isCancelled)break;
        NSArray *policy=SCIUnder(root,@"/System")?systemInventory:protect;
        [tracked addObjectsFromArray:SCIApps(root,policy,token,issue,&total,&complete)];
    }
    if(!token.cancelled)SCIAssociateCaches(tracked,home,protect,token,&total);
    NSMutableSet *ids=[NSMutableSet set];
    for(NSDictionary *row in tracked){NSString *bid=[row[@"bundleID"] lowercaseString];if(bid.length)[ids addObject:bid];}
    SCIGroupAppVersions(tracked);
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    [rows addObject:SCIRow(SCL(@"inspection.application.inspection.scope"),@"",SCCategoryScope,SCL(@"inspection.parity.application_scope"),SCL(@"inspection.read.only"),SCL(@"inspection.unknown"))];
    for(NSDictionary *row in tracked)[rows addObject:[row copy]];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIEmbeddedRows(tracked,protect,token,issue)];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIResidualCandidates(home,protect,ids,complete,token,issue)];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIAppAssociations(home,tracked,protect,token,issue)];
    if(!complete&&!token.isCancelled)SCIReport(issue,SCBilingual(@"[不完整] 未能完整检查所有应用目录。",@"[Incomplete] Could not fully inspect all application folders."));
    if(total>=SCIMaxTotalAppEntries)SCIReport(issue,SCL(@"inspection.the.application.size.enumeration.reached.its.safety"));
    return [rows copy];
}
static BOOL SCIValidAbsolutePath(NSString *path) {
    if(![path isKindOfClass:[NSString class]]||![path hasPrefix:@"/"]||path.length>PATH_MAX) return NO;
    NSArray<NSString *> *raw=[path componentsSeparatedByString:@"/"];
    for(NSUInteger i=1;i<raw.count;i++)if(!SCIComponent(raw[i]))return NO;
    return raw.count>1;
}
static NSString *SCITargetStatus(NSString *target,NSString *home,NSArray<NSString *> *protect,
                                  SCCancellationToken *token, NSString **targetBundle) {
    if(!SCIValidAbsolutePath(target)||SCIProtected(target,protect))return SCBilingual(@"未知（相对、保护或不明确路径）",@"Unknown (relative, protected or ambiguous path)");
    NSString *root=nil;
    for(NSString *candidate in @[@"/Applications",[home stringByAppendingPathComponent:@"Applications"]]){
        if(SCIUnder(target,candidate)&&![target isEqualToString:candidate]){root=candidate;break;}
    }
    if(!root)return SCBilingual(@"未知（不检查允许应用目录以外的目标）",@"Unknown (outside the allowed application folders)");
    NSArray<NSString *> *parts=target.pathComponents;NSUInteger n=root.pathComponents.count;
    if(parts.count<=n||![parts[n].pathExtension.lowercaseString isEqual:@"app"])return SCBilingual(@"未知（目标非已批准应用包内路径）",@"Unknown (target is not inside an approved app)");
    // Restrict even the existence check to an app bundle executable in Contents/MacOS.
    if(parts.count!=n+4||![parts[n+1] isEqual:@"Contents"]||![parts[n+2] isEqual:@"MacOS"])return SCBilingual(@"未知（非应用主可执行目录）",@"Unknown (outside the app executable folder)");
    NSString *parent=target.stringByDeletingLastPathComponent;
    int fd=SCIOpenRoot(parent,protect,nil,NO);if(fd<0)return SCBilingual(@"未知（父目录不能验证或不存在）",@"Unknown (parent directory unavailable or unverified)");
    struct stat before,after;BOOL exists=fstatat(fd,target.lastPathComponent.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW)==0;
    int savedErr=errno;NSString *status=SCBilingual(@"未知",@"Unknown");
    if(!SCIRootStable(fd,parent,protect,nil))status=SCBilingual(@"未知（目录身份变化）",@"Unknown (directory identity changed)");
    else if(!exists&&savedErr==ENOENT)status=SCBilingual(@"未找到",@"Not found");
    else if(exists&&S_ISREG(before.st_mode)&&before.st_nlink==1&&fstat(fd,&after)==0&&before.st_dev==after.st_dev)status=SCBilingual(@"已观察到普通文件（未执行）",@"Regular file observed (not executed)");
    // The LaunchAgent label may differ from its application's bundle ID.
    NSString *contents=parent.stringByDeletingLastPathComponent;
    int app=SCIOpenRoot(contents,protect,nil,NO);
    if(app>=0){
        if(SCIBinding(app,@"MacOS",fd)){
            NSDictionary *info=SCIPlist(app,@"Info.plist",[contents stringByAppendingPathComponent:@"Info.plist"],protect,token,nil,NULL);
            id bid=info[@"CFBundleIdentifier"];
            if([bid isKindOfClass:NSString.class]&&SCIBinding(app,@"MacOS",fd)&&SCIRootStable(app,contents,protect,nil))*targetBundle=bid;
        }
        close(app);
    }
    close(fd);return status;
}
static NSString *SCIOption(id value) {
    if(!value)return SCBilingual(@"未设置",@"Not set");
    if([value isKindOfClass:[NSNumber class]])return [value boolValue]?SCBilingual(@"是",@"Yes"):SCBilingual(@"否",@"No");
    if([value isKindOfClass:[NSDictionary class]])return SCBilingual(@"按条件（仅显示配置）",@"Conditional (configuration only)");
    return SCBilingual(@"未知",@"Unknown");
}
static NSString *SCIScheduleSummary(NSDictionary *info){
    NSDictionary *keys=@{@"StartCalendarInterval":@"inspection.parity.schedule_calendar",
        @"WatchPaths":@"inspection.parity.schedule_watch",@"QueueDirectories":@"inspection.parity.schedule_queue",
        @"Sockets":@"inspection.parity.schedule_socket",@"MachServices":@"inspection.parity.schedule_mach",
        @"StartOnMount":@"inspection.parity.schedule_mount",@"LaunchEvents":@"inspection.parity.schedule_events"};
    NSMutableArray *types=[NSMutableArray array];
    for(NSString *key in [keys.allKeys sortedArrayUsingSelector:@selector(compare:)]){
        id v=info[key];
        if([v isKindOfClass:NSArray.class]||[v isKindOfClass:NSDictionary.class]||
           ([v isKindOfClass:NSNumber.class]&&[v boolValue]))[types addObject:SCL(keys[key])];
    }
    return types.count?[types componentsJoinedByString:@"; "]:SCL(@"inspection.not.set");
}
static BOOL SCIReadLaunchJobs(NSMutableArray<NSDictionary *> *rows,NSString *root,NSString *scope,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    int fd=SCIOpenRoot(root,protect,issue,YES);if(fd<0)return NO;
    DIR *d=SCIStream(fd,root,issue);if(!d){close(fd);return NO;}
    NSUInteger count=0;int err=0;BOOL complete=YES;
    NSMutableArray *local=[NSMutableArray array];
    while(!token.isCancelled&&count<SCIMaxEntries){
        @autoreleasepool{
            errno=0;struct dirent *entry=readdir(d);if(!entry){err=errno;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            count++;
            NSString *name=SCIName(entry);if(!name){SCIReport(issue,SCL(@"inspection.startup.configuration.name.could.not.be.interpreted"));complete=NO;continue;}
            if(![name.pathExtension.lowercaseString isEqual:@"plist"])continue;
            NSString *path=[root stringByAppendingPathComponent:name];
            if(SCIProtected(path,protect)) {SCIReport(issue,SCL(@"inspection.skipped.protected.startup.configuration"));complete=NO;continue;}
            if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];break;}
            struct stat st={0};
            NSDictionary *info=SCIPlist(fd,name,path,protect,token,issue,&st);
            if(!info){complete=NO;continue;}
            NSString *label=[info[@"Label"] isKindOfClass:[NSString class]]?info[@"Label"]:nil;
            if(SCITokenProtected(@"bundle",label,protect)||SCITokenProtected(@"bundle",name.stringByDeletingPathExtension,protect)){SCIReport(issue,SCL(@"inspection.skipped.startup.configuration.for.a.protected.application"));complete=NO;continue;}
            NSArray *args=[info[@"ProgramArguments"] isKindOfClass:[NSArray class]]?info[@"ProgramArguments"]:nil;
            NSString *program=[info[@"Program"] isKindOfClass:[NSString class]]?info[@"Program"]:nil;
            if(!program&&args.count&&[args[0] isKindOfClass:[NSString class]])program=args[0];
            NSString *targetBundle=nil;
            NSString *target=SCITargetStatus(program,home,protect,token,&targetBundle);
            id interval=info[@"StartInterval"];
            NSString *intervalText=[interval isKindOfClass:[NSNumber class]]?[NSString stringWithFormat:SCL(@"inspection.seconds"),interval]:(interval?SCL(@"inspection.unknown"):SCL(@"inspection.not.set"));
            // Launch argument arrays can contain credentials. Return count only;
            // don't expose arbitrary strings or resolve commands from PATH.
            BOOL approvedProgram=SCIValidAbsolutePath(program)&&!SCIProtected(program,protect)&&
                (SCIUnder(program,@"/Applications")||SCIUnder(program,[home stringByAppendingPathComponent:@"Applications"]));
            NSString *programText=approvedProgram?SCIText(program):SCL(@"inspection.unknown.outside.scope.not.displayed");
            NSString *detail=[NSString stringWithFormat:SCL(@"inspection.label.program.programarguments.lu.entries.values.not"),SCIText(label),programText,(unsigned long)args.count,SCIOption(info[@"RunAtLoad"]),SCIOption(info[@"KeepAlive"]),intervalText,target];
            if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];break;}
            NSMutableDictionary *row=SCIRow(SCIText(label?:name),path,SCCategoryLaunchAgent,[NSString stringWithFormat:SCL(@"inspection.parity.startup_detail"),scope,detail],SCL(@"inspection.configuration.read.only"),SCL(@"inspection.unknown"));
            row[@"startupScope"]=scope;row[@"startupDaemon"]=@([root.lastPathComponent isEqual:@"LaunchDaemons"]);
            if(approvedProgram)row[@"targetPath"]=program;
            if(targetBundle.length){row[@"targetBundle"]=targetBundle;row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCBilingual(@"；目标应用 Bundle ID：%@",@"; target application Bundle ID: %@"),SCIText(targetBundle)];}
            row[@"detail"]=[row[@"detail"] stringByAppendingFormat:@" %@",[NSString stringWithFormat:SCL(@"inspection.parity.schedule_detail"),SCIScheduleSummary(info)]];
            row[@"bundleID"]=SCIRawText(label)?:@"";row[@"bytes"]=@((uint64_t)st.st_size);SCIRecordIdentity(row,&st);[local addObject:[row copy]];
        }
    }
    if(err){complete=NO;SCIReport(issue,SCIError(root,SCL(@"inspection.startup.configuration.enumeration.failed"),err));}
    if(count>=SCIMaxEntries){complete=NO;SCIReport(issue,SCL(@"inspection.startup.configurations.reached.the.entry.limit"));}
    if(closedir(d)!=0)complete=NO;
    if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];}
    if(close(fd)!=0)complete=NO;
    if(!token.isCancelled)[rows addObjectsFromArray:local];return complete;
}
static BOOL SCIReadLaunchAgents(NSMutableArray<NSDictionary *> *rows,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    return SCIReadLaunchJobs(rows,[home stringByAppendingPathComponent:@"Library/LaunchAgents"],SCL(@"inspection.parity.scope_user"),home,protect,token,issue);
}
static NSString *SCINormalizedName(NSString *s) {
    return s.precomposedStringWithCanonicalMapping.lowercaseString;
}
static NSSet<NSString *> *SCILoginApprovedNames(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token) {
    NSMutableSet *names=[NSMutableSet set];
    // A bundle-ID-only protection cannot be matched without reading each
    // plist. Do not try to disclose individual names in that case.
    for(NSString *p in protect)if([p.lowercaseString hasPrefix:@"bundle:"])return names;
    for(NSString *root in @[@"/Applications",[home stringByAppendingPathComponent:@"Applications"]]){
        if(token.isCancelled)break;
        int fd=SCIOpenRoot(root,protect,nil,YES);if(fd<0)continue;
        DIR *d=SCIStream(fd,root,nil);
        if(!d){close(fd);continue;}
        NSMutableSet *local=[NSMutableSet set];NSUInteger count=0;
        while(!token.isCancelled&&count++<SCIMaxEntries){
            @autoreleasepool {
                struct dirent *entry=readdir(d);if(!entry)break;
                NSString *name=SCIName(entry);
                if(![name.pathExtension.lowercaseString isEqual:@"app"])continue;
                NSString *path=[root stringByAppendingPathComponent:name];
                int child=SCIOpenDirectoryChild(fd,name,path,protect,YES,nil,NO);if(child<0)continue;
                if(SCIBinding(fd,name,child)){
                    [local addObject:SCINormalizedName(name)];[local addObject:SCINormalizedName(name.stringByDeletingPathExtension)];
                }close(child);
            }
        }
        if(closedir(d)==0&&SCIRootStable(fd,root,protect,nil))[names unionSet:local];
        close(fd);
    }return [names copy];
}
static NSDictionary *SCIUserAppRow(NSString *path,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token){
    NSString *root=[home stringByAppendingPathComponent:@"Applications"];
    if(!SCIValidAbsolutePath(path)||![path.stringByDeletingLastPathComponent isEqual:root]||
       ![path.pathExtension.lowercaseString isEqual:@"app"]||SCIProtected(path,protect))return nil;
    int fd=SCIOpenRoot(root,protect,nil,NO);if(fd<0)return nil;
    int app=SCIOpenDirectoryChild(fd,path.lastPathComponent,path,protect,YES,nil,NO);
    NSMutableDictionary *row=nil;
    if(app>=0){
        struct stat st={0};
        NSString *contentsPath=[path stringByAppendingPathComponent:@"Contents"];
        int contents=SCIOpenDirectoryChild(app,@"Contents",contentsPath,protect,YES,nil,NO);
        if(contents>=0){
            NSDictionary *info=SCIPlist(contents,@"Info.plist",[contentsPath stringByAppendingPathComponent:@"Info.plist"],protect,token,nil,NULL);
            NSString *bid=SCIRawText(info[@"CFBundleIdentifier"]);
            if(bid.length&&![bid.lowercaseString hasPrefix:@"com.apple."]&&[info[@"CFBundlePackageType"] isEqual:@"APPL"]&&
               (!info[@"LSBackgroundOnly"]||([info[@"LSBackgroundOnly"] isKindOfClass:NSNumber.class]&&![info[@"LSBackgroundOnly"] boolValue]))&& (!info[@"LSUIElement"]||([info[@"LSUIElement"] isKindOfClass:NSNumber.class]&&![info[@"LSUIElement"] boolValue]))&& !info[@"SMPrivilegedExecutables"]&&
               !SCITokenProtected(@"bundle",bid,protect)&&fstat(app,&st)==0&&st.st_uid==geteuid()&&
               SCIBinding(app,@"Contents",contents)&&SCIBinding(fd,path.lastPathComponent,app)&&SCIRootStable(fd,root,protect,nil)){
                row=SCIRow(SCIText(info[@"CFBundleDisplayName"]?:info[@"CFBundleName"]?:path.lastPathComponent),path,SCCategoryApplication,@"",SCL(@"inspection.read.only"),SCL(@"inspection.unknown"));
                row[@"bundleID"]=bid;row[@"version"]=SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]);SCIRecordIdentity(row,&st);
            }
            close(contents);
        }
        close(app);
    }
    close(fd);
    return token.isCancelled?nil:[row copy];
}
static BOOL SCIOlderVersionEvidence(NSString *bundle,NSString *oldVersion,NSDictionary *peer){
    NSString *peerBundle=SCIRawText(peer[@"CFBundleIdentifier"]);
    NSArray *old=SCIVersionParts(oldVersion),*newer=SCIVersionParts(peer[@"CFBundleShortVersionString"]?:peer[@"CFBundleVersion"]);
    return bundle.length&&[bundle isEqual:peerBundle]&&old&&newer&&SCIVersionCompare(old,newer)==NSOrderedAscending;
}
BOOL SCInspectionVersionRemovalAllowed(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token){
    if(![row isKindOfClass:NSDictionary.class]||token.cancelled||![row[@"category"] isEqual:SCCategoryApplication]||!SCIValidAbsolutePath(row[@"path"])||![row[@"bundleID"] isKindOfClass:NSString.class]||![row[@"bundleID"] length])return NO;
    id status=row[@"versionGroupStatus"];
    if(!status)return YES; // separately reviewed ordinary uninstall, not old-version cleanup
    if(![status isEqual:@"inspection.parity.version_older"])return NO;
    NSString *home=SCIHome(nil),*peer=row[@"newerPeerPath"],*path=row[@"path"];
    if(!home||!SCIValidAbsolutePath(peer)||[peer isEqual:path]||![peer.pathExtension.lowercaseString isEqual:@"app"])return NO;
    NSString *root=peer.stringByDeletingLastPathComponent;
    if(![@[@"/Applications",@"/Applications/Utilities",@"/System/Applications",@"/System/Applications/Utilities",[home stringByAppendingPathComponent:@"Applications"]] containsObject:root])return NO;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return NO;
    NSDictionary *fresh=SCIUserAppRow(path,home,protect,token);
    if(!fresh||![fresh[@"bundleID"] isEqual:row[@"bundleID"]]||![fresh[@"version"] isEqual:row[@"version"]])return NO;
    NSArray *readPolicy=SCIUnder(root,@"/System")?SCIFixedInventoryPolicy(protect,@"/System"):protect;
    int parent=SCIOpenRoot(root,readPolicy,nil,YES);if(parent<0)return NO;
    int app=SCIOpenDirectoryChild(parent,peer.lastPathComponent,peer,readPolicy,YES,nil,NO);
    BOOL ok=NO;
    if(app>=0){
        NSString *contentsPath=[peer stringByAppendingPathComponent:@"Contents"];
        int contents=SCIOpenDirectoryChild(app,@"Contents",contentsPath,readPolicy,YES,nil,NO);
        if(contents>=0){
            NSDictionary *info=SCIPlist(contents,@"Info.plist",[contentsPath stringByAppendingPathComponent:@"Info.plist"],readPolicy,token,nil,NULL);
            ok=SCIOlderVersionEvidence(fresh[@"bundleID"],fresh[@"version"],info)&&SCIBinding(app,@"Contents",contents)&&
              SCIBinding(parent,peer.lastPathComponent,app)&&SCIRootStable(parent,root,readPolicy,nil);
            close(contents);
        }
        close(app);
    }
    close(parent);return ok&&!token.cancelled;
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static void SCILoginItems(NSMutableArray<NSDictionary *> *rows,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    // Catalina public deprecated interface. Resolve only already visible app
    // name matches; flags forbid interaction and mounting. Non-app targets are
    // never shown. Snapshot alone does not authorize a mutation.
    if(token.isCancelled)return;
    LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
    if(!list){SCIReport(issue,SCL(@"inspection.the.system.did.not.provide.the.legacy"));[rows addObject:SCIRow(SCL(@"inspection.login.item"),@"",SCCategoryLogin,SCL(@"inspection.catalina.s.compatibility.interface.is.unavailable.check"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];return;}
    UInt32 seed=0;
    CFArrayRef snap=LSSharedFileListCopySnapshot(list,&seed);
    CFRelease(list);
    if(!snap){SCIReport(issue,SCL(@"inspection.the.system.login.items.snapshot.is.unavailable"));[rows addObject:SCIRow(SCL(@"inspection.login.item"),@"",SCCategoryLogin,SCL(@"inspection.could.not.obtain.the.list.do.not"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];return;}
    CFIndex count=CFArrayGetCount(snap);
    NSSet<NSString *> *approvedNames=SCILoginApprovedNames(home,protect,token);
    NSString *detail=[NSString stringWithFormat:SCL(@"inspection.legacy.system.interface.observed.ld.items.only"),(long)count];
    [rows addObject:SCIRow(SCL(@"inspection.login.items.overview"),@"",SCCategoryLogin,detail,SCL(@"inspection.partial.information.read.only"),SCL(@"inspection.unknown"))];
    for(CFIndex i=0;i<count&&i<(CFIndex)SCIMaxEntries&&!token.isCancelled;i++){
        LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(snap,i);
        CFStringRef display=item?LSSharedFileListItemCopyDisplayName(item):NULL;
        NSString *name=display?CFBridgingRelease(display):nil;
        BOOL matched=SCIComponent(name)&&[approvedNames containsObject:SCINormalizedName(name)];
        NSString *title=matched?SCIText(name):[NSString stringWithFormat:SCL(@"inspection.login.item.ld.target.not.verified"),(long)i+1];
        NSMutableDictionary *row=SCIRow(title,@"",SCCategoryLogin,matched?SCL(@"inspection.system.list.name.matches.a.visible.app"):SCL(@"inspection.the.name.or.target.scope.could.not"),SCL(@"inspection.partial.information.read.only"),SCL(@"inspection.unknown"));
        // Resolve only a name matching an already visible app, without user
        // interaction or volume mounts. Never return a document target.
        if(matched&&item&&seed){
            CFURLRef resolved=LSSharedFileListItemCopyResolvedURL(item,kLSSharedFileListNoUserInteraction|kLSSharedFileListDoNotMountVolumes,NULL);
            NSURL *url=resolved?CFBridgingRelease(resolved):nil;
            NSDictionary *candidate=url.isFileURL?SCIUserAppRow(url.path,home,protect,token):nil;
            UInt32 itemID=LSSharedFileListItemGetID(item);
            if(candidate&&itemID){
                row[@"loginItemID"]=@(itemID);row[@"loginSeed"]=@(seed);row[@"loginTarget"]=candidate;
                row[@"path"]=candidate[@"path"];row[@"detail"]=SCL(@"inspection.actions.login_candidate");
            }
        }
        [rows addObject:[row copy]];
    }
    CFRelease(snap);
    if(count>(CFIndex)SCIMaxEntries)SCIReport(issue,SCL(@"inspection.login.items.reached.the.entry.limit"));
}
#pragma clang diagnostic pop
static NSArray<NSDictionary *> *SCILoginRecoveryRows(NSString *home,NSArray *protect);
// 'launchctl list' observes the current process's bootstrap namespace.
// Do not infer system-domain jobs or ownership from matching names. The fixed
// command exposes only PID/status/label, not raw service environment/arguments.
static BOOL SCIDecimal(NSString *value,BOOL signedValue,long long *number){
    if(![value isKindOfClass:NSString.class]||!value.length||value.length>20)return NO;
    NSUInteger offset=signedValue&&[value hasPrefix:@"-"]?1:0;
    if(offset==value.length)return NO;
    NSString *digits=[value substringFromIndex:offset];
    if([digits rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet].location!=NSNotFound)return NO;
    NSScanner *scanner=[NSScanner scannerWithString:value];long long n=0;
    if(![scanner scanLongLong:&n]||!scanner.isAtEnd)return NO;
    if(number)*number=n;return YES;
}
static NSDictionary *SCILaunchListEvidence(NSData *data){
    if(!data.length||data.length>1024*1024)return nil;
    NSString *output=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];if(!output)return nil;
    NSArray *lines=[output componentsSeparatedByString:@"\n"];
    if(![lines.firstObject isEqual:@"PID\tStatus\tLabel"])return nil;
    NSMutableDictionary *labels=[NSMutableDictionary dictionary];
    for(NSUInteger i=1;i<lines.count;i++){
        NSString *line=lines[i];if(i==lines.count-1&&!line.length)continue;
        NSArray *parts=[line componentsSeparatedByString:@"\t"];
        if(parts.count!=3)return nil;
        NSString *pid=parts[0],*status=parts[1],*label=parts[2];long long n=0;
        BOOL running=![pid isEqual:@"-"];
        if((running&&(!SCIDecimal(pid,NO,&n)||n<=0||n>INT_MAX))||!SCIDecimal(status,YES,NULL)||
          !label.length||label.length>1024||labels[label]||[label rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
        labels[label]=@(running);
    }
    return labels;
}
static NSDictionary *SCIObserveLaunchList(SCCancellationToken *token){
    if(token.cancelled||geteuid()==0||getuid()!=geteuid())return nil;
    int pipeFD[2];if(pipe(pipeFD))return nil;
    if(pipeFD[0]<=2||pipeFD[1]<=2||fcntl(pipeFD[0],F_SETFL,O_NONBLOCK)<0||
      fcntl(pipeFD[0],F_SETFD,FD_CLOEXEC)<0||fcntl(pipeFD[1],F_SETFD,FD_CLOEXEC)<0){close(pipeFD[0]);close(pipeFD[1]);return nil;}
    posix_spawn_file_actions_t actions;if(posix_spawn_file_actions_init(&actions)){close(pipeFD[0]);close(pipeFD[1]);return nil;}
    int err=posix_spawn_file_actions_adddup2(&actions,pipeFD[1],STDOUT_FILENO);
    if(!err)err=posix_spawn_file_actions_adddup2(&actions,pipeFD[1],STDERR_FILENO);
    if(!err)err=posix_spawn_file_actions_addclose(&actions,pipeFD[0]);
    if(!err)err=posix_spawn_file_actions_addclose(&actions,pipeFD[1]);
    if(!err)err=posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
    char *args[]={"launchctl","list",NULL};
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C","LC_ALL=C",NULL};
    pid_t pid=0;if(!err)err=posix_spawn(&pid,"/bin/launchctl",&actions,NULL,args,env);
    posix_spawn_file_actions_destroy(&actions);close(pipeFD[1]);if(err){close(pipeFD[0]);return nil;}
    NSMutableData *data=[NSMutableData data];BOOL eof=NO,reaped=NO,ok=YES;int status=0;
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+4;
    while(!eof||!reaped){
        if(token.cancelled||NSProcessInfo.processInfo.systemUptime>=deadline){ok=NO;break;}
        if(!reaped){
            pid_t p=waitpid(pid,&status,WNOHANG);
            if(p==pid)reaped=YES;
            else if(p<0&&errno!=EINTR){if(errno==ECHILD)reaped=YES;ok=NO;break;}
        }
        if(eof){if(!reaped)usleep(10000);continue;}
        struct pollfd p={pipeFD[0],POLLIN,0};int n=poll(&p,1,50);
        if(n<0){if(errno==EINTR)continue;ok=NO;break;}
        if(!n)continue;
        if(p.revents&(POLLERR|POLLNVAL)){ok=NO;break;}
        if(p.revents&(POLLIN|POLLHUP)){
            uint8_t buffer[8192];ssize_t bytes=read(pipeFD[0],buffer,sizeof(buffer));
            if(!bytes)eof=YES;
            else if(bytes<0){if(errno!=EAGAIN&&errno!=EINTR){ok=NO;break;}}
            else if((NSUInteger)bytes>1024*1024-data.length){ok=NO;break;}
            else [data appendBytes:buffer length:(NSUInteger)bytes];
        }
    }
    close(pipeFD[0]);
    if(!reaped){kill(pid,SIGKILL);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{int ignored;while(waitpid(pid,&ignored,0)<0&&errno==EINTR){}});}
    return ok&&eof&&reaped&&WIFEXITED(status)&&WEXITSTATUS(status)==0&&!token.cancelled?SCILaunchListEvidence(data):nil;
}
static void SCIAnnotateLaunchStates(NSMutableArray *rows,NSDictionary *observed){
    for(NSUInteger i=0;i<rows.count;i++){
        NSDictionary *original=rows[i];if(![original[@"category"] isEqual:SCCategoryLaunchAgent])continue;
        NSMutableDictionary *row=[original mutableCopy];
        NSString *label=row[@"bundleID"];
        BOOL daemon=[row[@"startupDaemon"] boolValue];
        NSNumber *running=(!daemon&&[label isKindOfClass:NSString.class]&&label.length)?observed[label]:nil;
        NSString *status=running?(running.boolValue?SCBilingual(@"名称匹配：观察到运行 PID",@"Label match: running PID observed"):SCBilingual(@"名称匹配：未观察到 PID",@"Label match: no PID observed")):SCBilingual(@"运行状态未知",@"Running state unknown");
        row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCBilingual(@"；%@（当前启动命名空间，不能验证配置来源或其他命名空间）。",@"; %@ (current bootstrap namespace; config source and other namespaces not verified)."),status];
        if(running)row[@"launchLabelObservedRunning"]=running;
        row[@"status"]=status;rows[i]=row;
    }
}
static NSArray<NSDictionary *> *SCIStartup(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    [rows addObject:SCIRow(SCL(@"inspection.startup.inspection.scope"),@"",SCCategoryScope,SCL(@"inspection.parity.startup_scope"),SCL(@"inspection.read.only"),SCL(@"inspection.unknown"))];
    [rows addObject:SCIRow(SCL(@"inspection.parity.startup_settings"),@"",SCCategoryScope,SCL(@"inspection.parity.startup_settings_detail"),SCL(@"inspection.read.only"),SCL(@"inspection.unknown"))];
    SCILoginItems(rows,home,protect,token,issue);
    if(!token.isCancelled)[rows addObjectsFromArray:SCILoginRecoveryRows(home,protect)];
    BOOL complete=SCIReadLaunchAgents(rows,home,protect,token,issue);
    NSArray *localPolicy=SCIFixedInventoryPolicy(protect,@"/Library");
    NSArray *systemPolicy=SCIFixedInventoryPolicy(protect,@"/System");
    for(NSString *root in @[@"/Library/LaunchAgents",@"/Library/LaunchDaemons",@"/System/Library/LaunchAgents",@"/System/Library/LaunchDaemons"]){
        if(token.isCancelled)break;
        BOOL system=SCIUnder(root,@"/System");
        BOOL daemon=[root.lastPathComponent isEqual:@"LaunchDaemons"];
        NSString *scope=system?(daemon?SCL(@"inspection.parity.scope_system_daemon"):SCL(@"inspection.parity.scope_system_agent")):(daemon?SCL(@"inspection.parity.scope_local_daemon"):SCL(@"inspection.parity.scope_local_agent"));
        if(!SCIReadLaunchJobs(rows,root,scope,home,system?systemPolicy:localPolicy,token,issue))complete=NO;
    }
    if(!complete&&!token.isCancelled)[rows addObject:SCIRow(SCL(@"inspection.launchagent.coverage"),@"",SCCategoryScope,SCL(@"inspection.parity.startup_incomplete"),SCL(@"inspection.incomplete.unknown"),SCL(@"inspection.unknown"))];
    if(!token.cancelled)SCIAnnotateLaunchStates(rows,SCIObserveLaunchList(token));
    return [rows copy];
}
static NSString *SCIBytes(uint64_t bytes) {
    return SCFormatBytes(@(bytes));
}
static BOOL SCIMultiply(uint64_t a,uint64_t b,uint64_t *out){if(b&&a>UINT64_MAX/b)return NO;*out=a*b;return YES;}
// Only enabled flags are examined; proxy addresses, PAC URLs and exceptions
// are deliberately never copied into a row or diagnostic.
static NSString *SCIProxySummary(NSDictionary *proxies) {
    if(![proxies isKindOfClass:NSDictionary.class])return nil;
    NSArray *keys=@[(__bridge NSString *)kSCPropNetProxiesHTTPEnable,
                    (__bridge NSString *)kSCPropNetProxiesHTTPSEnable,
                    (__bridge NSString *)kSCPropNetProxiesSOCKSEnable,
                    (__bridge NSString *)kSCPropNetProxiesFTPEnable,
                    (__bridge NSString *)kSCPropNetProxiesProxyAutoConfigEnable,
                    (__bridge NSString *)kSCPropNetProxiesProxyAutoDiscoveryEnable];
    NSArray *names=@[@"HTTP",@"HTTPS",@"SOCKS",@"FTP",@"PAC",@"WPAD"];
    NSMutableArray *enabled=[NSMutableArray array];
    for(NSUInteger i=0;i<keys.count;i++){
        id value=proxies[keys[i]];
        if(value&&![value isKindOfClass:NSNumber.class])return nil;
        if(value&&[value boolValue])[enabled addObject:names[i]];
    }
    if(!enabled.count)return SCBilingual(@"未观察到系统代理启用标志。实际网络路径可能受应用或 VPN 设置影响。",@"No system proxy enable flags observed. Applications or VPNs may use a different network path.");
    return [NSString stringWithFormat:SCBilingual(@"已启用类型：%@。不展示地址、端口、自动配置地址或例外列表。",@"Enabled types: %@. Addresses, ports, automatic configuration URLs and exceptions are hidden."),[enabled componentsJoinedByString:@", "]];
}
// Count direct regular plist entries only; no names or plist contents leave
// this routine. A failed or capped enumeration is never presented as complete.
static BOOL SCICountAgentPlists(int fd,SCCancellationToken *token,NSUInteger *count) {
    DIR *stream=SCIStream(fd,@"LaunchAgents",nil);if(!stream)return NO;
    NSUInteger seen=0,total=0;BOOL complete=YES;int err=0;
    while(!token.isCancelled&&seen<SCIMaxEntries){
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){err=errno;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        seen++;NSString *name=SCIName(entry);
        if(!name){complete=NO;continue;}
        if(![name.pathExtension.lowercaseString isEqual:@"plist"])continue;
        struct stat st;
        if(fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0){complete=NO;continue;}
        if(S_ISREG(st.st_mode)&&st.st_nlink==1)total++;
        else complete=NO;
    }
    int closeResult=closedir(stream);
    if(err||seen>=SCIMaxEntries||token.isCancelled||closeResult!=0)complete=NO;
    *count=total;return complete;
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static NSNumber *SCILoginItemCount(void) {
    LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
    if(!list)return nil;
    CFArrayRef snapshot=LSSharedFileListCopySnapshot(list,NULL);CFRelease(list);
    if(!snapshot)return nil;
    NSNumber *count=@(CFArrayGetCount(snapshot));CFRelease(snapshot);return count;
}
#pragma clang diagnostic pop
static void SCISystemSummaries(NSMutableArray *rows,NSString *home,NSArray *protect,SCCancellationToken *token) {
    NSDictionary *proxies=CFBridgingRelease(SCDynamicStoreCopyProxies(NULL));
    NSString *summary=SCIProxySummary(proxies);
    [rows addObject:SCIRow(SCBilingual(@"系统代理概览",@"System proxy overview"),@"",@"系统检查",
        summary?:SCBilingual(@"代理状态不可用或无法解释。",@"Proxy state is unavailable or unrecognized."),summary?@"已观察":@"未知",@"未知")];
    if(token.isCancelled)return;
    NSNumber *login=SCILoginItemCount();
    NSString *root=[home stringByAppendingPathComponent:@"Library/LaunchAgents"];
    int fd=SCIOpenRoot(root,protect,nil,YES);NSUInteger count=0;BOOL complete=NO;
    if(fd>=0){complete=SCICountAgentPlists(fd,token,&count)&&SCIRootStable(fd,root,protect,nil);if(close(fd)!=0)complete=NO;}
    NSString *loginText=login?[NSString stringWithFormat:SCBilingual(@"旧版登录项快照：%@ 项",@"Legacy login item snapshot: %@"),login]:SCBilingual(@"旧版登录项快照不可用",@"Legacy login item snapshot unavailable");
    NSString *agentText=complete?[NSString stringWithFormat:SCBilingual(@"当前用户 LaunchAgent plist：%lu 项",@"Current-user LaunchAgent plists: %lu"),(unsigned long)count]:SCBilingual(@"当前用户 LaunchAgent 数量不可确认",@"Current-user LaunchAgent count unavailable");
    NSString *detail=[NSString stringWithFormat:SCBilingual(@"%@；%@。仅为配置数量，不代表当前加载、运行或启用状态；不展示名称或路径。",@"%@; %@. These are configuration counts, not loaded, running or enabled state; names and paths are hidden."),loginText,agentText];
    [rows addObject:SCIRow(SCBilingual(@"用户驻留项概览",@"User background items overview"),@"",@"系统检查",detail,(login&&complete)?@"已观察":@"未知",@"未知")];
}
static NSString *SCIBatterySummary(NSDictionary *battery){
    NSNumber *cycles=[battery[@"CycleCount"] isKindOfClass:NSNumber.class]?battery[@"CycleCount"]:nil;
    NSNumber *maximum=[battery[@"AppleRawMaxCapacity"] isKindOfClass:NSNumber.class]?battery[@"AppleRawMaxCapacity"]:nil;
    NSNumber *design=[battery[@"DesignCapacity"] isKindOfClass:NSNumber.class]?battery[@"DesignCapacity"]:nil;
    NSString *cycleText=cycles?[NSString stringWithFormat:SCBilingual(@"循环次数：%@",@"Cycle count: %@"),cycles]:SCBilingual(@"循环次数未知",@"Cycle count unknown");
    NSString *health=SCBilingual(@"容量健康度未知",@"Capacity health unknown");
    if(maximum.doubleValue>0 && design.doubleValue>0 && maximum.doubleValue/design.doubleValue<=1.5)
        health=[NSString stringWithFormat:SCBilingual(@"最大容量约为设计容量的 %.0f%%（估算，并非系统健康诊断）",@"Maximum capacity is approximately %.0f%% of design capacity (estimate, not a system health diagnosis)"),100.0*maximum.doubleValue/design.doubleValue];
    return [NSString stringWithFormat:@"%@；%@",cycleText,health];
}
static NSString *SCIMemoryPressureEvent(void){
    dispatch_source_t source=dispatch_source_create(DISPATCH_SOURCE_TYPE_MEMORYPRESSURE,0,DISPATCH_MEMORYPRESSURE_NORMAL|DISPATCH_MEMORYPRESSURE_WARN|DISPATCH_MEMORYPRESSURE_CRITICAL,dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0));
    if(!source)return nil;
    dispatch_semaphore_t ready=dispatch_semaphore_create(0);__block unsigned long flags=0;
    dispatch_source_set_event_handler(source,^{flags=dispatch_source_get_data(source);dispatch_semaphore_signal(ready);});
    dispatch_resume(source);
    BOOL received=dispatch_semaphore_wait(ready,dispatch_time(DISPATCH_TIME_NOW,200*NSEC_PER_MSEC))==0;
    dispatch_source_cancel(source);
    if(!received)return nil;
    if(flags&DISPATCH_MEMORYPRESSURE_CRITICAL)return SCBilingual(@"观察到严重内存压力事件",@"Critical memory pressure event observed");
    if(flags&DISPATCH_MEMORYPRESSURE_WARN)return SCBilingual(@"观察到内存压力警告事件",@"Memory pressure warning event observed");
    if(flags&DISPATCH_MEMORYPRESSURE_NORMAL)return SCBilingual(@"观察到正常内存压力事件",@"Normal memory pressure event observed");
    return nil;
}
static void SCIHardwareSummaries(NSMutableArray *rows){
    io_service_t service=IOServiceGetMatchingService(kIOMasterPortDefault,IOServiceMatching("AppleSmartBattery"));
    CFMutableDictionaryRef properties=NULL;
    if(service){IORegistryEntryCreateCFProperties(service,&properties,kCFAllocatorDefault,0);IOObjectRelease(service);}
    NSDictionary *battery=CFBridgingRelease(properties);
    [rows addObject:SCIRow(SCBilingual(@"电池",@"Battery"),@"",@"系统检查",battery?SCIBatterySummary(battery):SCBilingual(@"电池信息不可用或此设备没有内建电池。",@"Battery information is unavailable or this device has no internal battery."),battery?@"已观察":@"未知",@"未知")];
    struct xsw_usage swap={0};size_t size=sizeof(swap);
    BOOL haveSwap=sysctlbyname("vm.swapusage",&swap,&size,NULL,0)==0 && size==sizeof(swap);
    vm_statistics64_data_t vm={0};mach_msg_type_number_t count=HOST_VM_INFO64_COUNT;mach_port_t host=mach_host_self();
    BOOL haveVM=host_statistics64(host,HOST_VM_INFO64,(host_info64_t)&vm,&count)==KERN_SUCCESS;mach_port_deallocate(mach_task_self(),host);
    NSString *swapText=haveSwap?[NSString stringWithFormat:SCBilingual(@"交换空间已用 %@ / 总计 %@",@"Swap used %@ / total %@"),SCIBytes(swap.xsu_used),SCIBytes(swap.xsu_total)]:SCBilingual(@"交换空间未知",@"Swap usage unavailable");
    NSString *pressure=SCIMemoryPressureEvent()?:SCBilingual(@"未收到内存压力事件，当前等级未知",@"No memory pressure event received; current level unknown");
    NSString *memoryText=haveVM?[NSString stringWithFormat:SCBilingual(@"压缩页面：%u；%@",@"Compressed pages: %u; %@"),vm.compressor_page_count,pressure]:pressure;
    [rows addObject:SCIRow(SCBilingual(@"内存与交换空间",@"Memory and swap"),@"",@"系统检查",[NSString stringWithFormat:@"%@；%@",swapText,memoryText],(haveSwap||haveVM)?@"已观察":@"未知",@"未知")];
    SecCodeRef code=NULL;OSStatus status=SecCodeCopySelf(kSecCSDefaultFlags,&code);
    if(status==errSecSuccess && code){status=SecCodeCheckValidity(code,kSecCSDefaultFlags,NULL);CFRelease(code);}else if(status==errSecSuccess)status=errSecInternalComponent;
    NSString *signature=status==errSecSuccess?SCBilingual(@"当前应用的代码签名通过系统验证。",@"This application's code signature passed system validation."):SCBilingual(@"当前应用签名未通过验证或不可用。",@"This application's signature could not be validated.");
    [rows addObject:SCIRow(SCBilingual(@"当前应用签名",@"Current application signature"),@"",@"系统检查",[signature stringByAppendingString:SCBilingual(@" 此检查不代表 Gatekeeper、SIP 或其他应用的状态。",@" This does not establish the status of Gatekeeper, SIP, or other applications.")],status==errSecSuccess?@"已观察":@"未知",@"未知")];
}
// Security observations are deliberately separate from mutation or cleanup.
static NSDictionary *SCISecurityRow(NSString *name,NSString *detail,NSString *status) {
    return SCIRow(name,@"",SCCategorySystem,detail,status,SCL(@"inspection.parity.readonly_signal"));
}
static NSNumber *SCIProxyFlag(id v){
    if(![v isKindOfClass:NSNumber.class])return nil;
    if([v isEqual:@0])return @NO;
    if([v isEqual:@1])return @YES;
    return nil;
}
static NSArray *SCIProxyRows(NSDictionary *proxy) {
    NSMutableArray *rows=[NSMutableArray array];
    NSDictionary *keys=@{@"HTTPEnable":@"HTTP",@"HTTPSEnable":@"HTTPS",
        @"SOCKSEnable":@"SOCKS",@"FTPEnable":@"FTP",
        @"ProxyAutoConfigEnable":@"PAC",@"ProxyAutoDiscoveryEnable":@"WPAD"};
    for(NSString *key in [keys.allKeys sortedArrayUsingSelector:@selector(compare:)]){
        NSNumber *flag=SCIProxyFlag(proxy[key]);
        if(!flag)continue;
        [rows addObject:SCISecurityRow([NSString stringWithFormat:SCL(@"inspection.parity.proxy_format"),keys[key]],
            flag.boolValue?SCL(@"inspection.parity.enabled"):SCL(@"inspection.parity.disabled"),SCL(@"inspection.observed"))];
    }
    [rows addObject:SCISecurityRow(SCL(@"inspection.parity.proxy"),SCL(@"inspection.parity.proxy_scope"),
        rows.count?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
    return rows;
}
static NSString *SCISafeAccountName(id value){
    if(![value isKindOfClass:NSString.class]||![value length]||[value length]>64)return nil;
    NSCharacterSet *safe=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._"];
    return [value rangeOfCharacterFromSet:safe.invertedSet].location==NSNotFound?value:nil;
}
static NSArray *SCIAdminRows(NSArray *members,NSArray *nested){
    NSMutableArray *rows=[NSMutableArray array];
    NSUInteger count=0,hidden=0;
    for(id raw in members){
        if(count++>=256){hidden++;continue;}
        NSString *name=SCISafeAccountName(raw);
        if(name)[rows addObject:SCISecurityRow(SCL(@"inspection.parity.local_admin"),name,SCL(@"inspection.observed"))];
        else hidden++;
    }
    NSString *nestedCount=nested?[NSString stringWithFormat:@"%lu",(unsigned long)nested.count]:SCL(@"inspection.unknown");
    NSString *detail=members?[NSString stringWithFormat:SCL(@"inspection.parity.admin_scope"),(unsigned long)members.count,(unsigned long)hidden,nestedCount]:SCL(@"inspection.parity.admin_unknown");
    [rows addObject:SCISecurityRow(SCL(@"inspection.parity.admin_group"),detail,members?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
    return rows;
}
typedef NS_ENUM(NSUInteger,SCIPathState){SCIPathUnknown,SCIPathPresent,SCIPathMissing};
typedef SCIPathState (^SCIPathProbe)(NSString *);
static NSDictionary *SCIPathCounts(NSString *path,SCIPathProbe probe){
    NSUInteger duplicate=0,relative=0,missing=0,present=0,unknown=0,total=0;
    NSMutableSet *seen=[NSMutableSet set];
    if(path.length<=65536&&path!=nil){
        for(NSString *entry in [path componentsSeparatedByString:@":"]){
            if(++total>512){unknown++;break;}
            if([seen containsObject:entry]){duplicate++;continue;}
            [seen addObject:entry];
            if(![entry hasPrefix:@"/"]){relative++;continue;}
            SCIPathState state=probe?probe(entry):SCIPathUnknown;
            if(state==SCIPathPresent)present++;
            else if(state==SCIPathMissing)missing++;
            else unknown++;
        }
    }else unknown++;
    return @{@"duplicate":@(duplicate),@"relative":@(relative),@"missing":@(missing),@"present":@(present),@"unknown":@(unknown)};
}
static SCIPathState SCIFixedPathProbe(NSString *path){
    // Probe only common fixed PATH locations, not arbitrary user-controlled
    // paths. Each segment is nofollow and must remain on a local mount.
    if(![@[@"/usr/bin",@"/bin",@"/usr/sbin",@"/sbin",@"/usr/local/bin",@"/usr/local/sbin",@"/opt/homebrew/bin",@"/opt/homebrew/sbin"] containsObject:path])return SCIPathUnknown;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return SCIPathUnknown;
    SCIPathState result=SCIPathPresent;
    for(NSString *component in [path.pathComponents subarrayWithRange:NSMakeRange(1,path.pathComponents.count-1)]){
        struct statfs fs;struct stat st;
        if(fstatfs(fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL)){result=SCIPathUnknown;break;}
        if(fstatat(fd,component.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)!=0){
            result=errno==ENOENT?SCIPathMissing:SCIPathUnknown;break;
        }
        if(!S_ISDIR(st.st_mode)){result=SCIPathUnknown;break;}
        int next=openat(fd,component.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if(next<0){result=SCIPathUnknown;break;}
        struct stat after;
        if(fstat(next,&after)!=0||!SCISameIdentity(&st,&after)||fstatfs(next,&fs)!=0||!(fs.f_flags&MNT_LOCAL)){
            close(next);result=SCIPathUnknown;break;
        }
        close(fd);fd=next;
    }
    close(fd);return result;
}
static void SCIAppendSecurity(NSMutableArray *rows,SCCancellationToken *token){
    if(token.isCancelled)return;
    NSDictionary *pathCounts=SCIPathCounts(NSProcessInfo.processInfo.environment[@"PATH"],^SCIPathState(NSString *path){return token.isCancelled?SCIPathUnknown:SCIFixedPathProbe(path);});
    [rows addObject:SCISecurityRow(SCL(@"inspection.parity.path"),[NSString stringWithFormat:SCL(@"inspection.parity.path_counts"),
        [pathCounts[@"duplicate"] unsignedIntegerValue],[pathCounts[@"relative"] unsignedIntegerValue],
        [pathCounts[@"missing"] unsignedIntegerValue],[pathCounts[@"present"] unsignedIntegerValue],
        [pathCounts[@"unknown"] unsignedIntegerValue]],SCL(@"inspection.observed"))];
    if(token.isCancelled)return;
    CFDictionaryRef rawProxy=SCDynamicStoreCopyProxies(NULL);
    NSDictionary *proxy=rawProxy?CFBridgingRelease(rawProxy):nil;
    [rows addObjectsFromArray:SCIProxyRows(proxy)];

    // Query only the local directory node and two specific membership fields;
    // no user account attributes, credentials, directory server queries, or
    // inference that names are active accounts or effective authorization.
    if(token.isCancelled)return;
    ODNode *node=[ODNode nodeWithSession:[ODSession defaultSession] type:kODNodeTypeLocalNodes error:NULL];
    ODRecord *group=[node recordWithRecordType:kODRecordTypeGroups name:@"admin"
                     attributes:@[kODAttributeTypeGroupMembership,kODAttributeTypeNestedGroups] error:NULL];
    NSArray *members=[group valuesForAttribute:kODAttributeTypeGroupMembership error:NULL];
    NSArray *nested=[group valuesForAttribute:kODAttributeTypeNestedGroups error:NULL];
    [rows addObjectsFromArray:SCIAdminRows(members,nested)];

    // Read only a small allowlist of managed preference names. Never read or
    // expose arbitrary browser preferences or policy values (URLs, accounts,
    // credentials, browsing history, extension configuration, etc.).
    NSDictionary *domains=@{@"com.google.Chrome":@"Chrome",@"com.microsoft.edgemac":@"Edge",
        @"org.mozilla.firefox":@"Firefox",@"com.apple.Safari":@"Safari"};
    NSArray *chromium=@[@"ExtensionInstallBlocklist",@"ExtensionInstallBlacklist",
        @"ExtensionInstallForcelist",@"ProxyMode",@"URLBlocklist",@"URLBlacklist",
        @"BrowserSignin",@"DeveloperToolsAvailability",@"IncognitoModeAvailability"];
    for(NSString *domain in [domains.allKeys sortedArrayUsingSelector:@selector(compare:)]){
        if(token.isCancelled)return;
        NSArray *keys=[domain isEqual:@"com.apple.Safari"]?@[@"AutoFillPasswords",@"AutoOpenSafeDownloads",@"WebKitJavaScriptEnabled"]:
            ([domain isEqual:@"org.mozilla.firefox"]?@[@"EnterprisePoliciesEnabled",@"DisablePrivateBrowsing",@"BlockAboutConfig",@"ExtensionSettings",@"Proxy"]:chromium);
        NSUInteger detected=0;
        for(NSString *key in keys){
            if(CFPreferencesAppValueIsForced((__bridge CFStringRef)key,(__bridge CFStringRef)domain)){
                detected++;
                [rows addObject:SCISecurityRow([NSString stringWithFormat:@"%@ — %@",domains[domain],key],
                    SCL(@"inspection.parity.forced_preference"),SCL(@"inspection.observed"))];
            }
        }
        [rows addObject:SCISecurityRow([NSString stringWithFormat:SCL(@"inspection.parity.browser_format"),domains[domain]],
            SCL(@"inspection.parity.browser_scope"),detected?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
    }

    // Count trust setting entries only. A user/admin entry is not inherently
    // malicious or necessarily trusted. Do not export cert names or contents.
    for(NSUInteger i=0;i<2;i++){
        if(token.isCancelled)return;
        CFArrayRef certs=NULL;
        OSStatus status=SecTrustSettingsCopyCertificates(i?kSecTrustSettingsDomainAdmin:kSecTrustSettingsDomainUser,&certs);
        NSString *name=SCL(i?@"inspection.parity.trust_admin":@"inspection.parity.trust_user");
        BOOL known=(status==errSecSuccess&&certs)||status==errSecNoTrustSettings;
        long count=(status==errSecSuccess&&certs)?(long)CFArrayGetCount(certs):0;
        NSString *detail=known?[NSString stringWithFormat:SCL(@"inspection.parity.trust_count"),count]:SCL(@"inspection.parity.trust_unknown");
        [rows addObject:SCISecurityRow(name,detail,known?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
        if(certs)CFRelease(certs);
    }
}
static NSArray<NSDictionary *> *SCISystem(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    SCISystemSummaries(rows,home,protect,token);
    SCIHardwareSummaries(rows);
    NSProcessInfo *p=NSProcessInfo.processInfo;
    [rows addObject:SCIRow(SCL(@"inspection.system.version"),@"",SCCategorySystem,[NSString stringWithFormat:SCL(@"version.system"),(long)p.operatingSystemVersion.majorVersion,(long)p.operatingSystemVersion.minorVersion,(long)p.operatingSystemVersion.patchVersion],SCL(@"inspection.observed"),SCL(@"inspection.low"))];
    [rows addObject:SCIRow(SCL(@"inspection.runtime.environment"),@"",SCCategorySystem,[NSString stringWithFormat:SCL(@"inspection.logical.cpus.lu.active.cpus.lu.physical"),(unsigned long)p.processorCount,(unsigned long)p.activeProcessorCount,SCIBytes(p.physicalMemory)],SCL(@"inspection.observed"),SCL(@"inspection.low"))];
    int fd=SCIOpenRoot(home,protect,issue,NO);
    if(fd>=0){
        struct statfs fs;uint64_t total=0,available=0;
        if(SCIAllowedVolume(fd,&fs)&&SCIMultiply((uint64_t)fs.f_blocks,(uint64_t)fs.f_bsize,&total)&&SCIMultiply((uint64_t)fs.f_bavail,(uint64_t)fs.f_bsize,&available)&&SCIRootStable(fd,home,protect,issue)){
            [rows addObject:SCIRow(SCL(@"inspection.current.user.s.data.volume"),@"",SCCategoryDisk,[NSString stringWithFormat:SCL(@"inspection.total.capacity.currently.available.volume.capacity.differs"),SCIBytes(total),SCIBytes(available)],SCL(@"inspection.observed"),SCL(@"inspection.low"))];
        }else [rows addObject:SCIRow(SCL(@"inspection.current.user.s.data.volume"),@"",SCCategoryDisk,SCL(@"inspection.capacity.or.volume.identity.could.not.be"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
        close(fd);
    }else [rows addObject:SCIRow(SCL(@"inspection.current.user.s.data.volume"),@"",SCCategoryDisk,SCL(@"inspection.could.not.verify.the.home.directory.the"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
    [rows addObject:SCIRow(SCL(@"inspection.file.permissions"),@"",SCCategorySystem,SCL(@"inspection.access.is.limited.to.the.current.unprivileged"),SCL(@"inspection.limited.permissions.read.only"),SCL(@"inspection.unknown"))];
    [rows addObject:SCIRow(@"TCC",@"",SCCategorySystem,SCL(@"inspection.actions.tcc_unknown"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
    SCIAppendSecurity(rows,token);
    return token.isCancelled?@[]:[rows copy];
}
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

static BOOL SCIActionStatOK(const struct stat *st,BOOL directory){
    if(st->st_uid!=geteuid()||(st->st_mode&(S_IWGRP|S_IWOTH|S_ISUID|S_ISGID))||
       (st->st_flags&(UF_IMMUTABLE|SF_IMMUTABLE|UF_APPEND|SF_APPEND)))return NO;
#ifdef SF_RESTRICTED
    if(st->st_flags&SF_RESTRICTED)return NO;
#endif
    return directory?S_ISDIR(st->st_mode):(S_ISREG(st->st_mode)&&st->st_nlink==1);
}
static BOOL SCIActionNoACL(int fd){
    errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!acl)return errno==ENOATTR;
    acl_entry_t entry=NULL;errno=0;
    int result=acl_get_entry(acl,ACL_FIRST_ENTRY,&entry),error=errno;
    acl_free(acl);
    // A valid freshly returned ACL with no valid first entry is empty.
    // Any actual ACL entry or unexpected error is a refusal.
    return result==-1&&error==EINVAL;
}
static NSArray *SCIActionStat(const struct stat *st){
    return @[@((uint64_t)st->st_dev),@((uint64_t)st->st_ino),@((uint64_t)st->st_size),
      @((uint64_t)st->st_mode),@((uint64_t)st->st_uid),@((uint64_t)st->st_nlink),@((uint64_t)st->st_flags),
      @(st->st_mtimespec.tv_sec),@(st->st_mtimespec.tv_nsec),@(st->st_ctimespec.tv_sec),@(st->st_ctimespec.tv_nsec)];
}
static BOOL SCIActionTree(int fd,NSString *path,NSString *root,NSArray *protect,NSMutableDictionary *fingerprint,NSUInteger depth,SCCancellationToken *token){
    if(token.isCancelled||depth>20||fingerprint.count>=10000)return NO;
    struct stat parent;
    if(fstat(fd,&parent)!=0||!SCIActionStatOK(&parent,YES)||!SCIActionNoACL(fd))return NO;
    DIR *stream=SCIStream(fd,path,nil);if(!stream)return NO;
    BOOL ok=YES;
    while(ok&&!token.isCancelled){
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){if(errno)ok=NO;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        if(fingerprint.count>=10000){ok=NO;break;}
        NSString *name=SCIName(entry);if(!name){ok=NO;break;}
        NSString *childPath=[path stringByAppendingPathComponent:name];
        if(SCIProtected(childPath,protect)||[@[@"app",@"appex",@"xpc",@"kext",@"systemextension"] containsObject:name.pathExtension.lowercaseString]||
           [@[@"LoginItems",@"LaunchAgents",@"LaunchDaemons",@"PrivilegedHelperTools",@"SystemExtensions"] containsObject:name]){
            ok=NO;break;
        }
        struct stat st,again;
        if(fstatat(fd,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)!=0||st.st_dev!=parent.st_dev||
           !SCIActionStatOK(&st,S_ISDIR(st.st_mode))){ok=NO;break;}
        NSString *relative=[childPath substringFromIndex:root.length+1];
        fingerprint[relative]=SCIActionStat(&st);
        if(S_ISDIR(st.st_mode)){
            int child=SCIOpenDirectoryChild(fd,name,childPath,protect,YES,nil,NO);
            if(child<0){ok=NO;break;}
            ok=SCIActionTree(child,childPath,root,protect,fingerprint,depth+1,token)&&SCIBinding(fd,name,child);
            if(close(child)!=0)ok=NO;
        }else{
            int child=openat(fd,name.fileSystemRepresentation,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
            struct stat check;
            if(child<0){ok=NO;break;}
            ok=fstat(child,&check)==0&&SCISameSnapshot(&st,&check)&&SCIActionNoACL(child);
            if(close(child)!=0)ok=NO;
        }
        if(fstatat(fd,name.fileSystemRepresentation,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameSnapshot(&st,&again))ok=NO;
    }
    if(closedir(stream)!=0)ok=NO;
    struct stat after;
    return ok&&!token.isCancelled&&fstat(fd,&after)==0&&SCISameSnapshot(&parent,&after);
}
NSDictionary *SCInspectionUserAppFingerprint(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token){
    if(token.isCancelled||![row[@"category"] isEqual:SCCategoryApplication])return nil;
    NSString *home=SCIHome(nil);if(!home)return nil;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return nil;
    NSString *path=row[@"path"],*root=[home stringByAppendingPathComponent:@"Applications"];
    NSDictionary *fresh=SCIUserAppRow(path,home,protect,token);
    if(!fresh||![fresh[@"bundleID"] isEqual:row[@"bundleID"]]||
       ![fresh[@"inspectionDevice"] isEqual:row[@"inspectionDevice"]]||
       ![fresh[@"inspectionInode"] isEqual:row[@"inspectionInode"]]||
       ![fresh[@"inspectionOwner"] isEqual:row[@"inspectionOwner"]])return nil;
    int fd=SCIOpenRoot(root,protect,nil,NO);if(fd<0)return nil;
    int app=SCIOpenDirectoryChild(fd,path.lastPathComponent,path,protect,YES,nil,NO);
    NSMutableDictionary *fingerprint=[NSMutableDictionary dictionary];
    BOOL ok=NO;struct stat st;
    if(app>=0){
        ok=fstat(app,&st)==0&&SCIRowIdentity(row,&st)&&SCIActionStatOK(&st,YES);
        if(ok){fingerprint[@""]=SCIActionStat(&st);
            ok=SCIActionTree(app,path,path,protect,fingerprint,0,token)&&SCIBinding(fd,path.lastPathComponent,app)&&SCIRootStable(fd,root,protect,nil);}
        if(close(app)!=0)ok=NO;
    }
    if(close(fd)!=0)ok=NO;
    return ok&&!token.isCancelled?[fingerprint copy]:nil;
}
NSString *SCInspectionMoveConfirmedAppToTrash(NSDictionary *row,NSArray<NSString *> *protections,NSDictionary *fingerprint,SCCancellationToken *token){
    NSString *home=SCIHome(nil);if(!home||token.isCancelled||!SCManagementAllowsOrdinaryMigration(token)||!SCInspectionVersionRemovalAllowed(row,protections,token))return @"inspection.actions.refused";
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return @"inspection.actions.refused";
    NSString *path=row[@"path"],*root=[home stringByAppendingPathComponent:@"Applications"];
    if(![path isKindOfClass:NSString.class]||![path.stringByDeletingLastPathComponent isEqual:root]||
       ![SCInspectionUserAppFingerprint(row,protections,token) isEqual:fingerprint])return @"inspection.actions.refused";
    NSString *trash=[home stringByAppendingPathComponent:@".Trash"];
    NSArray *trashPolicy=SCIFixedInventoryPolicy(protect,trash);
    int parent=SCIOpenRoot(root,protect,nil,NO),destination=SCIOpenRoot(trash,trashPolicy,nil,NO);
    int app=parent>=0?SCIOpenDirectoryChild(parent,path.lastPathComponent,path,protect,YES,nil,NO):-1;
    NSString *outcome=@"inspection.actions.refused";
    struct stat source={0},dest={0},post={0},gone={0};
    if(parent>=0&&destination>=0&&app>=0&&fstat(app,&source)==0&&fstat(destination,&dest)==0&&
       SCIRowIdentity(row,&source)&&SCIActionStatOK(&source,YES)&&dest.st_uid==geteuid()&&!(dest.st_mode&0077)&&
       dest.st_dev==source.st_dev&&SCIActionNoACL(destination)&&SCIBinding(parent,path.lastPathComponent,app)&&
       SCIRootStable(parent,root,protect,nil)&&SCIRootStable(destination,trash,trashPolicy,nil)&&
       [SCInspectionUserAppFingerprint(row,protections,token) isEqual:fingerprint]&&!token.isCancelled){
        NSURL *result=nil;
        // Native Trash still resolves a pathname, not an atomic compare and
        // move. Hold source and destination descriptors, verify final identity,
        // stop on any uncertainty, absolutely never retry or unlink.
#ifdef SC_TRASH_TESTING
        BOOL moved=NO;
#else
        BOOL moved=[[NSFileManager defaultManager] trashItemAtURL:[NSURL fileURLWithPath:path] resultingItemURL:&result error:NULL];
#endif
        outcome=@"inspection.actions.uncertain";
        if(moved&&result.isFileURL&&[result.path.stringByDeletingLastPathComponent isEqual:trash]&&SCIComponent(result.path.lastPathComponent)&&
           SCIRootStable(parent,root,protect,nil)&&SCIRootStable(destination,trash,trashPolicy,nil)&&
           fstatat(parent,path.lastPathComponent.fileSystemRepresentation,&gone,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT&&
           fstatat(destination,result.path.lastPathComponent.fileSystemRepresentation,&post,AT_SYMLINK_NOFOLLOW)==0&&
           SCISameIdentity(&source,&post)&&fstat(app,&gone)==0&&SCISameIdentity(&source,&gone))
        {
#ifndef SC_TRASH_TESTING
            outcome=SCRecoveryRecord(path,result.path,NSUUID.UUID.UUIDString)?@"inspection.actions.trashed":@"inspection.actions.unindexed";
#endif
        }
    }
    if(app>=0)close(app);if(destination>=0)close(destination);if(parent>=0)close(parent);
    return outcome;
}
// Bounded, local recovery metadata only. It is not authorization: every
// restoration independently verifies the current account, app tree, policy
// and current system list, after explicit visible-path confirmation.
static NSString * const SCILoginRecoveryKey=@"SCLoginRecoveryV1";
static const NSUInteger SCILoginRecoveryLimit=128;
static NSString *SCILoginFingerprintDigest(NSDictionary *fingerprint){
    if(!fingerprint.count||![NSJSONSerialization isValidJSONObject:fingerprint])return nil;
    NSData *data=[NSJSONSerialization dataWithJSONObject:fingerprint options:NSJSONWritingSortedKeys error:NULL];
    if(!data.length||data.length>16*1024*1024)return nil;
    unsigned char bytes[CC_SHA256_DIGEST_LENGTH];CC_SHA256(data.bytes,(CC_LONG)data.length,bytes);
    NSMutableString *result=[NSMutableString stringWithCapacity:64];
    for(NSUInteger i=0;i<sizeof bytes;i++)[result appendFormat:@"%02x",(unsigned int)bytes[i]];
    return [result copy];
}
static BOOL SCILoginUInt(id number,uint64_t limit){
    if(![number isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)number)==CFBooleanGetTypeID())return NO;
    return [number compare:@0]!=NSOrderedAscending&&[number compare:@(limit)]!=NSOrderedDescending&&
        [number isEqualToNumber:@([number unsignedLongLongValue])];
}
static BOOL SCILoginRecordValid(NSDictionary *record,NSString *home,uid_t uid){
    if(![record isKindOfClass:NSDictionary.class]||record.count!=10||![record[@"schema"] isEqual:@1]||
       ![@[@"pendingRemoval",@"removed",@"pendingRestore"] containsObject:record[@"state"]?:@""])return NO;
    NSString *key=record[@"id"],*path=record[@"path"],*bundle=record[@"bundleID"],*digest=record[@"fingerprint"];
    if(![key isKindOfClass:NSString.class]||key.length!=36||![[NSUUID alloc]initWithUUIDString:key]||
       !SCIValidAbsolutePath(path)||![path.stringByDeletingLastPathComponent isEqual:[home stringByAppendingPathComponent:@"Applications"]]||
       ![path.pathExtension.lowercaseString isEqual:@"app"]||![bundle isKindOfClass:NSString.class]||
       !bundle.length||bundle.length>192||[bundle.lowercaseString hasPrefix:@"com.apple."]||
       [bundle rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"].invertedSet].location!=NSNotFound||
       ![digest isKindOfClass:NSString.class]||digest.length!=64||
       [digest rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"].invertedSet].location!=NSNotFound||
       !SCILoginUInt(record[@"device"],UINT64_MAX)||!SCILoginUInt(record[@"inode"],UINT64_MAX)||
       ![record[@"inode"] unsignedLongLongValue]||!SCILoginUInt(record[@"owner"],UINT32_MAX)||
       [record[@"owner"] unsignedLongLongValue]!=(uint64_t)uid||
       !SCILoginUInt(record[@"removedAt"],UINT64_C(4102444800))||![record[@"removedAt"] unsignedLongLongValue])return NO;
    return YES;
}
static NSArray *SCILoginRecoveryValidate(id raw,NSString *home,uid_t uid){
    if(!home.length||uid==0)return nil;
    if(!raw)return @[];
    if(![raw isKindOfClass:NSArray.class]||[raw count]>SCILoginRecoveryLimit)return nil;
    NSMutableSet *ids=[NSMutableSet set],*paths=[NSMutableSet set];
    for(id item in raw){
        if(!SCILoginRecordValid(item,home,uid))return nil;
        NSString *key=item[@"id"],*path=[item[@"path"] precomposedStringWithCanonicalMapping].lowercaseString;
        if([ids containsObject:key.lowercaseString]||[paths containsObject:path])return nil;
        [ids addObject:key.lowercaseString];[paths addObject:path];
    }
    return [raw copy];
}
// NSUserDefaults persists the bounded journal in the app's local preference
// domain. A pending marker is committed before the OS call. Interrupted or
// ambiguous operations never automatically repeat; the UI points to the OS.
static NSArray *SCILoginRecoveryRead(NSString *home){
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    if(![defaults synchronize])return nil;
    return SCILoginRecoveryValidate([defaults objectForKey:SCILoginRecoveryKey],home,geteuid());
}
static BOOL SCILoginRecoveryWrite(NSArray *records,NSString *home){
    if(!SCILoginRecoveryValidate(records,home,geteuid()))return NO;
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    [defaults setObject:records forKey:SCILoginRecoveryKey];
    return [defaults synchronize]&&[[defaults objectForKey:SCILoginRecoveryKey] isEqual:records];
}
static NSDictionary *SCILoginRecoveryNewRecord(NSDictionary *target,NSString *digest,NSString *home){
    if(!digest)return nil;
    NSDictionary *record=@{@"schema":@1,@"state":@"pendingRemoval",@"id":NSUUID.UUID.UUIDString,
        @"path":target[@"path"]?:@"",@"bundleID":target[@"bundleID"]?:@"",
        @"device":target[@"inspectionDevice"]?:@0,@"inode":target[@"inspectionInode"]?:@0,
        @"owner":target[@"inspectionOwner"]?:@0,@"fingerprint":digest,@"removedAt":@((uint64_t)NSDate.date.timeIntervalSince1970)};
    return SCILoginRecordValid(record,home,geteuid())?record:nil;
}
static NSArray *SCILoginRecoveryRows(NSString *home,NSArray *protect){
    NSArray *records=nil;
    @synchronized(SCILoginRecoveryKey){records=SCILoginRecoveryRead(home);}
    if(!records)return @[SCIRow(SCL(@"inspection.login.recovery_title"),@"",SCCategoryLogin,
        SCL(@"inspection.login.recovery_unreadable"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
    NSMutableArray *rows=[NSMutableArray array];
    for(NSDictionary *record in records){
        if(SCIProtected(record[@"path"],protect)||SCITokenProtected(@"bundle",record[@"bundleID"],protect))continue;
        BOOL removed=[record[@"state"] isEqual:@"removed"];
        NSMutableDictionary *row=SCIRow([record[@"path"] lastPathComponent],record[@"path"],SCCategoryLogin,
            SCL(removed?@"inspection.login.recovery_detail":@"inspection.login.recovery_pending"),
            SCL(removed?@"inspection.login.recovery_removed":@"inspection.unknown"),SCL(@"inspection.unknown"));
        row[@"loginRecoveryID"]=record[@"id"];row[@"loginRecoveryState"]=record[@"state"];
        row[@"modified"]=[NSDate dateWithTimeIntervalSince1970:[record[@"removedAt"] doubleValue]];
        [rows addObject:[row copy]];
    }
    return [rows copy];
}
static NSArray *SCILoginRecoveryChanged(NSArray *records,NSDictionary *expected,NSString *state,NSString *home,uid_t uid){
    if(!records||!SCILoginRecoveryValidate(records,home,uid))return nil;
    NSUInteger index=[records indexOfObject:expected];if(index==NSNotFound)return nil;
    NSString *previous=expected[@"state"];
    if(state&&!(([previous isEqual:@"pendingRemoval"]&&[state isEqual:@"removed"])||
                ([previous isEqual:@"removed"]&&[state isEqual:@"pendingRestore"])))return nil;
    NSMutableArray *updated=[records mutableCopy];
    if(state){NSMutableDictionary *record=[expected mutableCopy];record[@"state"]=state;updated[index]=[record copy];}
    else [updated removeObjectAtIndex:index];
    return SCILoginRecoveryValidate(updated,home,uid);
}
static BOOL SCILoginRecoveryUpdate(NSDictionary *expected,NSString *state,NSString *home){
    NSArray *updated=SCILoginRecoveryChanged(SCILoginRecoveryRead(home),expected,state,home,geteuid());
    return updated&&SCILoginRecoveryWrite(updated,home);
}
BOOL SCInspectionForgetLoginRecoveryRecord(NSDictionary *row,NSArray<NSString *> *protections){
    if(![row[@"category"] isEqual:SCCategoryLogin]||![row[@"loginRecoveryID"] isKindOfClass:NSString.class])return NO;
    NSString *home=SCIHome(nil);if(!home)return NO;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return NO;
    @synchronized(SCILoginRecoveryKey){
        for(NSDictionary *r in SCILoginRecoveryRead(home))
            if([r[@"id"] isEqual:row[@"loginRecoveryID"]]&&[r[@"path"] isEqual:row[@"path"]]&&
               [r[@"state"] isEqual:row[@"loginRecoveryState"]]&&!SCIProtected(r[@"path"],protect)&&
               !SCITokenProtected(@"bundle",r[@"bundleID"],protect))return SCILoginRecoveryUpdate(r,nil,home);
        return NO;
    }
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
BOOL SCInspectionRemoveConfirmedLoginItem(NSDictionary *row,NSArray<NSString *> *protections,SCInspectionProtectionRead readFresh){
    if(!readFresh||![row[@"category"] isEqual:SCCategoryLogin]||![row[@"loginItemID"] isKindOfClass:NSNumber.class]||
       ![row[@"loginSeed"] isKindOfClass:NSNumber.class]||![row[@"loginTarget"] isKindOfClass:NSDictionary.class])return NO;
    NSString *home=SCIHome(nil);if(!home)return NO;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return NO;
    NSDictionary *target=row[@"loginTarget"];
    SCCancellationToken *token=[SCCancellationToken new];
    @synchronized(SCILoginRecoveryKey){
        if(!SCManagementAllowsOrdinaryMigration(token))return NO;
        NSDictionary *fingerprint=SCInspectionUserAppFingerprint(target,protections,token);
        NSString *digest=SCILoginFingerprintDigest(fingerprint);
        if(!digest)return NO;
        NSArray *records=SCILoginRecoveryRead(home);if(!records||records.count>=SCILoginRecoveryLimit)return NO;
        NSDictionary *record=SCILoginRecoveryNewRecord(target,digest,home);if(!record)return NO;
        // Validate before changing the OS. Refuse duplicate/stale journal entries.
        NSArray *pending=[records arrayByAddingObject:record];
        if(!SCILoginRecoveryValidate(pending,home,geteuid()))return NO;
        LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
        if(!list)return NO;
        UInt32 seed=0;CFArrayRef items=LSSharedFileListCopySnapshot(list,&seed);
        BOOL ok=NO;
        if(items&&seed==[row[@"loginSeed"] unsignedIntValue]&&CFArrayGetCount(items)<=(CFIndex)SCIMaxEntries){
            LSSharedFileListItemRef match=NULL;
            for(CFIndex i=0;i<CFArrayGetCount(items);i++){
                LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(items,i);
                if(LSSharedFileListItemGetID(item)==[row[@"loginItemID"] unsignedIntValue]){
                    if(match){match=NULL;break;}match=item;
                }
            }
            if(match){
                CFURLRef resolved=LSSharedFileListItemCopyResolvedURL(match,kLSSharedFileListNoUserInteraction|kLSSharedFileListDoNotMountVolumes,NULL);
                NSURL *url=resolved?CFBridgingRelease(resolved):nil;
                NSDictionary *fresh=url.isFileURL?SCIUserAppRow(url.path,home,protect,token):nil;
                if(fresh&&[fresh[@"path"] isEqual:target[@"path"]]&&[fresh[@"bundleID"] isEqual:target[@"bundleID"]]&&
                   [fresh[@"inspectionInode"] isEqual:target[@"inspectionInode"]]&&[fresh[@"inspectionDevice"] isEqual:target[@"inspectionDevice"]]&&
                   [SCInspectionUserAppFingerprint(fresh,protections,token) isEqual:fingerprint]&&SCILoginRecoveryWrite(pending,home)){
                    // Use exact retained item from a fresh same-seed list.
                    // Persist pending marker first; uncertainty stays pending.
                    BOOL managementClear=SCManagementAllowsOrdinaryMigration(token);
                    UInt32 currentSeed=0;CFArrayRef current=LSSharedFileListCopySnapshot(list,&currentSeed);
                    BOOL stable=current&&currentSeed==seed;if(current)CFRelease(current);
                    if(managementClear&&stable&&[readFresh() isEqual:protections]){
                        ok=LSSharedFileListItemRemove(list,match)==noErr;
                        if(ok){
                            CFArrayRef after=LSSharedFileListCopySnapshot(list,NULL);
                            ok=after&&CFArrayGetCount(after)<=(CFIndex)SCIMaxEntries;
                            if(after){for(CFIndex i=0;ok&&i<CFArrayGetCount(after);i++){
                                LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(after,i);
                                if(LSSharedFileListItemGetID(item)==[row[@"loginItemID"] unsignedIntValue])ok=NO;
                            }CFRelease(after);}
                        }
                    }
                    if(ok)ok=SCILoginRecoveryUpdate(record,@"removed",home);
                }
            }
        }
        if(items)CFRelease(items);CFRelease(list);return ok;
    }
}
// Strictly verify duplicate membership using resolved file URLs with no
// interaction or mounting. Unknown/non-file targets prevent mutation. The
// public API is not an atomic compare-and-insert; verify afterwards, never
// retry automatically, never attempt to undo somebody else's entry.
static BOOL SCILoginSamePath(NSString *a,NSString *b){
    return SCIValidAbsolutePath(a)&&SCIValidAbsolutePath(b)&&SCIUnder(a,b)&&SCIUnder(b,a);
}
static BOOL SCILoginCountCandidate(NSString *candidate,NSString *target,UInt32 identifier,NSUInteger *matching,UInt32 *matchedID){
    if(!identifier||!SCIValidAbsolutePath(candidate))return NO;
    if(SCILoginSamePath(candidate,target)){(*matching)++;*matchedID=identifier;}
    return YES;
}
static BOOL SCILoginSnapshotCount(CFArrayRef items,NSString *path,NSUInteger *matching,UInt32 *matchedID){
    if(!items||CFArrayGetCount(items)>(CFIndex)SCIMaxEntries)return NO;
    *matching=0;*matchedID=0;
    for(CFIndex i=0;i<CFArrayGetCount(items);i++){
        LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(items,i);
        if(!item)return NO;
        CFURLRef ref=LSSharedFileListItemCopyResolvedURL(item,kLSSharedFileListNoUserInteraction|kLSSharedFileListDoNotMountVolumes,NULL);
        NSURL *url=ref?CFBridgingRelease(ref):nil;
        if(!url.isFileURL||!SCILoginCountCandidate(url.path,path,LSSharedFileListItemGetID(item),matching,matchedID))return NO;
    }
    return YES;
}
NSString *SCInspectionRestoreConfirmedLoginItem(NSDictionary *row,NSArray<NSString *> *protections,SCInspectionProtectionRead readFresh){
    NSString *refused=@"inspection.login.restore_refused",*uncertain=@"inspection.login.restore_uncertain";
    if(!readFresh||![row[@"category"] isEqual:SCCategoryLogin]||![row[@"loginRecoveryID"] isKindOfClass:NSString.class])return refused;
    NSString *home=SCIHome(nil);if(!home)return refused;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return refused;
    SCCancellationToken *token=[SCCancellationToken new];
    @synchronized(SCILoginRecoveryKey){
        NSArray *records=SCILoginRecoveryRead(home);NSDictionary *record=nil;
        for(NSDictionary *r in records)if([r[@"id"] isEqual:row[@"loginRecoveryID"]]){record=r;break;}
        if(!record||![record[@"state"] isEqual:@"removed"]||![record[@"path"] isEqual:row[@"path"]]||
           !SCManagementAllowsOrdinaryMigration(token))return refused;
        NSString *path=record[@"path"];
        NSDictionary *target=SCIUserAppRow(path,home,protect,token);
        if(!target||![target[@"bundleID"] isEqual:record[@"bundleID"]]||
           ![target[@"inspectionDevice"] isEqual:record[@"device"]]||![target[@"inspectionInode"] isEqual:record[@"inode"]]||
           ![target[@"inspectionOwner"] isEqual:record[@"owner"]])return refused;
        NSDictionary *fingerprint=SCInspectionUserAppFingerprint(target,protections,token);
        if(![SCILoginFingerprintDigest(fingerprint) isEqual:record[@"fingerprint"]])return refused;
        LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
        if(!list)return refused;
        UInt32 seed=0,matchedID=0;NSUInteger matches=0;
        CFArrayRef items=LSSharedFileListCopySnapshot(list,&seed);
        BOOL known=SCILoginSnapshotCount(items,path,&matches,&matchedID);if(items)CFRelease(items);
        NSString *outcome=refused;
        if(known&&matches==0&&[SCInspectionUserAppFingerprint(target,protections,token) isEqual:fingerprint]&&
           SCILoginRecoveryUpdate(record,@"pendingRestore",home)){
            NSMutableDictionary *pending=[record mutableCopy];pending[@"state"]=@"pendingRestore";
            BOOL managementClear=SCManagementAllowsOrdinaryMigration(token);
            UInt32 currentSeed=0;CFArrayRef current=LSSharedFileListCopySnapshot(list,&currentSeed);
            BOOL stable=currentSeed==seed&&SCILoginSnapshotCount(current,path,&matches,&matchedID)&&matches==0;
            if(current)CFRelease(current);
            // Always a visible normal login entry, at end of current list.
            // No hidden state/position is restored; never execute the app now.
            if(managementClear&&stable&&[readFresh() isEqual:protections]){
                NSDictionary *properties=@{(__bridge NSString *)kLSSharedFileListLoginItemHidden:@NO};
                LSSharedFileListItemRef added=LSSharedFileListInsertItemURL(list,kLSSharedFileListItemLast,NULL,NULL,
                    (__bridge CFURLRef)[NSURL fileURLWithPath:path isDirectory:YES],(__bridge CFDictionaryRef)properties,NULL);
                if(added){
                    UInt32 addedID=LSSharedFileListItemGetID(added);
                    CFArrayRef after=LSSharedFileListCopySnapshot(list,NULL);
                    CFTypeRef hidden=LSSharedFileListItemCopyProperty(added,kLSSharedFileListLoginItemHidden);
                    BOOL visible=!hidden||(CFGetTypeID(hidden)==CFBooleanGetTypeID()&&!CFBooleanGetValue((CFBooleanRef)hidden));
                    if(hidden)CFRelease(hidden);
                    BOOL verified=visible&&addedID&&SCILoginSnapshotCount(after,path,&matches,&matchedID)&&matches==1&&matchedID==addedID;
                    if(after)CFRelease(after);CFRelease(added);
                    if(verified&&SCILoginRecoveryUpdate(pending,nil,home))outcome=@"inspection.login.restore_done";
                    else outcome=uncertain;
                }else outcome=uncertain;
            }else outcome=uncertain;
        }
        CFRelease(list);return outcome;
    }
}
#pragma clang diagnostic pop
