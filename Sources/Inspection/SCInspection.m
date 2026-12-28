#import "SCProtectionMatch.h"
#import "SCInspection.h"
#import "SCLanguage.h"
#import <AppKit/AppKit.h>
#import <CoreServices/CoreServices.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <IOKit/IOKitLib.h>
#import <Security/Security.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <sys/stat.h>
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

// Scope is independent of cleanup eligibility. Never interpret plist data as
// commands; never open arbitrary targets or follow symbolic links. Only app
// bundle metadata and user LaunchAgent plist content are read. File counts are
// bounded logical sizes. All observations may become stale.
static const NSUInteger SCIMaxEntries=10000;
static const NSUInteger SCIMaxFileBytes=1024*1024;
static const NSUInteger SCIMaxAppEntries=16000;
static const NSUInteger SCIMaxTotalAppEntries=120000;
static const NSUInteger SCIMaxDepth=24;

typedef void (^SCIIssue)(NSString *);
static void SCIReport(SCIIssue issue, NSString *message) { if(issue) issue(message); }
static NSString *SCIError(NSString *path, NSString *action, int e) {
    NSString *reason=[NSString stringWithUTF8String:strerror(e)] ?: SCL(@"未知系统错误",@"Unknown system error");
    return [NSString stringWithFormat:@"%@：%@（%@，errno=%d）", path,action,reason,e];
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
    for(NSString *p in protections) if(SCExtraProtectionMatches(path,p)||([p hasPrefix:@"/"]&&SCIUnder(path,p))) return YES;
    return NO;
}
static BOOL SCITokenProtected(NSString *type,NSString *value,NSArray<NSString *> *protections) {
    if(![value isKindOfClass:[NSString class]]||!value.length)return NO;
    NSString *tok=[NSString stringWithFormat:@"%@:%@",type,value];
    for(NSString *p in protections)if([p caseInsensitiveCompare:tok]==NSOrderedSame)return YES;
    return NO;
}
static NSString *SCIHome(SCIIssue issue) {
    uid_t u=geteuid(); if(u==0 || getuid()!=u) { SCIReport(issue,SCL(@"拒绝以 root 或提升的身份执行用户检查。",@"User inspection cannot run as root or with elevated privileges.")); return nil; }
    long n=sysconf(_SC_GETPW_R_SIZE_MAX); size_t cap=n>0?(size_t)n:16384;
    if(cap>1024*1024) cap=1024*1024;
    char *buf=malloc(cap); if(!buf) { SCIReport(issue,SCL(@"无法分配用户目录查询缓冲区。",@"Unable to allocate the home directory lookup buffer.")); return nil; }
    struct passwd pw, *out=NULL;
    int result=getpwuid_r(u,&pw,buf,cap,&out);
    NSString *home=(result==0&&out&&out->pw_dir)?[[NSString alloc] initWithUTF8String:out->pw_dir]:nil;
    free(buf);
    NSArray *parts=home.pathComponents;
    if(parts.count!=3 || ![parts[0] isEqualToString:@"/"] || ![parts[1] isEqualToString:@"Users"] || !SCIComponent(parts[2]) || ![home isEqualToString:[NSString pathWithComponents:parts]]) {
        SCIReport(issue,SCL(@"无法确认固定本地用户目录（仅允许 /Users/当前用户）；不检查其他位置。",@"Cannot verify the local home directory under /Users; other locations will not be inspected.")); return nil;
    }
    return home;
}
static NSArray<NSString *> *SCIPolicy(NSArray<NSString *> *protections, NSString *home, SCIIssue issue) {
    if(![protections isKindOfClass:[NSArray class]]) { SCIReport(issue,SCL(@"保护名单不可用，已停止检查。",@"Protection list unavailable; inspection stopped."));return nil; }
    NSMutableArray<NSString *> *resolved=[NSMutableArray array];
    for(id v in protections) {
        if(![v isKindOfClass:[NSString class]]) { SCIReport(issue,SCL(@"保护名单包含无法解释的条目，已停止检查。",@"Protection list contains an invalid entry; inspection stopped."));return nil; }
        NSString *p=v;
        NSString *lower=p.lowercaseString;
        if(SCExtraProtectionValid(p)){[resolved addObject:p];continue;}
        if([lower hasPrefix:@"bundle:"]||[lower hasPrefix:@"rule:"]||[lower hasPrefix:@"ext:"]){
            NSString *part=[p substringFromIndex:[p rangeOfString:@":"].location+1];
            if(!SCIComponent(part)||[part rangeOfCharacterFromSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].location!=NSNotFound){SCIReport(issue,SCL(@"保护名单包含无效的应用/规则 ID，已停止检查。",@"Protection list contains an invalid identifier; inspection stopped."));return nil;}
            [resolved addObject:p];continue;
        }
        if([p hasPrefix:@"~/"]) p=[home stringByAppendingString:[p substringFromIndex:1]];
        if([p isEqualToString:@"~"]) p=home;
        if(![p hasPrefix:@"/"]) { SCIReport(issue,SCL(@"保护名单必须是绝对路径，已停止检查。",@"Protection paths must be absolute; inspection stopped."));return nil; }
        // Preserve semantics; reject traversal syntax rather than standardize
        // an untrusted path. Redundant slashes/trailing slash are harmless.
        NSArray *raw=[p componentsSeparatedByString:@"/"];
        for(NSString *part in raw) if(part.length&&!SCIComponent(part)) { SCIReport(issue,SCL(@"保护名单包含非法路径组件，已停止检查。",@"Protection list contains an invalid path component; inspection stopped."));return nil; }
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
        SCIReport(issue,[NSString stringWithFormat:SCL(@"无法核验目录身份及内置卷来源：%@",@"Cannot verify directory identity and internal volume: %@"),displayPath]);return NO;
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
        SCIReport(issue,[NSString stringWithFormat:SCL(@"目录并非已确认的内置卷，或卷/身份已变化：%@",@"Internal volume or directory identity cannot be verified: %@"),displayPath]);return NO;
    }
    return YES;
}
static int SCIOpenDirectoryChild(int parent,NSString *part,NSString *path,NSArray<NSString *> *protections,BOOL sameDevice,SCIIssue issue,BOOL missingOK) {
    if(!SCIComponent(part)||SCIProtected(path,protections)) { SCIReport(issue,[NSString stringWithFormat:SCL(@"已跳过保护或不明确目录：%@",@"Skipped protected or ambiguous directory: %@"),path]);return -1; }
    struct stat p,b,a,again; struct statfs parentMount,childMount; const char *name=part.fileSystemRepresentation;
    if(fstat(parent,&p)!=0) {SCIReport(issue,SCIError(path,SCL(@"父目录身份读取失败",@"Cannot read parent directory identity"),errno));return -1;}
    if(fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)!=0){int e=errno;if(!(missingOK&&e==ENOENT))SCIReport(issue,SCIError(path,SCL(@"目录检查失败",@"Cannot inspect directory"),e));return -1;}
    if(!SCIDirectoryPermissions(path,&b,geteuid())|| (sameDevice&&b.st_dev!=p.st_dev)) {SCIReport(issue,[NSString stringWithFormat:SCL(@"已跳过符号链接、不安全权限、非目录或跨卷目录：%@",@"Skipped symlink, unsafe permissions, non-directory or cross-volume directory: %@"),path]);return -1;}
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0){SCIReport(issue,SCIError(path,SCL(@"打开目录失败",@"Cannot open directory"),errno));return -1;}
    if(fstat(fd,&a)!=0||fstatat(parent,name,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameIdentity(&b,&a)||!SCISameIdentity(&again,&a)||!SCIDirectoryPermissions(path,&a,geteuid())||
        !SCIDirectoryPermissions(path,&again,geteuid())||!SCIAllowedVolume(fd,&childMount)||
        (sameDevice&&(!SCIAllowedVolume(parent,&parentMount)||!SCISameMount(&parentMount,&childMount)))) {
        close(fd);SCIReport(issue,[NSString stringWithFormat:SCL(@"目录身份/卷来源不可确认：%@",@"Cannot verify directory identity or volume: %@"),path]);return -1;
    }
    return fd;
}
static int SCIOpenRoot(NSString *path,NSArray<NSString *> *protections,SCIIssue issue,BOOL missingOK) {
    if(!path||SCIProtected(path,protections)) {SCIReport(issue,SCL(@"检查根目录受保护或不可用。",@"Inspection root is protected or unavailable."));return -1;}
    NSArray<NSString *> *parts=path.pathComponents;
    if(parts.count<2 || ![parts[0] isEqualToString:@"/"]) return -1;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0){SCIReport(issue,SCIError(@"/",SCL(@"打开文件系统根失败",@"Cannot open filesystem root"),errno));return -1;}
    struct stat rootStat;
    if(fstat(fd,&rootStat)!=0||!SCIDirectoryPermissions(@"/",&rootStat,geteuid())||!SCIPhysicalInternal(fd,@"/",issue)){
        close(fd);SCIReport(issue,SCL(@"根目录所有者、权限或内置卷来源无法确认。",@"Cannot verify root directory ownership, permissions or internal volume."));return -1;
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
    if(!SCIComponent(name)||SCIProtected(path,protections)){SCIReport(issue,[NSString stringWithFormat:SCL(@"已跳过保护或不明确文件：%@",@"Skipped protected or ambiguous file: %@"),path]);return -1;}
    struct stat p,b,a,again;struct statfs parentMount,childMount;const char *raw=name.fileSystemRepresentation;
    if(fstat(parent,&p)!=0||fstatat(parent,raw,&b,AT_SYMLINK_NOFOLLOW)!=0) {SCIReport(issue,SCIError(path,SCL(@"读取文件元数据失败",@"Cannot read file metadata"),errno));return -1;}
    if(!S_ISREG(b.st_mode)||b.st_nlink!=1||b.st_dev!=p.st_dev||b.st_size<0){SCIReport(issue,[NSString stringWithFormat:SCL(@"已跳过非独立普通文件或跨卷项：%@",@"Skipped non-regular, linked or cross-volume item: %@"),path]);return -1;}
    // Nonblocking avoids waiting on a FIFO if the same UID swaps the name.
    // Revalidation is not atomic with open; ordinary local users cannot create
    // device nodes. This inspection makes no mutation or execution calls.
    int fd=openat(parent,raw,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0){SCIReport(issue,SCIError(path,SCL(@"读取文件失败",@"Cannot read file"),errno));return -1;}
    if(fstat(fd,&a)!=0||fstatat(parent,raw,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameSnapshot(&a,&b)||!SCISameSnapshot(&a,&again)||!SCIAllowedVolume(fd,&childMount)||
        !SCIAllowedVolume(parent,&parentMount)||!SCISameMount(&parentMount,&childMount)){
        close(fd);SCIReport(issue,[NSString stringWithFormat:SCL(@"文件身份/卷发生变化：%@",@"File identity or volume changed: %@"),path]);return -1;
    }
    if(saved)*saved=a;return fd;
}
static NSData *SCIRead(int parent,NSString *name,NSString *path,NSArray<NSString *> *protections,NSUInteger limit,BOOL prefix,SCCancellationToken *token,SCIIssue issue,struct stat *metadata) {
    if(token.isCancelled)return nil;
    struct stat saved,after,again;
    int fd=SCIOpenRegular(parent,name,path,protections,&saved,issue);if(fd<0)return nil;
    if(!prefix&&(uint64_t)saved.st_size>limit){close(fd);SCIReport(issue,[NSString stringWithFormat:SCL(@"文件超出元数据读取上限：%@",@"File exceeds the metadata read limit: %@"),path]);return nil;}
    size_t wanted=(size_t)MIN((uint64_t)saved.st_size,(uint64_t)limit);
    NSMutableData *data=[NSMutableData dataWithLength:wanted];
    size_t done=0;BOOL success=YES;
    while(done<wanted&&!token.isCancelled){ssize_t n=read(fd,(char *)data.mutableBytes+done,wanted-done);if(n<0&&errno==EINTR)continue;if(n<=0){success=NO;break;}done+=(size_t)n;}
    if(token.isCancelled||done!=wanted||fstat(fd,&after)!=0||fstatat(parent,name.fileSystemRepresentation,&again,AT_SYMLINK_NOFOLLOW)!=0||!SCISameSnapshot(&saved,&after)||!SCISameSnapshot(&saved,&again))success=NO;
    if(close(fd)!=0)success=NO;
    if(!success){if(!token.isCancelled)SCIReport(issue,[NSString stringWithFormat:SCL(@"读取期间文件发生变化或 I/O 失败：%@",@"File changed during reading or an I/O error occurred: %@"),path]);return nil;}
    if(metadata)*metadata=saved;return [data copy];
}
static NSDictionary *SCIPlist(int parent,NSString *name,NSString *path,NSArray<NSString *> *protections,SCCancellationToken *token,SCIIssue issue,struct stat *metadata) {
    NSData *data=SCIRead(parent,name,path,protections,SCIMaxFileBytes,NO,token,issue,metadata);
    if(!data)return nil;
    NSError *error=nil;
    id obj=[NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:&error];
    if(![obj isKindOfClass:[NSDictionary class]]){SCIReport(issue,[NSString stringWithFormat:SCL(@"元数据不是可解析的字典 plist：%@",@"Metadata is not a readable dictionary plist: %@"),path]);return nil;}
    return obj;
}
static NSString *SCIText(id obj) {
    if(![obj isKindOfClass:[NSString class]] || ![obj length])return @"未知";
    NSString *s=obj;
    if(s.length>512)s=[[s substringToIndex:512]stringByAppendingString:@"…"];
    return [[s componentsSeparatedByCharactersInSet:NSCharacterSet.controlCharacterSet] componentsJoinedByString:@" "];
}
static NSMutableDictionary *SCIRow(NSString *name,NSString *path,NSString *category,NSString *detail,NSString *status,NSString *risk) {
    return [@{@"name":name?:@"未知",@"path":path?:@"",@"category":category,@"detail":detail,@"status":status,@"risk":risk} mutableCopy];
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
    NSMutableArray *a=[NSMutableArray array];if(bits&SCIIntel64)[a addObject:SCL(@"Intel 64 位",@"Intel 64-bit")];if(bits&SCIARM64)[a addObject:SCL(@"ARM 64 位",@"ARM 64-bit")];if(bits&SCIIntel32)[a addObject:SCL(@"Intel 32 位",@"Intel 32-bit")];if(bits&SCIOther)[a addObject:SCL(@"其他",@"Other")];
    if(!a.count)return SCL(@"未知",@"Unknown");
    return bits==(SCIIntel64|SCIARM64)?SCL(@"Universal（Intel 64 位、ARM 64 位）",@"Universal (Intel 64-bit, ARM 64-bit)"):[a componentsJoinedByString:@" / "];
}
static NSString *SCICompatibility(unsigned bits,NSString *minimum,unsigned native,NSOperatingSystemVersion current) {
    if(!bits || !(native==SCIIntel64 || native==SCIARM64))return SCL(@"兼容性未知",@"Compatibility unknown");
    if(!(bits&native))return native==SCIARM64 && (bits&SCIIntel64)?SCL(@"无原生 ARM 架构；Intel 版本可能需要 Rosetta，未验证。",@"No native ARM architecture; Intel version may require Rosetta, which was not verified."):SCL(@"未发现本机架构；不兼容。",@"Native architecture not found; incompatible.");
    if(![minimum isKindOfClass:NSString.class])return SCL(@"存在本机架构；最低系统版本未知。",@"Native architecture present; minimum system version unknown.");
    NSArray<NSString *> *v=[minimum componentsSeparatedByString:@"."];
    if(v.count==0||v.count>3)return SCL(@"最低系统版本未知。",@"Minimum system version unknown.");
    NSInteger nums[3]={0};NSCharacterSet *bad=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    for(NSUInteger i=0;i<v.count;i++){
        if(!v[i].length||v[i].length>5||[v[i] rangeOfCharacterFromSet:bad].location!=NSNotFound)return SCL(@"最低系统版本未知。",@"Minimum system version unknown.");
        nums[i]=v[i].integerValue;
    }
    BOOL higher=nums[0]>current.majorVersion||(nums[0]==current.majorVersion&&(nums[1]>current.minorVersion||(nums[1]==current.minorVersion&&nums[2]>current.patchVersion)));
    return higher?SCL(@"声明的最低系统版本高于当前系统。",@"Declared minimum system version exceeds the current system."):SCL(@"本机架构及声明的最低系统版本符合当前系统；未运行验证。",@"Native architecture and declared minimum match the current system; not tested by running.");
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
    if(!same)SCIReport(issue,[NSString stringWithFormat:SCL(@"检查根目录绑定已变化：%@",@"Inspection root binding changed: %@"),path]);
    return same;
}
static DIR *SCIStream(int fd,NSString *path,SCIIssue issue) {
    int streamFD=openat(fd,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(streamFD<0){SCIReport(issue,SCIError(path,SCL(@"打开目录流失败",@"Cannot open directory stream"),errno));return NULL;}
    DIR *d=fdopendir(streamFD);
    if(!d){int e=errno;close(streamFD);SCIReport(issue,SCIError(path,SCL(@"创建目录流失败",@"Cannot create directory stream"),e));}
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
    if(!SCIComponent(executable)){SCIReport(issue,[NSString stringWithFormat:SCL(@"启动文件名称不可确认：%@",@"Cannot verify executable name: %@"),contentsPath]);return 0;}
    NSString *mp=[contentsPath stringByAppendingPathComponent:@"MacOS"];
    int macOS=SCIOpenDirectoryChild(contents,@"MacOS",mp,protect,YES,issue,NO);if(macOS<0)return 0;
    struct stat st={0};NSString *ep=[mp stringByAppendingPathComponent:executable];
    NSData *data=SCIRead(macOS,executable,ep,protect,4096,YES,token,issue,&st);
    BOOL bound=SCIBinding(contents,@"MacOS",macOS);
    if(close(macOS)!=0)bound=NO;
    if(!bound){SCIReport(issue,[NSString stringWithFormat:SCL(@"可执行文件目录身份变化：%@",@"Executable directory identity changed: %@"),mp]);return 0;}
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
            if(!name){SCIReport(issue,[NSString stringWithFormat:SCL(@"无法解释目录项名称，已跳过：%@",@"Skipped an invalid directory entry name: %@"),root]);*complete=NO;continue;}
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
                    close(contents);close(bundle);*complete=NO;SCIReport(issue,SCL(@"已跳过受保护的应用。",@"Skipped protected application."));continue;
                }
                if(info)arch=SCIAppArch(contents,contentsPath,info,protect,token,issue);
                bound=SCIBinding(bundle,@"Contents",contents);
                if(close(contents)!=0)bound=NO;
            }
            if(!info)*complete=NO;
            if(token.isCancelled){close(bundle);break;}
            if(!bound||!SCIBinding(rootFD,name,bundle)||!SCIRootStable(rootFD,root,protect,issue)){close(bundle);*complete=NO;SCIReport(issue,SCL(@"应用目录身份变化，已跳过观察。",@"Application directory identity changed; skipped."));continue;}
            SCISize size={.global=totalEntries};
            SCISizeTree(bundle,path,protect,0,&size,token);
            if(!SCIBinding(rootFD,name,bundle)||!SCIRootStable(rootFD,root,protect,issue)){close(bundle);*complete=NO;SCIReport(issue,SCL(@"应用目录身份变化，已跳过观察。",@"Application directory identity changed; skipped."));continue;}
            if(close(bundle)!=0){SCIReport(issue,SCL(@"关闭应用目录失败。",@"Cannot close application directory."));*complete=NO;continue;}
            if(token.isCancelled)break;
            NSString *bid=SCIText(info[@"CFBundleIdentifier"]), *version=SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]);
            NSDictionary *archMinimum=[info[@"LSMinimumSystemVersionByArchitecture"] isKindOfClass:[NSDictionary class]]?info[@"LSMinimumSystemVersionByArchitecture"]:nil;
            NSString *minVersion=SCIText(info[@"LSMinimumSystemVersion"]);
            NSString *intelMinimum=SCIText(archMinimum[@"x86_64"]?:info[@"LSMinimumSystemVersion"]);
            NSString *armMinimum=SCIText(archMinimum[@"arm64"]?:info[@"LSMinimumSystemVersion"]);
            NSString *display=SCIText(info[@"CFBundleDisplayName"]?:info[@"CFBundleName"]?:name.stringByDeletingPathExtension);
            BOOL observedRunning=NO;
            for(NSDictionary *a in runningMetadata) if([a[@"path"] isEqualToString:path]||(![bid isEqual:@"未知"]&&[a[@"bundle"] isEqualToString:bid])){observedRunning=YES;break;}
            NSString *runningText=observedRunning?SCL(@"系统应用列表中发现运行实例",@"A running instance appears in the system application list"):SCL(@"未观察到运行实例；后台状态未知",@"No running instance observed; background state is unknown");
            NSString *detail=[NSString stringWithFormat:SCL(@"Bundle ID: %@；版本: %@；架构: %@；最低系统: %@；%@；%@；%@",@"Bundle ID: %@; version: %@; architecture: %@; minimum system: %@; %@; %@; %@"),SCText(bid),SCText(version),SCIArchText(arch),SCText(minVersion),[NSString stringWithFormat:SCL(@"Intel 最低 %@；ARM 最低 %@",@"Intel minimum %@; ARM minimum %@"),SCText(intelMinimum),SCText(armMinimum)],runningText,size.partial?SCL(@"逻辑大小仅统计已确认普通文件（不完整）",@"Logical size counts verified regular files only (incomplete)"):SCL(@"逻辑大小统计（非可释放空间）",@"Logical size (not reclaimable space)")];
            unsigned native=SCINativeArchitecture();NSString *nativeMinimum=native==SCIARM64?armMinimum:intelMinimum;
            detail=[detail stringByAppendingFormat:@"；%@",SCICompatibility(arch,nativeMinimum,native,NSProcessInfo.processInfo.operatingSystemVersion)];
            NSMutableDictionary *row=SCIRow(display,path,@"应用",detail,@"只读",@"未知");
            row[@"bundleID"]=bid;row[@"version"]=version;row[@"bytes"]=@(size.total);
            NSDate *lastAccess=nil;[[NSURL fileURLWithPath:path] getResourceValue:&lastAccess forKey:NSURLContentAccessDateKey error:NULL];
            if([lastAccess isKindOfClass:NSDate.class]){row[@"lastAccess"]=lastAccess;row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCL(@"；文件最近访问：%@（不代表应用使用时间）",@"; filesystem last access: %@ (not necessarily app use)"),lastAccess];}
            else row[@"detail"]=[row[@"detail"] stringByAppendingString:SCL(@"；最近使用时间未知",@"; last use unknown")];
            SCIRecordIdentity(row,&bundleStat);[rows addObject:row];
        }
    }
    if(err){*complete=NO;SCIReport(issue,SCIError(root,SCL(@"枚举失败",@"Enumeration failed"),err));}
    if(count>=SCIMaxEntries){*complete=NO;SCIReport(issue,SCL(@"应用枚举达到条目上限。",@"Application enumeration reached its entry limit."));}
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
                NSString *detail=[NSString stringWithFormat:SCL(@"已知规则 %@；固定应用目录中未发现 %@。%@；可能仍安装于其他位置，不能据此认定已卸载。只读，不检查应用数据。",@"Known rule %@; %@ not found in the standard application folders. %@; it may be installed elsewhere. Read only; application data is not inspected."),rule,bid,appsComplete?SCL(@"可见目录有限",@"Visible folders are limited"):SCL(@"应用清单不完整",@"Application inventory is incomplete")];
                NSMutableDictionary *row=SCIRow(name,path,@"疑似残留",detail,@"疑似残留（只读）",@"未知");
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
                row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCL(@"；同 Bundle ID 缓存：%llu 字节%@（名称匹配，仅供复核）",@"; exact Bundle ID cache: %llu bytes%@ (name match, review required)"),(unsigned long long)size.total,size.partial?SCL(@"，不完整",@", incomplete"):@""];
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
static NSArray *SCIAppAssociations(NSString *home,NSArray *apps,SCCancellationToken *token,SCIIssue issue){
    NSMutableDictionary *ids=[NSMutableDictionary dictionary];for(NSDictionary *app in apps){NSString *bid=app[@"bundleID"];if(SCIReverseDomain(bid))ids[bid]=app[@"name"]?:bid;}
    NSMutableArray *rows=[NSMutableArray array];NSUInteger count=0;
    for(NSString *relative in @[@"Library/Caches",@"Library/Application Support",@"Library/Containers",@"Library/Preferences",@"Library/Logs"]){
        if(token.cancelled)break;NSString *root=[home stringByAppendingPathComponent:relative];
        struct stat st;if(lstat(root.fileSystemRepresentation,&st)||!S_ISDIR(st.st_mode))continue;
        int fd=open(root.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0){SCIReport(issue,SCIError(root,SCL(@"无法查看关联目录",@"Cannot inspect association folder"),errno));continue;}
        DIR *dir=fdopendir(fd);if(!dir){close(fd);continue;}struct dirent *entry;
        while(!token.cancelled&&(entry=readdir(dir))){
            if(++count>SCIMaxEntries)break;NSString *name=SCIName(entry);if(!name)continue;
            NSString *bid=[name.pathExtension.lowercaseString isEqual:@"plist"]?name.stringByDeletingPathExtension:name;
            if(!SCIReverseDomain(bid))continue;
            struct stat item;if(fstatat(dirfd(dir),name.fileSystemRepresentation,&item,AT_SYMLINK_NOFOLLOW)||S_ISLNK(item.st_mode))continue;
            NSString *app=ids[bid],*path=[root stringByAppendingPathComponent:name];
            NSString *detail=app?[NSString stringWithFormat:SCL(@"与 %@ 的 Bundle ID 名称完全匹配；归属未验证。",@"Exact Bundle ID name match for %@; ownership unverified."),app]:SCL(@"未在已检查的应用目录中匹配；可能来自其他位置或系统组件，归属未知。",@"No match in inspected app folders; may belong to an app elsewhere or a system component. Ownership unknown.");
            NSMutableDictionary *row=SCIRow(name,path,app?SCL(@"应用关联",@"App association"):SCL(@"疑似残留",@"Possible leftover"),detail,SCL(@"只读，归属未知",@"Read only; ownership unknown"),SCL(@"未知",@"Unknown"));
            row[@"readOnlyObservation"]=@YES;row[@"bundleID"]=bid;
            if(S_ISREG(item.st_mode)&&item.st_size>=0)row[@"bytes"]=@(item.st_size);
            else row[@"detail"]=[detail stringByAppendingString:SCL(@" 大小未知。",@" Size unknown.")];
            [rows addObject:row];
        }
        closedir(dir);if(count>SCIMaxEntries){SCIReport(issue,SCL(@"关联目录条目达到上限。",@"Association entry limit reached."));break;}
    }return rows;
}
static NSArray<NSDictionary *> *SCIApplications(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSUInteger total=0;BOOL complete=YES;NSMutableArray<NSMutableDictionary *> *tracked=[NSMutableArray array];
    [tracked addObjectsFromArray:SCIApps(@"/Applications",protect,token,issue,&total,&complete)];
    if(!token.isCancelled)[tracked addObjectsFromArray:SCIApps([home stringByAppendingPathComponent:@"Applications"],protect,token,issue,&total,&complete)];
    if(!token.cancelled)SCIAssociateCaches(tracked,home,protect,token,&total);
    NSMutableDictionary<NSString *,NSNumber *> *counts=[NSMutableDictionary dictionary];NSMutableSet *ids=[NSMutableSet set];
    for(NSDictionary *row in tracked){
        NSString *idstr=[row[@"bundleID"] lowercaseString];if([idstr isEqual:@"未知"]||!idstr.length)continue;
        counts[idstr]=@([counts[idstr] unsignedIntegerValue]+1);[ids addObject:idstr];
    }
    for(NSMutableDictionary *row in tracked){
        if([counts[[row[@"bundleID"] lowercaseString]] unsignedIntegerValue]>1){
            row[@"detail"]=[row[@"detail"] stringByAppendingString:SCL(@"；同一 Bundle ID 在可见目录中有多个安装位置（只读）",@"; multiple installations with the same bundle ID are visible (read only)")];
            row[@"status"]=@"可能重复安装（只读）";
        }
    }
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    [rows addObject:SCIRow(@"应用检查范围",@"",@"范围",SCL(@"仅 /Applications 与当前用户 Applications 的直接 .app 包；系统/外置盘/其他位置未扫描，图标与其他元数据不运行应用获取。",@"Only direct .app bundles in /Applications and the current user’s Applications folder are inspected. System, external and other locations are excluded; metadata does not require running apps."),@"只读",@"未知")];
    for(NSDictionary *row in tracked)[rows addObject:[row copy]];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIResidualCandidates(home,protect,ids,complete,token,issue)];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIAppAssociations(home,tracked,token,issue)];
    if(!complete&&!token.isCancelled)SCIReport(issue,SCL(@"[不完整] 未能完整检查所有应用目录。",@"[不完整] Could not fully inspect all application folders."));
    if(total>=SCIMaxTotalAppEntries)SCIReport(issue,SCL(@"[不完整] 应用大小累计枚举达到安全上限，后续大小不完整。",@"[不完整] Application size enumeration reached its safety limit; later sizes are incomplete."));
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
    if(!SCIValidAbsolutePath(target)||SCIProtected(target,protect))return SCL(@"未知（相对、保护或不明确路径）",@"Unknown (relative, protected or ambiguous path)");
    NSString *root=nil;
    for(NSString *candidate in @[@"/Applications",[home stringByAppendingPathComponent:@"Applications"]]){
        if(SCIUnder(target,candidate)&&![target isEqualToString:candidate]){root=candidate;break;}
    }
    if(!root)return SCL(@"未知（不检查允许应用目录以外的目标）",@"Unknown (outside the allowed application folders)");
    NSArray<NSString *> *parts=target.pathComponents;NSUInteger n=root.pathComponents.count;
    if(parts.count<=n||![parts[n].pathExtension.lowercaseString isEqual:@"app"])return SCL(@"未知（目标非已批准应用包内路径）",@"Unknown (target is not inside an approved app)");
    // Restrict even the existence check to an app bundle executable in Contents/MacOS.
    if(parts.count!=n+4||![parts[n+1] isEqual:@"Contents"]||![parts[n+2] isEqual:@"MacOS"])return SCL(@"未知（非应用主可执行目录）",@"Unknown (outside the app executable folder)");
    NSString *parent=target.stringByDeletingLastPathComponent;
    int fd=SCIOpenRoot(parent,protect,nil,NO);if(fd<0)return SCL(@"未知（父目录不能验证或不存在）",@"Unknown (parent directory unavailable or unverified)");
    struct stat before,after;BOOL exists=fstatat(fd,target.lastPathComponent.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW)==0;
    int savedErr=errno;NSString *status=SCL(@"未知",@"Unknown");
    if(!SCIRootStable(fd,parent,protect,nil))status=SCL(@"未知（目录身份变化）",@"Unknown (directory identity changed)");
    else if(!exists&&savedErr==ENOENT)status=SCL(@"未找到",@"Not found");
    else if(exists&&S_ISREG(before.st_mode)&&before.st_nlink==1&&fstat(fd,&after)==0&&before.st_dev==after.st_dev)status=SCL(@"已观察到普通文件（未执行）",@"Regular file observed (not executed)");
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
    if(!value)return SCL(@"未设置",@"Not set");
    if([value isKindOfClass:[NSNumber class]])return [value boolValue]?SCL(@"是",@"Yes"):SCL(@"否",@"No");
    if([value isKindOfClass:[NSDictionary class]])return SCL(@"按条件（仅显示配置）",@"Conditional (configuration only)");
    return SCL(@"未知",@"Unknown");
}
static BOOL SCIReadLaunchAgents(NSMutableArray<NSDictionary *> *rows,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSString *root=[home stringByAppendingPathComponent:@"Library/LaunchAgents"];
    int fd=SCIOpenRoot(root,protect,issue,YES);if(fd<0)return NO;
    DIR *d=SCIStream(fd,root,issue);if(!d){close(fd);return NO;}
    NSUInteger count=0;int err=0;BOOL complete=YES;
    NSMutableArray *local=[NSMutableArray array];
    while(!token.isCancelled&&count<SCIMaxEntries){
        @autoreleasepool{
            errno=0;struct dirent *entry=readdir(d);if(!entry){err=errno;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            count++;
            NSString *name=SCIName(entry);if(!name){SCIReport(issue,SCL(@"启动配置名称不可解释，已跳过。",@"Skipped an invalid startup configuration name."));complete=NO;continue;}
            if(![name.pathExtension.lowercaseString isEqual:@"plist"])continue;
            NSString *path=[root stringByAppendingPathComponent:name];
            if(SCIProtected(path,protect)) {SCIReport(issue,SCL(@"已跳过受保护的启动配置。",@"Skipped protected startup configuration."));complete=NO;continue;}
            if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];break;}
            struct stat st={0};
            NSDictionary *info=SCIPlist(fd,name,path,protect,token,issue,&st);
            if(!info){complete=NO;continue;}
            NSString *label=[info[@"Label"] isKindOfClass:[NSString class]]?info[@"Label"]:nil;
            if(SCITokenProtected(@"bundle",label,protect)||SCITokenProtected(@"bundle",name.stringByDeletingPathExtension,protect)){SCIReport(issue,SCL(@"已跳过受保护应用的启动配置。",@"Skipped startup configuration of a protected app."));complete=NO;continue;}
            NSArray *args=[info[@"ProgramArguments"] isKindOfClass:[NSArray class]]?info[@"ProgramArguments"]:nil;
            NSString *program=[info[@"Program"] isKindOfClass:[NSString class]]?info[@"Program"]:nil;
            if(!program&&args.count&&[args[0] isKindOfClass:[NSString class]])program=args[0];
            NSString *targetBundle=nil;
            NSString *target=SCITargetStatus(program,home,protect,token,&targetBundle);
            id interval=info[@"StartInterval"];
            NSString *intervalText=[interval isKindOfClass:[NSNumber class]]?[NSString stringWithFormat:SCL(@"%@ 秒",@"%@ seconds"),interval]:(interval?SCL(@"未知",@"Unknown"):SCL(@"未设置",@"Not set"));
            // Launch argument arrays can contain credentials. Return count only;
            // don't expose arbitrary strings or resolve commands from PATH.
            BOOL approvedProgram=SCIValidAbsolutePath(program)&&!SCIProtected(program,protect)&&
                (SCIUnder(program,@"/Applications")||SCIUnder(program,[home stringByAppendingPathComponent:@"Applications"]));
            NSString *programText=approvedProgram?SCIText(program):SCL(@"未知／范围外不展示",@"Unknown or outside scope");
            NSString *detail=[NSString stringWithFormat:SCL(@"Label: %@；Program: %@；ProgramArguments: %lu 项（参数值不展示）；RunAtLoad: %@；KeepAlive: %@；StartInterval: %@；目标：%@；加载/运行状态未核验。",@"Label: %@; Program: %@; ProgramArguments: %lu items (values hidden); RunAtLoad: %@; KeepAlive: %@; StartInterval: %@; target: %@; load and running state unverified."),SCText(SCIText(label)),programText,(unsigned long)args.count,SCIOption(info[@"RunAtLoad"]),SCIOption(info[@"KeepAlive"]),intervalText,target];
            if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];break;}
            NSMutableDictionary *row=SCIRow(SCIText(label?:name),path,@"LaunchAgent",detail,@"配置（只读）",@"未知");
            if(targetBundle)row[@"targetBundle"]=targetBundle;
            if(approvedProgram)row[@"targetPath"]=program;
            row[@"bundleID"]=SCIText(label);row[@"bytes"]=@((uint64_t)st.st_size);SCIRecordIdentity(row,&st);[local addObject:[row copy]];
        }
    }
    if(err){complete=NO;SCIReport(issue,SCIError(root,SCL(@"枚举启动配置失败",@"Cannot enumerate startup configurations"),err));}
    if(count>=SCIMaxEntries){complete=NO;SCIReport(issue,SCL(@"启动配置达到条目上限。",@"Startup configuration enumeration reached its entry limit."));}
    if(closedir(d)!=0)complete=NO;
    if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];}
    if(close(fd)!=0)complete=NO;
    if(!token.isCancelled)[rows addObjectsFromArray:local];return complete;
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
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static void SCILoginItems(NSMutableArray<NSDictionary *> *rows,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    // Catalina-compatible public, deprecated interface. Do not resolve target
    // URLs: entries may be private documents, aliases or external disks.
    // Report only display names matching approved visible app names, otherwise
    // generic per-item rows. This is not identity proof or a complete list.
    if(token.isCancelled)return;
    LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
    if(!list){SCIReport(issue,SCL(@"系统未提供旧版登录项列表；请在系统偏好设置中的用户与群组检查。",@"The legacy login item list is unavailable. Check Users & Groups in System Preferences."));[rows addObject:SCIRow(@"登录项",@"",@"登录项",SCL(@"Catalina 兼容接口不可用。请在系统偏好设置 → 用户与群组 → 登录项检查。",@"The Catalina-compatible interface is unavailable. Check System Preferences → Users & Groups → Login Items."),@"未知",@"未知")];return;}
    CFArrayRef snap=LSSharedFileListCopySnapshot(list,NULL);
    CFRelease(list);
    if(!snap){SCIReport(issue,SCL(@"系统登录项快照不可用。",@"The login item snapshot is unavailable."));[rows addObject:SCIRow(@"登录项",@"",@"登录项",SCL(@"无法获取列表；不能判断为空，请通过系统偏好设置检查。",@"The list is unavailable; this does not mean it is empty. Check System Preferences."),@"未知",@"未知")];return;}
    CFIndex count=CFArrayGetCount(snap);
    NSSet<NSString *> *approvedNames=SCILoginApprovedNames(home,protect,token);
    NSString *detail=[NSString stringWithFormat:SCL(@"旧版系统接口观察到 %ld 项；展示系统提供的可读名称，未解析目标或核验启用状态。请在系统偏好设置 → 用户与群组 → 登录项查看完整列表。",@"The legacy system interface reports %ld items. Readable names are shown; targets and enabled state are not verified. See System Preferences → Users & Groups → Login Items for the full list."),(long)count];
    [rows addObject:SCIRow(@"登录项概览",@"",@"登录项",detail,@"部分信息（只读）",@"未知")];
    for(CFIndex i=0;i<count&&i<(CFIndex)SCIMaxEntries&&!token.isCancelled;i++){
        LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(snap,i);
        CFStringRef display=item?LSSharedFileListItemCopyDisplayName(item):NULL;
        NSString *name=display?CFBridgingRelease(display):nil;
        BOOL matched=SCIComponent(name)&&[approvedNames containsObject:SCINormalizedName(name)];
        NSString *title=SCIComponent(name)?SCIText(name):[NSString stringWithFormat:SCL(@"登录项 %ld（目标未核验）",@"Login item %ld (target unverified)"),(long)i+1];
        [rows addObject:SCIRow(title,@"",@"登录项",matched?SCL(@"系统列表名称与可见应用名称匹配；真实目标、身份及运行状态均未知。",@"The name matches a visible application; its actual target, identity and running state are unknown."):SCL(@"名称或目标范围无法可靠确认；为避免披露私有文件，未展示目标。",@"Name or target scope cannot be verified; the target is hidden to avoid exposing private files."),@"部分信息（只读）",@"未知")];
    }
    CFRelease(snap);
    if(count>(CFIndex)SCIMaxEntries)SCIReport(issue,SCL(@"登录项达到条目上限。",@"Login item enumeration reached its entry limit."));
}
#pragma clang diagnostic pop
static NSArray<NSDictionary *> *SCIStartup(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    [rows addObject:SCIRow(@"启动项检查范围",@"",@"范围",SCL(@"仅当前用户 Library/LaunchAgents 与系统提供的旧版登录项快照。不扫描系统启动服务，不运行配置命令，不禁用服务。",@"Inspection covers the current user’s Library/LaunchAgents and the legacy login item snapshot. System services are excluded; configuration commands are not run during inspection."),@"只读",@"未知")];
    SCILoginItems(rows,home,protect,token,issue);
    BOOL complete=SCIReadLaunchAgents(rows,home,protect,token,issue);
    if(!complete&&!token.isCancelled)SCIReport(issue,SCL(@"[不完整] 启动配置未全部核验。",@"[不完整] Startup configurations were not fully verified."));
    if(!complete&&!token.isCancelled)[rows addObject:SCIRow(@"LaunchAgent 覆盖范围",@"",@"范围",SCL(@"当前用户目录可能不存在、受保护、无权限或观察不完整；不等同于没有启动项。",@"The user directory may be missing, protected, inaccessible or incompletely inspected; this does not mean there are no startup items."),@"不完整／未知",@"未知")];
    return [rows copy];
}
static NSString *SCIBytes(uint64_t bytes) {
    if(bytes>(uint64_t)LLONG_MAX)return @"> 8 EiB";
    return [NSByteCountFormatter stringFromByteCount:(long long)bytes countStyle:NSByteCountFormatterCountStyleFile];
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
    if(!enabled.count)return SCL(@"未观察到系统代理启用标志。实际网络路径可能受应用或 VPN 设置影响。",@"No system proxy enable flags observed. Applications or VPNs may use a different network path.");
    return [NSString stringWithFormat:SCL(@"已启用类型：%@。不展示地址、端口、自动配置地址或例外列表。",@"Enabled types: %@. Addresses, ports, automatic configuration URLs and exceptions are hidden."),[enabled componentsJoinedByString:@", "]];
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
    [rows addObject:SCIRow(SCL(@"系统代理概览",@"System proxy overview"),@"",@"系统检查",
        summary?:SCL(@"代理状态不可用或无法解释。",@"Proxy state is unavailable or unrecognized."),summary?@"已观察":@"未知",@"未知")];
    if(token.isCancelled)return;
    NSNumber *login=SCILoginItemCount();
    NSString *root=[home stringByAppendingPathComponent:@"Library/LaunchAgents"];
    int fd=SCIOpenRoot(root,protect,nil,YES);NSUInteger count=0;BOOL complete=NO;
    if(fd>=0){complete=SCICountAgentPlists(fd,token,&count)&&SCIRootStable(fd,root,protect,nil);if(close(fd)!=0)complete=NO;}
    NSString *loginText=login?[NSString stringWithFormat:SCL(@"旧版登录项快照：%@ 项",@"Legacy login item snapshot: %@"),login]:SCL(@"旧版登录项快照不可用",@"Legacy login item snapshot unavailable");
    NSString *agentText=complete?[NSString stringWithFormat:SCL(@"当前用户 LaunchAgent plist：%lu 项",@"Current-user LaunchAgent plists: %lu"),(unsigned long)count]:SCL(@"当前用户 LaunchAgent 数量不可确认",@"Current-user LaunchAgent count unavailable");
    NSString *detail=[NSString stringWithFormat:SCL(@"%@；%@。仅为配置数量，不代表当前加载、运行或启用状态；不展示名称或路径。",@"%@; %@. These are configuration counts, not loaded, running or enabled state; names and paths are hidden."),loginText,agentText];
    [rows addObject:SCIRow(SCL(@"用户驻留项概览",@"User background items overview"),@"",@"系统检查",detail,(login&&complete)?@"已观察":@"未知",@"未知")];
}
static NSString *SCIBatterySummary(NSDictionary *battery){
    NSNumber *cycles=[battery[@"CycleCount"] isKindOfClass:NSNumber.class]?battery[@"CycleCount"]:nil;
    NSNumber *maximum=[battery[@"AppleRawMaxCapacity"] isKindOfClass:NSNumber.class]?battery[@"AppleRawMaxCapacity"]:nil;
    NSNumber *design=[battery[@"DesignCapacity"] isKindOfClass:NSNumber.class]?battery[@"DesignCapacity"]:nil;
    NSString *cycleText=cycles?[NSString stringWithFormat:SCL(@"循环次数：%@",@"Cycle count: %@"),cycles]:SCL(@"循环次数未知",@"Cycle count unknown");
    NSString *health=SCL(@"容量健康度未知",@"Capacity health unknown");
    if(maximum.doubleValue>0 && design.doubleValue>0 && maximum.doubleValue/design.doubleValue<=1.5)
        health=[NSString stringWithFormat:SCL(@"最大容量约为设计容量的 %.0f%%（估算，并非系统健康诊断）",@"Maximum capacity is approximately %.0f%% of design capacity (estimate, not a system health diagnosis)"),100.0*maximum.doubleValue/design.doubleValue];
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
    if(flags&DISPATCH_MEMORYPRESSURE_CRITICAL)return SCL(@"观察到严重内存压力事件",@"Critical memory pressure event observed");
    if(flags&DISPATCH_MEMORYPRESSURE_WARN)return SCL(@"观察到内存压力警告事件",@"Memory pressure warning event observed");
    if(flags&DISPATCH_MEMORYPRESSURE_NORMAL)return SCL(@"观察到正常内存压力事件",@"Normal memory pressure event observed");
    return nil;
}
static void SCIHardwareSummaries(NSMutableArray *rows){
    io_service_t service=IOServiceGetMatchingService(kIOMasterPortDefault,IOServiceMatching("AppleSmartBattery"));
    CFMutableDictionaryRef properties=NULL;
    if(service){IORegistryEntryCreateCFProperties(service,&properties,kCFAllocatorDefault,0);IOObjectRelease(service);}
    NSDictionary *battery=CFBridgingRelease(properties);
    [rows addObject:SCIRow(SCL(@"电池",@"Battery"),@"",@"系统检查",battery?SCIBatterySummary(battery):SCL(@"电池信息不可用或此设备没有内建电池。",@"Battery information is unavailable or this device has no internal battery."),battery?@"已观察":@"未知",@"未知")];
    struct xsw_usage swap={0};size_t size=sizeof(swap);
    BOOL haveSwap=sysctlbyname("vm.swapusage",&swap,&size,NULL,0)==0 && size==sizeof(swap);
    vm_statistics64_data_t vm={0};mach_msg_type_number_t count=HOST_VM_INFO64_COUNT;mach_port_t host=mach_host_self();
    BOOL haveVM=host_statistics64(host,HOST_VM_INFO64,(host_info64_t)&vm,&count)==KERN_SUCCESS;mach_port_deallocate(mach_task_self(),host);
    NSString *swapText=haveSwap?[NSString stringWithFormat:SCL(@"交换空间已用 %@ / 总计 %@",@"Swap used %@ / total %@"),SCIBytes(swap.xsu_used),SCIBytes(swap.xsu_total)]:SCL(@"交换空间未知",@"Swap usage unavailable");
    NSString *pressure=SCIMemoryPressureEvent()?:SCL(@"未收到内存压力事件，当前等级未知",@"No memory pressure event received; current level unknown");
    NSString *memoryText=haveVM?[NSString stringWithFormat:SCL(@"压缩页面：%u；%@",@"Compressed pages: %u; %@"),vm.compressor_page_count,pressure]:pressure;
    [rows addObject:SCIRow(SCL(@"内存与交换空间",@"Memory and swap"),@"",@"系统检查",[NSString stringWithFormat:@"%@；%@",swapText,memoryText],(haveSwap||haveVM)?@"已观察":@"未知",@"未知")];
    SecCodeRef code=NULL;OSStatus status=SecCodeCopySelf(kSecCSDefaultFlags,&code);
    if(status==errSecSuccess && code){status=SecCodeCheckValidity(code,kSecCSDefaultFlags,NULL);CFRelease(code);}else if(status==errSecSuccess)status=errSecInternalComponent;
    NSString *signature=status==errSecSuccess?SCL(@"当前应用的代码签名通过系统验证。",@"This application's code signature passed system validation."):SCL(@"当前应用签名未通过验证或不可用。",@"This application's signature could not be validated.");
    [rows addObject:SCIRow(SCL(@"当前应用签名",@"Current application signature"),@"",@"系统检查",[signature stringByAppendingString:SCL(@" 此检查不代表 Gatekeeper、SIP 或其他应用的状态。",@" This does not establish the status of Gatekeeper, SIP, or other applications.")],status==errSecSuccess?@"已观察":@"未知",@"未知")];
}
static NSArray<NSDictionary *> *SCISystem(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    SCISystemSummaries(rows,home,protect,token);
    SCIHardwareSummaries(rows);
    NSProcessInfo *p=NSProcessInfo.processInfo;
    [rows addObject:SCIRow(@"系统版本",@"",@"系统检查",p.operatingSystemVersionString,@"已观察",@"低")];
    [rows addObject:SCIRow(@"运行环境",@"",@"系统检查",[NSString stringWithFormat:SCL(@"逻辑 CPU：%lu，活动 CPU：%lu，物理内存：%@。",@"Logical CPUs: %lu; active CPUs: %lu; physical memory: %@."),(unsigned long)p.processorCount,(unsigned long)p.activeProcessorCount,SCIBytes(p.physicalMemory)],@"已观察",@"低")];
    int fd=SCIOpenRoot(home,protect,issue,NO);
    if(fd>=0){
        struct statfs fs;uint64_t total=0,available=0;
        if(SCIAllowedVolume(fd,&fs)&&SCIMultiply((uint64_t)fs.f_blocks,(uint64_t)fs.f_bsize,&total)&&SCIMultiply((uint64_t)fs.f_bavail,(uint64_t)fs.f_bsize,&available)&&SCIRootStable(fd,home,protect,issue)){
            [rows addObject:SCIRow(@"当前用户数据卷",@"",@"磁盘状态",[NSString stringWithFormat:SCL(@"总容量 %@；当前可用 %@；卷容量与逻辑文件大小不同，APFS 共享和快照可能影响实际可释放空间。",@"Total %@; available %@. Volume capacity differs from logical file size; APFS sharing and snapshots can affect actual reclaimable space."),SCIBytes(total),SCIBytes(available)],@"已观察",@"低")];
        }else [rows addObject:SCIRow(@"当前用户数据卷",@"",@"磁盘状态",SCL(@"容量或卷身份不可确认。",@"Capacity or volume identity could not be verified."),@"未知",@"未知")];
        close(fd);
    }else [rows addObject:SCIRow(@"当前用户数据卷",@"",@"磁盘状态",SCL(@"用户目录无法确认，未读取该卷。",@"Home directory could not be verified; volume not read."),@"未知",@"未知")];
    [rows addObject:SCIRow(@"文件权限",@"",@"系统检查",SCL(@"按当前非提权用户权限访问；受保护或拒绝的目录正常跳过。无法由有限观察确认全部 TCC 状态。",@"Access uses current non-elevated user permissions; protected or inaccessible directories are skipped. This limited inspection cannot verify all TCC state."),@"有限权限（只读）",@"未知")];
    [rows addObject:SCIRow(@"SIP / TCC",@"",@"系统检查",SCL(@"保护状态未验证，不请求 sudo、完全磁盘访问或关闭系统保护。",@"Protection status is unverified. No sudo, Full Disk Access, or system protection changes are requested."),@"未知",@"未知")];
    [rows addObject:SCIRow(@"设备管理 / MDM",@"",@"系统检查",SCL(@"设备是否仍受组织管理未知。不按厂商/公司名称推断管理状态；个人设备离开组织后请先通过组织或系统正常解除管理，再使用厂商正式卸载流程。无法确认管理约束时不擅自修改。",@"Organizational management status is unknown and cannot be inferred from vendor names. Resolve management through the organization or system before using the vendor’s uninstall process."),@"未知（只读）",@"未知")];
    return token.isCancelled?@[]:[rows copy];
}
// Public folder names and NSWorkspace observations are evidence only. No
// launch arguments, private databases or executable contents are inspected.
static NSMutableDictionary *SCIObservation(NSString *name,NSString *path,NSString *category,NSString *detail) {
    NSMutableDictionary *row=SCIRow(name,path,category,detail,SCL(@"未知（只读）",@"Unknown (read only)"),SCL(@"未知",@"Unknown"));
    row[@"readOnlyObservation"]=@YES;return row;
}
static void SCIObserveFolder(NSMutableArray *rows,NSString *path,NSString *category,NSArray *extensions,SCCancellationToken *token,SCIIssue issue) {
    struct stat root;if(lstat(path.fileSystemRepresentation,&root)!=0){if(errno!=ENOENT)SCIReport(issue,SCIError(path,SCL(@"目录不可访问",@"Directory inaccessible"),errno));return;}
    if(!S_ISDIR(root.st_mode)){SCIReport(issue,[NSString stringWithFormat:SCL(@"跳过非目录或符号链接：%@",@"Skipped non-directory or symlink: %@"),path]);return;}
    int fd=open(path.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0){SCIReport(issue,SCIError(path,SCL(@"目录不可访问",@"Directory inaccessible"),errno));return;}
    struct stat opened;if(fstat(fd,&opened)||!SCISameIdentity(&root,&opened)){close(fd);return;}
    DIR *dir=fdopendir(fd);if(!dir){close(fd);return;}struct dirent *entry;NSUInteger count=0;
    while(!token.cancelled&&(entry=readdir(dir))){
        if(++count>SCIMaxEntries){SCIReport(issue,SCL(@"目录条目超出检查上限。",@"Directory entry limit reached."));break;}
        NSString *name=SCIName(entry);if(!name||![extensions containsObject:name.pathExtension.lowercaseString])continue;
        struct stat st;if(fstatat(dirfd(dir),name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)||S_ISLNK(st.st_mode))continue;
        [rows addObject:SCIObservation(name,[path stringByAppendingPathComponent:name],category,SCL(@"仅发现文件或插件；启用、加载和运行状态未知。",@"File or plug-in observed; enabled, loaded and running states are unknown."))];
    }
    closedir(dir);
}
static void SCIExtraObservations(NSMutableArray *rows,NSString *home,BOOL startup,SCCancellationToken *token,SCIIssue issue) {
    if(startup){
        for(NSString *path in @[@"/Library/LaunchAgents",@"/Library/LaunchDaemons",@"/System/Library/LaunchAgents",@"/System/Library/LaunchDaemons"]){if(token.cancelled)break;SCIObserveFolder(rows,path,SCL(@"系统启动服务",@"System launch service"),@[@"plist"],token,issue);}
        [rows addObject:SCIObservation(SCL(@"后台服务状态",@"Background service state"),@"",SCL(@"后台服务",@"Background services"),SCL(@"无法从文件存在性确认服务是否注册、启用或正在运行。",@"File presence does not establish whether a service is registered, enabled or running."))];
    }else{
        for(NSString *path in @[@"/Library/Internet Plug-Ins",@"/Library/Audio/Plug-Ins/Components",@"/Library/Audio/Plug-Ins/VST",@"/Library/Audio/Plug-Ins/VST3",@"/Library/Extensions",[home stringByAppendingPathComponent:@"Library/Internet Plug-Ins"],[home stringByAppendingPathComponent:@"Library/Audio/Plug-Ins/Components"],[home stringByAppendingPathComponent:@"Library/Audio/Plug-Ins/VST"],[home stringByAppendingPathComponent:@"Library/Audio/Plug-Ins/VST3"]]){if(token.cancelled)break;SCIObserveFolder(rows,path,SCL(@"插件与扩展",@"Plug-ins and extensions"),@[@"plugin",@"component",@"vst",@"vst3",@"kext"],token,issue);}
        for(NSRunningApplication *app in NSWorkspace.sharedWorkspace.runningApplications){
            if(token.cancelled)break;
            NSString *name=SCIText(app.localizedName?:app.bundleIdentifier);
            NSMutableDictionary *r=SCIObservation(name,@"",SCL(@"运行中的应用",@"Running application"),SCL(@"NSWorkspace 报告此应用正在运行；后台服务状态未知。",@"NSWorkspace reports this application running; background service state is unknown."));
            r[@"status"]=SCL(@"运行中（只读）",@"Running (read only)");[rows addObject:r];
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
    return [row[@"category"] isEqual:@"应用"]&&[path isKindOfClass:NSString.class]&&path.length&&SCIProtectsPackage(path,policy);
}

NSArray<NSDictionary *> *SCInspect(NSString *page,SCCancellationToken *token,NSArray<NSString *> *protections,void (^issue)(NSString *)) {
    if(![token isMemberOfClass:[SCCancellationToken class]]||token.isCancelled)return @[];
    if(![page isEqual:@"应用管理"]&&![page isEqual:@"启动项"]&&![page isEqual:@"系统检查"]){SCIReport(issue,SCL(@"未知检查页面。",@"Unknown inspection page."));return @[];}
    NSString *home=SCIHome(issue);if(!home)return @[];
    // User protections govern moves only. Keep the built-in read exclusions.
    NSArray<NSString *> *policy=SCIPolicy(protections,home,issue);if(!policy)return @[];
    NSArray<NSString *> *protect=SCIPolicy(@[],home,issue);if(!protect)return @[];
    NSArray<NSDictionary *> *rows;
    if([page isEqual:@"应用管理"])rows=SCIApplications(home,protect,token,issue);
    else if([page isEqual:@"启动项"])rows=SCIStartup(home,protect,token,issue);
    else rows=SCISystem(home,protect,token,issue);
    if(![page isEqual:@"系统检查"]){NSMutableArray *expanded=[rows mutableCopy];SCIExtraObservations(expanded,home,[page isEqual:@"启动项"],token,issue);rows=expanded;}
    if(token.isCancelled){SCIReport(issue,SCL(@"检查已取消，观察结果未提交。",@"Inspection cancelled; observations were discarded."));return @[];}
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
    if([category isEqual:@"应用"]&&[name.pathExtension.lowercaseString isEqual:@"app"]&&([parent isEqual:@"/Applications"]||[parent isEqual:[home stringByAppendingPathComponent:@"Applications"]]))directory=YES;
    else if([category isEqual:@"疑似残留"] && (([parent isEqual:[home stringByAppendingPathComponent:@"Library/Caches"]]&&[name isEqual:@"com.apple.dt.Xcode"])||([parent isEqual:[home stringByAppendingPathComponent:@"Library/Logs"]]&&[name isEqual:@"Xcode"])))directory=YES;
    else if(!([category isEqual:@"LaunchAgent"]&&[parent isEqual:[home stringByAppendingPathComponent:@"Library/LaunchAgents"]]&&[name.pathExtension.lowercaseString isEqual:@"plist"]))return NO;
    int fd=SCIOpenRoot(parent,protect,nil,NO);if(fd<0)return NO;
    struct stat saved={0},parentStat;
    BOOL result=NO;
    int child=directory?SCIOpenDirectoryChild(fd,name,path,protect,YES,nil,NO):SCIOpenRegular(fd,name,path,protect,&saved,nil);
    if(child>=0){
        result=fstat(child,&saved)==0&&fstat(fd,&parentStat)==0&&saved.st_dev==parentStat.st_dev&&SCIRowIdentity(row,&saved)&&SCIBinding(fd,name,child)&&SCIRootStable(fd,parent,protect,nil);
        SCCancellationToken *token=[SCCancellationToken new];
        if(result&&[category isEqual:@"应用"]){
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
        }else if(result&&[category isEqual:@"疑似残留"]){
            NSString *rule=[name isEqual:@"Xcode"]?@"logs.xcode":@"cache.xcode";
            result=!SCITokenProtected(@"bundle",@"com.apple.dt.Xcode",protect)&&!SCITokenProtected(@"rule",rule,protect);
        }else if(result&&[category isEqual:@"LaunchAgent"]){
            NSDictionary *info=SCIPlist(fd,name,path,protect,token,nil,NULL);
            NSString *label=[info[@"Label"] isKindOfClass:[NSString class]]?info[@"Label"]:nil;
            result=info!=nil&&[SCIText(label) isEqual:row[@"bundleID"]]&&!SCITokenProtected(@"bundle",label,protect)&&!SCITokenProtected(@"bundle",name.stringByDeletingPathExtension,protect);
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
