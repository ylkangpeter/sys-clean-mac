#import "SCReadOnlyWalker.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <stddef.h>
#include <limits.h>
#include <objc/runtime.h>

#ifdef SC_WALKER_SYNTHETIC_TEST
// Link-time synthetic-test seams, absent from production builds. The hooks
// receive no path or descriptor; the test may mutate only its own fixture.
extern int SCWalkSyntheticFault;
extern void SCWalkSyntheticBeforeFileOpen(void);
extern void SCWalkSyntheticAfterObservation(void);
#endif

typedef NSArray<NSString *> SCParts;
typedef NSArray<SCParts *> SCPaths;
typedef void (^SCSkip)(NSString *, SCScanIssue *);
enum { SCMaxDepth = 32, SCMaxRules = 256, SCMaxEntries = 100000,
       SCMaxFiles = 20000, SCMaxPath = 4096 };

static NSError *Failure(SCReasonCode reason, NSString *message, int posix) {
    NSError *under = posix ? [NSError errorWithDomain:NSPOSIXErrorDomain
        code:posix userInfo:nil] : nil;
    SCErrorCode code = posix ? SCErrorFileSystem : SCErrorSafetyRejected;
    if (posix == EACCES || posix == EPERM) {
        reason = SCReasonPermissionDenied;
        code = SCErrorPermissionDenied;
    } else if (posix == ENOENT) {
        reason = SCReasonFileMissing;
    } else if (posix == ELOOP) {
        reason = SCReasonSymbolicLink;
    } else if (posix == EMFILE || posix == ENFILE) {
        reason = SCReasonResourceLimit;
        code = SCErrorResourceLimit;
    } else if (reason == SCReasonIdentityChanged || reason == SCReasonParentChanged) {
        code = SCErrorIdentityChanged;
    } else if (reason == SCReasonResourceLimit) {
        code = SCErrorResourceLimit;
    }
    return SCMakeError(code, reason, message, nil, under);
}

// Rebuild values, including mutable string subclasses, from bounded UTF-16
// units. Only the same strict ASCII subset as PathPolicy is accepted here.
static NSString *Part(id value) {
    if (![value isKindOfClass:NSString.class]) return nil;
    NSString *s = value;
    NSUInteger n = s.length;
    if (!n || n > 255) return nil;
    unichar buf[255];
    [s getCharacters:buf range:NSMakeRange(0,n)];
    for (NSUInteger i=0; i<n; ++i) {
        unichar c=buf[i];
        if (c<32 || c>126 || c=='/' || c=='\\' || c==':') return nil;
    }
    if (buf[0]==' ' || buf[n-1]==' ' || buf[n-1]=='.') return nil;
    return [[NSString alloc] initWithCharacters:buf length:n];
}

static SCPaths *Paths(id input, BOOL allowEmpty) {
    if (![input isKindOfClass:NSArray.class]) return nil;
    NSArray *list=input;
    NSUInteger count=list.count;
    if (count>SCMaxRules || (!allowEmpty && !count)) return nil;
    NSMutableArray *out=[NSMutableArray array];
    for (NSUInteger i=0; i<count; ++i) {
        NSArray *row=list[i];
        if (![row isKindOfClass:NSArray.class]) return nil;
        NSUInteger depth=row.count;
        if (!depth || depth>SCMaxDepth) return nil;
        NSMutableArray *path=[NSMutableArray array];
        NSUInteger length=depth-1;
        for (NSUInteger j=0; j<depth; ++j) {
            NSString *s=Part(row[j]);
            if (!s || (length+=s.length)>SCMaxPath) return nil;
            [path addObject:s];
        }
        [out addObject:[path copy]];
    }
    return [out copy];
}

static BOOL Prefix(SCParts *prefix, SCParts *path, BOOL folded) {
    if (prefix.count>path.count) return NO;
    for (NSUInteger i=0; i<prefix.count; ++i) {
        if (folded) {
            if ([prefix[i] caseInsensitiveCompare:path[i]]!=NSOrderedSame) return NO;
        } else if (![prefix[i] isEqualToString:path[i]]) return NO;
    }
    return YES;
}

static BOOL Protected(SCPaths *paths, SCParts *path) {
    for (SCParts *p in paths) if (Prefix(p,path,YES)) return YES;
    return NO;
}

static BOOL SameTime(struct timespec a, struct timespec b) {
    return a.tv_sec==b.tv_sec && a.tv_nsec==b.tv_nsec;
}

// Ignore atime: directory enumeration can change it.
static BOOL Same(struct stat a, struct stat b) {
    return a.st_dev==b.st_dev && a.st_ino==b.st_ino &&
        a.st_gen==b.st_gen && a.st_mode==b.st_mode &&
        a.st_uid==b.st_uid && a.st_gid==b.st_gid &&
        a.st_nlink==b.st_nlink && a.st_size==b.st_size &&
        a.st_blocks==b.st_blocks && a.st_flags==b.st_flags &&
        SameTime(a.st_mtimespec,b.st_mtimespec) &&
        SameTime(a.st_ctimespec,b.st_ctimespec) &&
        SameTime(a.st_birthtimespec,b.st_birthtimespec);
}

static BOOL ValidDir(struct stat s) {
    return S_ISDIR(s.st_mode) && s.st_uid==geteuid() &&
        !(s.st_mode & (S_IWGRP|S_IWOTH)) && s.st_ino && s.st_nlink;
}

static NSError *VolumeFailure(int fd, fsid_t expected, NSString *stage, const char *component) {
    struct statfs v;
    if (fstatfs(fd,&v)<0) {
        int saved=errno;
        return Failure(SCReasonMetadataUnavailable,
            [NSString stringWithFormat:@"%@ [%s]：fstatfs 失败",stage,component ?: "."],saved);
    }
    if (!(v.f_flags & MNT_LOCAL) || memcmp(&v.f_fsid,&expected,sizeof expected)!=0)
        return Failure(SCReasonCrossVolume,
            [NSString stringWithFormat:@"%@ [%s]：文件系统非本地或卷身份不一致",stage,component ?: "."],0);
    return nil;
}

static SCFileTimestamp Stamp(struct timespec ts) {
    return SCFileTimestampMake((int64_t)ts.tv_sec,(int32_t)ts.tv_nsec);
}

static SCFileIdentity *Snapshot(struct stat s) {
    if (!S_ISREG(s.st_mode) || s.st_size<0 || s.st_blocks<0 ||
        (uint64_t)s.st_blocks > UINT64_MAX/512 || !s.st_ino ||
        s.st_nlink!=1 || s.st_uid!=geteuid()) return nil;
    return [[SCFileIdentity alloc]
        initWithDeviceID:(uint64_t)(uint32_t)s.st_dev inode:s.st_ino
        ownerUID:s.st_uid mode:s.st_mode linkCount:s.st_nlink
        logicalBytes:(uint64_t)s.st_size
        allocatedBytes:@((uint64_t)s.st_blocks*512)
        modificationTime:Stamp(s.st_mtimespec) changeTime:Stamp(s.st_ctimespec)
        birthTime:Stamp(s.st_birthtimespec)
        hasBirthTime:(s.st_birthtimespec.tv_sec!=0 || s.st_birthtimespec.tv_nsec!=0)
        fileFlags:s.st_flags fileKind:SCFileKindRegular];
}

typedef struct SCFrame {
    struct SCFrame *up;
    int fd;
    struct stat saved;
    const char *name; // valid for the enclosing synchronous call only
    fsid_t volume;
} SCFrame;

// Check both the pinned descriptor and each name-to-descriptor binding.
// The trusted parent has no name relative to this capability.
static NSString *FrameStage(NSString *stage, SCFrame *f) {
    // Frame names came from validated ASCII components or an internal literal.
    return [NSString stringWithFormat:@"%@ [%s]",stage,f->name ?: "Library capability"];
}

static NSError *Stable(SCFrame *leaf, NSString *stage) {
    for (SCFrame *f=leaf; f; f=f->up) {
        struct stat now;
#ifdef SC_WALKER_SYNTHETIC_TEST
        if (SCWalkSyntheticFault==7)
            return Failure(SCReasonMetadataUnavailable,
                [FrameStage(stage,f) stringByAppendingString:@"：fstat 失败"],EIO);
#endif
        if (fstat(f->fd,&now)<0) {
            int saved=errno;
            return Failure(SCReasonMetadataUnavailable,
                [FrameStage(stage,f) stringByAppendingString:@"：fstat 失败"],saved);
        }
        if (!Same(now,f->saved))
            return Failure(SCReasonParentChanged,
                [FrameStage(stage,f) stringByAppendingString:@"：目录句柄身份变化"],0);
        NSError *volume=VolumeFailure(f->fd,f->volume,stage,f->name);
        if (volume) return volume;
        if (f->up) {
            if (fstatat(f->up->fd,f->name,&now,AT_SYMLINK_NOFOLLOW)<0) {
                int saved=errno;
                return Failure(SCReasonMetadataUnavailable,
                    [FrameStage(stage,f) stringByAppendingString:@"：fstatat 父目录名称绑定失败"],saved);
            }
            if (!Same(now,f->saved))
                return Failure(SCReasonParentChanged,
                    [FrameStage(stage,f) stringByAppendingString:@"：父目录名称绑定变化"],0);
        }
    }
    return nil;
}

static NSString *Label(SCParts *path, NSString *name) {
    return [[path arrayByAddingObject:name] componentsJoinedByString:@"/"];
}

static void Skip(SCSkip emit, NSString *label, SCReasonCode reason, NSString *message) {
    SCScanIssue *issue=[[SCScanIssue alloc] initWithFileURL:nil
        reasonCode:reason message:message underlyingError:nil];
    emit(label,issue);
}

static NSString *HexName(const unsigned char *b, size_t n) {
    NSMutableString *s=[NSMutableString stringWithString:@"raw-hex:"];
    for (size_t i=0;i<n;++i) [s appendFormat:@"%02X",(unsigned)b[i]];
    return [s copy];
}

@implementation SCReadOnlyWalker {
    SCFrame _parent;
    SCFrame _root;
    NSString *_rootID;
    SCPaths *_directories;
    SCPaths *_protected;
    SCPathPolicy *_policy;
    BOOL _ownsHandles;
    BOOL _used;
    NSUInteger _visited;
    NSMutableSet<SCParts *> *_seen;
    NSMutableDictionary<SCParts *,SCFileIdentity *> *_pending;
    SCCancellationToken *_token;
}

- (NSError *)releaseHandles {
    if (!_ownsHandles) return nil;
    _ownsHandles=NO;
    NSError *failure=nil;
    if (_root.fd>=0) {
        int fd=_root.fd; _root.fd=-1;
        if (close(fd)<0) failure=Failure(SCReasonIOError,@"关闭根句柄失败",errno);
    }
    if (_parent.fd>=0) {
        int fd=_parent.fd; _parent.fd=-1;
        if (close(fd)<0 && !failure) failure=Failure(SCReasonIOError,@"关闭父句柄失败",errno);
    }
    return failure;
}

- (void)dealloc {
    // No retry after close(2): the number may already have been reused.
    if ([self releaseHandles]) NSLog(@"SysClean: 释放目录能力时发生关闭错误");
}

- (nullable instancetype)initWithParentFD:(int)parentFD
                                   rootFD:(int)rootFD
                                   rootID:(NSString *)rootID
                     registeredDirectories:(SCPaths *)directories
                       builtInProtections:(SCPaths *)builtIns
                          builtInEvidence:(SCProtectionEvidence)builtInEvidence
                          userProtections:(SCPaths *)userPaths
                             userEvidence:(SCProtectionEvidence)userEvidence
                                    error:(NSError **)error {
    self=[super init];
    if (!self) return nil;
    _parent.fd=-1;
    _root.fd=-1;
    _ownsHandles=YES;
    if (builtInEvidence!=SCProtectionEvidenceVerified ||
        userEvidence!=SCProtectionEvidenceVerified) {
        if (error) *error=Failure(SCReasonProtectionUnavailable,@"内建或用户保护未确认完整",0);
        return nil;
    }
    SCPaths *base=Paths(builtIns,NO), *user=Paths(userPaths,YES);
    if (!base || !user) {
        if (error) *error=Failure(SCReasonProtectionUnavailable,@"保护路径缺失、非法或内建列表为空",0);
        return nil;
    }
    _rootID=Part(rootID);
    BOOL cache=[_rootID isEqualToString:SCPathRootUserCaches];
    if (!cache && ![_rootID isEqualToString:SCPathRootUserLogs]) {
        if (error) *error=Failure(SCReasonOutsideAllowedRoot,@"未知根能力",0);
        return nil;
    }
    _directories=Paths(directories,NO);
    _protected=[base arrayByAddingObjectsFromArray:user];
    if (!_directories) {
        if (error) *error=Failure(SCReasonInvalidPath,@"目录向量非法或超限",0);
        return nil;
    }
    for (SCParts *a in _directories) {
        if (Protected(_protected,a)) {
            if (error) *error=Failure(SCReasonProtectedPath,@"登记目录落入保护范围",0);
            return nil;
        }
        for (SCParts *b in _directories) {
            if (a==b) continue;
            NSUInteger common=MIN(a.count,b.count);
            for (NSUInteger i=0;i<common;++i) {
                if ([a[i] isEqualToString:b[i]]) continue;
                if ([a[i] caseInsensitiveCompare:b[i]]==NSOrderedSame) {
                    if (error) *error=Failure(SCReasonInvalidPath,@"目录登记大小写冲突",0);
                    return nil;
                }
                break;
            }
            if ([a isEqual:b]) {
                if (error) *error=Failure(SCReasonInvalidPath,@"重复目录登记",0);
                return nil;
            }
        }
    }
    SCPathRootConfiguration *cfg=[[SCPathRootConfiguration alloc]
        initWithRootID:_rootID allowedRelativePaths:_directories
        protectedRelativePaths:_protected error:error];
    if (!cfg) return nil;
    _policy=[[SCPathPolicy alloc] initWithRootConfigurations:@[cfg] error:error];
    if (!_policy) return nil;
    if (parentFD<0 || rootFD<0 || geteuid()==0 || getuid()!=geteuid()) {
        if (error) *error=Failure(SCReasonUnsafeParent,@"无效句柄或不支持的执行身份",0);
        return nil;
    }
    _parent.fd=fcntl(parentFD,F_DUPFD_CLOEXEC,3);
    if (_parent.fd<0) {
        if (error) *error=Failure(SCReasonUnsafeParent,@"复制父句柄失败",errno);
        return nil;
    }
    _root.fd=fcntl(rootFD,F_DUPFD_CLOEXEC,3);
    if (_root.fd<0) {
        if (error) *error=Failure(SCReasonUnsafeParent,@"复制根句柄失败",errno);
        return nil;
    }
    struct statfs v;
    if (fstatfs(_parent.fd,&v)<0) {
        if (error) *error=Failure(SCReasonMetadataUnavailable,@"父句柄 fstatfs 失败",errno);
        return nil;
    }
    if (fstat(_parent.fd,&_parent.saved)<0) {
        if (error) *error=Failure(SCReasonMetadataUnavailable,@"父句柄 fstat 失败",errno);
        return nil;
    }
    if (fstat(_root.fd,&_root.saved)<0) {
        if (error) *error=Failure(SCReasonMetadataUnavailable,@"根句柄 fstat 失败",errno);
        return nil;
    }
    _parent.volume=v.f_fsid;
    _root.volume=v.f_fsid;
    _root.up=&_parent;
    _root.name=cache ? "Caches" : "Logs";
    if (!ValidDir(_parent.saved) || !ValidDir(_root.saved) ||
        _parent.saved.st_ino==_root.saved.st_ino) {
        if (error) *error=Failure(SCReasonUnsafeParent,@"根能力目录类型、权限或身份不符合要求",0);
        return nil;
    }
    if (_parent.saved.st_dev!=_root.saved.st_dev) {
        if (error) *error=Failure(SCReasonCrossVolume,@"根目录与父目录不在同一设备",0);
        return nil;
    }
    NSError *failure=Stable(&_root,@"初始化根能力");
    if (failure) {
        if (error) *error=failure;
        return nil;
    }
    return self;
}

// Validate a regular file without reading content. O_EVTONLY is Darwin's
// event-only open. A pre-open stat rules out known special files.
- (NSError *)observe:(SCParts *)path frame:(SCFrame *)frame
                name:(const char *)name before:(struct stat)before {
    NSError *failure=nil;
    if (![_token checkCancellationWithError:&failure]) return failure;
    NSString *label=Label(path,@"观察文件");
#ifdef SC_WALKER_SYNTHETIC_TEST
    if (SCWalkSyntheticFault==11 && !strcmp(name,"ok.bin")) SCWalkSyntheticBeforeFileOpen();
#endif
    int fd=openat(frame->fd,name,O_EVTONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return Failure(SCReasonIOError,
        [label stringByAppendingString:@"：openat 失败"],errno);
    struct stat opened, after;
    @try {
        if (![_token checkCancellationWithError:&failure]) return failure;
#ifdef SC_WALKER_SYNTHETIC_TEST
        if (SCWalkSyntheticFault==4) failure=Failure(SCReasonMetadataUnavailable,
            [label stringByAppendingString:@"：fstat 失败"],EACCES);
#endif
        if (!failure && fstat(fd,&opened)<0) failure=Failure(SCReasonMetadataUnavailable,
            [label stringByAppendingString:@"：fstat 失败"],errno);
#ifdef SC_WALKER_SYNTHETIC_TEST
        if (!failure && SCWalkSyntheticFault==2) opened.st_ino^=1;
#endif
        if (!failure && !Same(before,opened)) failure=Failure(SCReasonIdentityChanged,
            [label stringByAppendingString:@"：打开前后身份不同"],0);
#ifdef SC_WALKER_SYNTHETIC_TEST
        if (!failure && SCWalkSyntheticFault==5) failure=Failure(SCReasonMetadataUnavailable,
            [label stringByAppendingString:@"：fstatfs 失败"],EIO);
#endif
        if (!failure) failure=VolumeFailure(fd,frame->volume,label,NULL);
        if (!failure) failure=Stable(frame,@"观察文件时验证父链");
#ifdef SC_WALKER_SYNTHETIC_TEST
        if (!failure && SCWalkSyntheticFault==6) failure=Failure(SCReasonMetadataUnavailable,
            [label stringByAppendingString:@"：fstatat 失败"],ENOENT);
#endif
        if (!failure && fstatat(frame->fd,name,&after,AT_SYMLINK_NOFOLLOW)<0)
            failure=Failure(SCReasonMetadataUnavailable,
                [label stringByAppendingString:@"：fstatat 失败"],errno);
        if (!failure && !Same(opened,after)) failure=Failure(SCReasonIdentityChanged,
            [label stringByAppendingString:@"：文件名称绑定变化"],0);
    } @finally {
        if (close(fd)<0 && !failure)
            failure=Failure(SCReasonIOError,[label stringByAppendingString:@"：close 失败"],errno);
#ifdef SC_WALKER_SYNTHETIC_TEST
        if (!failure && SCWalkSyntheticFault==8)
            failure=Failure(SCReasonIOError,[label stringByAppendingString:@"：close 失败"],EIO);
#endif
    }
    if (failure || ![_token checkCancellationWithError:&failure]) return failure;
    SCFileIdentity *value=Snapshot(opened);
    if (!value) return Failure(SCReasonMetadataUnavailable,@"文件元数据无效",0);
    if (_pending[path]) return Failure(SCReasonIdentityChanged,@"重复目录项",0);
    if (_pending.count>=SCMaxFiles) return Failure(SCReasonResourceLimit,@"文件数量超限",0);
    _pending[path]=value;
#ifdef SC_WALKER_SYNTHETIC_TEST
    if (SCWalkSyntheticFault==12) [_token cancel];
    if (SCWalkSyntheticFault==14 && !strcmp(name,"ok.bin")) SCWalkSyntheticAfterObservation();
#endif
    return nil;
}


- (NSError *)entry:(struct dirent *)entry frame:(SCFrame *)frame
              path:(SCParts *)path direct:(BOOL)direct skip:(SCSkip)skip {
    const char *raw=entry->d_name;
    size_t n=entry->d_namlen;
    if (!n || n>=sizeof(entry->d_name) ||
        offsetof(struct dirent,d_name)+n+1>entry->d_reclen ||
        raw[n]!=0 || memchr(raw,0,n) || memchr(raw,'/',n))
        return Failure(SCReasonInvalidPath,@"目录记录结构异常",0);
    if (!strcmp(raw,".") || !strcmp(raw,"..")) return nil;
    if (++_visited>SCMaxEntries) return Failure(SCReasonResourceLimit,@"目录项数量超限",0);
#ifdef SC_WALKER_SYNTHETIC_TEST
    if (SCWalkSyntheticFault==10 && _visited>1)
        return Failure(SCReasonResourceLimit,@"目录项数量超限（合成测试）",0);
#endif
    NSString *s=[[NSString alloc] initWithBytes:raw length:n encoding:NSASCIIStringEncoding];
    NSString *name=Part(s);
    if (!name || name.length!=n || memcmp(raw,name.UTF8String,n)!=0) {
        BOOL nonASCII=NO,control=NO;
        for (size_t i=0;i<n;++i) {
            unsigned char c=(unsigned char)raw[i];
            if (c>127) nonASCII=YES;
            else if (c<32 || c==127) control=YES;
        }
        NSString *detail=n>255 ? @"名称超过255字节" : nonASCII ? @"名称含非 ASCII 字节" :
            control ? @"名称含控制字符" : @"名称含非法字符或结尾形式";
        Skip(skip,Label(path,HexName((const unsigned char *)raw,n)),SCReasonInvalidPath,
             [detail stringByAppendingString:@"，未查询该项元数据"]);
        return nil;
    }
    SCParts *next=[path arrayByAddingObject:name];
    NSString *label=Label(path,name);
    if (Protected(_protected,next)) {
        Skip(skip,label,SCReasonProtectedPath,@"命中已登记保护路径");
        return nil;
    }
    BOOL route=NO;
    for (SCParts *d in _directories) {
        if (Prefix(next,d,NO)) { route=YES; break; }
    }
    if (!route) {
        if (!direct) {
            Skip(skip,label,SCReasonUnknownRule,@"未登记的分支，不进入");
            return nil;
        }
        SCPathEvaluation *e=[_policy evaluateRootID:_rootID relativeComponents:next];
        if (!e || e.decision!=SCPathDecisionRequiresVerification || e.reasonCode!=SCReasonNone) {
            Skip(skip,label,(e && e.reasonCode!=SCReasonNone) ? e.reasonCode : SCReasonUnknown,
                 e.detail ?: @"路径预筛选结果不明确");
            return nil;
        }
    }
    NSError *binding=Stable(frame,@"访问前复核目录链");
    if (binding) return binding;
    struct stat before;
    if (fstatat(frame->fd,raw,&before,AT_SYMLINK_NOFOLLOW)<0)
        return Failure(SCReasonMetadataUnavailable,@"目录项状态不可用",errno);
    if (before.st_dev==_root.saved.st_dev && (!entry->d_ino || before.st_ino!=entry->d_ino))
        return Failure(SCReasonIdentityChanged,@"枚举与查询的 inode 不一致",0);

#ifdef SC_WALKER_SYNTHETIC_TEST
    if (SCWalkSyntheticFault==1 && route) before.st_dev^=1;
    if (SCWalkSyntheticFault==3 && !strcmp(raw,"ok.bin")) before.st_mode=S_IFIFO|0600;
    if (SCWalkSyntheticFault==9 && !strcmp(raw,"ok.bin")) before.st_flags=UF_HIDDEN;
    if (SCWalkSyntheticFault==13 && !strcmp(raw,"ok.bin")) before.st_flags=UF_HIDDEN|UF_IMMUTABLE;
#endif
    SCReasonCode reject=SCReasonNone;
    NSString *detail=nil;
    if (S_ISLNK(before.st_mode)) reject=SCReasonSymbolicLink;
    else if (before.st_dev!=_root.saved.st_dev) reject=SCReasonCrossVolume;
    else if (before.st_uid!=geteuid()) reject=SCReasonOwnerMismatch;
    else if (route) {
        if (!S_ISDIR(before.st_mode)) {
            reject=SCReasonUnsupportedFileType;
            detail=@"登记的路由对象不是目录";
        } else if (!ValidDir(before)) {
            reject=SCReasonUnsafeParent;
            detail=@"登记目录权限、所有者或身份字段不安全";
        }
    } else if (S_ISDIR(before.st_mode)) reject=SCReasonUnknownRule;
    else if (!S_ISREG(before.st_mode)) reject=SCReasonUnsupportedFileType;
    else if (before.st_nlink!=1) reject=SCReasonHardLink;
    else if (before.st_flags!=0) {
        reject=(before.st_flags & (UF_IMMUTABLE|SF_IMMUTABLE|UF_APPEND|SF_APPEND)) ?
            SCReasonLockedFile : SCReasonMetadataUnavailable;
        detail=[NSString stringWithFormat:@"文件系统标志 0x%08X 非零，保守跳过",
            (unsigned)before.st_flags];
    }
    if (reject!=SCReasonNone) {
        Skip(skip,label,reject,detail ?: SCReasonDescription(reject));
        if (route) return Failure(reject,[NSString stringWithFormat:@"登记目录 %@ 无法安全到达：%@",
            label,detail ?: SCReasonDescription(reject)],0);
        return nil;
    }
    if (!route) return [self observe:next frame:frame name:raw before:before];

    int fd=openat(frame->fd,raw,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return Failure(SCReasonIOError,@"无法打开登记目录",errno);
    SCFrame child={frame,fd,before,raw,frame->volume};
    NSError *failure=nil;
    @try {
        failure=Stable(&child,@"打开子目录后复核");
        if (!failure) failure=[self visit:&child path:next skip:skip];
        if (!failure) failure=Stable(&child,@"离开子目录时复核");
    } @finally {
        if (close(fd)<0 && !failure) failure=Failure(SCReasonIOError,@"关闭目录失败",errno);
    }
    return failure;
}

- (NSError *)visit:(SCFrame *)frame path:(SCParts *)path skip:(SCSkip)skip {
    BOOL direct=[_directories containsObject:path];
    if (direct) {
        if ([_seen containsObject:path]) return Failure(SCReasonIdentityChanged,@"重复目录",0);
        [_seen addObject:path];
    }
    // "." is an internal literal, never supplied by a caller. Opening a
    // new description avoids sharing an enumeration offset with a borrowed FD.
    int streamFD=openat(frame->fd,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (streamFD<0) return Failure(SCReasonIOError,@"无法取得独立目录流",errno);
    struct stat st;
    NSError *failure=nil;
    if (fstat(streamFD,&st)<0)
        failure=Failure(SCReasonMetadataUnavailable,@"目录流 fstat 失败",errno);
    else if (!Same(st,frame->saved))
        failure=Failure(SCReasonIdentityChanged,@"目录流身份不一致",0);
    else failure=VolumeFailure(streamFD,frame->volume,@"目录流卷复核",frame->name);
    if (failure) {
        // Preserve the earlier diagnostic; never retry close.
        if (close(streamFD)<0) NSLog(@"SysClean: 关闭未采用的目录流句柄失败");
        return failure;
    }
    DIR *dir=fdopendir(streamFD);
    if (!dir) {
        int saved=errno;
        if (close(streamFD)<0) NSLog(@"SysClean: 关闭未采用的目录流句柄失败");
        return Failure(SCReasonIOError,@"建立目录流失败",saved);
    }
    @try {
        while (!failure) {
            @autoreleasepool {
                if (![_token checkCancellationWithError:&failure]) break;
                failure=Stable(frame,@"枚举前复核目录链");
                if (failure) break;
                errno=0;
                struct dirent *d=readdir(dir);
                if (!d) {
                    int saved=errno;
                    if (saved) failure=Failure(SCReasonIOError,@"枚举目录失败",saved);
                    break;
                }
                failure=[self entry:d frame:frame path:path direct:direct skip:skip];
            }
        }
    } @finally {
        if (closedir(dir)<0 && !failure)
            failure=Failure(SCReasonIOError,@"关闭目录流失败",errno);
    }
    if (!failure) failure=Stable(frame,@"目录遍历后复核");
    return failure;
}

- (nullable NSDictionary<SCParts *,SCFileIdentity *> *)
    walkWithToken:(SCCancellationToken *)token onSkip:(SCSkip)onSkip error:(NSError **)error {
    @synchronized (self) {
        if (_used) {
            if (error) *error=SCMakeError(SCErrorInvalidState,SCReasonUnknown,
                @"根能力已消费",nil,nil);
            return nil;
        }
        _used=YES;
    }
    NSError *failure=nil;
    NSDictionary *result=nil;
    @try {
        if (!onSkip || object_getClass(token)!=SCCancellationToken.class) {
            failure=Failure(SCReasonUnknown,@"取消令牌或诊断回调无效",0);
        } else {
            _token=token;
            _seen=[NSMutableSet set];
            _pending=[NSMutableDictionary dictionary];
            if ([token checkCancellationWithError:&failure]) {
                failure=Stable(&_root,@"开始扫描前复核根能力");
                if (!failure) failure=[self visit:&_root path:@[] skip:onSkip];
            }
            if (!failure && _seen.count!=_directories.count)
                failure=Failure(SCReasonFileMissing,@"未能精确到达全部登记目录",0);
            if (!failure) failure=Stable(&_root,@"最终根目录复核");
            if (!failure && [token checkCancellationWithError:&failure])
                result=[_pending copy];
        }
    } @finally {
        _pending=nil;
        _seen=nil;
        _token=nil;
        NSError *closeFailure=[self releaseHandles];
        if (!failure && closeFailure) failure=closeFailure;
        else if (closeFailure) NSLog(@"SysClean: 扫描失败后释放目录能力时发生关闭错误");
    }
    // Reject cancellations that arrived while copying the historical result
    // or closing handles. The coordinator must still check its active job ID.
    if (!failure) [token checkCancellationWithError:&failure];
    if (failure) {
        if (error) *error=failure;
        return nil;
    }
    return result;
}
@end
