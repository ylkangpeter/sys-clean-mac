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
// Link-time test seam. No callbacks, paths or file descriptors are exported.
// Only invalidates a local observation. Not present in normal builds.
extern int SCWalkSyntheticFault;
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

static BOOL VolumeOK(int fd, fsid_t expected) {
    struct statfs v;
    return fstatfs(fd,&v)==0 && (v.f_flags & MNT_LOCAL) &&
        memcmp(&v.f_fsid,&expected,sizeof expected)==0;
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
static BOOL Stable(SCFrame *leaf) {
    for (SCFrame *f=leaf; f; f=f->up) {
        struct stat now;
        if (fstat(f->fd,&now)<0 || !Same(now,f->saved) ||
            !VolumeOK(f->fd,f->volume)) return NO;
        if (f->up && (fstatat(f->up->fd,f->name,&now,AT_SYMLINK_NOFOLLOW)<0 ||
                      !Same(now,f->saved))) return NO;
    }
    return YES;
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

- (void)releaseHandles {
    if (!_ownsHandles) return;
    _ownsHandles=NO;
    if (_root.fd>=0) { close(_root.fd); _root.fd=-1; }
    if (_parent.fd>=0) { close(_parent.fd); _parent.fd=-1; }
}

- (void)dealloc { [self releaseHandles]; }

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
    if (fstatfs(_parent.fd,&v)<0 || fstat(_parent.fd,&_parent.saved)<0 ||
        fstat(_root.fd,&_root.saved)<0) {
        if (error) *error=Failure(SCReasonMetadataUnavailable,@"读取根能力失败",errno);
        return nil;
    }
    _parent.volume=v.f_fsid;
    _root.volume=v.f_fsid;
    _root.up=&_parent;
    _root.name=cache ? "Caches" : "Logs";
    if (!ValidDir(_parent.saved) || !ValidDir(_root.saved) ||
        _parent.saved.st_dev!=_root.saved.st_dev ||
        _parent.saved.st_ino==_root.saved.st_ino || !Stable(&_root)) {
        if (error) *error=Failure(SCReasonUnsafeParent,@"根绑定、权限、卷或身份不符合要求",0);
        return nil;
    }
    return self;
}

// Validate a regular file without reading content. O_EVTONLY is Darwin's
// event-only open. A pre-open stat rules out known special files.
- (NSError *)observe:(SCParts *)path frame:(SCFrame *)frame
                name:(const char *)name before:(struct stat)before {
    int fd=openat(frame->fd,name,O_EVTONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return Failure(SCReasonIOError,@"无法取得文件句柄",errno);
    struct stat opened, after;
    BOOL readOK=fstat(fd,&opened)==0;
#ifdef SC_WALKER_SYNTHETIC_TEST
    if (readOK && SCWalkSyntheticFault==2) opened.st_ino^=1;
#endif
    BOOL ok=readOK && Same(before,opened) &&
        VolumeOK(fd,frame->volume) && Stable(frame) &&
        fstatat(frame->fd,name,&after,AT_SYMLINK_NOFOLLOW)==0 && Same(opened,after);
    int closed=close(fd);
    if (!ok || closed!=0) return Failure(SCReasonIdentityChanged,@"文件、卷或绑定复核失败",0);
    SCFileIdentity *value=Snapshot(opened);
    if (!value) return Failure(SCReasonMetadataUnavailable,@"文件元数据无效",0);
    if (_pending[path]) return Failure(SCReasonIdentityChanged,@"重复目录项",0);
    if (_pending.count>=SCMaxFiles) return Failure(SCReasonResourceLimit,@"文件数量超限",0);
    _pending[path]=value;
    return nil;
}

- (NSError *)visit:(SCFrame *)frame path:(SCParts *)path skip:(SCSkip)skip;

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
    NSString *s=[[NSString alloc] initWithBytes:raw length:n encoding:NSASCIIStringEncoding];
    NSString *name=Part(s);
    if (!name || name.length!=n || memcmp(raw,name.UTF8String,n)!=0) {
        Skip(skip,Label(path,HexName((const unsigned char *)raw,n)),SCReasonInvalidPath,
             @"名称非 ASCII、含非法字符或过长，未查询该项元数据");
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
    if (!Stable(frame)) return Failure(SCReasonParentChanged,@"访问前目录链变化",0);
    struct stat before;
    if (fstatat(frame->fd,raw,&before,AT_SYMLINK_NOFOLLOW)<0)
        return Failure(SCReasonMetadataUnavailable,@"目录项状态不可用",errno);
    if (before.st_dev==_root.saved.st_dev && (!entry->d_ino || before.st_ino!=entry->d_ino))
        return Failure(SCReasonIdentityChanged,@"枚举与查询的 inode 不一致",0);

#ifdef SC_WALKER_SYNTHETIC_TEST
    if (SCWalkSyntheticFault==1 && route) before.st_dev^=1;
    if (SCWalkSyntheticFault==3 && !strcmp(raw,"ok.bin")) before.st_mode=S_IFIFO|0600;
#endif
    SCReasonCode reject=SCReasonNone;
    if (S_ISLNK(before.st_mode)) reject=SCReasonSymbolicLink;
    else if (before.st_dev!=_root.saved.st_dev) reject=SCReasonCrossVolume;
    else if (before.st_uid!=geteuid()) reject=SCReasonOwnerMismatch;
    else if (route) {
        if (!ValidDir(before)) reject=SCReasonUnsafeParent;
    } else if (S_ISDIR(before.st_mode)) reject=SCReasonUnknownRule;
    else if (!S_ISREG(before.st_mode)) reject=SCReasonUnsupportedFileType;
    else if (before.st_nlink!=1) reject=SCReasonHardLink;
    else if (before.st_flags!=0) reject=SCReasonLockedFile;
    if (reject!=SCReasonNone) {
        Skip(skip,label,reject,reject==SCReasonLockedFile ?
             @"文件系统标志非零，保守跳过" : SCReasonDescription(reject));
        if (route) return Failure(reject,@"登记目录无法安全到达",0);
        return nil;
    }
    if (!route) return [self observe:next frame:frame name:raw before:before];

    int fd=openat(frame->fd,raw,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return Failure(SCReasonIOError,@"无法打开登记目录",errno);
    SCFrame child={frame,fd,before,raw,frame->volume};
    NSError *failure=nil;
    @try {
        if (!Stable(&child)) failure=Failure(SCReasonParentChanged,@"子目录绑定改变",0);
        else failure=[self visit:&child path:next skip:skip];
        if (!failure && !Stable(&child))
            failure=Failure(SCReasonParentChanged,@"离开子目录时绑定改变",0);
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
    if (fstat(streamFD,&st)<0 || !Same(st,frame->saved) || !VolumeOK(streamFD,frame->volume)) {
        close(streamFD);
        return Failure(SCReasonIdentityChanged,@"目录流身份不一致",0);
    }
    DIR *dir=fdopendir(streamFD);
    if (!dir) {
        int saved=errno;
        close(streamFD);
        return Failure(SCReasonIOError,@"建立目录流失败",saved);
    }
    NSError *failure=nil;
    @try {
        while (!failure) {
            @autoreleasepool {
                if (![_token checkCancellationWithError:&failure]) break;
                if (!Stable(frame)) {
                    failure=Failure(SCReasonParentChanged,@"目录链复核失败",0);
                    break;
                }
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
    if (!failure && !Stable(frame)) failure=Failure(SCReasonParentChanged,@"目录遍历后状态变化",0);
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
                if (!Stable(&_root)) failure=Failure(SCReasonParentChanged,@"根能力已变化",0);
                else failure=[self visit:&_root path:@[] skip:onSkip];
            }
            if (!failure && _seen.count!=_directories.count)
                failure=Failure(SCReasonFileMissing,@"未能精确到达全部登记目录",0);
            if (!failure && !Stable(&_root))
                failure=Failure(SCReasonParentChanged,@"最终根目录复核失败",0);
            if (!failure && [token checkCancellationWithError:&failure])
                result=[_pending copy];
        }
    } @finally {
        _pending=nil;
        _seen=nil;
        _token=nil;
        [self releaseHandles];
    }
    if (failure && error) *error=failure;
    return result;
}
@end
