#import "SCExtraDiagnostics.h"
#import "SCLocalization.h"
#import <dispatch/dispatch.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Metadata-only read authority: selected local scope, pinned nofollow path
// components. Never open a link's target through the link, or resolve Finder
// aliases (that could mount a remote volume or read contents).
static const int DFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
static const NSUInteger DLimit=10000,DDepth=32,DRowLimit=1500;
static BOOL DName(NSString *n) {
    return [n isKindOfClass:NSString.class]&&n.length&&n.length<=255&&
        ![n containsString:@"/"]&&![n isEqual:@"."]&&![n isEqual:@".."]&&
        [n rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound&&
        [n lengthOfBytesUsingEncoding:NSUTF8StringEncoding]<=255;
}
static NSArray<NSString *> *DParts(NSString *path){
    if(![path hasPrefix:@"/"]||path.length>4096)return nil;
    if([path isEqual:@"/"])return @[];
    NSArray<NSString *> *parts=[[path substringFromIndex:1] componentsSeparatedByString:@"/"];
    if(parts.count>64)return nil;
    for(NSString *s in parts)if(!DName(s))return nil;
    return parts;
}
static BOOL DSame(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid;
}
static BOOL DStamp(struct stat a,struct stat b){
    return DSame(a,b)&&a.st_size==b.st_size&&a.st_nlink==b.st_nlink&&a.st_flags==b.st_flags&&
        a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec&&
        a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec;
}
static BOOL DLocal(int fd,struct statfs *out){
    struct statfs s;if(fstatfs(fd,&s)!=0||!(s.f_flags&MNT_LOCAL))return NO;
    if(out)*out=s;return YES;
}
// Refuse known mounted non-local paths without making a pathname lookup.
// Mounts can still change between observation and syscalls; no guarantee of
// atomic traversal is made. Every opened FD is separately checked.
static BOOL DKnownLocalPath(NSString *path){
    int needed=getfsstat(NULL,0,MNT_NOWAIT);
    if(needed<=0||needed>1024)return NO;
    NSUInteger slots=(NSUInteger)needed+16;
    struct statfs *mounts=calloc(slots,sizeof(*mounts));if(!mounts)return NO;
    int n=getfsstat(mounts,(int)(slots*sizeof(*mounts)),MNT_NOWAIT);
    BOOL ok=n>0&&(NSUInteger)n<slots;
    for(int i=0;ok&&i<n;i++){
        NSString *entry=[[NSString alloc]initWithBytes:mounts[i].f_mntonname length:strnlen(mounts[i].f_mntonname,sizeof mounts[i].f_mntonname) encoding:NSUTF8StringEncoding];
        if(!entry.length){ok=NO;break;}
        if(!(mounts[i].f_flags&MNT_LOCAL)&&([entry isEqual:@"/"]||[path isEqual:entry]||[path hasPrefix:[entry stringByAppendingString:@"/"]]))ok=NO;
    }
    free(mounts);return ok;
}
@interface SCDiagFrame:NSObject
@property(nonatomic,readonly) int fd;
@property(nonatomic,readonly) struct stat identity;
@property(nonatomic,copy,readonly) NSString *name;
- (instancetype)initWithFD:(int)fd identity:(struct stat)identity name:(NSString *)name;
@end
@implementation SCDiagFrame
- (instancetype)initWithFD:(int)fd identity:(struct stat)identity name:(NSString *)name{
    if((self=[super init])){_fd=fd;_identity=identity;_name=[name copy];}return self;
}
- (void)dealloc{if(_fd>=0)close(_fd);}
@end
static BOOL DStable(NSArray<SCDiagFrame *> *frames){
    if(!frames.count)return NO;
    for(NSUInteger i=0;i<frames.count;i++){
        SCDiagFrame *f=frames[i];struct stat now,at;
        if(fstat(f.fd,&now)||!DSame(now,f.identity)||!S_ISDIR(now.st_mode)||!DLocal(f.fd,NULL))return NO;
        int rc=i?fstatat(frames[i-1].fd,f.name.fileSystemRepresentation,&at,AT_SYMLINK_NOFOLLOW):fstatat(AT_FDCWD,"/",&at,AT_SYMLINK_NOFOLLOW);
        if(rc||!DSame(now,at))return NO;
    }
    return YES;
}
static SCDiagFrame *DOpenChild(SCDiagFrame *parent,NSString *name,struct stat expected){
    if(!DName(name)||!S_ISDIR(expected.st_mode))return nil;
    int fd=openat(parent.fd,name.fileSystemRepresentation,DFlags);if(fd<0)return nil;
    struct stat got;
    if(fstat(fd,&got)||!DSame(expected,got)||!DLocal(fd,NULL)){close(fd);return nil;}
    return [[SCDiagFrame alloc]initWithFD:fd identity:got name:name];
}
static NSArray<SCDiagFrame *> *DOpenDirectory(NSString *path){
    NSArray<NSString *> *parts=DParts(path);if(!parts||!DKnownLocalPath(path))return nil;
    int fd=open("/",DFlags);if(fd<0)return nil;
    struct stat root;if(fstat(fd,&root)||!DLocal(fd,NULL)){close(fd);return nil;}
    NSMutableArray<SCDiagFrame *> *chain=[NSMutableArray arrayWithObject:[[SCDiagFrame alloc]initWithFD:fd identity:root name:@"/"]];
    for(NSString *part in parts){
        struct stat before;if(!DStable(chain)||fstatat(chain.lastObject.fd,part.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW))return nil;
        SCDiagFrame *next=DOpenChild(chain.lastObject,part,before);if(!next)return nil;[chain addObject:next];
    }
    return DStable(chain)?[chain copy]:nil;
}
static BOOL DSameVolume(SCDiagFrame *f,SCDiagFrame *root){
    struct statfs a,b;return f.identity.st_dev==root.identity.st_dev&&DLocal(f.fd,&a)&&DLocal(root.fd,&b)&&
        memcmp(&a.f_fsid,&b.f_fsid,sizeof a.f_fsid)==0;
}
static NSString *DRelative(NSArray<NSString *> *parts){return [parts componentsJoinedByString:@"/"];}
static BOOL DChildStable(NSArray<SCDiagFrame *> *chain,NSString *name,struct stat before){
    struct stat after;return DStable(chain)&&fstatat(chain.lastObject.fd,name.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)==0&&DStamp(before,after);
}
static NSArray<NSString *> *DNormalizeTarget(NSString *raw,NSArray<NSString *> *parent,NSArray<NSString *> *scope){
    if(!raw.length||raw.length>4096||[raw rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
    BOOL absolute=[raw hasPrefix:@"/"];
    NSMutableArray<NSString *> *out=absolute?[NSMutableArray array]:[parent mutableCopy];
    BOOL appended=NO;
    for(NSString *component in [raw componentsSeparatedByString:@"/"]){
        if(!component.length)continue;
        if([component isEqual:@"."]){if(appended)return nil;continue;}
        // Only leading relative .. components are safe: their parents are
        // already pinned. Never collapse unknown path/.. as it could be a
        // missing directory or symlink with different kernel semantics.
        if([component isEqual:@".."]){if(absolute||appended||!out.count)return nil;[out removeLastObject];continue;}
        if(!DName(component)||out.count>=DDepth+64)return nil;[out addObject:component];appended=YES;
    }
    if(absolute){
        if(out.count<scope.count)return nil;
        for(NSUInteger i=0;i<scope.count;i++)if(![scope[i] isEqual:out[i]])return nil;
        [out removeObjectsInRange:NSMakeRange(0,scope.count)];
    }
    if(out.count>DDepth)return nil;
    return [out copy];
}
static NSString *DTargetStatus(NSArray<SCDiagFrame *> *rootChain,NSArray<NSString *> *target,NSString *rootPath,SCCancellationToken *token,NSTimeInterval deadline){
    if(!target||!DStable(rootChain))return @"unknown";
    NSMutableArray<SCDiagFrame *> *chain=[rootChain mutableCopy];
    for(NSUInteger i=0;i<target.count;i++){
        if(token.isCancelled||NSProcessInfo.processInfo.systemUptime>=deadline||!DStable(chain))return @"unknown";
        NSString *name=target[i];struct stat before,after;
        NSString *prefix=DRelative([target subarrayWithRange:NSMakeRange(0,i+1)]);
        if(!DKnownLocalPath([rootPath stringByAppendingPathComponent:prefix]))return @"unknown";
        if(fstatat(chain.lastObject.fd,name.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW)!=0){
            int err=errno;
            // A stable proven parent and repeated absence are needed. This is
            // an observation, not authorization to remove the link.
            if(err==ENOENT&&DStable(chain)&&fstatat(chain.lastObject.fd,name.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT)return @"missing";
            return @"unknown";
        }
        if(S_ISLNK(before.st_mode)||before.st_dev!=rootChain.lastObject.identity.st_dev)return @"unknown";
        if(S_ISDIR(before.st_mode)){
            SCDiagFrame *next=DOpenChild(chain.lastObject,name,before);
            if(!next||!DSameVolume(next,rootChain.lastObject))return @"unknown";
            [chain addObject:next];
        }else{
            if(i+1!=target.count||!S_ISREG(before.st_mode)||before.st_flags||!DChildStable(chain,name,before))return @"unknown";
        }
    }
    return DStable(chain)?@"present":@"unknown";
}
static NSString *DSymbolicStatus(NSArray<SCDiagFrame *> *chain,NSArray<SCDiagFrame *> *rootChain,
  NSArray<NSString *> *relativeParent,NSArray<NSString *> *scope,NSString *rootPath,NSString *name,struct stat before,SCCancellationToken *token,NSTimeInterval deadline){
    if(!DChildStable(chain,name,before))return @"unknown";
    char raw[4097];ssize_t n=readlinkat(chain.lastObject.fd,name.fileSystemRepresentation,raw,sizeof raw);
    if(n<=0||n>4096||!DChildStable(chain,name,before))return @"unknown";
    NSString *value=[[NSString alloc]initWithBytes:raw length:(NSUInteger)n encoding:NSUTF8StringEncoding];
    NSArray<NSString *> *target=DNormalizeTarget(value,relativeParent,scope);
    // A trailing slash requests a directory. The lexical resolver cannot
    // distinguish it from a file here, so keep it unknown rather than mislabel.
    if(([value hasSuffix:@"/"]&&![value isEqual:@"/"])||[value hasSuffix:@"/."])return @"unknown";
    NSString *status=DTargetStatus(rootChain,target,rootPath,token,deadline);
    return DChildStable(chain,name,before)?status:@"unknown";
}
static BOOL DPackage(NSString *name){
    return [@[@"app",@"bundle",@"framework",@"pkg",@"plugin",@"photoslibrary",@"photolibrary",@"sparsebundle",@"xcodeproj",@"xcworkspace",@"rtfd"] containsObject:name.pathExtension.lowercaseString];
}
static BOOL DAliasCandidate(NSArray<SCDiagFrame *> *chain,NSString *name,NSString *path,struct stat before){
    // Small regular local file only; this is a NSURL metadata property, not
    // alias resolution. No content, bookmark data or link target is requested.
    if(before.st_flags||before.st_size<0||before.st_size>1024*1024||before.st_nlink!=1||!DChildStable(chain,name,before))return NO;
    int fd=openat(chain.lastObject.fd,name.fileSystemRepresentation,O_EVTONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return NO;
    struct stat actual;BOOL stable=fstat(fd,&actual)==0&&DStamp(before,actual)&&DLocal(fd,NULL)&&DChildStable(chain,name,before);
    BOOL alias=NO;
    if(stable){
        NSNumber *value=nil;NSURL *url=[NSURL fileURLWithPath:path];NSError *error=nil;
        BOOL success=[url getResourceValue:&value forKey:NSURLIsAliasFileKey error:&error];
        alias=success&&!error&&[value isKindOfClass:NSNumber.class]&&value.boolValue&&
            fstat(fd,&actual)==0&&DStamp(before,actual)&&DChildStable(chain,name,before);
    }
    close(fd);return alias;
}
typedef struct{NSUInteger visited,missing,present,unknown,aliases,skipped;BOOL partial;NSTimeInterval deadline;} DAudit;
static void DWalk(NSArray<SCDiagFrame *> *rootChain,NSMutableArray<SCDiagFrame *> *chain,
    NSString *rootPath,NSArray<NSString *> *scope,NSMutableArray<NSString *> *parent,
    NSMutableArray<NSDictionary *> *rows,DAudit *stats,SCCancellationToken *token){
    if(parent.count>DDepth||token.isCancelled||stats->visited>=DLimit||NSProcessInfo.processInfo.systemUptime>=stats->deadline||!DStable(chain)){
        stats->partial=YES;stats->skipped++;return;
    }
    int scan=openat(chain.lastObject.fd,".",DFlags);struct stat original;
    if(scan<0||fstat(scan,&original)||!DSame(original,chain.lastObject.identity)){if(scan>=0)close(scan);stats->partial=YES;stats->skipped++;return;}
    DIR *dir=fdopendir(scan);if(!dir){close(scan);stats->partial=YES;stats->skipped++;return;}
    while(YES){@autoreleasepool{
        if(token.isCancelled||stats->visited>=DLimit||NSProcessInfo.processInfo.systemUptime>=stats->deadline||!DStable(chain)){stats->partial=YES;break;}
        errno=0;struct dirent *entry=readdir(dir);
        if(!entry){if(errno){stats->partial=YES;stats->skipped++;}break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        stats->visited++;
        NSString *name=[[NSString alloc]initWithBytes:entry->d_name length:entry->d_namlen encoding:NSUTF8StringEncoding];
        if(!DName(name)){stats->partial=YES;stats->skipped++;continue;}
        struct stat st;
        NSArray<NSString *> *full=[parent arrayByAddingObject:name];
        NSString *path=[rootPath stringByAppendingPathComponent:DRelative(full)];
        if((entry->d_type==DT_DIR||entry->d_type==DT_UNKNOWN)&&!DKnownLocalPath(path)){stats->partial=YES;stats->skipped++;continue;}
        if(fstatat(chain.lastObject.fd,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)){stats->partial=YES;stats->skipped++;continue;}
        if(st.st_dev!=rootChain.lastObject.identity.st_dev){stats->partial=YES;stats->skipped++;continue;}
        NSString *status=nil,*kind=nil;
        if(S_ISLNK(st.st_mode)){
            kind=@"symlink";status=DSymbolicStatus(chain,rootChain,parent,scope,rootPath,name,st,token,stats->deadline);
        }else if(S_ISDIR(st.st_mode)){
            if(DPackage(name)){stats->partial=YES;stats->skipped++;continue;}
            SCDiagFrame *child=DOpenChild(chain.lastObject,name,st);
            if(!child||!DSameVolume(child,rootChain.lastObject)){stats->partial=YES;stats->skipped++;continue;}
            [chain addObject:child];[parent addObject:name];DWalk(rootChain,chain,rootPath,scope,parent,rows,stats,token);
            [parent removeLastObject];[chain removeLastObject];
        }else if(S_ISREG(st.st_mode)){
            if(DAliasCandidate(chain,name,path,st)){kind=@"alias";status=@"unknown";}
            else if([name.pathExtension.lowercaseString isEqual:@"alias"]){kind=@"alias_candidate";status=@"unknown";}
        }
        if(kind){
            if([kind hasPrefix:@"alias"])stats->aliases++;
            if([status isEqual:@"missing"])stats->missing++;else if([status isEqual:@"present"])stats->present++;else stats->unknown++;
            if(rows.count<DRowLimit)[rows addObject:@{@"relativePath":DRelative(full),@"kind":kind,@"status":status?:@"unknown"}];
            else stats->partial=YES;
        }
    }}
    struct stat after;
    if(closedir(dir)!=0||fstat(chain.lastObject.fd,&after)||!DStamp(original,after)||!DStable(chain)){stats->partial=YES;stats->skipped++;}
}
NSDictionary *SCShortcutAudit(NSURL *url,SCCancellationToken *token){
    DAudit stats={0};stats.deadline=NSProcessInfo.processInfo.systemUptime+10;
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    NSArray<NSString *> *scope=[url isKindOfClass:NSURL.class]&&url.isFileURL?DParts(url.path):nil;
    NSArray<SCDiagFrame *> *chain=(scope&&!token.isCancelled&&getuid()==geteuid()&&geteuid()!=0)?DOpenDirectory(url.path):nil;
    if(chain)DWalk(chain,[chain mutableCopy],url.path,scope,[NSMutableArray array],rows,&stats,token);
    else stats.partial=YES;
    if(token.isCancelled)stats.partial=YES;
    if(chain&&!DStable(chain)){stats.partial=YES;[rows removeAllObjects];stats.missing=stats.present=stats.unknown=stats.aliases=0;}
    return @{@"rows":[rows copy],@"visited":@(stats.visited),@"missing":@(stats.missing),@"present":@(stats.present),
        @"unknown":@(stats.unknown),@"aliases":@(stats.aliases),@"skipped":@(stats.skipped),
        @"partial":stats.partial?@YES:@NO,@"cancelled":token.isCancelled?@YES:@NO};
}

// Fixed read-only OS tools. Capture bounded stdout and stderr separately;
// any diagnostic stderr is unknown rather than a false clean/empty result.
// The only process ever signalled is our own live, unreaped probe child.
typedef NS_ENUM(NSUInteger,DTool){DToolExtensions,DToolLaunchUser,DToolLaunchSystem,DToolLsof};
static NSDictionary *DRunTool(DTool tool,NSString *file,SCCancellationToken *token){
    if(token.isCancelled||getuid()!=geteuid()||geteuid()==0)return nil;
    int outfds[2],errfds[2];
    if(pipe(outfds)!=0)return nil;
    if(pipe(errfds)!=0){close(outfds[0]);close(outfds[1]);return nil;}
    int fds[]={outfds[0],outfds[1],errfds[0],errfds[1]};
    BOOL valid=YES;
    for(NSUInteger i=0;i<4;i++)if(fds[i]<=2||fcntl(fds[i],F_SETFD,FD_CLOEXEC)<0)valid=NO;
    if(fcntl(outfds[0],F_SETFL,O_NONBLOCK)<0||fcntl(errfds[0],F_SETFL,O_NONBLOCK)<0)valid=NO;
    posix_spawn_file_actions_t actions;
    if(!valid||posix_spawn_file_actions_init(&actions)!=0){for(NSUInteger i=0;i<4;i++)close(fds[i]);return nil;}
    int fail=posix_spawn_file_actions_adddup2(&actions,outfds[1],STDOUT_FILENO);
    if(!fail)fail=posix_spawn_file_actions_adddup2(&actions,errfds[1],STDERR_FILENO);
    for(NSUInteger i=0;i<4&&!fail;i++)fail=posix_spawn_file_actions_addclose(&actions,fds[i]);
    if(!fail)fail=posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
    char uid[64];snprintf(uid,sizeof uid,"gui/%u",(unsigned)getuid());
    char *extArgs[]={"systemextensionsctl","list",NULL};
    char *userArgs[]={"launchctl","print-disabled",uid,NULL};
    char *systemArgs[]={"launchctl","print-disabled","system",NULL};
    char *lsofArgs[]={"lsof","-nP","-t","--",(char *)file.fileSystemRepresentation,NULL};
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C","LC_ALL=C",NULL};
    const char *path=NULL;char **args=NULL;
    switch(tool){
        case DToolExtensions:path="/usr/bin/systemextensionsctl";args=extArgs;break;
        case DToolLaunchUser:path="/bin/launchctl";args=userArgs;break;
        case DToolLaunchSystem:path="/bin/launchctl";args=systemArgs;break;
        case DToolLsof:if(file&&DParts(file)){path="/usr/sbin/lsof";args=lsofArgs;}break;
    }
    if(!path||!args)fail=EINVAL;
    pid_t pid=0;if(!fail)fail=posix_spawn(&pid,path,&actions,NULL,args,env);
    posix_spawn_file_actions_destroy(&actions);close(outfds[1]);close(errfds[1]);
    if(fail){close(outfds[0]);close(errfds[0]);return nil;}
    NSMutableData *stdoutData=[NSMutableData data];NSUInteger stderrSize=0;
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+5;
    BOOL reaped=NO,ok=YES;int status=0;
    BOOL eof[2]={NO,NO};int readfds[2]={outfds[0],errfds[0]};
    while(!reaped||!eof[0]||!eof[1]){
        if(token.isCancelled||NSProcessInfo.processInfo.systemUptime>=deadline){ok=NO;break;}
        if(!reaped){
            pid_t r=waitpid(pid,&status,WNOHANG);
            if(r==pid)reaped=YES;
            else if(r<0&&errno!=EINTR){if(errno==ECHILD)reaped=YES;ok=NO;break;}
        }
        if(eof[0]&&eof[1]){if(!reaped)usleep(10000);continue;}
        struct pollfd p[2]={{eof[0]?-1:readfds[0],POLLIN,0},{eof[1]?-1:readfds[1],POLLIN,0}};
        int r=poll(p,2,50);if(r<0){if(errno==EINTR)continue;ok=NO;break;}
        if(!r)continue;
        for(NSUInteger i=0;i<2;i++){
            if(p[i].revents&(POLLERR|POLLNVAL)){ok=NO;break;}
            if(p[i].revents&(POLLIN|POLLHUP)){
                unsigned char bytes[4096];ssize_t n=read(readfds[i],bytes,sizeof bytes);
                if(n==0)eof[i]=YES;
                else if(n<0){if(errno!=EAGAIN&&errno!=EINTR){ok=NO;break;}}
                else if(i)stderrSize+=(NSUInteger)n;
                else if((NSUInteger)n>65536-stdoutData.length){ok=NO;break;}
                else [stdoutData appendBytes:bytes length:(NSUInteger)n];
                if(stderrSize>65536){ok=NO;break;}
            }
        }
        if(!ok)break;
    }
    close(outfds[0]);close(errfds[0]);
    if(!reaped){kill(pid,SIGKILL);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{int ignored;while(waitpid(pid,&ignored,0)<0&&errno==EINTR){}});}
    if(!ok||!reaped||!eof[0]||!eof[1]||stderrSize||!WIFEXITED(status))return nil;
    return @{@"data":[stdoutData copy],@"exit":@(WEXITSTATUS(status))};
}
static NSArray<NSString *> *DLines(NSData *data){
    if(![data isKindOfClass:NSData.class]||data.length>65536)return nil;
    NSString *s=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];if(!s)return nil;
    return [s componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet];
}
static NSString *DTrim(NSString *s){return [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];}
static NSNumber *DUnsigned(NSString *s,NSUInteger maximum){
    if(!s.length||s.length>10)return nil;
    NSUInteger n=0;
    for(NSUInteger i=0;i<s.length;i++){unichar c=[s characterAtIndex:i];if(c<'0'||c>'9'||n>(maximum-(NSUInteger)(c-'0'))/10)return nil;n=n*10+(NSUInteger)(c-'0');}
    return @(n);
}
NSNumber *SCSystemExtensionCount(NSData *data){
    NSArray<NSString *> *lines=DLines(data);if(!lines.count)return nil;
    // Native tool writes an explicit count header. Do not expose any bundle,
    // team, status names or version strings, or count guessed output lines.
    NSString *header=DTrim(lines.firstObject);
    for(NSString *suffix in @[@" extension(s)",@" extensions",@" extension"]){
        if([header hasSuffix:suffix])return DUnsigned([header substringToIndex:header.length-suffix.length],10000);
    }
    return nil;
}
NSDictionary *SCLaunchOverrideCounts(NSData *data){
    NSArray<NSString *> *lines=DLines(data);if(!lines.count)return nil;
    BOOL started=NO,ended=NO;NSUInteger enabled=0,disabled=0;
    NSMutableSet<NSString *> *seen=[NSMutableSet set];
    for(NSString *raw in lines){
        NSString *line=DTrim(raw);if(!line.length)continue;
        if(!started){if(![line isEqual:@"disabled services = {"])return nil;started=YES;continue;}
        if(ended)return nil;
        if([line isEqual:@"}"]){ended=YES;continue;}
        NSRange sep=[line rangeOfString:@" => "];if(sep.location==NSNotFound)return nil;
        NSString *label=DTrim([line substringToIndex:sep.location]),*value=DTrim([line substringFromIndex:NSMaxRange(sep)]);
        if(!label.length||[seen containsObject:label]||seen.count>=10000)return nil;[seen addObject:label];
        if([@[@"true",@"disabled"] containsObject:value])disabled++;
        else if([@[@"false",@"enabled"] containsObject:value])enabled++;
        else return nil;
    }
    return started&&ended?@{@"enabled":@(enabled),@"disabled":@(disabled)}:nil;
}
NSNumber *SCVisibleFileProcessCount(NSData *data,int code,pid_t ownPID){
    NSArray<NSString *> *lines=DLines(data);if(!lines||!(code==0||code==1))return nil;
    NSMutableSet<NSNumber *> *pids=[NSMutableSet set];
    for(NSString *raw in lines){
        NSString *line=DTrim(raw);if(!line.length)continue;
        NSNumber *n=DUnsigned(line,INT_MAX);if(!n||n.intValue<=0||pids.count>=10000)return nil;
        [pids addObject:n];
    }
    if((code==0&&!pids.count)||(code==1&&pids.count))return nil;
    [pids removeObject:@(ownPID)];return @(pids.count);
}
NSDictionary *SCFileUsage(NSURL *file,SCCancellationToken *token){
    if(![file isKindOfClass:NSURL.class]||!file.isFileURL||token.isCancelled||getuid()!=geteuid()||geteuid()==0)
        return @{@"status":@"unknown"};
    NSArray<NSString *> *parts=DParts(file.path);
    if(!parts.count||!DKnownLocalPath(file.path))return @{@"status":@"unknown"};
    NSString *name=parts.lastObject,*parent=[file.path stringByDeletingLastPathComponent];
    NSArray<SCDiagFrame *> *chain=DOpenDirectory(parent);
    if(!chain)return @{@"status":@"unknown"};
    struct stat before,after;
    if(fstatat(chain.lastObject.fd,name.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW)||!S_ISREG(before.st_mode)||
       before.st_uid!=getuid()||before.st_dev!=chain.lastObject.identity.st_dev||before.st_flags||!DChildStable(chain,name,before))
        return @{@"status":@"unknown"};
    int fd=openat(chain.lastObject.fd,name.fileSystemRepresentation,O_EVTONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return @{@"status":@"unknown"};
    NSDictionary *data=nil;
    if(fstat(fd,&after)==0&&DStamp(before,after)&&DLocal(fd,NULL)&&DChildStable(chain,name,before)){
        // Same pathname may race after verification; the probe only reports
        // visible counts and the original identity is checked again, never
        // an authorization to stop a process or move the file.
        data=DRunTool(DToolLsof,file.path,token);
        if(fstat(fd,&after)||!DStamp(before,after)||!DChildStable(chain,name,before))data=nil;
    }
    close(fd);
    NSNumber *count=data?SCVisibleFileProcessCount(data[@"data"],[data[@"exit"] intValue],getpid()):nil;
    return count?@{@"status":count.unsignedIntegerValue?@"observed":@"no_visible",@"count":count}:@{@"status":@"unknown"};
}
NSArray<NSDictionary *> *SCExtraSystemDiagnostics(SCCancellationToken *token){
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    NSDictionary *ext=DRunTool(DToolExtensions,nil,token);
    NSNumber *count=ext&&[ext[@"exit"] intValue]==0?SCSystemExtensionCount(ext[@"data"]):nil;
    [rows addObject:@{@"name":SCL(@"extra.extensions"),@"path":@"",@"category":@"category.system",@"status":count?SCL(@"management.observed"):SCL(@"management.unknown"),
        @"detail":count?[NSString stringWithFormat:SCL(@"extra.extensions_count"),count]:SCL(@"extra.system_unknown"),@"risk":SCL(@"management.readonly")}];
    for(NSUInteger i=0;i<2&&!token.isCancelled;i++){
        NSDictionary *result=DRunTool(i?DToolLaunchSystem:DToolLaunchUser,nil,token);
        NSDictionary *counts=result&&[result[@"exit"] intValue]==0?SCLaunchOverrideCounts(result[@"data"]):nil;
        [rows addObject:@{@"name":SCL(i?@"extra.launch_system":@"extra.launch_user"),@"path":@"",@"category":@"category.system",
            @"status":counts?SCL(@"management.observed"):SCL(@"management.unknown"),
            @"detail":counts?[NSString stringWithFormat:SCL(@"extra.launch_count"),counts[@"enabled"],counts[@"disabled"]]:SCL(@"extra.system_unknown"),@"risk":SCL(@"management.readonly")}];
    }
    return token.isCancelled?@[]:[rows copy];
}
