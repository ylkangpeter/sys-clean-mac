#import "SCAutomation.h"
#import "SCScanEngine.h"
#import "SCLanguage.h"
#import "SCStorage.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <spawn.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#import <dispatch/dispatch.h>

static NSString *const Label=@"org.sysclean.mac.quickscan";
#ifdef SC_AUTOMATION_TESTING
// Fixture-only seam. Test builds cannot invoke real launchctl or consult
// real user protections during the SetSchedule transaction.
static NSString *SCTestScheduleRoot,*SCTestCurrentBinary;
static NSArray *SCTestSchedulePolicy;
static int (^SCTestScheduleRunner)(NSArray *,NSData **);
#endif

// NSString's stringByStandardizingPath can resolve symlinks/strip /private
// from an existing path on Darwin. Do not use that presentation normalization
// as a literal spelling check. Check each component instead; existing parent
// directories are independently bound by POSIX realpath below.
static BOOL ScheduleLiteralPath(NSString *path){
    if(![path isKindOfClass:NSString.class]||![path hasPrefix:@"/"]||path.length<2||path.length>PATH_MAX||
       [path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return NO;
    NSArray *parts=[[path substringFromIndex:1] componentsSeparatedByString:@"/"];
    for(NSString *part in parts)
        if(!part.length||[part isEqual:@"."]||[part isEqual:@".."]||[part lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>NAME_MAX)return NO;
    return YES;
}
NSString *SCShortcutPage(NSURL *url){
    if(![url isKindOfClass:NSURL.class]||![url.scheme isEqual:@"sysclean"]||![url.host isEqual:@"scan"]||url.user||url.password||url.query||url.fragment||url.port)return nil;
    // Reject percent-encoded, ambiguous or normalized spellings so a future
    // route cannot be smuggled through an open-URL request.
    if(![url.absoluteString isEqual:[@"sysclean://scan" stringByAppendingString:url.path?:@""]])return nil;
    return @{@"/quick":@"系统清理",@"/space":@"空间分析",@"/developer":@"开发环境",@"/full":@"全盘索引"}[url.path];
}
static NSDictionary *Job(NSString *binary,NSInteger hour,NSInteger minute){
    if(!ScheduleLiteralPath(binary)||
       ![binary hasSuffix:@".app/Contents/MacOS/SysCleanMac"]||hour<0||hour>23||minute<0||minute>59)return nil;
    return @{@"Label":Label,@"ProgramArguments":@[binary,@"--scheduled-quick-scan"],
        @"StartCalendarInterval":@{@"Hour":@(hour),@"Minute":@(minute)},@"ProcessType":@"Background"};
}
static BOOL OwnedJob(NSDictionary *dict){
    if(![dict isKindOfClass:NSDictionary.class])return NO;
    id args=dict[@"ProgramArguments"],time=dict[@"StartCalendarInterval"];
    if(![args isKindOfClass:NSArray.class]||[args count]!=2||![args[0] isKindOfClass:NSString.class]||
       ![time isKindOfClass:NSDictionary.class]||![time[@"Hour"] isKindOfClass:NSNumber.class]||
       ![time[@"Minute"] isKindOfClass:NSNumber.class])return NO;
    double h=[time[@"Hour"] doubleValue],m=[time[@"Minute"] doubleValue];
    if(!isfinite(h)||!isfinite(m)||floor(h)!=h||floor(m)!=m)return NO;
    return [dict isEqual:Job(args[0],[time[@"Hour"] integerValue],[time[@"Minute"] integerValue])];
}
static BOOL ScheduleCanonicalDirectory(NSString *path,BOOL allowMissing){
    if(!path.isAbsolutePath)return NO;
    char resolved[PATH_MAX];
    if(realpath(path.fileSystemRepresentation,resolved)){
        NSString *physical=[NSFileManager.defaultManager stringWithFileSystemRepresentation:resolved length:strlen(resolved)];
        return [path isEqual:physical];
    }
    // The ordinary LaunchAgents directory may not exist on a new account.
    // Only allow creating the last missing component under an existing
    // physically-bound directory, never through a symbolic-link ancestor.
    if(!allowMissing||errno!=ENOENT||[path isEqual:@"/"])return NO;
    struct stat st;if(lstat(path.fileSystemRepresentation,&st)==0||errno!=ENOENT)return NO;
    return ScheduleCanonicalDirectory(path.stringByDeletingLastPathComponent,NO);
}
static NSString *SchedulePath(void){
    return [SCCurrentHome() stringByAppendingPathComponent:@"Library/LaunchAgents/org.sysclean.mac.quickscan.plist"];
}
static BOOL SameEntry(struct stat a, struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&a.st_uid==b.st_uid&&
        a.st_nlink==b.st_nlink&&a.st_size==b.st_size&&
        a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec&&
        a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec;
}
// Do not deserialize special files, links, untrusted owners or unbounded plists.
// nil + absent means no file; nil + !absent means inaccessible/foreign/invalid.
#ifdef SC_AUTOMATION_TESTING
static const char *SCTestScheduleReadFailure;
#endif
static NSDictionary *ReadScheduleBound(NSString *path,BOOL *absent,struct stat *identity){
#ifdef SC_AUTOMATION_TESTING
    SCTestScheduleReadFailure="path";
#endif
    if(absent)*absent=NO;
    if(!ScheduleLiteralPath(path))return nil;
    NSString *parent=path.stringByDeletingLastPathComponent;
    if(!ScheduleCanonicalDirectory(parent,YES))return nil;
    int dir=open(parent.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(dir<0){if(errno==ENOENT&&absent)*absent=YES;return nil;}
    __attribute__((objc_precise_lifetime)) NSString *leafName=path.lastPathComponent;
    const char *leaf=leafName.fileSystemRepresentation;
    struct stat owner,before,after,bound;struct statfs fs;
    NSDictionary *result=nil;int fd=-1;
#ifdef SC_AUTOMATION_TESTING
    SCTestScheduleReadFailure="directory ownership";
#endif
    if(fstat(dir,&owner)||!S_ISDIR(owner.st_mode)||owner.st_uid!=getuid()||(owner.st_mode&0022)||
       fstatfs(dir,&fs)||!(fs.f_flags&MNT_LOCAL))goto finish;
    #ifdef SC_AUTOMATION_TESTING
    SCTestScheduleReadFailure="open";
#endif
    fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0){if(errno==ENOENT&&absent)*absent=YES;goto finish;}
    #ifdef SC_AUTOMATION_TESTING
    SCTestScheduleReadFailure="file type, permissions, owner, volume or size";
#endif
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=getuid()||(before.st_mode&0022)||
       before.st_nlink!=1||before.st_dev!=owner.st_dev||before.st_size<=0||before.st_size>65536)goto finish;
    {
        NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)before.st_size];
        size_t count=0;while(count<data.length){ssize_t n=read(fd,(char *)data.mutableBytes+count,data.length-count);
            if(n<0&&errno==EINTR)continue;if(n<=0)break;count+=(NSUInteger)n;}
        #ifdef SC_AUTOMATION_TESTING
        SCTestScheduleReadFailure="read or identity";
#endif
        if(count!=data.length||fstat(fd,&after)||fstatat(dir,leaf,&bound,AT_SYMLINK_NOFOLLOW)||
           !SameEntry(before,after)||!SameEntry(before,bound)||lstat(parent.fileSystemRepresentation,&bound)||
           bound.st_dev!=owner.st_dev||bound.st_ino!=owner.st_ino)goto finish;
        #ifdef SC_AUTOMATION_TESTING
        SCTestScheduleReadFailure="property list or unsupported job";
#endif
        id parsed=[NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL];
        if(OwnedJob(parsed)){result=parsed;if(identity)*identity=after;}
    }
finish:
    if(fd>=0)close(fd);close(dir);return result;
}
static NSDictionary *ReadSchedule(NSString *path,BOOL *absent){return ReadScheduleBound(path,absent,NULL);}
// NSDataWritingWithoutOverwriting does not guarantee a private creation
// mode (e.g. umask 002 may create 0664, which our reader correctly rejects).
// Use a bound directory and explicit exclusive 0600 creation in production
// as well as the synthetic fixture. Never chmod or overwrite preexisting
// paths; a failed partial file remains for user inspection.
static BOOL WriteScheduleFile(NSString *path,NSDictionary *job){
    if(!ScheduleLiteralPath(path)||!OwnedJob(job))return NO;
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:job format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    if(!data.length||data.length>65536)return NO;
    NSString *parent=path.stringByDeletingLastPathComponent;
    if(!ScheduleCanonicalDirectory(parent,NO))return NO;
    int dir=open(parent.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(dir<0)return NO;
    __attribute__((objc_precise_lifetime)) NSString *leafName=path.lastPathComponent;
    const char *leaf=leafName.fileSystemRepresentation;
    int fd=-1;BOOL ok=NO;struct stat owner,before,after,bound;struct statfs fs;
    if(fstat(dir,&owner)||!S_ISDIR(owner.st_mode)||owner.st_uid!=getuid()||(owner.st_mode&0022)||
       fstatfs(dir,&fs)||!(fs.f_flags&MNT_LOCAL))goto finish;
    fd=openat(dir,leaf,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0||fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=getuid()||
       (before.st_mode&0077)||before.st_nlink!=1||before.st_dev!=owner.st_dev)goto finish;
    {
        size_t used=0;
        while(used<data.length){ssize_t n=write(fd,(const char *)data.bytes+used,data.length-used);
            if(n<0&&errno==EINTR)continue;if(n<=0)break;used+=(NSUInteger)n;}
        ok=used==data.length&&fsync(fd)==0&&fstat(fd,&after)==0&&
           before.st_dev==after.st_dev&&before.st_ino==after.st_ino&&before.st_uid==after.st_uid&&
           before.st_mode==after.st_mode&&after.st_nlink==1&&after.st_size==(off_t)data.length&&
           fstatat(dir,leaf,&bound,AT_SYMLINK_NOFOLLOW)==0&&SameEntry(after,bound)&&
           lstat(parent.fileSystemRepresentation,&bound)==0&&owner.st_dev==bound.st_dev&&owner.st_ino==bound.st_ino;
    }
finish:
    if(fd>=0&&close(fd))ok=NO;close(dir);return ok;
}
static BOOL ScheduleAllowsScan(NSDictionary *job,NSString *binary){
    return OwnedJob(job)&&[job[@"ProgramArguments"][0] isEqual:binary];
}
// The task may point only to the running app's own physical executable.
// No arbitrary executable is accepted from a plist or user-entered path.
static NSString *PhysicalPath(NSString *path){
    if(!ScheduleLiteralPath(path))return nil;
    char resolved[PATH_MAX];if(!realpath(path.fileSystemRepresentation,resolved))return nil;
    NSString *physical=[NSFileManager.defaultManager stringWithFileSystemRepresentation:resolved length:strlen(resolved)];
    return ScheduleLiteralPath(physical)?physical:nil;
}
static NSString *ScheduleCurrentBinary(void){
#ifdef SC_AUTOMATION_TESTING
    return SCTestScheduleRoot&&[SCTestCurrentBinary hasPrefix:[SCTestScheduleRoot stringByAppendingString:@"/"]]&&Job(SCTestCurrentBinary,0,0)&&
      [PhysicalPath(SCTestCurrentBinary) isEqual:SCTestCurrentBinary]?SCTestCurrentBinary:nil;
#else
    if(!getuid()||geteuid()!=getuid())return nil;
    NSBundle *bundle=NSBundle.mainBundle;
    if(![bundle.bundleIdentifier isEqual:@"org.sysclean.mac"]||![[bundle objectForInfoDictionaryKey:@"CFBundleExecutable"] isEqual:@"SysCleanMac"])return nil;
    uint32_t length=PATH_MAX;char running[PATH_MAX];
    if(_NSGetExecutablePath(running,&length)!=0)return nil;
    NSString *process=[NSFileManager.defaultManager stringWithFileSystemRepresentation:running length:strlen(running)];
    NSString *binary=PhysicalPath(bundle.executablePath),*actual=PhysicalPath(process),*root=PhysicalPath(bundle.bundlePath);
    if(!binary||![binary isEqual:actual]||!root||![binary isEqual:[root stringByAppendingPathComponent:@"Contents/MacOS/SysCleanMac"]]||!Job(binary,0,0))return nil;
    struct stat before,opened,after;struct statfs fs;
    if(lstat(binary.fileSystemRepresentation,&before)||!S_ISREG(before.st_mode)||before.st_nlink!=1||
       (before.st_uid!=getuid()&&before.st_uid!=0)||(before.st_mode&0022)||!(before.st_mode&S_IXUSR))return nil;
    int fd=open(binary.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return nil;
    BOOL valid=!fstat(fd,&opened)&&SameEntry(before,opened)&&!lstat(binary.fileSystemRepresentation,&after)&&SameEntry(opened,after)&&!fstatfs(fd,&fs)&&(fs.f_flags&MNT_LOCAL);
    close(fd);return valid?binary:nil;
#endif
}
typedef NS_ENUM(NSUInteger,SchedulePreviousLocation){SchedulePreviousUnknown,SchedulePreviousMissing,SchedulePreviousSame,SchedulePreviousOther};
// A missing path is positive evidence only when the existing ancestors are
// local nofollow directories. Permissions, other files, unsafe links and
// unknown mounts are not equivalent to absence.
static SchedulePreviousLocation SchedulePreviousPath(NSString *path,NSString *binary){
    if(!Job(path,0,0)||!Job(binary,0,0))return SchedulePreviousUnknown;
    if([path isEqual:binary])return SchedulePreviousSame;
    NSString *resolved=PhysicalPath(path);
    if(resolved)return [resolved isEqual:binary]?SchedulePreviousSame:SchedulePreviousOther;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return SchedulePreviousUnknown;
    NSArray *parts=[[path substringFromIndex:1] componentsSeparatedByString:@"/"];
    SchedulePreviousLocation result=SchedulePreviousUnknown;
    for(NSUInteger i=0;i<parts.count;i++){
        struct stat st,opened;struct statfs fs;
        if(fstatfs(fd,&fs)||!(fs.f_flags&MNT_LOCAL))break;
        NSString *part=parts[i];
        if(fstatat(fd,part.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)){
            if(errno==ENOENT)result=SchedulePreviousMissing;
            break;
        }
        if(i==parts.count-1){result=SchedulePreviousOther;break;}
        if(!S_ISDIR(st.st_mode))break;
        int child=openat(fd,part.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(child<0)break;
        if(fstat(child,&opened)||st.st_dev!=opened.st_dev||st.st_ino!=opened.st_ino){close(child);break;}
        close(fd);fd=child;
    }
    close(fd);return result;
}
typedef NS_ENUM(NSUInteger,ScheduleReconfigureKind){ScheduleReconfigureBlocked,ScheduleReconfigureNew,ScheduleReconfigureSame,ScheduleReconfigureMoved};
static ScheduleReconfigureKind ScheduleReconfigureEvidence(NSDictionary *old,BOOL absent,NSString *binary,SchedulePreviousLocation previous){
    if(!Job(binary,0,0))return ScheduleReconfigureBlocked;
    if(absent)return old?ScheduleReconfigureBlocked:ScheduleReconfigureNew;
    if(!OwnedJob(old))return ScheduleReconfigureBlocked;
    if(ScheduleAllowsScan(old,binary))return ScheduleReconfigureSame;
    // A legacy plist had no separate identity receipt. Its exact format,
    // securely read current-user file, stale/same executable path evidence and
    // explicit relocation confirmation are required. Never run the old binary.
    return previous==SchedulePreviousMissing||previous==SchedulePreviousSame?ScheduleReconfigureMoved:ScheduleReconfigureBlocked;
}
static ScheduleReconfigureKind ScheduleReconfigure(NSDictionary *old,BOOL absent,NSString *binary){
    SchedulePreviousLocation previous=OwnedJob(old)?SchedulePreviousPath(old[@"ProgramArguments"][0],binary):SchedulePreviousUnknown;
    return ScheduleReconfigureEvidence(old,absent,binary,previous);
}
int SCBackgroundScan(void){
    // The command-line spelling is not permission on its own. Require the
    // explicitly configured, intact job associated with this exact app.
    NSString *path=SchedulePath();
    NSDictionary *installed=ReadSchedule(path,NULL);
    NSString *binary=ScheduleCurrentBinary();
    if(!binary||!ScheduleAllowsScan(installed,binary))return 1;
    NSArray *policy=SCLoadProtections();if(!policy||SCOriginalIsProtected(path,policy))return 1;
    for(NSString *entry in policy)if([entry caseInsensitiveCompare:@"bundle:org.sysclean.mac"]==NSOrderedSame)return 1;
    __block NSUInteger errors=0;
    NSArray *rows=SCAnalyze(@"系统清理",[SCCancellationToken new],policy,100,1,^(NSString *note){(void)note;errors++;});
    if(![SCLoadProtections() isEqual:policy]||![installed isEqual:ReadSchedule(path,NULL)]||![binary isEqual:ScheduleCurrentBinary()])return 1;
    NSUInteger eligible=0;uint64_t bytes=0;
    for(NSDictionary *row in rows)if([row[@"preview"] boolValue]){eligible++;bytes+=[row[@"bytes"] unsignedLongLongValue];}
    return SCAppendHistory(@{@"timestamp":NSDate.date.description,@"page":@"定时扫描",@"count":@(eligible),
        @"issues":@(errors),@"partial":@(errors>0),@"detail":[NSByteCountFormatter stringFromByteCount:bytes countStyle:NSByteCountFormatterCountStyleFile]},NULL)?0:1;
}
// Fixed local launchctl invocation; capture is bounded and never displayed
// or retained. A timeout is uncertain, not proof a service is absent.
static int Run(NSArray<NSString *> *args,NSData **captured){
#ifdef SC_AUTOMATION_TESTING
    return SCTestScheduleRunner?SCTestScheduleRunner(args,captured):-1;
#else
    if(args.count<2||args.count>3)return -1;
    int descriptors[2];if(pipe(descriptors))return -1;
    if(descriptors[0]<=2||descriptors[1]<=2||fcntl(descriptors[0],F_SETFL,O_NONBLOCK)<0||
       fcntl(descriptors[0],F_SETFD,FD_CLOEXEC)<0||fcntl(descriptors[1],F_SETFD,FD_CLOEXEC)<0){close(descriptors[0]);close(descriptors[1]);return -1;}
    posix_spawn_file_actions_t actions;if(posix_spawn_file_actions_init(&actions)){close(descriptors[0]);close(descriptors[1]);return -1;}
    int error=posix_spawn_file_actions_adddup2(&actions,descriptors[1],STDOUT_FILENO);
    if(!error)error=posix_spawn_file_actions_adddup2(&actions,descriptors[1],STDERR_FILENO);
    if(!error)error=posix_spawn_file_actions_addclose(&actions,descriptors[0]);
    if(!error)error=posix_spawn_file_actions_addclose(&actions,descriptors[1]);
    if(!error)error=posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
    __attribute__((objc_precise_lifetime)) NSArray *held=[args copy];
    char *argv[5]={"launchctl",NULL,NULL,NULL,NULL};
    for(NSUInteger i=0;i<held.count;i++)argv[i+1]=(char *)[held[i] fileSystemRepresentation];
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C","LC_ALL=C",NULL};
    pid_t pid=0;if(!error)error=posix_spawn(&pid,"/bin/launchctl",&actions,NULL,argv,env);
    posix_spawn_file_actions_destroy(&actions);close(descriptors[1]);if(error){close(descriptors[0]);return -1;}
    NSMutableData *data=[NSMutableData data];BOOL eof=NO,reaped=NO,ok=YES;int status=0;
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+8;
    while(!eof||!reaped){
        if(NSProcessInfo.processInfo.systemUptime>=deadline){ok=NO;break;}
        if(!reaped){pid_t p=waitpid(pid,&status,WNOHANG);if(p==pid)reaped=YES;else if(p<0&&errno!=EINTR){if(errno==ECHILD)reaped=YES;ok=NO;break;}}
        if(eof){if(!reaped)usleep(10000);continue;}
        struct pollfd p={descriptors[0],POLLIN,0};int n=poll(&p,1,50);
        if(n<0){if(errno==EINTR)continue;ok=NO;break;}
        if(!n)continue;if(p.revents&(POLLERR|POLLNVAL)){ok=NO;break;}
        if(p.revents&(POLLIN|POLLHUP)){
            uint8_t buffer[8192];ssize_t bytes=read(descriptors[0],buffer,sizeof(buffer));
            if(!bytes)eof=YES;
            else if(bytes<0){if(errno!=EAGAIN&&errno!=EINTR){ok=NO;break;}}
            else if((NSUInteger)bytes>256*1024-data.length){ok=NO;break;}
            else [data appendBytes:buffer length:(NSUInteger)bytes];
        }
    }
    close(descriptors[0]);
    if(!reaped){kill(pid,SIGKILL);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{int ignored;while(waitpid(pid,&ignored,0)<0&&errno==EINTR){}});}
    if(!ok||!eof||!reaped||!WIFEXITED(status))return -1;
    if(captured)*captured=data;return WEXITSTATUS(status);
#endif
}
// A failed command can mean denial, unavailable GUI domain or a timeout,
// not absence. Require the specific no-such-service exit and exact C-locale
// diagnostic for this own service and GUI UID. Unknown formats fail closed.
static BOOL ScheduleExplicitlyAbsent(int status,NSData *data,uid_t uid){
    if(status!=113||!data.length||data.length>1024)return NO;
    NSString *text=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];if(!text)return NO;
    text=[text stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
    NSString *prefix=[NSString stringWithFormat:@"Could not find service \"%@\" in domain for ",Label];
    return [text isEqual:[prefix stringByAppendingFormat:@"user gui: %u",uid]]||[text isEqual:[prefix stringByAppendingFormat:@"uid: %u",uid]];
}
static BOOL SchedulePrintedValue(NSString *observed,NSString *expected){
    if(![observed isKindOfClass:NSString.class]||![expected isKindOfClass:NSString.class])return NO;
    if([observed isEqual:expected])return YES;
    // Accept unescaped quoted paths/arguments in alternate launchctl
    // formatting, never interpret escape sequences or nested text.
    if([expected containsString:@"\""]||[expected containsString:@"\\"])return NO;
    return [observed isEqual:[NSString stringWithFormat:@"\"%@\"",expected]];
}
static BOOL ScheduleLoadedMatches(NSData *data,NSString *service,NSString *path,NSDictionary *old){
    if(!OwnedJob(old)||!data.length||data.length>256*1024)return NO;
    NSString *text=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];if(!text)return NO;
    NSArray *lines=[text componentsSeparatedByString:@"\n"];
    if(![lines.firstObject isEqual:[service stringByAppendingString:@" = {"]])return NO;
    NSString *configuredPath=nil,*program=nil;
    NSMutableArray *arguments=nil;BOOL inArguments=NO;
    for(NSString *line in lines){
        NSString *field=nil,*child=nil;
        if([line hasPrefix:@"\t\t"]&&![line hasPrefix:@"\t\t\t"])child=[line substringFromIndex:2];
        else if([line hasPrefix:@"        "]&&![line hasPrefix:@"            "])child=[line substringFromIndex:8];
        else if([line hasPrefix:@"\t"]&&![line hasPrefix:@"\t\t"])field=[line substringFromIndex:1];
        else if([line hasPrefix:@"    "]&&![line hasPrefix:@"        "])field=[line substringFromIndex:4];
        if(inArguments){
            if([field isEqual:@"}"]){inArguments=NO;continue;}
            if(!child||arguments.count>=2)return NO;[arguments addObject:child];continue;
        }
        if([field hasPrefix:@"path = "]){if(configuredPath)return NO;configuredPath=[field substringFromIndex:7];}
        else if([field hasPrefix:@"program = "]){if(program)return NO;program=[field substringFromIndex:10];}
        else if([field isEqual:@"arguments = {"]){if(arguments)return NO;arguments=[NSMutableArray array];inArguments=YES;}
    }
    return !inArguments&&SchedulePrintedValue(configuredPath,path)&&SchedulePrintedValue(program,old[@"ProgramArguments"][0])&&
      arguments.count==2&&SchedulePrintedValue(arguments[0],old[@"ProgramArguments"][0])&&SchedulePrintedValue(arguments[1],@"--scheduled-quick-scan");
}
static BOOL ScheduleSameMovedIdentity(struct stat before,struct stat after){
    return before.st_dev==after.st_dev&&before.st_ino==after.st_ino&&before.st_mode==after.st_mode&&before.st_uid==after.st_uid&&
       before.st_nlink==after.st_nlink&&before.st_size==after.st_size&&before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec&&before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec;
}
// Only an explicitly verified current-user configuration can be displaced;
// both identities remain present after an atomic swap. A same-UID race is not
// eliminated by the checks, so an uncertain result is never retried.
static BOOL ScheduleSwapFiles(NSString *path,NSDictionary *old,struct stat oldIdentity,NSString *staging,NSDictionary *job,struct stat stagedIdentity){
    NSString *parent=path.stringByDeletingLastPathComponent;
    if(!ScheduleLiteralPath(path)||!ScheduleLiteralPath(staging)||![parent isEqual:staging.stringByDeletingLastPathComponent]||[path isEqual:staging]||!ScheduleCanonicalDirectory(parent,NO))return NO;
    struct stat oldNow={0},stageNow={0};BOOL absent=NO;
    NSDictionary *found=ReadScheduleBound(path,&absent,&oldNow);
    if(old?(![old isEqual:found]||!SameEntry(oldIdentity,oldNow)):(!absent||found))return NO;
    if(job&&(![job isEqual:ReadScheduleBound(staging,NULL,&stageNow)]||!SameEntry(stagedIdentity,stageNow)))return NO;
    int dir=open(parent.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(dir<0)return NO;
    struct stat owner,bound,entry;struct statfs fs;BOOL ok=NO;
    __attribute__((objc_precise_lifetime)) NSString *leafName=path.lastPathComponent,*stageName=staging.lastPathComponent;
    const char *leaf=leafName.fileSystemRepresentation,*stage=stageName.fileSystemRepresentation;
    if(!fstat(dir,&owner)&&S_ISDIR(owner.st_mode)&&owner.st_uid==getuid()&&!(owner.st_mode&0022)&&!fstatfs(dir,&fs)&&(fs.f_flags&MNT_LOCAL)&&
       !lstat(parent.fileSystemRepresentation,&bound)&&owner.st_dev==bound.st_dev&&owner.st_ino==bound.st_ino){
        BOOL oldBound=old?(!fstatat(dir,leaf,&entry,AT_SYMLINK_NOFOLLOW)&&SameEntry(oldIdentity,entry)):(fstatat(dir,leaf,&entry,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT);
        BOOL stageBound=job?(!fstatat(dir,stage,&entry,AT_SYMLINK_NOFOLLOW)&&SameEntry(stagedIdentity,entry)):(fstatat(dir,stage,&entry,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT);
        if(oldBound&&stageBound){
            if(old&&job)ok=renameatx_np(dir,stage,dir,leaf,RENAME_SWAP)==0;
            else if(job)ok=renameatx_np(dir,stage,dir,leaf,RENAME_EXCL)==0;
            else if(old)ok=renameatx_np(dir,leaf,dir,stage,RENAME_EXCL)==0;
        }
    }
    close(dir);if(!ok)return NO;
    struct stat newNow={0},backupNow={0};BOOL missing=NO;
    NSDictionary *newAtPath=ReadScheduleBound(path,&missing,&newNow);
    if(job?(![job isEqual:newAtPath]||!ScheduleSameMovedIdentity(stagedIdentity,newNow)):(!missing||newAtPath))return NO;
    if(old&&(![old isEqual:ReadScheduleBound(staging,NULL,&backupNow)]||!ScheduleSameMovedIdentity(oldIdentity,backupNow)))return NO;
    return YES;
}
static BOOL ScheduleRemoveVerifiedBackup(NSString *path,NSDictionary *expected,struct stat identity){
    struct stat fresh;if(![expected isEqual:ReadScheduleBound(path,NULL,&fresh)]||!ScheduleSameMovedIdentity(identity,fresh))return NO;
    NSString *parent=path.stringByDeletingLastPathComponent;int dir=open(parent.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(dir<0)return NO;
    struct stat bound,owner,entry;struct statfs fs;
    __attribute__((objc_precise_lifetime)) NSString *name=path.lastPathComponent;const char *leaf=name.fileSystemRepresentation;
    BOOL ok=!fstat(dir,&owner)&&owner.st_uid==getuid()&&!(owner.st_mode&0022)&&!fstatfs(dir,&fs)&&(fs.f_flags&MNT_LOCAL)&&
       !lstat(parent.fileSystemRepresentation,&bound)&&owner.st_dev==bound.st_dev&&owner.st_ino==bound.st_ino&&
       !fstatat(dir,leaf,&entry,AT_SYMLINK_NOFOLLOW)&&SameEntry(fresh,entry)&&unlinkat(dir,leaf,0)==0;
    close(dir);return ok;
}
static NSArray *ScheduleProtections(void){
#ifdef SC_AUTOMATION_TESTING
    return SCTestSchedulePolicy;
#else
    return SCLoadProtections();
#endif
}
static BOOL SchedulePolicyAllows(NSString *path,NSArray *policy){
#ifdef SC_AUTOMATION_TESTING
    if(!SCTestScheduleRoot||![path hasPrefix:[SCTestScheduleRoot stringByAppendingString:@"/"]]||!policy||![SCTestSchedulePolicy isEqual:policy])return NO;
#else
    if(!policy||![SCLoadProtections() isEqual:policy]||SCOriginalIsProtected(path,policy))return NO;
#endif
    for(NSString *entry in policy)if([entry caseInsensitiveCompare:@"bundle:org.sysclean.mac"]==NSOrderedSame)return NO;
    return YES;
}
static BOOL SetSchedule(NSString *path,NSDictionary *old,struct stat oldIdentity,NSDictionary *job,NSString *binary,ScheduleReconfigureKind confirmedKind,NSString **retainedPath){
    if(retainedPath)*retainedPath=nil;
    NSArray *policy=ScheduleProtections();
    if(![binary isEqual:ScheduleCurrentBinary()]||!SchedulePolicyAllows(path,policy)||(job&&!ScheduleAllowsScan(job,binary)))return NO;
    NSString *parent=path.stringByDeletingLastPathComponent;
    if(!ScheduleCanonicalDirectory(parent,YES))return NO;
    NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL])return NO;
    struct stat st,identity={0};
    if(!ScheduleCanonicalDirectory(parent,NO)||lstat(parent.fileSystemRepresentation,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0022))return NO;
    BOOL absent=NO;NSDictionary *current=ReadScheduleBound(path,&absent,&identity);
    if(ScheduleReconfigure(current,absent,binary)!=confirmedKind||(old?(![old isEqual:current]||!SameEntry(oldIdentity,identity)):(!absent||current)))return NO;
    // Only an exact loaded service from this own plist may be booted out.
    // A foreign loaded label is never removed, even when the local file looks valid.
    NSString *domain=[NSString stringWithFormat:@"gui/%u",getuid()],*service=[domain stringByAppendingPathComponent:Label];
    NSData *loaded=nil;int printStatus=Run(@[@"print",service],&loaded);
    if(printStatus==0?!ScheduleLoadedMatches(loaded,service,path,old):!ScheduleExplicitlyAbsent(printStatus,loaded,getuid()))return NO;
    NSString *staging=[parent stringByAppendingPathComponent:[NSString stringWithFormat:@".%@.reconfigure-%@.backup",Label,NSUUID.UUID.UUIDString]];
    struct stat stageIdentity={0};
    if(!SchedulePolicyAllows(staging,policy))return NO;
    if(job){
        if(!WriteScheduleFile(staging,job)||![job isEqual:ReadScheduleBound(staging,NULL,&stageIdentity)]){if(retainedPath)*retainedPath=staging;return NO;}
    }
    if(retainedPath)*retainedPath=staging;
    // Recheck before touching launchd and the configuration. A relocation
    // candidate that appeared again between the confirmation and update is blocked.
    current=ReadScheduleBound(path,&absent,&identity);
    if(![binary isEqual:ScheduleCurrentBinary()]||!SchedulePolicyAllows(path,policy)||!SchedulePolicyAllows(staging,policy)||
       ScheduleReconfigure(current,absent,binary)!=confirmedKind||(old?(![current isEqual:old]||!SameEntry(identity,oldIdentity)):!absent))return NO;
    NSData *freshLoaded=nil;int freshStatus=Run(@[@"print",service],&freshLoaded);
    if(printStatus==0){
        if(freshStatus!=0||!ScheduleLoadedMatches(freshLoaded,service,path,old)||Run(@[@"bootout",service],NULL)!=0)return NO;
        freshLoaded=nil;freshStatus=Run(@[@"print",service],&freshLoaded);
    }
    // A foreign/unknown registration or a failed bootout cannot authorize
    // changing even our recorded plist. Require explicit label absence.
    if(!ScheduleExplicitlyAbsent(freshStatus,freshLoaded,getuid()))return NO;
    if(![binary isEqual:ScheduleCurrentBinary()]||!SchedulePolicyAllows(path,policy)||ScheduleReconfigure(old,old==nil,binary)!=confirmedKind||
       !ScheduleSwapFiles(path,old,oldIdentity,staging,job,stageIdentity))return NO;
    // Never re-register a stale executable on failure. A preserved backup
    // has a non-plist name; the new plan itself can be updated from this app.
    if(job){
        struct stat ready={0};
        if(![binary isEqual:ScheduleCurrentBinary()]||!SchedulePolicyAllows(path,policy)||
           ![job isEqual:ReadScheduleBound(path,NULL,&ready)]||!ScheduleSameMovedIdentity(stageIdentity,ready))return NO;
        NSData *afterSwap=nil;int afterStatus=Run(@[@"print",service],&afterSwap);
        if(afterStatus==0){
            if(!ScheduleLoadedMatches(afterSwap,service,path,job))return NO;
        }else{
            if(!ScheduleExplicitlyAbsent(afterStatus,afterSwap,getuid())||Run(@[@"bootstrap",domain,path],NULL)!=0)return NO;
            afterSwap=nil;afterStatus=Run(@[@"print",service],&afterSwap);
            if(afterStatus!=0||!ScheduleLoadedMatches(afterSwap,service,path,job))return NO;
        }
    }else{
        NSData *afterSwap=nil;int afterStatus=Run(@[@"print",service],&afterSwap);
        if(!ScheduleExplicitlyAbsent(afterStatus,afterSwap,getuid()))return NO;
    }
    if(old&&(!SchedulePolicyAllows(staging,policy)||!ScheduleRemoveVerifiedBackup(staging,old,oldIdentity)))return NO;
    if(retainedPath)*retainedPath=nil;return YES;
}
void SCConfigureSchedule(void){
    NSString *path=SchedulePath(),*binary=ScheduleCurrentBinary();
    if(!path||!binary){
        NSAlert *notice=[NSAlert new];notice.messageText=SCBilingual(@"不能验证当前应用位置。",@"Cannot verify the current app location.");
        notice.informativeText=SCBilingual(@"请从新位置重新打开完整应用包。不会启用或修改计划。",@"Open the complete app bundle again from its new location. No schedule will be enabled or changed.");[notice runModal];return;
    }
    BOOL absent=NO;struct stat oldIdentity={0};NSDictionary *old=ReadScheduleBound(path,&absent,&oldIdentity);
    ScheduleReconfigureKind kind=ScheduleReconfigure(old,absent,binary);
    if(kind==ScheduleReconfigureBlocked){
        NSAlert *notice=[NSAlert new];notice.messageText=SCBilingual(@"不能安全更新现有计划。",@"Cannot safely update the existing schedule.");
        notice.informativeText=SCBilingual(@"计划不可读取、格式不匹配、旧程序仍存在或其位置无法验证。请先使用原应用或系统管理入口处理；不会覆盖其他配置。",@"The job is unreadable, not an exact SysClean job, or the old executable still exists or cannot be verified. Manage it using the original app or system tools; no unrelated configuration is overwritten.");[notice runModal];return;
    }
    NSAlert *a=[NSAlert new];a.messageText=kind==ScheduleReconfigureMoved?SCBilingual(@"应用已移动：重新绑定每日快速扫描",@"App moved: rebind daily quick scan"):SCBilingual(@"每日快速扫描",@"Daily quick scan");
    a.informativeText=SCBilingual(@"开启后，macOS 在当前账户登录期间按本地时间启动一次只读扫描，将候选文件数量和大小写入历史。不会清理文件。",@"While signed in, macOS starts a read-only scan daily at local time and logs candidate count and size. Nothing is cleaned.");
    if(kind==ScheduleReconfigureMoved)a.informativeText=[a.informativeText stringByAppendingFormat:SCBilingual(@"\n\n旧计划位置：%@\n当前应用：%@\n更新会将此计划明确绑定到当前应用，保留所选时间；旧程序不会启动。",@"\n\nOld scheduled location: %@\nCurrent app: %@\nUpdating explicitly binds this job to the current app and preserves the selected time; the old executable will not be launched."),old[@"ProgramArguments"][0],binary];
    NSDatePicker *picker=[[NSDatePicker alloc]initWithFrame:NSMakeRect(0,0,200,28)];
    picker.datePickerElements=NSDatePickerElementFlagHourMinute;
    NSDictionary *time=OwnedJob(old)?old[@"StartCalendarInterval"]:nil;
    picker.dateValue=[NSCalendar.currentCalendar dateBySettingHour:time?[time[@"Hour"] integerValue]:10 minute:[time[@"Minute"] integerValue] second:0 ofDate:NSDate.date options:0]?:NSDate.date;
    a.accessoryView=picker;
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [a addButtonWithTitle:time?SCBilingual(@"更新计划",@"Update"):SCBilingual(@"开启",@"Enable")];
    if(time)[a addButtonWithTitle:SCBilingual(@"关闭计划",@"Disable")];
    NSModalResponse answer=[a runModal];
    if(answer!=NSAlertSecondButtonReturn&&!(time&&answer==NSAlertThirdButtonReturn))return;
    NSDateComponents *c=[NSCalendar.currentCalendar components:NSCalendarUnitHour|NSCalendarUnitMinute fromDate:picker.dateValue];
    NSDictionary *job=answer==NSAlertSecondButtonReturn?Job(binary,c.hour,c.minute):nil;
    if(answer==NSAlertSecondButtonReturn&&!job)return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        NSString *retained=nil;BOOL done=SetSchedule(path,old,oldIdentity,job,binary,kind,&retained);
        dispatch_async(dispatch_get_main_queue(),^{
            NSAlert *result=[NSAlert new];
            result.messageText=done?SCBilingual(@"计划已更新",@"Schedule updated"):SCBilingual(@"未能确认计划更新。",@"Schedule update could not be confirmed.");
            if(!done)result.informativeText=retained?[NSString stringWithFormat:SCBilingual(@"可能保留了非活动的备份或待处理配置：%@。请检查登录项，重新打开当前应用后再复核；不会自动启动旧位置。",@"A non-active backup or pending configuration may remain: %@. Review Login Items, then reopen the current app to review again; the old location will not be started automatically."),retained]:SCBilingual(@"应用位置、已注册任务、保护或文件身份可能变化；未覆盖无法验证的配置。",@"The app location, registered job, protection settings or file identity may have changed; an unverifiable configuration was not overwritten.");
            [result runModal];
        });
    });
}
