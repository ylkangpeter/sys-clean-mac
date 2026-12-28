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

static NSString *const Label=@"org.sysclean.mac.quickscan";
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
static NSDictionary *ReadSchedule(NSString *path,BOOL *absent){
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
        if(OwnedJob(parsed))result=parsed;
    }
finish:
    if(fd>=0)close(fd);close(dir);return result;
}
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
int SCBackgroundScan(void){
    // The command-line spelling is not permission on its own. Require the
    // explicitly configured, intact job associated with this exact app.
    NSString *path=SchedulePath();
    NSDictionary *installed=ReadSchedule(path,NULL);
    if(!ScheduleAllowsScan(installed,NSBundle.mainBundle.executablePath))return 1;
    NSArray *policy=SCLoadProtections();if(!policy||SCOriginalIsProtected(path,policy))return 1;
    for(NSString *entry in policy)if([entry caseInsensitiveCompare:@"bundle:org.sysclean.mac"]==NSOrderedSame)return 1;
    __block NSUInteger errors=0;
    NSArray *rows=SCAnalyze(@"系统清理",[SCCancellationToken new],policy,100,1,^(NSString *note){(void)note;errors++;});
    if(![SCLoadProtections() isEqual:policy]||![installed isEqual:ReadSchedule(path,NULL)])return 1;
    NSUInteger eligible=0;uint64_t bytes=0;
    for(NSDictionary *row in rows)if([row[@"preview"] boolValue]){eligible++;bytes+=[row[@"bytes"] unsignedLongLongValue];}
    return SCAppendHistory(@{@"timestamp":NSDate.date.description,@"page":@"定时扫描",@"count":@(eligible),
        @"issues":@(errors),@"partial":@(errors>0),@"detail":[NSByteCountFormatter stringFromByteCount:bytes countStyle:NSByteCountFormatterCountStyleFile]},NULL)?0:1;
}
static int Run(NSArray *args){
    NSTask *task=[NSTask new];task.executableURL=[NSURL fileURLWithPath:@"/bin/launchctl"];
    task.arguments=args;task.standardOutput=NSFileHandle.fileHandleWithNullDevice;
    task.standardError=NSFileHandle.fileHandleWithNullDevice;
    if(![task launchAndReturnError:NULL])return -1;
    [task waitUntilExit];return task.terminationStatus;
}
static BOOL SetSchedule(NSString *path,NSDictionary *old,NSDictionary *job){
    NSArray *policy=SCLoadProtections();
    if(!policy||SCOriginalIsProtected(path,policy))return NO;
    for(NSString *entry in policy)if([entry caseInsensitiveCompare:@"bundle:org.sysclean.mac"]==NSOrderedSame)return NO;
    NSString *parent=path.stringByDeletingLastPathComponent;
    if(!ScheduleCanonicalDirectory(parent,YES))return NO;
    NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL])return NO;
    struct stat st;
    if(!ScheduleCanonicalDirectory(parent,NO)||lstat(parent.fileSystemRepresentation,&st)||
       !S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0022))return NO;
    NSString *domain=[NSString stringWithFormat:@"gui/%u",getuid()];
    NSString *service=[domain stringByAppendingPathComponent:Label];
    BOOL absent=NO;NSDictionary *current=ReadSchedule(path,&absent);
    if(old){
        if(!ScheduleAllowsScan(old,NSBundle.mainBundle.executablePath)||![old isEqual:current])return NO;
        if(Run(@[@"print",service])==0&&Run(@[@"bootout",domain,path])!=0)return NO;
        if(![old isEqual:ReadSchedule(path,NULL)]||unlink(path.fileSystemRepresentation))return NO;
    }else if(!absent)return NO;
    if(!job)return YES;
    BOOL written=WriteScheduleFile(path,job);
    if(written&&Run(@[@"bootstrap",domain,path])==0)return YES;
    if(written&&[job isEqual:ReadSchedule(path,NULL)])unlink(path.fileSystemRepresentation);
    if(old){
        if(WriteScheduleFile(path,old)&&
           [old[@"ProgramArguments"][0] isEqual:NSBundle.mainBundle.executablePath])Run(@[@"bootstrap",domain,path]);
    }
    return NO;
}
void SCConfigureSchedule(void){
    NSString *path=SchedulePath();
    if(!path)return;
    BOOL absent=NO;NSDictionary *old=ReadSchedule(path,&absent);
    if(!absent&&!ScheduleAllowsScan(old,NSBundle.mainBundle.executablePath)){
        NSAlert *notice=[NSAlert new];
        notice.messageText=SCBilingual(@"不能安全更新现有计划。",@"Cannot safely update the existing schedule.");
        notice.informativeText=SCBilingual(@"发现不可读取、其他应用或旧位置的计划。请先使用 macOS 登录项设置或原应用管理；不会擅自覆盖。",@"An unreadable, foreign, or relocated job was found. Manage it using macOS Login Items or the original app first; it will not be overwritten.");
        [notice runModal];return;
    }
    NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"每日快速扫描",@"Daily quick scan");
    a.informativeText=SCBilingual(@"开启后，macOS 在当前账户登录期间按本地时间启动一次只读扫描，将候选文件数量和大小写入历史。不会清理文件。移动应用后请重新保存计划。",@"While signed in, macOS starts a read-only scan daily at local time and logs candidate count and size. Nothing is cleaned. Save again after moving this app.");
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
    NSDictionary *job=answer==NSAlertSecondButtonReturn?Job(NSBundle.mainBundle.executablePath,c.hour,c.minute):nil;
    if(answer==NSAlertSecondButtonReturn&&!job)return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        BOOL done=SetSchedule(path,old,job);
        dispatch_async(dispatch_get_main_queue(),^{
            NSAlert *result=[NSAlert new];
            result.messageText=done?SCBilingual(@"计划已更新",@"Schedule updated"):SCBilingual(@"未能更新计划，请检查登录项权限与应用位置。",@"Could not update schedule. Check login item permissions and the app location.");
            [result runModal];
        });
    });
}
