#import "SCAutomation.h"
#import "SCScanEngine.h"
#import "SCLanguage.h"
#import "SCStorage.h"
#include <sys/stat.h>
#include <unistd.h>

static NSString *const Label=@"org.sysclean.mac.quickscan";
NSString *SCShortcutPage(NSURL *url){
    if(![url.scheme isEqual:@"sysclean"]||![url.host isEqual:@"scan"]||url.user||url.password||url.query||url.fragment||url.port)return nil;
    return @{@"/quick":@"系统清理",@"/space":@"空间分析",@"/developer":@"开发环境",@"/full":@"全盘索引"}[url.path];
}
static NSDictionary *Job(NSString *binary,NSInteger hour,NSInteger minute){
    if(!binary.isAbsolutePath||![binary hasSuffix:@".app/Contents/MacOS/SysCleanMac"]||hour<0||hour>23||minute<0||minute>59)return nil;
    return @{@"Label":Label,@"ProgramArguments":@[binary,@"--scheduled-quick-scan"],
        @"StartCalendarInterval":@{@"Hour":@(hour),@"Minute":@(minute)},@"ProcessType":@"Background"};
}
static BOOL OwnedJob(NSDictionary *dict){
    id args=dict[@"ProgramArguments"],time=dict[@"StartCalendarInterval"];
    if(![args isKindOfClass:NSArray.class]||[args count]!=2||![args[0] isKindOfClass:NSString.class]||
       ![time isKindOfClass:NSDictionary.class]||![time[@"Hour"] isKindOfClass:NSNumber.class]||
       ![time[@"Minute"] isKindOfClass:NSNumber.class])return NO;
    return [dict isEqual:Job(args[0],[time[@"Hour"] integerValue],[time[@"Minute"] integerValue])];
}
int SCBackgroundScan(void){
    NSArray *policy=SCLoadProtections();if(!policy)return 1;
    __block NSUInteger errors=0;
    NSArray *rows=SCAnalyze(@"系统清理",[SCCancellationToken new],policy,100,1,^(NSString *note){(void)note;errors++;});
    if(![SCLoadProtections() isEqual:policy])return 1;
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
    NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL])return NO;
    struct stat st;
    if(![parent.stringByResolvingSymlinksInPath isEqual:parent]||lstat(parent.fileSystemRepresentation,&st)||
       !S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0022))return NO;
    NSString *domain=[NSString stringWithFormat:@"gui/%u",getuid()];
    NSString *service=[domain stringByAppendingPathComponent:Label];
    if(old){
        if(!OwnedJob(old)||lstat(path.fileSystemRepresentation,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||
           st.st_nlink!=1||![old isEqual:[NSDictionary dictionaryWithContentsOfFile:path]])return NO;
        if(Run(@[@"print",service])==0&&Run(@[@"bootout",service])!=0)return NO;
        if(![old isEqual:[NSDictionary dictionaryWithContentsOfFile:path]]||unlink(path.fileSystemRepresentation))return NO;
    }
    if(!job)return YES;
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:job format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    BOOL written=[data writeToFile:path options:NSDataWritingWithoutOverwriting error:NULL];
    if(written&&Run(@[@"bootstrap",domain,path])==0)return YES;
    if(written&&[job isEqual:[NSDictionary dictionaryWithContentsOfFile:path]])unlink(path.fileSystemRepresentation);
    if(old){
        NSData *prior=[NSPropertyListSerialization dataWithPropertyList:old format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
        if([prior writeToFile:path options:NSDataWritingWithoutOverwriting error:NULL]&&
           [old[@"ProgramArguments"][0] isEqual:NSBundle.mainBundle.executablePath])Run(@[@"bootstrap",domain,path]);
    }
    return NO;
}
void SCConfigureSchedule(void){
    NSString *path=[SCCurrentHome() stringByAppendingPathComponent:@"Library/LaunchAgents/org.sysclean.mac.quickscan.plist"];
    if(!path)return;
    NSDictionary *old=[NSDictionary dictionaryWithContentsOfFile:path];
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
