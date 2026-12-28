#define SC_AUTOMATION_TESTING 1
#import "../Sources/App/SCAutomation.m"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){@autoreleasepool{
    NSString *binary=@"/Applications/SysCleanMac.app/Contents/MacOS/SysCleanMac";
    NSDictionary *job=Job(binary,8,15);
    assert(OwnedJob(job));
    assert(!Job(@"/bin/sh",10,0));
    assert(!Job(@"/Applications/../Applications/SysCleanMac.app/Contents/MacOS/SysCleanMac",10,0));
    assert(!ScheduleLiteralPath(@"/private//tmp/job.plist"));
    assert(!ScheduleLiteralPath(@"/private/tmp/./job.plist"));
    assert(!ScheduleLiteralPath(@"/private/tmp/../job.plist"));
    assert(!ScheduleLiteralPath(@"/private/tmp/job.plist/"));
    assert(!OwnedJob((id)@[]));assert(!ScheduleAllowsScan(nil,binary));
    assert(ScheduleAllowsScan(job,binary));
    assert(!ScheduleAllowsScan(job,@"/Other/SysCleanMac.app/Contents/MacOS/SysCleanMac"));
    assert(!Job(binary,24,0)&&!Job(binary,0,60)&&!Job(@"relative",0,0));
    NSMutableDictionary *changed=[job mutableCopy];
    changed[@"ProgramArguments"]=@[binary,@"--clean"];assert(!OwnedJob(changed));
    assert([SCShortcutPage([NSURL URLWithString:@"sysclean://scan/full"]) isEqual:@"全盘索引"]);
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://scan/delete"]));
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://scan/quick?yes=true"]));
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://scan/%71uick"]));
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://scan/quick#"]));
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://user@scan/quick"]));
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://scan:80/quick"]));
    // Test the plist reader only against newly generated local fixtures.
    // No launchctl, LaunchAgents, real history, or live scheduled operation.
    char fixture[]="/private/tmp/sysclean-schedule-test-XXXXXX";
    assert(mkdtemp(fixture));
    NSString *dir=[NSString stringWithUTF8String:fixture];
    NSString *path=[dir stringByAppendingPathComponent:@"job.plist"];
    BOOL absent=NO;
    assert(!ReadSchedule(path,&absent)&&absent);
    assert(WriteScheduleFile(path,job));
    assert(ScheduleLiteralPath(path)); // existing /private path remains literal
    assert(!WriteScheduleFile(path,job)); // no overwrite
    struct stat created;assert(lstat(path.fileSystemRepresentation,&created)==0&&!(created.st_mode&0077));
    NSDictionary *observed=ReadSchedule(path,&absent);
    if(![observed isEqual:job]||absent)
        fprintf(stderr,"Unexpected schedule fixture rejection: %s (mode %o, links %llu, bytes %lld, absent=%d)\n",
            SCTestScheduleReadFailure,(unsigned)created.st_mode,(unsigned long long)created.st_nlink,(long long)created.st_size,absent);
    assert([observed isEqual:job]&&!absent);
    NSString *symlinkPath=[dir stringByAppendingPathComponent:@"link.plist"];
    assert(symlink(path.fileSystemRepresentation,symlinkPath.fileSystemRepresentation)==0);
    assert(!ReadSchedule(symlinkPath,&absent)&&!absent);
    NSString *large=[dir stringByAppendingPathComponent:@"large.plist"];
    assert([[NSMutableData dataWithLength:65537] writeToFile:large options:NSDataWritingWithoutOverwriting error:NULL]);
    assert(!ReadSchedule(large,&absent)&&!absent);
    assert(chmod(path.fileSystemRepresentation,0666)==0);
    assert(!ReadSchedule(path,&absent)&&!absent);
    // A legacy exact job with a genuinely absent old path can be explicitly
    // rebound to a different validated current bundle location. Neither
    // synthetic executable is launched, and no launchctl command is invoked.
    NSString *oldBinary=[dir stringByAppendingPathComponent:@"Old.app/Contents/MacOS/SysCleanMac"];
    NSString *newBinary=[dir stringByAppendingPathComponent:@"Renamed App.app/Contents/MacOS/SysCleanMac"];
    NSDictionary *oldJob=Job(oldBinary,8,15),*newJob=Job(newBinary,8,15);
    assert(oldJob&&newJob&&[oldJob[@"StartCalendarInterval"] isEqual:newJob[@"StartCalendarInterval"]]);
    assert(SchedulePreviousPath(oldBinary,newBinary)==SchedulePreviousMissing);
    assert(ScheduleReconfigure(oldJob,NO,newBinary)==ScheduleReconfigureMoved);
    NSString *applicationOld=@"/Applications/SysCleanMac.app/Contents/MacOS/SysCleanMac";
    NSString *applicationNew=@"/Applications/SysClean Mac Renamed.app/Contents/MacOS/SysCleanMac";
    // Model positive nofollow absence of the ordinary /Applications path;
    // do not inspect any real installation on the test host.
    assert(ScheduleReconfigureEvidence(Job(applicationOld,8,15),NO,applicationNew,SchedulePreviousMissing)==ScheduleReconfigureMoved);
    assert(ScheduleReconfigureEvidence(Job(applicationOld,8,15),NO,applicationNew,SchedulePreviousUnknown)==ScheduleReconfigureBlocked);

    assert(ScheduleReconfigure(oldJob,NO,oldBinary)==ScheduleReconfigureSame);
    assert(!ScheduleAllowsScan(oldJob,newBinary)&&ScheduleAllowsScan(newJob,newBinary));
    assert(ScheduleReconfigure(nil,YES,newBinary)==ScheduleReconfigureNew);
    assert(ScheduleReconfigure(nil,NO,newBinary)==ScheduleReconfigureBlocked);
    changed=[oldJob mutableCopy];changed[@"Label"]=@"foreign.label";
    assert(ScheduleReconfigure(changed,NO,newBinary)==ScheduleReconfigureBlocked);
    changed=[oldJob mutableCopy];changed[@"ProgramArguments"]=@[oldBinary,@"--clean"];
    assert(ScheduleReconfigure(changed,NO,newBinary)==ScheduleReconfigureBlocked);

    // A still-present different executable, broken symlink ancestor, or
    // unreadable/unknown identity is not evidence of a move.
    NSString *other=[dir stringByAppendingPathComponent:@"Copied.app/Contents/MacOS/SysCleanMac"];
    assert([NSFileManager.defaultManager createDirectoryAtPath:other.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    int executable=open(other.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0700);assert(executable>=0);
    assert(write(executable,"fixture",7)==7);assert(close(executable)==0);
    assert(SchedulePreviousPath(other,newBinary)==SchedulePreviousOther);
    assert(ScheduleReconfigure(Job(other,8,15),NO,newBinary)==ScheduleReconfigureBlocked);
    NSString *link=[dir stringByAppendingPathComponent:@"Linked.app"];
    assert(symlink("Missing.app",link.fileSystemRepresentation)==0);
    NSString *linkedBinary=[link stringByAppendingPathComponent:@"Contents/MacOS/SysCleanMac"];
    assert(SchedulePreviousPath(linkedBinary,newBinary)==SchedulePreviousUnknown);
    assert(ScheduleReconfigure(Job(linkedBinary,8,15),NO,newBinary)==ScheduleReconfigureBlocked);

    // Only the exact job loaded from this own file, with the two known
    // arguments, can be considered for bootout; raw output is never displayed.
    NSString *service=@"gui/501/org.sysclean.mac.quickscan",*relocated=[dir stringByAppendingPathComponent:@"relocated.plist"];
    NSString *goodPrint=[NSString stringWithFormat:@"%@ = {\n\tpath = %@\n\tprogram = %@\n\targuments = {\n\t\t%@\n\t\t--scheduled-quick-scan\n\t}\n}\n",service,relocated,oldBinary,oldBinary];
    assert(ScheduleLoadedMatches([goodPrint dataUsingEncoding:NSUTF8StringEncoding],service,relocated,oldJob));
    NSString *absentMessage=@"Could not find service \"org.sysclean.mac.quickscan\" in domain for user gui: 501\n";
    NSData *absentData=[absentMessage dataUsingEncoding:NSUTF8StringEncoding];
    assert(ScheduleExplicitlyAbsent(113,absentData,501));
    assert(!ScheduleExplicitlyAbsent(1,absentData,501)&&!ScheduleExplicitlyAbsent(113,absentData,502));
    assert(!ScheduleExplicitlyAbsent(113,[@"Operation not permitted" dataUsingEncoding:NSUTF8StringEncoding],501));
    assert(!ScheduleExplicitlyAbsent(113,[@"Could not find service \"foreign.service\" in domain for user gui: 501" dataUsingEncoding:NSUTF8StringEncoding],501));
    assert(!ScheduleExplicitlyAbsent(5,nil,501));
    NSString *quotePrint=[goodPrint stringByReplacingOccurrencesOfString:oldBinary withString:[NSString stringWithFormat:@"\"%@\"",oldBinary]];
    assert(ScheduleLoadedMatches([quotePrint dataUsingEncoding:NSUTF8StringEncoding],service,relocated,oldJob));

    NSString *foreignPrint=[goodPrint stringByReplacingOccurrencesOfString:@"--scheduled-quick-scan" withString:@"--clean"];
    assert(!ScheduleLoadedMatches([foreignPrint dataUsingEncoding:NSUTF8StringEncoding],service,relocated,oldJob));
    assert(!ScheduleLoadedMatches([goodPrint dataUsingEncoding:NSUTF8StringEncoding],service,path,oldJob));
    foreignPrint=[goodPrint stringByReplacingOccurrencesOfString:oldBinary withString:other];
    assert(!ScheduleLoadedMatches([foreignPrint dataUsingEncoding:NSUTF8StringEncoding],service,relocated,oldJob));

    // Exercise the same descriptor-bound atomic replacement helper as the
    // UI. The old config remains under the non-active staging name. A stale
    // identity or foreign plist cannot be displaced. Fixtures are retained.
    NSString *staging=[dir stringByAppendingPathComponent:@".reconfigure.backup"];
    assert(WriteScheduleFile(relocated,oldJob)&&WriteScheduleFile(staging,newJob));
    struct stat before={0},pending={0};
    assert([ReadScheduleBound(relocated,NULL,&before) isEqual:oldJob]);
    assert([ReadScheduleBound(staging,NULL,&pending) isEqual:newJob]);
    struct stat stale=before;stale.st_ino++;
    assert(!ScheduleSwapFiles(relocated,oldJob,stale,staging,newJob,pending));
    assert([ReadSchedule(relocated,NULL) isEqual:oldJob]&&[ReadSchedule(staging,NULL) isEqual:newJob]);
    assert(ScheduleSwapFiles(relocated,oldJob,before,staging,newJob,pending));
    struct stat currentIdentity={0},backupIdentity={0};
    assert([ReadScheduleBound(relocated,NULL,&currentIdentity) isEqual:newJob]&&ScheduleSameMovedIdentity(pending,currentIdentity));
    assert([ReadScheduleBound(staging,NULL,&backupIdentity) isEqual:oldJob]&&ScheduleSameMovedIdentity(before,backupIdentity));
    assert(!ScheduleSwapFiles(relocated,oldJob,before,staging,newJob,pending));
    // Disable preserves the reviewed configuration as a non-active fixture.
    NSString *disabled=[dir stringByAppendingPathComponent:@".disabled.backup"];
    struct stat none={0};assert(ScheduleSwapFiles(relocated,newJob,currentIdentity,disabled,nil,none));
    assert(!ReadSchedule(relocated,&absent)&&absent&&[ReadSchedule(disabled,NULL) isEqual:newJob]);
    // New configuration cannot replace an existing unrecognized file.
    NSString *foreign=[dir stringByAppendingPathComponent:@"foreign.plist"];
    NSData *foreignData=[NSPropertyListSerialization dataWithPropertyList:changed format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    int f=open(foreign.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);assert(f>=0);
    assert(write(f,foreignData.bytes,foreignData.length)==(ssize_t)foreignData.length&&close(f)==0);
    assert(!ReadSchedule(foreign,&absent)&&!absent);
    assert(!ScheduleSwapFiles(foreign,nil,none,staging,oldJob,backupIdentity));
    assert([[NSData dataWithContentsOfFile:foreign] isEqual:foreignData]);
    // The production SetSchedule transaction, with only external host
    // evidence replaced by a test provider. All configuration writes and
    // backup handling occur underneath this one mkdtemp fixture root.
    assert([NSFileManager.defaultManager createDirectoryAtPath:newBinary.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    int currentExecutable=open(newBinary.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0700);
    assert(currentExecutable>=0&&write(currentExecutable,"fixture",7)==7&&close(currentExecutable)==0);
    SCTestScheduleRoot=dir;SCTestCurrentBinary=newBinary;SCTestSchedulePolicy=@[];
    NSString *transactionPath=[dir stringByAppendingPathComponent:@"transaction.plist"];
    assert(WriteScheduleFile(transactionPath,oldJob));
    struct stat transactionIdentity={0};assert([ReadScheduleBound(transactionPath,NULL,&transactionIdentity) isEqual:oldJob]);
    NSString *fixtureDomain=[NSString stringWithFormat:@"gui/%u",getuid()];
    NSString *fixtureService=[fixtureDomain stringByAppendingPathComponent:Label];
    __block NSDictionary *registered=oldJob;
    __block NSUInteger bootouts=0,bootstraps=0;
    __block BOOL denied=NO,foreignLoaded=NO;
    SCTestScheduleRunner=^int(NSArray *args,NSData **captured){
        if([args.firstObject isEqual:@"print"]){
            assert(args.count==2&&[args[1] isEqual:fixtureService]);
            if(denied){if(captured)*captured=[@"Operation not permitted" dataUsingEncoding:NSUTF8StringEncoding];return 1;}
            if(!registered){
                NSString *message=[NSString stringWithFormat:@"Could not find service \"%@\" in domain for user gui: %u\n",Label,getuid()];
                if(captured)*captured=[message dataUsingEncoding:NSUTF8StringEncoding];return 113;
            }
            NSString *executablePath=registered[@"ProgramArguments"][0];
            NSString *printed=[NSString stringWithFormat:@"%@ = {\n\tpath = %@\n\tprogram = %@\n\targuments = {\n\t\t%@\n\t\t--scheduled-quick-scan\n\t}\n}\n",fixtureService,foreignLoaded?foreign:transactionPath,executablePath,executablePath];
            if(captured)*captured=[printed dataUsingEncoding:NSUTF8StringEncoding];return 0;
        }
        if([args.firstObject isEqual:@"bootout"]){
            assert(args.count==2&&[args[1] isEqual:fixtureService]&&registered&&!foreignLoaded&&!denied);
            registered=nil;bootouts++;return 0;
        }
        if([args.firstObject isEqual:@"bootstrap"]){
            assert(args.count==3&&[args[1] isEqual:fixtureDomain]&&[args[2] isEqual:transactionPath]&&!registered&&!denied);
            registered=ReadSchedule(transactionPath,NULL);assert(ScheduleAllowsScan(registered,newBinary));bootstraps++;return 0;
        }
        assert(NO);return -1;
    };
    NSString *retained=nil;
    assert(SetSchedule(transactionPath,oldJob,transactionIdentity,newJob,newBinary,ScheduleReconfigureMoved,&retained));
    assert(!retained&&bootouts==1&&bootstraps==1&&[registered isEqual:newJob]&&[ReadSchedule(transactionPath,NULL) isEqual:newJob]);
    struct stat nextIdentity={0};assert([ReadScheduleBound(transactionPath,NULL,&nextIdentity) isEqual:newJob]);
    NSDictionary *changedTime=Job(newBinary,9,30);
    denied=YES;
    assert(!SetSchedule(transactionPath,newJob,nextIdentity,changedTime,newBinary,ScheduleReconfigureSame,&retained));
    assert(!retained&&bootouts==1&&bootstraps==1&&[ReadSchedule(transactionPath,NULL) isEqual:newJob]);
    denied=NO;foreignLoaded=YES;
    assert(!SetSchedule(transactionPath,newJob,nextIdentity,changedTime,newBinary,ScheduleReconfigureSame,&retained));
    assert(!retained&&bootouts==1&&bootstraps==1&&[ReadSchedule(transactionPath,NULL) isEqual:newJob]);
    foreignLoaded=NO;
    assert(SetSchedule(transactionPath,newJob,nextIdentity,nil,newBinary,ScheduleReconfigureSame,&retained));
    assert(!retained&&bootouts==2&&bootstraps==1&&!registered&&!ReadSchedule(transactionPath,&absent)&&absent);
    SCTestScheduleRunner=nil;SCTestSchedulePolicy=nil;SCTestCurrentBinary=nil;SCTestScheduleRoot=nil;
    NSLog(@"SCAutomation relocation, ownership and atomic fixture tests passed. No launchctl executed; fixture retained.");
    NSLog(@"SCAutomation fixture retained for isolated test-account or runner cleanup: %@",dir);
}return 0;}
