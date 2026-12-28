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
    NSLog(@"SCAutomation fixture retained for isolated test-account or runner cleanup: %@",dir);
}return 0;}
