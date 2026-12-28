#import "../Sources/App/SCAutomation.m"
#include <assert.h>
int main(void){@autoreleasepool{
    NSString *binary=@"/Applications/SysCleanMac.app/Contents/MacOS/SysCleanMac";
    NSDictionary *job=Job(binary,8,15);
    assert(OwnedJob(job));
    assert(!Job(@"/bin/sh",10,0));
    assert(!Job(binary,24,0)&&!Job(binary,0,60)&&!Job(@"relative",0,0));
    NSMutableDictionary *changed=[job mutableCopy];
    changed[@"ProgramArguments"]=@[binary,@"--clean"];assert(!OwnedJob(changed));
    assert([SCShortcutPage([NSURL URLWithString:@"sysclean://scan/full"]) isEqual:@"全盘索引"]);
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://scan/delete"]));
    assert(!SCShortcutPage([NSURL URLWithString:@"sysclean://scan/quick?yes=true"]));
}return 0;}
