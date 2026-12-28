#import "../Sources/App/SCCLI.m"
#include <assert.h>
int main(void){@autoreleasepool{
    assert(SCCommand(@[@"--help"])==0);
    NSArray *invalid=@[@[@"trash",@"list",@"--batch",@"清理"],@[@"trash",@"list",@"--batch"],@[@"trash",@"empty",@"--batch",@"x"],@[@"snapshot",@"compare",@"--directory",@"--days",@"1"],
        @[@"snapshot",@"create",@"--days",@"1"],@[@"snapshot",@"compare",@"--days",@"-2"],
        @[@"snapshot",@"compare",@"--days",@"1",@"--days",@"2"],@[@"scan",@"--rule",@"--yes"],
        @[@"clean",@"--rule",@"test",@"--yes"],@[@"trash",@"empty",@"--yes"],@[@"trash",@"empty",@"--force"],@[@"trash",@"delete",@"--file",@"/fixture",@"--yes"],@[@"trash",@"delete",@"--file",@"/fixture",@"--force"],@[@"trash",@"delete",@"--file",@"relative"],
        @[@"scan",@"--category",@"--yes"],@[@"clean",@"index",@"--file",@"/x"],@[@"--clean",@"--yes"],@[@"--clean",@"apps",@"--file",@"/a"],
        @[@"--scan",@"--yes"],@[@"--scan",@"--clean"],@[@"--clean",@"--file",@"relative"],
        @[@"--clean",@"--file",@"/a",@"--dry-run",@"--yes"],@[@"--directory"]];
    for(NSArray *args in invalid)assert(SCCommand(args)==2);
    NSArray *rows=PublicRows(@[@{@"path":@"/示例",@"modified":[NSDate dateWithTimeIntervalSince1970:123],
                                  @"batch":@"example",@"recoveryRecorded":@YES,@"trashedAt":[NSDate dateWithTimeIntervalSince1970:456],@"internal":[NSObject new],@"protected":@YES}]);
    assert([NSJSONSerialization isValidJSONObject:rows]);
    assert([rows[0][@"trashedAtUnix"] intValue]==456&&[rows[0][@"batch"] isEqual:@"example"]&&[rows[0][@"recoveryRecorded"] boolValue]);
    assert(!rows[0][@"internal"]&&[rows[0][@"modifiedUnix"] intValue]==123&&[rows[0][@"protected"] boolValue]);
}return 0;}
