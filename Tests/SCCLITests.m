#import "SCStorage.h"
#import "SCIndex.h"
#import "SCLanguage.h"
static SCIndexScanStatus CLIFixtureStatus;
static NSArray *CLIFixtureScan(NSURL *dir,SCCancellationToken *token,NSArray *policy,SCIndexScanStatus *status,void (^issue)(NSString *)){
    (void)dir;(void)token;(void)policy;*status=CLIFixtureStatus;
    issue(SCBilingual(@"[覆盖受限] 合成测试",@"[Incomplete] Synthetic test"));
    return SCIndexStatusCanBrowse(*status)?@[@{@"path":@"/example/observed",@"preview":@NO}]:@[];
}
#define SCLoadProtections() (@[])
#define SCIndexScanWithStatus(dir,token,policy,status,issue) CLIFixtureScan(dir,token,policy,status,issue)
#import "../Sources/App/SCCLI.m"
#undef SCLoadProtections
#undef SCIndexScanWithStatus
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
    NSString *original=SCLanguagePreference();
    for(NSString *lang in @[SCLanguageEnglish,SCLanguageChinese]){
        assert(SCSetLanguagePreference(lang));
        for(NSNumber *completion in @[@(SCIndexCompletionComplete),@(SCIndexCompletionLimited),@(SCIndexCompletionPartial),@(SCIndexCompletionCancelled),@(SCIndexCompletionFailed)]){
            CLIFixtureStatus=(SCIndexScanStatus){.completion=completion.unsignedIntegerValue,
                .excluded=completion.unsignedIntegerValue==SCIndexCompletionLimited?1:0,
                .unavailable=completion.unsignedIntegerValue==SCIndexCompletionPartial?1:0,
                .totalIndexed=205,.totalKnown=YES,.committed=completion.unsignedIntegerValue>=SCIndexCompletionComplete&&completion.unsignedIntegerValue<=SCIndexCompletionPartial};
            int expected=completion.unsignedIntegerValue==SCIndexCompletionComplete?0:3;
            assert(SCCommand((@[@"scan",@"--full",@"--directory",@"/example",@"--json"]))==expected);
            assert(IndexCompletionCode(CLIFixtureStatus).length>0);
        }
    }
    assert(SCSetLanguagePreference(original));
}return 0;}
