#import <AppKit/AppKit.h>
// Exercise the private model directly without opening a window or scanning files.
#import "../Sources/Analysis/SCSnapshots.m"
#include <stdio.h>
static int failures;
#define CHECK(c) do { if(!(c)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#c);failures++;} } while(0)
int main(void){@autoreleasepool {
    NSArray *rows=SCCleanRows(@[@{@"path":@"/a",@"bytes":@10},@{@"path":@"/a/b",@"bytes":@20},@{@"path":@"/c",@"bytes":@7},@{@"path":@"relative",@"bytes":@99},@{@"path":@"/a",@"bytes":@500}]);
    CHECK(rows.count==3);
    SCSnapshotNode *root=SCNode(@"/");SCInsert(root,rows,NO);
    SCInsert(root,SCCleanRows(@[@{@"path":@"/a/b",@"bytes":@12},@{@"path":@"/removed",@"bytes":@8}]),YES);
    CHECK(root.size==37&&root.previous==20);
    SCSnapshotNode *a=root.children[@"a"];CHECK(a.size==30&&a.previous==12);
    CHECK(a.children[@"b"].size==20&&a.children[@"b"].previous==12);
    CHECK(root.children[@"removed"].size==0&&root.children[@"removed"].previous==8);
    NSArray *children=SCChildren(a);CHECK(children.count==2);
    SCSnapshotNode *direct=children.lastObject;CHECK(direct.direct&&direct.size==10);
    CHECK([SCChange(10,12) hasPrefix:@"−"]&&[SCChange(12,10) hasPrefix:@"+"]);
    NSDate *now=[NSDate dateWithTimeIntervalSince1970:3000000];
    NSDictionary *older=@{@"date":[now dateByAddingTimeInterval:-40*86400],@"rows":@[]};
    NSDictionary *week=@{@"date":[now dateByAddingTimeInterval:-8*86400],@"rows":@[]};
    NSDictionary *recent=@{@"date":[now dateByAddingTimeInterval:-2*86400],@"rows":@[]};
    NSArray *history=@[older,week,recent];
    CHECK(SCBaseline(history,now,7)==week);CHECK(SCBaseline(history,now,30)==older);
    CHECK(SCBaseline(@[recent],now,7)==nil);
    NSArray *comparison=@[@{@"date":week[@"date"],@"rows":@[@{@"path":@"/gone",@"bytes":@4}]},
                          @{@"date":now,@"rows":@[@{@"path":@"/new",@"bytes":@10}]}];
    NSArray *diff=SCSnapshotChanges(comparison,7);
    CHECK(diff.count==2&&[diff.firstObject[@"previousBytes"] intValue]==4&&[diff.lastObject[@"bytes"] intValue]==10);
    CHECK(!SCSnapshotChanges(comparison,30));
    NSString *scope=[@"test-snapshot-" stringByAppendingString:NSUUID.UUID.UUIDString];
    NSDictionary *snap=@{@"date":now,@"rows":rows};CHECK(SCSaveSnapshot(scope,snap));
    NSArray *saved=SCReadSnapshots(scope);CHECK(saved.count==1&&[saved[0][@"rows"] count]==3);
    CHECK(SCReadSnapshots([scope stringByAppendingString:@"-other"]).count==0);
    NSUserDefaults *d=NSUserDefaults.standardUserDefaults;NSMutableDictionary *all=[[d dictionaryForKey:SCStoreKey] mutableCopy];[all removeObjectForKey:scope];[d setObject:all forKey:SCStoreKey];[d synchronize];
    fprintf(stderr,"%s snapshot tests\n",failures?"FAILED":"Passed");return failures?1:0;
}}
