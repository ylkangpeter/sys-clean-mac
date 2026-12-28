#import <Foundation/Foundation.h>
#import "SCRules.h"
#include <stdlib.h>
static void Require(BOOL value,NSString *message){if(!value){NSLog(@"FAIL: %@",message);exit(1);}}
int main(void){@autoreleasepool {
    NSDictionary *rule=@{@"name":@"test",@"directory":@"/tmp/example",@"include":@"*.log",@"exclude":@"secret*",@"minAgeDays":@1,@"minBytes":@10,@"maxBytes":@100,@"recursive":@YES};
    NSDictionary *file=@{@"path":@"/tmp/example/sub/ok.log",@"bytes":@20,@"modified":[NSDate dateWithTimeIntervalSinceNow:-172800]};
    Require(SCRuleMatches(rule,file),@"matches nested file");
    NSMutableDictionary *f=[file mutableCopy];f[@"path"]=@"/tmp/example/sub/secret.log";Require(!SCRuleMatches(rule,f),@"exclude");
    f[@"path"]=@"/tmp/example2/ok.log";Require(!SCRuleMatches(rule,f),@"directory boundary");
    f=[file mutableCopy];f[@"bytes"]=@101;Require(!SCRuleMatches(rule,f),@"maximum size");
    f=[file mutableCopy];f[@"modified"]=[NSDate date];Require(!SCRuleMatches(rule,f),@"age");
    NSMutableDictionary *r=[rule mutableCopy];r[@"recursive"]=@NO;Require(!SCRuleMatches(r,file),@"non-recursive");
    NSLog(@"SCRules tests passed");
}return 0;}
