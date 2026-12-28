#import "SCDeveloper.h"
#include <stdio.h>
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;} } while(0)
int main(void){@autoreleasepool{
    NSFileManager *fm=NSFileManager.defaultManager;
    NSURL *base=[NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString] isDirectory:YES];
    NSURL *node=[base URLByAppendingPathComponent:@"project/node_modules" isDirectory:YES];
    CHECK([fm createDirectoryAtURL:node withIntermediateDirectories:YES attributes:nil error:NULL]);
    CHECK([[@"abc" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[node URLByAppendingPathComponent:@"data"] atomically:YES]);
    NSArray *rows=SCDeveloperInspect(base,[SCCancellationToken new],@[],^(NSString *s){fprintf(stderr,"%s\n",s.UTF8String);});
    CHECK(rows.count==1);CHECK([rows[0][@"name"] isEqual:@"node_modules"]);CHECK([rows[0][@"bytes"] unsignedLongLongValue]==3);CHECK(![rows[0][@"preview"] boolValue]);
    NSURL *manifest=[[base URLByAppendingPathComponent:@"project"] URLByAppendingPathComponent:@"package.json"];
    CHECK([[ @"{}" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:manifest atomically:YES]);
    rows=SCDeveloperInspect(base,[SCCancellationToken new],@[],^(NSString *s){fprintf(stderr,"%s\n",s.UTF8String);});
    CHECK(rows.count==2);
    BOOL foundManifest=NO;
    for(NSDictionary *row in rows)if([row[@"name"] isEqual:@"package.json"]){foundManifest=YES;CHECK([row[@"bytes"] unsignedLongLongValue]==2);CHECK(![row[@"preview"] boolValue]);}
    CHECK(foundManifest);
    [fm removeItemAtURL:base error:NULL];return 0;
}}
