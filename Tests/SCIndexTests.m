#define SC_INDEX_TESTING 1
#import "../Sources/Analysis/SCIndex.m"
#include <stdio.h>
#include <fcntl.h>
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;} } while(0)
int main(void){ @autoreleasepool {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSURL *base=[NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString] isDirectory:YES];
    NSURL *input=[base URLByAppendingPathComponent:@"input" isDirectory:YES];
    SCTestIndexDirectory=[base URLByAppendingPathComponent:@"db" isDirectory:YES];
    CHECK([fm createDirectoryAtURL:input withIntermediateDirectories:YES attributes:nil error:NULL]);
    NSString *canonical=input.path.stringByResolvingSymlinksInPath;
    struct stat dirStat;CHECK(!stat(canonical.fileSystemRepresentation,&dirStat));
    NSString *nested=[canonical stringByAppendingPathComponent:@"nested"];
    CHECK([fm createDirectoryAtPath:nested withIntermediateDirectories:NO attributes:nil error:NULL]);
    NSSet *changed=[NSSet setWithObjects:nested,[nested stringByAppendingPathComponent:@"removed"],nil];
    CHECK([ChangedFolders(canonical,changed,dirStat.st_dev) isEqual:@[nested]]);
    CHECK(!ChangedFolders(canonical,[NSSet setWithObject:@"/"],dirStat.st_dev));
    CHECK(!ChangedFolders(canonical,[NSSet setWithObject:canonical],dirStat.st_dev));
    CHECK(!ChangedFolders(canonical,changed,dirStat.st_dev+1));
    for(int i=0;i<205;i++) CHECK(([[@"x" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[input URLByAppendingPathComponent:[NSString stringWithFormat:@"file%03d",i]] atomically:YES]));
    SCCancellationToken *token=[SCCancellationToken new];
    NSArray *first=SCIndexScan(input,token,@[],^(NSString *issue){fprintf(stderr,"%s\n",issue.UTF8String);});
    CHECK(first.count==200);CHECK(SCIndexCount(@"")==205);CHECK(SCIndexPage(200,@"").count==5);
    CHECK(SCIndexCount(@"file001")==1);CHECK(![first[0][@"preview"] boolValue]);
    CHECK([SCIndexSummary()[@"uniqueFiles"] unsignedIntegerValue]==205);
    NSDictionary *snapshot=SCIndexPage(0,@"file001").firstObject;
    CHECK(SCIndexRowCanReveal(snapshot));
    CHECK(!SCIndexRowCanReveal(@{}));
    NSURL *link=[input URLByAppendingPathComponent:@"hardlink"];
    CHECK(linkat(AT_FDCWD, [input URLByAppendingPathComponent:@"file000"].path.fileSystemRepresentation, AT_FDCWD, link.path.fileSystemRepresentation, 0)==0);
    CHECK(SCIndexScan(input,token,@[],^(NSString *issue){(void)issue;}).count==200);
    CHECK(SCIndexCount(@"")==206);CHECK([SCIndexSummary()[@"uniqueFiles"] unsignedIntegerValue]==205);
    CHECK([fm removeItemAtURL:link error:NULL]);
    CHECK([[@"longer" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[input URLByAppendingPathComponent:@"file001"] atomically:YES]);
    CHECK([fm removeItemAtURL:[input URLByAppendingPathComponent:@"file002"] error:NULL]);
    CHECK(!SCIndexRowCanReveal(snapshot));
    NSArray *second=SCIndexScan(input,token,@[],^(NSString *issue){(void)issue;});
    CHECK([second.firstObject[@"bytes"] intValue]==6&&SCIndexCount(@"file002")==0);
    SCCancellationToken *cancelled=[SCCancellationToken new];[cancelled cancel];
    CHECK(SCIndexScan(input,cancelled,@[],^(NSString *issue){(void)issue;}).count==0);
    CHECK(SCIndexCount(@"")==204);
    // Scanning an ancestor of the index must not index the database itself.
    CHECK(SCIndexScan(base,token,@[],^(NSString *issue){(void)issue;}).count==200);
    CHECK(SCIndexCount(@"file-index.sqlite3")==0);
    CHECK(SCIndexCount(@"file001")==1);
    CHECK(SCIndexClear());CHECK(!SCIndexCount(@""));
    CHECK([fm fileExistsAtPath:snapshot[@"path"]]);
    CHECK(SCIndexScan(input,token,@[],^(NSString *issue){(void)issue;}).count==200);
    NSURL *db=[SCTestIndexDirectory URLByAppendingPathComponent:@"file-index.sqlite3"];
    NSURL *victim=[base URLByAppendingPathComponent:@"victim"];
    CHECK([[@"safe" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:victim atomically:YES]);
    NSURL *journal=[SCTestIndexDirectory URLByAppendingPathComponent:@"file-index.sqlite3-journal"];
    CHECK([fm createSymbolicLinkAtURL:journal withDestinationURL:victim error:NULL]);
    CHECK(!SCIndexClear());
    CHECK([fm removeItemAtURL:journal error:NULL]);
    CHECK([fm removeItemAtURL:db error:NULL]);
    CHECK([fm createSymbolicLinkAtURL:db withDestinationURL:victim error:NULL]);
    CHECK(SCIndexCount(@"")==0);
    CHECK(([[NSString stringWithContentsOfURL:victim encoding:NSUTF8StringEncoding error:NULL] isEqual:@"safe"]));
    [fm removeItemAtURL:base error:NULL];return 0;
} }
