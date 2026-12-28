#import "../Sources/Execution/SCMigration.m"
#include <assert.h>
int main(void){@autoreleasepool{
    NSString *base=[NSTemporaryDirectory() stringByResolvingSymlinksInPath];
    NSString *root=[base stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSFileManager *fm=NSFileManager.defaultManager;
    assert([fm createDirectoryAtPath:root withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    NSString *file=[root stringByAppendingPathComponent:@"example.txt"];
    assert([@"abc" writeToFile:file atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    SCCancellationToken *cancelled=[SCCancellationToken new];
    [cancelled cancel];
    NSThread.currentThread.threadDictionary[@"SCMigrationCancel"]=cancelled;
    assert(!Manifest(root,@[]));
    [NSThread.currentThread.threadDictionary removeObjectForKey:@"SCMigrationCancel"];
    NSDictionary *before=Manifest(root,@[]);
    assert(before.count==2);
    assert(!Manifest(root,@[@"ext:txt"]));
    assert([@"def" writeToFile:file atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    assert(![before isEqual:Manifest(root,@[])]);
    NSString *link=[root stringByAppendingPathComponent:@"link"];
    assert(symlink(file.fileSystemRepresentation,link.fileSystemRepresentation)==0);
    assert(!Manifest(root,@[]));assert(MatchesLink(link,file));
    assert(!MoveExclusive(file,link));
    NSString *src=[root stringByAppendingPathComponent:@"Downloads"];
    assert([fm createDirectoryAtPath:src withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    NSString *input=[src stringByAppendingPathComponent:@"sample.txt"];
    assert([@"original" writeToFile:input atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    assert(setxattr(input.fileSystemRepresentation,"com.example.migration.test","sample-attribute",16,0,0)==0);
    NSDictionary *originalManifest=Manifest(src,@[]);assert(originalManifest);
    NSString *uuid=NSUUID.UUID.UUIDString;
    NSString *dest=[root stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:uuid]];
    NSDictionary *job=@{@"uuid":uuid,@"destination":dest};
    assert(!UnsynchronisedPath(@"/Users/test/Library/CloudStorage/provider/folder"));
    assert(!UnsynchronisedPath(@"/Users/test/onedrive - work/folder"));
    NSString *cloud=[root stringByAppendingPathComponent:@"Dropbox"];
    assert([fm createDirectoryAtPath:cloud withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    NSString *cloudDest=[cloud stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:uuid]];
    testPolicy=@[];
    Transfer(src,@"test",@{@"uuid":uuid,@"destination":cloudDest},0,@[]);
    assert(!testJob&&Unoccupied(cloudDest)&&LocalFolder(src));
    testPolicy=@[@"ext:txt"];
    Transfer(src,@"test",job,0,testPolicy);
    assert(!testJob&&Unoccupied(dest));
    testPolicy=@[];
    Transfer(src,@"test",job,0,testPolicy);
    assert([testJob[@"active"] isEqual:@YES]&&MatchesLink(src,dest));
    assert(ManifestEquivalent(originalManifest,Manifest(dest,@[])));
    char attribute[32]={0};assert(getxattr([dest stringByAppendingPathComponent:@"sample.txt"].fileSystemRepresentation,"com.example.migration.test",attribute,sizeof attribute,0,0)==16);
    assert(!memcmp(attribute,"sample-attribute",16));
    assert([@"edited" writeToFile:input atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    assert(MoveExclusive(src,[src stringByAppendingFormat:@".restore-%@.link",uuid]));
    Transfer(src,@"test",testJob,1,testPolicy);
    assert(!testJob&&LocalFolder(src)&&LocalFolder(dest));
    assert([[NSString stringWithContentsOfFile:input encoding:NSUTF8StringEncoding error:NULL] isEqual:@"edited"]);
    NSString *single=[root stringByAppendingPathComponent:@"single.txt"];
    assert([@"file contents" writeToFile:single atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    NSString *fileUUID=NSUUID.UUID.UUIDString;
    NSString *fileDest=[root stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:fileUUID]];
    NSDictionary *fileJob=@{@"uuid":fileUUID,@"source":single,@"destination":fileDest};
    Transfer(single,@"file",fileJob,0,testPolicy);
    assert([testJob[@"active"] isEqual:@YES]&&MatchesLink(single,fileDest));
    Transfer(single,@"file",testJob,1,testPolicy);
    assert(!testJob&&[[NSString stringWithContentsOfFile:single encoding:NSUTF8StringEncoding error:NULL] isEqual:@"file contents"]);
    // Isolated test-only root retained. No recursive cleanup after path checks:
    // the process does not claim same-UID races cannot replace a named object.
    fprintf(stderr,"Private synthetic migration fixture retained: %s\n",root.fileSystemRepresentation);
    puts("Migration checks passed");
}return 0;}
