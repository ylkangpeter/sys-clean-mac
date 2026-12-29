#define SC_INDEX_TESTING 1
#import "../Sources/Analysis/SCIndex.m"
#include <stdio.h>
#include <fcntl.h>
#import "SCLocalization.h"
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;} } while(0)
int main(void){ @autoreleasepool {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *temp=IndexCanonicalPath(NSTemporaryDirectory());CHECK(temp!=nil);
    NSURL *base=[NSURL fileURLWithPath:[temp stringByAppendingPathComponent:NSUUID.UUID.UUIDString] isDirectory:YES];
    NSURL *input=[base URLByAppendingPathComponent:@"input" isDirectory:YES];
    SCTestIndexDirectory=[base URLByAppendingPathComponent:@"db" isDirectory:YES];
    CHECK([fm createDirectoryAtURL:input withIntermediateDirectories:YES attributes:nil error:NULL]);
    NSString *canonical=IndexCanonicalPath(input.path);CHECK([canonical isEqual:input.path]);
    struct stat dirStat;CHECK(!stat(canonical.fileSystemRepresentation,&dirStat));
    NSString *nested=[canonical stringByAppendingPathComponent:@"nested"];
    CHECK([fm createDirectoryAtPath:nested withIntermediateDirectories:NO attributes:nil error:NULL]);
    NSSet *changed=[NSSet setWithObjects:nested,[nested stringByAppendingPathComponent:@"removed"],nil];
    CHECK([ChangedFolders(canonical,changed,dirStat.st_dev) isEqual:@[nested]]);
    CHECK(!ChangedFolders(canonical,[NSSet setWithObject:@"/"],dirStat.st_dev));
    CHECK(!ChangedFolders(canonical,[NSSet setWithObject:canonical],dirStat.st_dev));
    CHECK(!ChangedFolders(canonical,changed,dirStat.st_dev+1));
    CHECK(ReuseTimeValid(1000,900,1020,920));
    CHECK(!ReuseTimeValid(1000,900,1301,1201)); // stale stream
    CHECK(!ReuseTimeValid(1000,900,1020,901));  // sleep/clock change
    CHECK(!ReuseTimeValid(1000,900,999,901));   // backwards wall clock
    SCIndexWatch *fake=[SCIndexWatch new];fake.dirty=[NSMutableSet set];
    FSEventStreamEventFlags changeFlag=kFSEventStreamEventFlagItemIsFile|kFSEventStreamEventFlagItemModified;
    FSEventStreamEventId eventID=1;
    Changed(NULL,(__bridge void *)fake,1,(__bridge void *)@[ [nested stringByAppendingPathComponent:@"f"] ],&changeFlag,&eventID);
    CHECK(!fake.lost&&[fake.dirty isEqual:[NSSet setWithObject:nested]]);
    for(NSNumber *flag in @[@(kFSEventStreamEventFlagMustScanSubDirs),@(kFSEventStreamEventFlagUserDropped),
        @(kFSEventStreamEventFlagKernelDropped),@(kFSEventStreamEventFlagEventIdsWrapped),@(kFSEventStreamEventFlagRootChanged),
        @(kFSEventStreamEventFlagMount),@(kFSEventStreamEventFlagUnmount),@(kFSEventStreamEventFlagItemIsHardlink)]){
        fake.lost=NO;changeFlag=flag.unsignedIntValue;
        Changed(NULL,(__bridge void *)fake,1,(__bridge void *)@[nested],&changeFlag,&eventID);
        CHECK(fake.lost);
    }
    struct statfs fs;CHECK(!statfs(canonical.fileSystemRepresentation,&fs));
    CHECK(chmod(canonical.fileSystemRepresentation,0755)==0);
    NSString *oldStamp=ScopeStamp(canonical,fs);CHECK(oldStamp!=nil);
    CHECK(chmod(canonical.fileSystemRepresentation,0700)==0);
    CHECK(![oldStamp isEqual:ScopeStamp(canonical,fs)]);
    // Restore normal permissions so the real metadata scan can proceed.
    CHECK(chmod(canonical.fileSystemRepresentation,0755)==0);
    for(int i=0;i<205;i++) CHECK(([[@"x" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[input URLByAppendingPathComponent:[NSString stringWithFormat:@"file%03d",i]] atomically:YES]));
    SCCancellationToken *token=[SCCancellationToken new];
    SCIndexScanStatus firstStatus;
    NSArray *first=SCIndexScanWithStatus(input,token,@[],&firstStatus,^(NSString *issue){fprintf(stderr,"%s\n",issue.UTF8String);});
    CHECK(firstStatus.completion==SCIndexCompletionComplete&&SCIndexStatusCanBrowse(firstStatus)&&firstStatus.totalKnown&&firstStatus.totalIndexed==205);
    CHECK(first.count==200);CHECK(SCIndexCount(@"")==205);CHECK(SCIndexPage(200,@"").count==5);
    CHECK(SCIndexPage(0,nil).count==200);CHECK(SCIndexPage(200,nil).count==5);
    CHECK(SCIndexCount(@"file001")==1);CHECK(![first[0][@"preview"] boolValue]);
    CHECK([SCIndexSummary()[@"uniqueFiles"] unsignedIntegerValue]==205);
    NSDictionary *page2=SCIndexQuery(firstStatus,200,@"");
    CHECK([page2[@"count"] unsignedIntegerValue]==205&&[page2[@"rows"] count]==5);
    // The same 205 ordinary rows remain browsable in both languages despite
    // intentional symlink exclusions and independently unreadable metadata.
    NSString *linkFixture=[nested stringByAppendingPathComponent:@"read-only-link"];
    NSString *blocked=[nested stringByAppendingPathComponent:@"unreadable-folder"];
    CHECK(symlink([input URLByAppendingPathComponent:@"file000"].path.fileSystemRepresentation,linkFixture.fileSystemRepresentation)==0);
    CHECK([fm createDirectoryAtPath:blocked withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    NSString *originalLanguage=SCLanguagePreference();
    SCIndexScanStatus limitedStatus={0};
    for(NSString *language in @[SCLanguageChinese,SCLanguageEnglish]){
        CHECK(SCSetLanguagePreference(language));
        NSMutableArray *notes=[NSMutableArray array];
        SCIndexScanStatus status;
        NSArray *rows=SCIndexScanWithStatus(input,token,@[],&status,^(NSString *note){[notes addObject:note];});
        CHECK(status.completion==SCIndexCompletionLimited&&status.excluded==1&&!status.unavailable&&SCIndexStatusCanBrowse(status));
        CHECK(status.totalIndexed==205&&rows.count==200&&[SCIndexQuery(status,200,@"")[@"rows"] count]==5);
        CHECK(!SCIndexQuery(firstStatus,0,@"")); // new generation replaces previous
        CHECK([notes.lastObject hasPrefix:(SCEnglish()?@"[Limited coverage]":@"[覆盖受限]")]);
        limitedStatus=status;
        CHECK(chmod(blocked.fileSystemRepresentation,0000)==0);
        [notes removeAllObjects];
        rows=SCIndexScanWithStatus(input,token,@[],&status,^(NSString *note){[notes addObject:note];});
        CHECK(chmod(blocked.fileSystemRepresentation,0700)==0);
        CHECK(status.completion==SCIndexCompletionPartial&&status.excluded==1&&status.unavailable>=1&&SCIndexStatusCanBrowse(status));
        CHECK(status.totalIndexed==205&&rows.count==200&&[SCIndexQuery(status,200,@"")[@"rows"] count]==5);
        NSDictionary *filtered=SCIndexQuery(status,0,@"file204");
        CHECK([filtered[@"count"] unsignedIntegerValue]==1&&[filtered[@"rows"] count]==1&&![[filtered[@"rows"] firstObject][@"preview"] boolValue]);
        CHECK(!SCIndexQuery(limitedStatus,0,@""));
        SCIndexScanStatus failed;
        NSURL *missing=[input URLByAppendingPathComponent:@"does-not-exist-isolated" isDirectory:YES];
        CHECK(!SCIndexScanWithStatus(missing,token,@[],&failed,^(NSString *note){(void)note;}).count);
        CHECK(failed.completion==SCIndexCompletionFailed&&!failed.committed&&!SCIndexStatusCanBrowse(failed)&&!SCIndexQuery(failed,0,@""));
        CHECK(SCIndexQuery(status,200,@"")!=nil); // failed new scope retained prior generation privately
    }
    CHECK(SCSetLanguagePreference(originalLanguage));
    CHECK(unlink(linkFixture.fileSystemRepresentation)==0);
    CHECK(rmdir(blocked.fileSystemRepresentation)==0);
    // Force a fresh complete fixture before subsequent incremental tests.
    CHECK(SCIndexScan(input,token,@[],^(NSString *note){(void)note;}).count==200);
    fprintf(stderr,"Index coverage/paging: Chinese and English, 205 rows, deliberate exclusions and unreadability, old generation rejected.\n");
    NSString *sample=[nested stringByAppendingPathComponent:@"new-file"];
    CHECK([@"abc" writeToFile:sample atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    SCTestDirtyFolders=@[nested];
    CHECK(SCIndexScan(input,token,@[],^(NSString *note){fprintf(stderr,"%s\n",note.UTF8String);}).count==200);
    CHECK(SCTestUsedIncremental);NSDictionary *incremental=[SCIndexSummary() copy];
    NSArray *incrementalRows=SCIndexPage(0,@"new-file");
    CHECK(SCIndexScan(input,token,@[],^(NSString *note){(void)note;}).count==200);
    CHECK(!SCTestUsedIncremental&&[incremental isEqual:SCIndexSummary()]);
    CHECK([incrementalRows isEqual:SCIndexPage(0,@"new-file")]);
    CHECK([fm removeItemAtPath:sample error:NULL]);
    SCTestDirtyFolders=@[nested];
    CHECK(SCIndexScan(input,token,@[],^(NSString *note){(void)note;}).count==200);
    CHECK(SCTestUsedIncremental&&SCIndexCount(@"new-file")==0);
    NSDictionary *snapshot=SCIndexPage(0,@"file001").firstObject;
    CHECK(SCIndexRowCanReveal(snapshot));
    CHECK(!SCIndexRowCanReveal(@{}));
    NSURL *link=[NSURL fileURLWithPath:[nested stringByAppendingPathComponent:@"hardlink"]];
    CHECK(linkat(AT_FDCWD, [input URLByAppendingPathComponent:@"file000"].path.fileSystemRepresentation, AT_FDCWD, link.path.fileSystemRepresentation, 0)==0);
    SCTestDirtyFolders=@[nested];
    CHECK(SCIndexScan(input,token,@[],^(NSString *issue){(void)issue;}).count==200);
    CHECK(!SCTestUsedIncremental); // new hardlink invalidated partial reuse
    CHECK(SCIndexCount(@"")==206);CHECK([SCIndexSummary()[@"uniqueFiles"] unsignedIntegerValue]==205);
    CHECK([fm removeItemAtURL:link error:NULL]);
    // Incremental scan encountering an unreadable folder falls back to full
    // rebuild without emitting duplicate issue diagnostics.
    NSString *fallbackBlocked=[nested stringByAppendingPathComponent:@"fallback-unreadable"];
    CHECK([fm createDirectoryAtPath:fallbackBlocked withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    CHECK(chmod(fallbackBlocked.fileSystemRepresentation,0000)==0);
    NSMutableArray *fallbackIssues=[NSMutableArray array];
    SCIndexScanStatus fallbackStatus={0};
    SCTestDirtyFolders=@[nested];
    CHECK(SCIndexScanWithStatus(input,token,@[],&fallbackStatus,^(NSString *note){[fallbackIssues addObject:note];}).count==200);
    CHECK(chmod(fallbackBlocked.fileSystemRepresentation,0700)==0);
    CHECK(rmdir(fallbackBlocked.fileSystemRepresentation)==0);
    CHECK(!SCTestUsedIncremental&&fallbackStatus.completion==SCIndexCompletionPartial&&fallbackStatus.unavailable>=1);
    CHECK(fallbackIssues.count>0&&fallbackIssues.count==[NSSet setWithArray:fallbackIssues].count);
    NSUInteger blockedMentions=0;
    for(NSString *note in fallbackIssues)if([note containsString:@"fallback-unreadable"])blockedMentions++;
    CHECK(blockedMentions==1);
    CHECK([[@"longer" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:[input URLByAppendingPathComponent:@"file001"] atomically:YES]);
    CHECK([fm removeItemAtURL:[input URLByAppendingPathComponent:@"file002"] error:NULL]);
    CHECK(!SCIndexRowCanReveal(snapshot));
    NSArray *second=SCIndexScan(input,token,@[],^(NSString *issue){(void)issue;});
    CHECK([second.firstObject[@"bytes"] intValue]==6&&SCIndexCount(@"file002")==0);
    SCCancellationToken *cancelled=[SCCancellationToken new];[cancelled cancel];
    SCIndexScanStatus cancelStatus;
    CHECK(SCIndexScanWithStatus(input,cancelled,@[],&cancelStatus,^(NSString *issue){(void)issue;}).count==0);
    CHECK(cancelStatus.completion==SCIndexCompletionCancelled&&!SCIndexStatusCanBrowse(cancelStatus)&&!SCIndexQuery(cancelStatus,0,@""));
    CHECK(SCIndexCount(@"")==204);
    // Real FSEvents delivery on a disposable local fixture. A hosted
    // environment may not allow a stream (or may signal event loss); the
    // correctness check remains full vs optimized regardless of fallback.
    SCTestAllowWatch=YES;
    CHECK(SCIndexScan(input,token,@[],^(NSString *note){(void)note;}).count==200);
    CHECK([@"fresh" writeToFile:sample atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    if(watch.stream){
        for(NSUInteger i=0;i<20;i++){
            FSEventStreamFlushSync(watch.stream);__block BOOL ready=NO;
            dispatch_sync(watch.queue,^{ready=watch.lost||watch.dirty.count>0;});
            if(ready)break;
            usleep(100000);
        }
    }
    CHECK(SCIndexScan(input,token,@[],^(NSString *note){(void)note;}).count==200);
    NSDictionary *watched=[SCIndexSummary() copy];
    BOOL incrementalUsed=SCTestUsedIncremental;
    SCTestAllowWatch=NO;
    CHECK(SCIndexScan(input,token,@[],^(NSString *note){(void)note;}).count==200);
    CHECK([watched isEqual:SCIndexSummary()]&&SCIndexCount(@"new-file")==1);
    fprintf(stderr,"Live FSEvents fixture: %s, full traversal comparison passed\n",incrementalUsed?"incremental used":"full fallback");
    CHECK([fm removeItemAtPath:sample error:NULL]);
    // Scanning an ancestor of the index must not index the database itself.
    SCIndexScanStatus scopeBefore,scopeAfter;
    CHECK(SCIndexScanWithStatus(input,token,@[],&scopeBefore,^(NSString *issue){(void)issue;}).count==200);
    CHECK(SCIndexScanWithStatus(base,token,@[],&scopeAfter,^(NSString *issue){(void)issue;}).count==200);
    CHECK(!SCIndexQuery(scopeBefore,0,@"")&&SCIndexQuery(scopeAfter,0,@""));
    CHECK(SCIndexCount(@"file-index.sqlite3")==0);
    CHECK(SCIndexCount(@"file001")==1);
    // Actual COUNT failure under the expected-generation token. Only this
    // disposable SQLite fixture is altered; read-only query must not recreate
    // the missing table or return an empty page as a successful result.
    sqlite3 *broken=OpenIndex();CHECK(broken!=NULL);
    CHECK(sqlite3_exec(broken,"ALTER TABLE files RENAME TO damaged_files",NULL,NULL,NULL)==SQLITE_OK);
    sqlite3_close(broken);
    CHECK(!SCIndexQuery(scopeAfter,0,@""));
    broken=OpenIndexMode(YES);CHECK(broken!=NULL);
    CHECK(sqlite3_exec(broken,"DROP TABLE files; ALTER TABLE damaged_files RENAME TO files",NULL,NULL,NULL)==SQLITE_OK);
    sqlite3_close(broken);
    CHECK(SCIndexQuery(scopeAfter,0,@""));
    CHECK(SCIndexClear());CHECK(!SCIndexCount(@"")&&!SCIndexQuery(scopeAfter,0,@""));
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
    // Leave this generated fixture to the disposable test environment;
    // no recursive removal from a possibly replaced pathname.
    fprintf(stderr,"Index fixture retained: %s\n",base.path.UTF8String);return 0;
} }
