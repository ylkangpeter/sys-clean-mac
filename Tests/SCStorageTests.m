#import <Foundation/Foundation.h>
#import "SCStorage.h"
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
extern NSDictionary *SCRecoveryInDirectoryForTest(NSString *,NSString *,NSString *,NSString *);

extern NSData *SCStorageRecentHistoryForTest(int, off_t, NSUInteger, BOOL *);
extern NSData *SCStorageRecentHistoryAtForTest(int, off_t, NSUInteger, BOOL *, BOOL *, NSTimeInterval);
extern NSData *SCStorageHistoryLineForTest(NSDictionary *,NSTimeInterval);
extern BOOL SCStorageMatchesForTest(id,NSData *);
extern NSData *SCStorageProtectionDigestForTest(NSArray *);
extern id SCStorageTestPreferenceValue(id,id,NSString *);
extern NSDictionary *SCStorageTestPreferenceMerge(id,id,NSString *,id);
static void Require(BOOL value, NSString *message) {
    if(!value){NSLog(@"FAIL: %@",message);exit(1);}
}
static int LocalStorageTests(void) { @autoreleasepool {
    NSArray *legacy=@[@{@"name":@"legacy-fixture"}];NSDictionary *strict=@{@"version":@1,@"rules":@[]};
    Require([SCStorageTestPreferenceValue(nil,legacy,@"legacyRules") isEqual:legacy],@"old array read");
    Require(SCStorageTestPreferenceValue(nil,legacy,@"rules")==nil,@"old array is not a strict rule envelope");
    Require([SCStorageTestPreferenceValue(nil,strict,@"rules") isEqual:strict],@"strict old envelope read");
    Require(SCStorageTestPreferenceValue(nil,strict,@"legacyRules")==nil,@"strict envelope is not a legacy array");
    NSDictionary *up=SCStorageTestPreferenceMerge(@{@"protections":@[@"ext:pdf"]},legacy,@"rules",strict);
    Require([up[@"protections"] isEqual:@[@"ext:pdf"]]&&[up[@"legacyRules"] isEqual:legacy]&&[up[@"rules"] isEqual:strict],@"preserve legacy and protections on migration");
    NSDictionary *reverse=SCStorageTestPreferenceMerge(nil,strict,@"legacyRules",legacy);
    Require([reverse[@"rules"] isEqual:strict]&&[reverse[@"legacyRules"] isEqual:legacy],@"preserve strict envelope while saving legacy rules");
    Require(SCStorageTestPreferenceMerge(@[],legacy,@"rules",strict)==nil,@"invalid combined state is not overwritten");
    NSArray *redactedRows=SCRedactedHistory(@[@{@"epoch":@1700000000,@"count":@3,@"timestamp":@"SECRET",@"page":@"SECRET",@"path":@"SECRET",@"detail":@"SECRET",@"result":@"SECRET"}]);
    Require([redactedRows[0][@"count"] isEqual:@3]&&[redactedRows[0][@"timestamp"] hasSuffix:@"Z"]&&![[redactedRows description] containsString:@"SECRET"],@"redaction regenerates timestamp from numeric epoch only");
    Require(SCStorageProtectionDigestForTest(@[@"bundle:example.app"])!=nil,@"valid protection");
    Require(SCValidProtection(@"name:*.backup")&&!SCValidProtection(@"name:")&&!SCValidProtection(@"name:a/b"),@"filename protection");
    Require(SCValidProtection(@"volume:A27D58AB-5CA7-4B5B-8F1A-40065EAD5B3D")&&!SCValidProtection(@"volume:/Volumes/Offline"),@"volume protection");
    Require(SCValidProtection(@"ext:pdf") && !SCValidProtection(@"ext:") && !SCValidProtection(@"ext:../pdf"),@"extension protection validation");
    Require(SCStorageProtectionDigestForTest(@[@"relative/path"])==nil,@"invalid protection");
    Require(![SCStorageProtectionDigestForTest(@[@"rule:a"]) isEqual:SCStorageProtectionDigestForTest(@[@"rule:b"])],@"digest detects changes");
    NSData *marker=SCStorageProtectionDigestForTest(@[@"rule:a"]);
    Require(SCStorageMatchesForTest(@[@"rule:a"],marker),@"valid marker");
    Require(!SCStorageMatchesForTest(nil,marker),@"missing defaults after initialization");
    Require(!SCStorageMatchesForTest(@[],marker),@"unexpected empty list");
    Require(!SCStorageMatchesForTest(@[@"rule:a"],[NSData data]),@"truncated marker");
    char path[]="/tmp/sc-storage-test-XXXXXX";int fd=mkstemp(path);
    Require(fd>=0,@"private fixture");unlink(path);
    const char *records="{\"n\":1}\ninvalid\n{\"n\":2}\n{\"n\":3";
    size_t n=strlen(records);Require(write(fd,records,n)==(ssize_t)n,@"write fixture");
    BOOL damaged=NO;NSData *result=SCStorageRecentHistoryForTest(fd,(off_t)n,1024,&damaged);
    NSString *text=[[NSString alloc] initWithData:result encoding:NSUTF8StringEncoding];
    Require(damaged&&[text isEqualToString:@"{\"n\":1}\n{\"n\":2}\n"],@"discard damaged records and tail");
    damaged=NO;result=SCStorageRecentHistoryForTest(fd,(off_t)n,8,&damaged);
    text=[[NSString alloc] initWithData:result encoding:NSUTF8StringEncoding];
    Require([text isEqualToString:@"{\"n\":2}\n"],@"retain newest records within budget");
    Require(ftruncate(fd,0)==0&&lseek(fd,0,SEEK_SET)==0,@"reset retention fixture");
    const char *aged="{\"n\":1,\"epoch\":2223999}\n{\"n\":2,\"epoch\":2224000}\n{\"n\":3}\n{\"n\":4,\"epoch\":\"legacy\"}\n{\"n\":5,\"epoch\":9999999}\n";
    n=strlen(aged);Require(write(fd,aged,n)==(ssize_t)n,@"write retention fixture");
    BOOL expired=NO;damaged=NO;
    result=SCStorageRecentHistoryAtForTest(fd,(off_t)n,1024,&damaged,&expired,10000000);
    text=[[NSString alloc] initWithData:result encoding:NSUTF8StringEncoding];
    Require(expired&&!damaged&&![text containsString:@"\"n\":1"]&&[text containsString:@"\"n\":2"]&&[text containsString:@"\"n\":3"]&&[text containsString:@"\"n\":4"]&&[text containsString:@"\"n\":5"],@"expire only dated rows older than 90 days; preserve boundary and legacy rows");
    NSData *stamped=SCStorageHistoryLineForTest(@{@"epoch":@1,@"page":@"test"},10000000);
    NSDictionary *decoded=[NSJSONSerialization JSONObjectWithData:stamped options:0 error:NULL];
    Require([decoded[@"epoch"] doubleValue]==10000000,@"new entries receive trusted timestamp");
    Require(ftruncate(fd,0)==0&&lseek(fd,0,SEEK_SET)==0,@"reset fixture");
    const char *line="{\"n\":4}\n";
    for(int i=0;i<300000;i++)Require(write(fd,line,8)==8,@"oversized fixture");
    damaged=NO;result=SCStorageRecentHistoryForTest(fd,2400000,2*1024*1024,&damaged);
    Require(result!=nil&&result.length<=2*1024*1024&&result.length>2000000,@"bounded oversized history");
    close(fd);
    char fixture[]="/private/tmp/sc-recovery-test-XXXXXX";
    Require(mkdtemp(fixture)!=NULL,@"recovery fixture");
    NSString *dir=[NSString stringWithUTF8String:fixture];
    NSString *item=[dir stringByAppendingPathComponent:@"item"];
    NSString *db=[dir stringByAppendingPathComponent:@"Recovery.sqlite"];
    Require([[NSData data] writeToFile:item atomically:NO],@"create recovery item");
    NSString *batch=NSUUID.UUID.UUIDString;
    NSTimeInterval before=NSDate.date.timeIntervalSince1970;
    Require(SCRecoveryInDirectoryForTest(dir,item,@"/original/item",batch)!=nil,@"record recovery item");
    NSDictionary *recovery=SCRecoveryInDirectoryForTest(dir,item,nil,nil);
    Require([recovery[@"originalPath"] isEqual:@"/original/item"]&&[recovery[@"batch"] isEqual:batch]&&
            [recovery[@"date"] timeIntervalSince1970]>=before&&[recovery[@"date"] timeIntervalSince1970]<=NSDate.date.timeIntervalSince1970,@"recover original path, batch and timestamp");
    Require(unlink(item.fileSystemRepresentation)==0,@"remove original item");
    Require([[NSData data] writeToFile:item atomically:NO],@"replace item at same path");
    Require([SCRecoveryInDirectoryForTest(dir,item,nil,nil) isEqual:@{}],@"replacement must not inherit recovery metadata");
    NSString *journal=[db stringByAppendingString:@"-journal"];
    Require(symlink(item.fileSystemRepresentation,journal.fileSystemRepresentation)==0,@"create linked journal");
    Require(!SCRecoveryInDirectoryForTest(dir,item,nil,nil),@"unsafe journal must differ from missing record");
    Require(unlink(journal.fileSystemRepresentation)==0,@"remove test journal");
    NSString *batch2=NSUUID.UUID.UUIDString;
    Require(SCRecoveryInDirectoryForTest(dir,item,@"/other/item",batch2)!=nil,@"record replacement");
    recovery=SCRecoveryInDirectoryForTest(dir,item,nil,nil);
    Require([recovery[@"originalPath"] isEqual:@"/other/item"]&&[recovery[@"batch"] isEqual:batch2],@"replacement receives new metadata");
    // A record write must fail without changing an existing record if the
    // validated private database is not writable.
    Require(!chmod(db.fileSystemRepresentation,0400),@"database read-only fixture");
    Require(!SCRecoveryInDirectoryForTest(dir,item,@"/cannot-write",NSUUID.UUID.UUIDString),@"record write denied");
    Require(!chmod(db.fileSystemRepresentation,0600),@"restore private fixture permissions");
    Require([SCRecoveryInDirectoryForTest(dir,item,nil,nil) isEqual:recovery],@"failed write cannot replace record");
    NSString *corruptDir=[dir stringByAppendingPathComponent:@"corrupt"];
    Require(!mkdir(corruptDir.fileSystemRepresentation,0700),@"create private corrupt DB fixture");
    NSString *corruptItem=[corruptDir stringByAppendingPathComponent:@"item"];
    Require([[NSData data] writeToFile:corruptItem atomically:NO],@"create corrupt DB item");
    int corrupt=open([[corruptDir stringByAppendingPathComponent:@"Recovery.sqlite"] fileSystemRepresentation],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    Require(corrupt>=0&&write(corrupt,"not a SQLite database",21)==21,@"write synthetic corrupt DB");close(corrupt);
    Require(!SCRecoveryInDirectoryForTest(corruptDir,corruptItem,nil,nil),@"corrupt DB is not a missing record");
    NSString *link=[dir stringByAppendingPathComponent:@"db-link"];
    Require(linkat(AT_FDCWD,db.fileSystemRepresentation,AT_FDCWD,link.fileSystemRepresentation,0)==0,@"hard link database fixture");
    Require(SCRecoveryInDirectoryForTest(dir,item,nil,nil)==nil,@"reject linked database");
    Require(unlink(link.fileSystemRepresentation)==0&&unlink(db.fileSystemRepresentation)==0,@"remove database fixture");
    Require(symlink(item.fileSystemRepresentation,db.fileSystemRepresentation)==0,@"symlink database fixture");
    Require(SCRecoveryInDirectoryForTest(dir,item,nil,nil)==nil,@"reject symlink database");
    // Synthetic fixture retained; no broad or recursive cleanup.
    NSLog(@"SCStorage tests passed");
}return 0;}

#import <Foundation/Foundation.h>
#import "SCStorage.h"
#import "SCLocalization.h"
#include <assert.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// This binary cannot resolve real home directories. Exercise pure transforms
// and only newly-created private synthetic export files, never real history.
NSString *SCCurrentHome(void){return nil;}
static BOOL FixtureAncestorsTrusted(NSString *path){
    NSString *p=@"/";struct stat st;struct statfs fs;
    for(NSString *component in path.pathComponents){
        if(![component isEqual:@"/"])p=[p stringByAppendingPathComponent:component];
        const char *name=p.fileSystemRepresentation;
        if(lstat(name,&st)!=0||!S_ISDIR(st.st_mode)||(st.st_uid!=0&&st.st_uid!=getuid())||
            (st.st_mode&0022)||statfs(name,&fs)!=0||!(fs.f_flags&MNT_LOCAL))return NO;
    }
    return st.st_uid==getuid();
}
static NSDictionary *JournalFixture(NSString *ident,NSString *state,NSString *time,NSNumber *bytes){
    return @{@"journalVersion":@1,@"journalID":ident,@"planID":@"00112233-4455-6677-8899-AABBCCDDEEFF",
      @"path":@"/synthetic-root/SECRET",@"page":@"page.review",@"timestamp":time,@"outcome":state,
      @"movedBytes":bytes,@"count":@1,@"issues":@0,@"cancelled":@NO};
}
static NSData *FixtureJSONL(NSArray *records){
    NSMutableData *data=[NSMutableData data];
    for(NSDictionary *r in records){
        [data appendData:[NSJSONSerialization dataWithJSONObject:r options:0 error:NULL]];
        [data appendBytes:"\n" length:1];
    }
    return [data copy];
}
static void TestJournal(NSDate *now,NSDate *since){
    NSString *ident=@"AABBCCDD-EEFF-0011-2233-445566778899";
    NSDictionary *pending=JournalFixture(ident,@"pending",@"2024-12-01T00:00:00Z",@0);
    NSDictionary *moved=JournalFixture(ident,@"moved",@"2024-12-01T00:00:01Z",@123);
    NSDictionary *uncertain=JournalFixture(ident,@"uncertain",@"2025-03-30T00:00:01Z",@0);
    NSDictionary *reviewed=JournalFixture(ident,@"reviewed",@"2025-03-31T00:00:01Z",@0);
    NSDictionary *failed=JournalFixture(ident,@"failed",@"2024-12-01T00:00:01Z",@0);
    NSData *data=FixtureJSONL(@[pending]);
    assert(!SCStorageTestJournalAllowsMove(data)&&!SCStorageTestJournalAllowsClear(data));
    NSArray *display=SCStorageTestHistoryDisplay(data);assert(display.count==1&&SCTrashJournalNeedsReview(display.firstObject));
    assert([SCFilterHistory(display,@"",since) isEqual:display]); // old unresolved remains reviewable
    NSUInteger removed=999;
    assert([SCStorageTestPruneData(data,now,&removed) isEqual:data]&&removed==0);
    NSData *limited=SCStorageTestLimitData(data,now,1,0,&removed);
    assert([limited isEqual:data]&&removed==0); // unresolved intent survives age and capacity limits
    NSData *completed=FixtureJSONL(@[pending,moved]);
    limited=SCStorageTestLimitData(completed,now,0,0,&removed);
    assert(limited.length==0&&removed==2); // evict the entire resolved chain
    assert(![SCHistoryResultLabel(pending) isEqual: SCL(@"history.unknown_result")]);
    assert(![[[NSString alloc] initWithData:SCHistoryCSVData(display,NO,NULL) encoding:NSUTF8StringEncoding] containsString:@"SECRET"]);
    for(NSDictionary *terminal in @[moved,failed]){
        data=FixtureJSONL(@[pending,terminal]);
        display=SCStorageTestHistoryDisplay(data);
        assert(display.count==1&&[display.firstObject isEqual:terminal]&&!SCTrashJournalNeedsReview(display.firstObject));
        assert(SCStorageTestJournalAllowsMove(data)&&SCStorageTestJournalAllowsClear(data));
        assert(SCStorageTestPruneData(data,now,&removed).length==0&&removed==2);
    }
    data=FixtureJSONL(@[pending,uncertain]);
    display=SCStorageTestHistoryDisplay(data);
    assert(display.count==1&&SCTrashJournalNeedsReview(display.firstObject));
    assert(!SCStorageTestJournalAllowsMove(data)&&!SCStorageTestJournalAllowsClear(data));
    assert([SCStorageTestPruneData(data,now,&removed) isEqual:data]&&removed==0); // preserve even old intent
    for(NSArray *reviewChain in @[@[pending,reviewed],@[pending,uncertain,reviewed]]){
        data=FixtureJSONL(reviewChain);display=SCStorageTestHistoryDisplay(data);
        assert(display.count==1&&[display.firstObject isEqual:reviewed]&&!SCTrashJournalNeedsReview(display.firstObject));
        assert(SCStorageTestJournalAllowsMove(data)&&SCStorageTestJournalAllowsClear(data));
        assert([SCStorageTestPruneData(data,now,&removed) isEqual:data]&&removed==0);
    }
    NSMutableDictionary *conflicting=[moved mutableCopy];conflicting[@"path"]=@"/synthetic-root/replaced";
    NSMutableDictionary *badState=[pending mutableCopy];badState[@"outcome"]=@"invented";
    NSMutableDictionary *badBytes=[failed mutableCopy];badBytes[@"movedBytes"]=@5;
    NSMutableDictionary *extra=[pending mutableCopy];extra[@"secretContent"]=@"fixture-no";
    NSArray *invalidChains=@[@[moved],@[pending,pending],@[pending,moved,reviewed],@[pending,conflicting],
        @[badState],@[pending,badBytes],@[extra],@[pending,uncertain,moved]];
    for(NSArray *chain in invalidChains){
        data=FixtureJSONL(chain);assert(!SCStorageTestHistoryDisplay(data));
        assert(!SCStorageTestJournalAllowsMove(data)&&!SCStorageTestJournalAllowsClear(data));
        assert(!SCStorageTestPruneData(data,now,&removed)&&removed==0);
    }
    data=FixtureJSONL(@[pending,moved]);
    NSData *torn=[data subdataWithRange:NSMakeRange(0,data.length-1)];
    assert(!SCStorageTestHistoryDisplay(torn)&&!SCStorageTestJournalAllowsMove(torn));
    NSMutableData *damaged=[data mutableCopy];[damaged appendBytes:"{" length:1];
    assert(!SCStorageTestHistoryDisplay(damaged)&&!SCStorageTestJournalAllowsClear(damaged));
    // New operation kinds retain their reviewed parameters throughout the
    // chain and do not accept another operation's success state.
    for(NSString *page in @[@"page.trash_delete",@"page.trash_restore"]){
        NSMutableDictionary *intent=[pending mutableCopy];intent[@"page"]=page;
        NSDictionary *review=[page isEqual:@"page.trash_delete"]?@{@"confirmations":@[@1,@2],@"plannedCount":@2}:@{@"destination":@"/synthetic-root/restored"};
        intent[@"review"]=review;
        NSMutableDictionary *terminal=[intent mutableCopy];terminal[@"outcome"]=[page isEqual:@"page.trash_delete"]?@"deleted":@"restored";
        terminal[@"movedBytes"]=@5;
        NSData *operation=FixtureJSONL(@[intent,terminal]);
        assert(SCStorageTestJournalAllowsMove(operation)&&!SCTrashJournalNeedsReview(SCStorageTestHistoryDisplay(operation).firstObject));
        assert(![SCHistoryPageLabel(page) isEqual:SCL(@"common.unknown")]);
        assert(![SCHistoryResultLabel(terminal) isEqual:SCL(@"history.unknown_result")]);
        assert(!SCStorageTestJournalAllowsMove(FixtureJSONL(@[intent])));
        terminal[@"outcome"]=@"moved";
        assert(!SCStorageTestHistoryDisplay(FixtureJSONL(@[intent,terminal])));
        terminal[@"outcome"]=@"failed";terminal[@"movedBytes"]=@0;terminal[@"review"]=@{};
        assert(!SCStorageTestHistoryDisplay(FixtureJSONL(@[intent,terminal])));
    }
    // Explicit acknowledgement API rejects fabricated IDs or invalid status;
    // SCCurrentHome is nil in this test, so no production history is reached.
    assert(!SCTrashJournalAcknowledge(@"invalid",@"pending",NULL));
    assert(!SCTrashJournalAcknowledge(ident,@"moved",NULL));
    assert(!SCTrashJournalBegin(@"invalid",@"/synthetic-root/test",NULL));
}
int main(void){
    LocalStorageTests();
    @autoreleasepool{
        NSISO8601DateFormatter *d=[NSISO8601DateFormatter new];
        assert(SCValidProtection(@"ext:pdf")&&SCValidProtection(@"ext:7z")&&SCValidProtection(@"ext:env"));
        assert(!SCValidProtection(@"ext:PDF")&&!SCValidProtection(@"ext:.pdf")&&!SCValidProtection(@"ext:../pdf")&&!SCValidProtection(@"ext:"));
        assert(SCProtectionMatchesExtension(@"/synthetic/FILE.PdF",@[@"ext:pdf"]));
        assert(SCProtectionMatchesExtension(@"/synthetic/.ENV",@[@"ext:env"]));
        assert(!SCProtectionMatchesExtension(@"/synthetic/document.pdfx",@[@"ext:pdf"]));
        assert(!SCProtectionMatchesExtension(@"/synthetic/document.pdf/file.txt",@[@"ext:pdf"]));
        NSDate *now=[d dateFromString:@"2025-04-01T00:00:00Z"];
        NSDate *start=[d dateFromString:@"2025-03-01T00:00:00Z"];
        NSDictionary *old=@{@"page":@"page.space",@"timestamp":@"2024-12-01T00:00:00Z",@"count":@1,
            @"path":@"/synthetic-root/SECRET"};
        NSDictionary *fresh=@{@"page":@"page.review",@"timestamp":@"2025-03-30T00:00:00Z",@"outcome":@" =1+1",
            @"path":@"\t=HYPERLINK(\"https://invalid.example\",\"fixture\")",@"count":@2,@"issues":@0};
        NSDictionary *legacy=@{@"page":@"page.cleanup",@"timestamp":@"unparseable legacy local time",@"result":@"a,b\r\n\"text\""};
        NSArray *rows=@[old,fresh,legacy];
        assert([SCFilterHistory(rows,@"",start) isEqual:@[fresh]]);
        assert([SCFilterHistory(rows,@"secret",nil) isEqual:@[old]]);
        assert(SCFilterHistory(rows,@"invalid.example",start).count==1);
        assert(SCFilterHistory(@[@{@"count":@{}},fresh],@"",nil).count==1);

        NSString *error=nil;
        NSData *redacted=SCHistoryCSVData(rows,NO,&error);
        NSString *csv=[[NSString alloc] initWithData:redacted encoding:NSUTF8StringEncoding];
        assert(redacted&&error==nil&&[csv containsString:@"timestamp,page,result"]);
        assert(![csv containsString:@"SECRET"]&&![csv containsString:@"invalid.example"]&&![csv containsString:@",path\r\n"]);
        assert([csv containsString:@"\"' =1+1\""]);
        assert([csv containsString:@"\"a,b\r\n\"\"text\"\"\""]);
        NSString *full=[[NSString alloc] initWithData:SCHistoryCSVData(rows,YES,&error) encoding:NSUTF8StringEncoding];
        assert([full containsString:@",path\r\n"]&&[full containsString:@"SECRET"]&&[full containsString:@"\"'\t=HYPERLINK"]);
        assert(!SCHistoryCSVData(@[@{@"path":@{}}],YES,&error)&&error);
        assert(!SCExportHistoryCSV(rows,NO,[NSURL URLWithString:@"https://invalid.example/export.csv"],&error));
        // Exercise the real export entry point in an OS temporary directory.
        // Do not remove fixtures automatically: no user files or old Trash
        // contents are used, and the isolated test environment owns cleanup.
        char resolved[PATH_MAX],templatePath[PATH_MAX];
        assert(realpath(NSTemporaryDirectory().fileSystemRepresentation,resolved));
        int length=snprintf(templatePath,sizeof(templatePath),"%s/sysclean-history-fixture-XXXXXX",resolved);
        assert(length>0&&(size_t)length<sizeof(templatePath)&&mkdtemp(templatePath));
        NSString *fixture=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:templatePath length:(NSUInteger)strlen(templatePath)];
        NSURL *destination=[NSURL fileURLWithPath:[fixture stringByAppendingPathComponent:@"export.csv"]];
        struct stat st;
        // A local temporary parent can itself have a shared-writable ancestor
        // on some setups. In that case production must refuse; exercise data
        // generation independently. Otherwise new-file and no-overwrite
        // behavior must be observable.
        BOOL trusted=FixtureAncestorsTrusted(fixture);
        BOOL published=SCExportHistoryCSV(rows,NO,destination,&error);
        assert(published==trusted);
        if(published){
            assert(lstat(destination.path.fileSystemRepresentation,&st)==0&&S_ISREG(st.st_mode)&&st.st_uid==getuid()&&
                st.st_nlink==1&&(st.st_mode&0077)==0);
            NSData *actual=[NSData dataWithContentsOfURL:destination];
            assert([actual isEqual:redacted]);
            assert(!SCExportHistoryCSV(rows,YES,destination,&error)&&error);
            assert([[NSData dataWithContentsOfURL:destination] isEqual:redacted]);
        }else assert(error);
        NSString *link=[fixture stringByAppendingPathComponent:@"link.csv"];
        assert(symlink("never-created.csv",link.fileSystemRepresentation)==0);
        assert(!SCExportHistoryCSV(rows,YES,[NSURL fileURLWithPath:link],&error)&&error);
        assert(lstat(link.fileSystemRepresentation,&st)==0&&S_ISLNK(st.st_mode));

        NSData *backup=[@"{\"version\":1,\"protections\":[],\"rules\":[]}" dataUsingEncoding:NSUTF8StringEncoding];
        NSURL *backupURL=[NSURL fileURLWithPath:[fixture stringByAppendingPathComponent:@"preferences.json"]];
        BOOL backupPublished=SCExportPrivateJSON(backup,backupURL,&error);
        assert(backupPublished==trusted);
        if(backupPublished){
            assert([SCImportPrivateJSON(backupURL,&error) isEqual:backup]&&error==nil);
            assert(!SCExportPrivateJSON([NSData dataWithBytes:"invalid" length:7],backupURL,&error));
            assert([SCImportPrivateJSON(backupURL,&error) isEqual:backup]);
        }
        NSString *backupLink=[fixture stringByAppendingPathComponent:@"link.json"];
        assert(symlink("preferences.json",backupLink.fileSystemRepresentation)==0);
        assert(!SCImportPrivateJSON([NSURL fileURLWithPath:backupLink],&error)&&error);
        assert(!SCExportPrivateJSON(backup,[NSURL fileURLWithPath:backupLink],&error)&&error);
        assert(!SCImportPrivateJSON([NSURL URLWithString:@"https://invalid.example/preferences.json"],&error)&&error);
        NSMutableData *jsonl=[NSMutableData data];
        for(NSDictionary *r in rows){
            [jsonl appendData:[NSJSONSerialization dataWithJSONObject:r options:0 error:NULL]];
            [jsonl appendBytes:"\n" length:1];
        }
        NSUInteger removed=999;
        NSData *pruned=SCStorageTestPruneData(jsonl,now,&removed);
        NSString *output=[[NSString alloc] initWithData:pruned encoding:NSUTF8StringEncoding];
        assert(pruned&&removed==1&&![output containsString:@"2024-12-01"]&&
            [output containsString:@"2025-03-30"]&&[output containsString:@"unparseable legacy local time"]);
        NSMutableData *damaged=[jsonl mutableCopy];[damaged appendBytes:"bad\n" length:4];
        assert(!SCStorageTestPruneData(damaged,now,&removed)&&removed==0);
        NSDictionary *boundary=@{@"timestamp":@"2025-01-01T00:00:00Z"};
        NSData *line=[NSJSONSerialization dataWithJSONObject:boundary options:0 error:NULL];
        assert(SCStorageTestPruneData(line,now,&removed)&&removed==0); // exactly 90 days
        assert(SCStorageTestPruneData([NSData data],now,&removed)&&removed==0);
        TestJournal(now,start);
    }
    return 0;
}
