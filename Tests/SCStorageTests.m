#import <Foundation/Foundation.h>
#import "SCStorage.h"
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
extern NSDictionary *SCRecoveryInDirectoryForTest(NSString *,NSString *,NSString *,NSString *);
NSString *SCCurrentHome(void) { return nil; }
extern NSData *SCStorageRecentHistoryForTest(int, off_t, NSUInteger, BOOL *);
extern NSData *SCStorageRecentHistoryAtForTest(int, off_t, NSUInteger, BOOL *, BOOL *, NSTimeInterval);
extern NSData *SCStorageHistoryLineForTest(NSDictionary *,NSTimeInterval);
extern BOOL SCStorageMatchesForTest(id,NSData *);
extern NSData *SCStorageProtectionDigestForTest(NSArray *);
static void Require(BOOL value, NSString *message) {
    if(!value){NSLog(@"FAIL: %@",message);exit(1);}
}
int main(void) { @autoreleasepool {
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
    char fixture[]="/tmp/sc-recovery-test-XXXXXX";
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
    NSString *link=[dir stringByAppendingPathComponent:@"db-link"];
    Require(linkat(AT_FDCWD,db.fileSystemRepresentation,AT_FDCWD,link.fileSystemRepresentation,0)==0,@"hard link database fixture");
    Require(SCRecoveryInDirectoryForTest(dir,item,nil,nil)==nil,@"reject linked database");
    Require(unlink(link.fileSystemRepresentation)==0&&unlink(db.fileSystemRepresentation)==0,@"remove database fixture");
    Require(symlink(item.fileSystemRepresentation,db.fileSystemRepresentation)==0,@"symlink database fixture");
    Require(SCRecoveryInDirectoryForTest(dir,item,nil,nil)==nil,@"reject symlink database");
    Require(unlink(db.fileSystemRepresentation)==0&&unlink(item.fileSystemRepresentation)==0&&rmdir(fixture)==0,@"clean recovery fixture");
    NSLog(@"SCStorage tests passed");
}return 0;}
