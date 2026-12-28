#import <Foundation/Foundation.h>
#import "SCTrashManager.h"
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <errno.h>
extern BOOL SCTrashRestoreFixtureCases(NSString *);
extern BOOL SCTrashParseBytes(NSString *,unsigned long long *);
extern NSString *SCTrashBatchID(id);
extern NSDictionary *SCTrashDates(struct stat, NSDictionary *);
extern BOOL SCTrashVerifiedCopy(int, const char *, int, const char *, struct stat);
extern BOOL SCTrashVerifiedDirectoryCopy(int, const char *, int, const char *, struct stat);

#define REQUIRE(expr,stage) do {if(!(expr)){fprintf(stderr,"SCTrashManagerTests: %s failed (errno %d)\n",stage,errno);return 1;}}while(0)
int main(void) {
    @autoreleasepool {
        unsigned long long limit=0;
        if(!SCTrashParseBytes(@"18446744073709551615",&limit)||limit!=UINT64_MAX||
           SCTrashParseBytes(@"18446744073709551616",&limit)||SCTrashParseBytes(@"１２",&limit)||
           SCTrashParseBytes(@"-1",&limit)||!SCTrashParseBytes(@"0",&limit)||limit)return 1;
        NSString *batch=NSUUID.UUID.UUIDString;
        if(![SCTrashBatchID(batch.lowercaseString) isEqualToString:batch] || SCTrashBatchID(@"清理").length || SCTrashBatchID(nil).length) {
            fprintf(stderr,"Only UUID recovery batches are accepted\n"); return 1;
        }
        struct stat dateStat={0}; dateStat.st_mtimespec.tv_sec=100; dateStat.st_mtimespec.tv_nsec=500000000;
        NSDate *trashed=[NSDate dateWithTimeIntervalSince1970:200];
        NSDictionary *dates=SCTrashDates(dateStat,@{@"date":trashed});
        if([dates[@"modified"] timeIntervalSince1970]!=100.5 || ![dates[@"trashedAt"] isEqual:trashed] || SCTrashDates(dateStat,nil)[@"trashedAt"]!=NSNull.null) {
            fprintf(stderr,"Modification and Trash dates must remain distinct\n"); return 1;
        }
        __block NSUInteger issues=0;
        SCCancellationToken *cancelled=[SCCancellationToken new];
        [cancelled cancel];
        NSArray *rows=SCTrashInventory(cancelled,@[],^(NSString *message){ if(message.length)issues++; });
        if(rows.count!=0 || !issues) { fprintf(stderr,"Cancelled inventory must be empty and report incompleteness\n"); return 1; }
        issues=0;
        rows=SCTrashInventory([SCCancellationToken new],@[@"invalid-protection"],^(NSString *message){ if(message.length)issues++; });
        if(rows.count!=0 || !issues) { fprintf(stderr,"Invalid protections must fail closed\n"); return 1; }
        char resolved[PATH_MAX];if(!realpath(NSTemporaryDirectory().fileSystemRepresentation,resolved))return 1;
        NSString *root=[[NSFileManager.defaultManager stringWithFileSystemRepresentation:resolved length:strlen(resolved)] stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        NSFileManager *fm=NSFileManager.defaultManager;
        if(![fm createDirectoryAtPath:root withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL])return 1;
        REQUIRE(SCTrashRestoreFixtureCases(root),"native restore engine fixture");
        NSString *source=[root stringByAppendingPathComponent:@"source"];
        [@"verified content" writeToFile:source atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        int fd=open(root.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);struct stat st;
        REQUIRE(!chmod(source.fileSystemRepresentation,0640)&&!setxattr(source.fileSystemRepresentation,"com.sysclean.fixture","meta",4,0,0),"file metadata setup");
        REQUIRE(fd>=0&&!fstatat(fd,"source",&st,AT_SYMLINK_NOFOLLOW),"file copy descriptor setup");
        REQUIRE(SCTrashVerifiedCopy(fd,"source",fd,"copy",st),"verified regular-file copy");
        NSString *copy=[NSString stringWithContentsOfFile:[root stringByAppendingPathComponent:@"copy"] encoding:NSUTF8StringEncoding error:NULL];
        struct stat destStat;char attrs[4];NSString *copyPath=[root stringByAppendingPathComponent:@"copy"];
        if(![copy isEqualToString:@"verified content"] || ![fm fileExistsAtPath:source] ||
           fstatat(fd,"copy",&destStat,AT_SYMLINK_NOFOLLOW)||(destStat.st_mode&0777)!=0640||
           destStat.st_mtimespec.tv_sec!=st.st_mtimespec.tv_sec||destStat.st_mtimespec.tv_nsec!=st.st_mtimespec.tv_nsec||
           getxattr(copyPath.fileSystemRepresentation,"com.sysclean.fixture",attrs,sizeof attrs,0,0)!=4||memcmp(attrs,"meta",4)||
           SCTrashVerifiedCopy(fd,"source",fd,"copy",st)){fprintf(stderr,"SCTrashManagerTests: file metadata/content/no-overwrite verification failed\n");return 1;}
        if(linkat(fd,"source",fd,"alias",0)!=0 || fstatat(fd,"source",&st,AT_SYMLINK_NOFOLLOW)!=0 ||
           SCTrashVerifiedCopy(fd,"source",fd,"hardlink-copy",st)){fprintf(stderr,"SCTrashManagerTests: hard-link rejection failed\n");return 1;}
        NSString *directory=[root stringByAppendingPathComponent:@"directory"];
        if(![fm createDirectoryAtPath:directory withIntermediateDirectories:NO attributes:nil error:NULL] ||
           ![@"nested content" writeToFile:[directory stringByAppendingPathComponent:@"nested"] atomically:YES encoding:NSUTF8StringEncoding error:NULL] ||
           fstatat(fd,"directory",&st,AT_SYMLINK_NOFOLLOW)!=0){fprintf(stderr,"SCTrashManagerTests: directory fixture setup failed\n");return 1;}
        REQUIRE(SCTrashVerifiedDirectoryCopy(fd,"directory",fd,"directory-copy",st),"verified directory copy");
        NSString *nested=[NSString stringWithContentsOfFile:[root stringByAppendingPathComponent:@"directory-copy/nested"] encoding:NSUTF8StringEncoding error:NULL];
        if(![nested isEqualToString:@"nested content"] || ![fm fileExistsAtPath:directory] || SCTrashVerifiedDirectoryCopy(fd,"directory",fd,"directory-copy",st)){fprintf(stderr,"SCTrashManagerTests: directory content/no-overwrite verification failed\n");return 1;}
        if(symlink("nested",[[directory stringByAppendingPathComponent:@"link"] fileSystemRepresentation])!=0 ||
           fstatat(fd,"directory",&st,AT_SYMLINK_NOFOLLOW)!=0 || SCTrashVerifiedDirectoryCopy(fd,"directory",fd,"unsafe-copy",st) ||
           [fm fileExistsAtPath:[root stringByAppendingPathComponent:@"unsafe-copy"]]){fprintf(stderr,"SCTrashManagerTests: unsafe directory copy rejection failed\n");return 1;}
        close(fd); // Retain synthetic fixture; no recursive fallback cleanup.
        fprintf(stderr,"SCTrashManagerTests passed\n");
    }
    return 0;
}
