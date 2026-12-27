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
int main(void){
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
    }
    return 0;
}
