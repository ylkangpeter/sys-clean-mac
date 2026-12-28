#import <Foundation/Foundation.h>
#import "SCMigrationCopy.h"
#import "SCStorage.h"
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
static int failures;
static NSString *fixture;
// No user account, real policies, production management command, or cleanup.
NSString *SCCurrentHome(void){return nil;}
NSArray<NSString *> *SCLoadProtections(void){return @[];}
BOOL SCPathIsProtected(NSString *path,NSArray<NSString *> *protections){(void)protections;return !fixture.length||![path hasPrefix:[fixture stringByAppendingString:@"/"]];}
BOOL SCProtectionMatchesExtension(NSString *path,NSArray<NSString *> *protections){(void)path;(void)protections;return NO;}
BOOL SCManagementAllowsOrdinaryMigration(SCCancellationToken *token){(void)token;return NO;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
#define NEED(x) do{if(!(x)){fprintf(stderr,"SETUP %d: %s\n",__LINE__,#x);return 1;}}while(0)
static NSURL *URL(NSString *p){return [NSURL fileURLWithPath:p isDirectory:YES];}
static NSString *Dir(NSString *base,NSString *name){NSString *p=[base stringByAppendingPathComponent:name];return mkdir(p.fileSystemRepresentation,0700)==0?p:nil;}
static BOOL File(NSString *p,const char *data,size_t size){int fd=open(p.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return NO;BOOL ok=write(fd,data,size)==(ssize_t)size;close(fd);return ok;}
static BOOL Content(NSString *p,const char *data,size_t size){int fd=open(p.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return NO;char buf[32];ssize_t n=read(fd,buf,sizeof buf);close(fd);return n==(ssize_t)size&&!memcmp(buf,data,size);}
static NSDictionary *Copy(NSString *src,NSString *dst,BOOL yes,NSUInteger limit){return SCMigrationTestCopy(URL(src),URL(dst),URL(fixture),yes,[SCCancellationToken new],^(__unused NSString *issue){},limit);}
int main(void){@autoreleasepool{
    NEED(getuid()!=0&&getuid()==geteuid());char temp[PATH_MAX],resolved[PATH_MAX];size_t n=confstr(_CS_DARWIN_USER_TEMP_DIR,temp,sizeof temp);NEED(n>1&&n<=sizeof temp&&realpath(temp,resolved));NSString *tmpl=[[NSString stringWithUTF8String:resolved]stringByAppendingPathComponent:@"sysclean-migration-copy-XXXXXX"];char *b=strdup(tmpl.fileSystemRepresentation);NEED(b&&mkdtemp(b));fixture=[[NSString alloc]initWithUTF8String:b];free(b);
    NSString *source=Dir(fixture,@"source"),*dest=Dir(fixture,@"dest"),*partial=Dir(fixture,@"partial"),*altered=Dir(fixture,@"altered"),*nonempty=Dir(fixture,@"nonempty"),*blocked=Dir(fixture,@"blocked"),*nested=Dir(source,@"nested");NEED(source&&dest&&partial&&altered&&nonempty&&blocked&&nested);
    NSString *a=[source stringByAppendingPathComponent:@"a.txt"],*z=[nested stringByAppendingPathComponent:@"z.txt"];NEED(File(a,"abc",3)&&File(z,"",0));
    NSDictionary *no=Copy(source,dest,NO,NSUIntegerMax);CHECK([no[@"status"] isEqual:@"rejected"]);CHECK(![no[@"createdPath"] length]);
    NSDictionary *ok=Copy(source,dest,YES,NSUIntegerMax);if(![ok[@"status"] isEqual:@"verified"])fprintf(stderr,"copy status %s, reason %s\n",[ok[@"status"] UTF8String],[ok[@"reason"] UTF8String]);CHECK([ok[@"status"] isEqual:@"verified"]);CHECK([ok[@"verifiedFiles"] isEqual:@2]);CHECK([ok[@"bytesWritten"] isEqual:@3]);CHECK([ok[@"recoveryAvailable"] boolValue]);NSString *made=ok[@"createdPath"];CHECK([made hasPrefix:[dest stringByAppendingString:@"/SysClean-Copy-"]]);CHECK(Content([made stringByAppendingPathComponent:@"a.txt"],"abc",3));CHECK(Content([made stringByAppendingPathComponent:@"nested/z.txt"],"",0));CHECK(Content(a,"abc",3));
    CHECK([ok[@"journalSaved"] boolValue]);
    NSDictionary *resume=SCMigrationTestResume(URL(source),URL(dest),URL(fixture),YES,[SCCancellationToken new]);CHECK([resume[@"status"] isEqual:@"verified"]);CHECK([resume[@"resumed"] boolValue]);CHECK([resume[@"createdPath"] isEqual:made]);CHECK([resume[@"verifiedFiles"] isEqual:@2]);
    CHECK([SCMigrationTestResume(URL(source),URL(dest),URL(fixture),NO,[SCCancellationToken new])[@"status"] isEqual:@"rejected"]);
    NSDictionary *isolated=SCMigrationIsolateCopy(resume,YES);CHECK([isolated[@"status"] isEqual:@"isolated"]);CHECK([isolated[@"createdPath"] hasPrefix:[dest stringByAppendingString:@"/SysClean-Recovery-"]]);CHECK(Content([isolated[@"createdPath"] stringByAppendingPathComponent:@"a.txt"],"abc",3));CHECK(Content(a,"abc",3));CHECK([SCMigrationIsolateCopy(ok,YES)[@"status"] isEqual:@"rejected"]);
    CHECK([SCMigrationTestResume(URL(source),URL(dest),URL(fixture),YES,[SCCancellationToken new])[@"status"] isEqual:@"rejected"]);
    NSDictionary *failed=Copy(source,partial,YES,1);CHECK([failed[@"status"] isEqual:@"partial"]);CHECK([failed[@"verifiedFiles"] isEqual:@1]);CHECK([failed[@"recoveryAvailable"] boolValue]);CHECK(![failed[@"journalSaved"] boolValue]);CHECK([SCMigrationTestResume(URL(source),URL(partial),URL(fixture),YES,[SCCancellationToken new])[@"status"] isEqual:@"rejected"]);CHECK(Content(a,"abc",3));CHECK([SCMigrationIsolateCopy(failed,YES)[@"status"] isEqual:@"isolated"]);
    NSDictionary *changed=Copy(source,altered,YES,NSUIntegerMax);CHECK([changed[@"status"] isEqual:@"verified"]);NSString *extra=[changed[@"createdPath"] stringByAppendingPathComponent:@"added.txt"];NEED(File(extra,"user",4));CHECK([SCMigrationIsolateCopy(changed,YES)[@"status"] isEqual:@"rejected"]);CHECK([SCMigrationTestResume(URL(source),URL(altered),URL(fixture),YES,[SCCancellationToken new])[@"status"] isEqual:@"rejected"]);CHECK(Content(extra,"user",4));
    NSString *npmRoot=Dir(fixture,@".npm"),*npmCache=Dir(npmRoot,@"_cacache"),*npmDest=Dir(fixture,@"npm-dest");NEED(npmRoot&&npmCache&&npmDest);
    NEED(File([npmCache stringByAppendingPathComponent:@"blob"],"cache",5));
    NSDictionary *npm=Copy(npmCache,npmDest,YES,NSUIntegerMax);CHECK([npm[@"status"] isEqual:@"verified"]);CHECK([npm[@"journalSaved"] boolValue]);CHECK(Content([npm[@"createdPath"] stringByAppendingPathComponent:@"_cacache/blob"],"cache",5));
    NSDictionary *npmResume=SCMigrationTestResume(URL(npmCache),URL(npmDest),URL(fixture),YES,[SCCancellationToken new]);CHECK([npmResume[@"status"] isEqual:@"verified"]);CHECK([SCMigrationCacheCommand(npmResume) containsString:@"NPM_CONFIG_CACHE="]);CHECK([SCMigrationIsolateCopy(npmResume,YES)[@"status"] isEqual:@"isolated"]);CHECK(Content([npmCache stringByAppendingPathComponent:@"blob"],"cache",5));
    CHECK([SCMigrationTestCacheCommand(@"pip",@"/foo/with'quote") isEqual:@"env PIP_CACHE_DIR='/foo/with'\\''quote' python3 -m pip cache dir"]);
    CHECK(SCMigrationTestCacheCommand(@"ordinary",@"/foo")==nil);CHECK(SCMigrationTestCacheCommand(@"pip",@"/foo\nbar")==nil);
    NSString *sentinel=[nonempty stringByAppendingPathComponent:@"keep.txt"];NEED(File(sentinel,"keep",4));CHECK([Copy(source,nonempty,YES,NSUIntegerMax)[@"status"] isEqual:@"rejected"]);CHECK(Content(sentinel,"keep",4));
    NSString *link=[source stringByAppendingPathComponent:@"link"];NEED(symlink(sentinel.fileSystemRepresentation,link.fileSystemRepresentation)==0);CHECK([Copy(source,blocked,YES,NSUIntegerMax)[@"status"] isEqual:@"rejected"]);CHECK(Content(sentinel,"keep",4));NEED(unlink(link.fileSystemRepresentation)==0); // exact synthetic fixture link only
    NSString *secret=[source stringByAppendingPathComponent:@"credentials.txt"];NEED(File(secret,"fixture",7));CHECK([Copy(source,blocked,YES,NSUIntegerMax)[@"status"] isEqual:@"rejected"]);NEED(unlink(secret.fileSystemRepresentation)==0);
    NSString *hard=[source stringByAppendingPathComponent:@"other.txt"];NEED(linkat(AT_FDCWD,a.fileSystemRepresentation,AT_FDCWD,hard.fileSystemRepresentation,0)==0);CHECK([Copy(source,blocked,YES,NSUIntegerMax)[@"status"] isEqual:@"rejected"]);NEED(unlink(hard.fileSystemRepresentation)==0);
    NEED(setxattr(a.fileSystemRepresentation,"com.example.synthetic","x",1,0,0)==0);CHECK([Copy(source,blocked,YES,NSUIntegerMax)[@"status"] isEqual:@"rejected"]);CHECK(Content(a,"abc",3));CHECK([Copy(source,nested,YES,NSUIntegerMax)[@"status"] isEqual:@"rejected"]);
    printf("SCMigrationCopyTests: %d failures\n",failures);
    // Entire fixture is synthetic and retained in runner's private temp area.
}return failures?1:0;}
