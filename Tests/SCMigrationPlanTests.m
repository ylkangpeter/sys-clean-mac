#import <Foundation/Foundation.h>
#import "SCMigrationPlan.h"
#import "SCStorage.h"
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <string.h>
static int failures;
// Test-only metadata seams; no real account settings or cleanup authority.
NSString *SCCurrentHome(void){return nil;}
NSArray<NSString *> *SCLoadProtections(void){return @[];}
BOOL SCValidProtection(NSString *entry){(void)entry;return NO;}
BOOL SCPathIsProtected(NSString *path,NSArray<NSString *> *protections){(void)path;(void)protections;return YES;}
BOOL SCProtectionMatchesExtension(NSString *path,NSArray<NSString *> *protections){(void)path;(void)protections;return YES;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
#define NEED(x) do{if(!(x)){fprintf(stderr,"SETUP %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(void){@autoreleasepool{
    NEED(getuid()!=0&&getuid()==geteuid());char base[PATH_MAX];size_t n=confstr(_CS_DARWIN_USER_TEMP_DIR,base,sizeof base);NEED(n>1&&n<=sizeof base);char resolved[PATH_MAX];NEED(realpath(base,resolved));NSString *tmpl=[[NSString stringWithUTF8String:resolved]stringByAppendingPathComponent:@"sysclean-migration-XXXXXX"];char *buf=strdup(tmpl.fileSystemRepresentation);NEED(buf&&mkdtemp(buf));NSString *root=[[NSString alloc]initWithUTF8String:buf];free(buf);
    NSString *src=[root stringByAppendingPathComponent:@"source"],*dst=[root stringByAppendingPathComponent:@"destination"],*sub=[src stringByAppendingPathComponent:@"nested"],*alias=[root stringByAppendingPathComponent:@"alias"];
    NEED(mkdir(src.fileSystemRepresentation,0700)==0&&mkdir(dst.fileSystemRepresentation,0700)==0&&mkdir(sub.fileSystemRepresentation,0700)==0);
    NSString *file=[src stringByAppendingPathComponent:@"sample.txt"];int fd=open(file.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW,0600);NEED(fd>=0);NEED(write(fd,"abc",3)==3);close(fd);
    NSURL *a=[NSURL fileURLWithPath:src isDirectory:YES],*b=[NSURL fileURLWithPath:dst isDirectory:YES];
    NSDictionary *good=SCMigrationPlan(a,b,[SCCancellationToken new],^(__unused NSString *s){});CHECK([good[@"status"] isEqual:@"ready"]);CHECK([good[@"sourceBytes"] isEqual:@3]);CHECK(![good[@"copyEnabled"] boolValue]&&![good[@"deleteEnabled"] boolValue]);CHECK([good[@"guide"] count]==5);
    CHECK([SCMigrationPlan(a,[NSURL fileURLWithPath:sub isDirectory:YES],[SCCancellationToken new],^(__unused NSString *s){})[@"status"] isEqual:@"not_ready"]);
    NEED(symlink(dst.fileSystemRepresentation,alias.fileSystemRepresentation)==0);CHECK([SCMigrationPlan(a,[NSURL fileURLWithPath:alias isDirectory:YES],[SCCancellationToken new],^(__unused NSString *s){})[@"status"] isEqual:@"not_ready"]);
    NSString *occupied=[dst stringByAppendingPathComponent:@"existing"];fd=open(occupied.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW,0600);NEED(fd>=0);close(fd);CHECK([SCMigrationPlan(a,b,[SCCancellationToken new],^(__unused NSString *s){})[@"status"] isEqual:@"not_ready"]);
    SCCancellationToken *c=[SCCancellationToken new];[c cancel];CHECK([SCMigrationPlan(a,b,c,^(__unused NSString *s){})[@"status"] isEqual:@"incomplete"]);
    struct stat st;CHECK(stat(file.fileSystemRepresentation,&st)==0&&st.st_size==3);CHECK(stat(occupied.fileSystemRepresentation,&st)==0); // no mutation
    // Keep private synthetic fixture for isolated runner to remove; no generic recursive deletion.
    printf("SCMigrationPlanTests: %d failures\n",failures);
}return failures?1:0;}
