#import <Foundation/Foundation.h>
#import "SCDeveloperInventory.h"
#import "SCStorage.h"
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <string.h>
static int failures;static NSString *fakeHome;
// Test target links only this seam, not the real account's home resolver.
NSString *SCCurrentHome(void){return fakeHome;}
NSArray<NSString *> *SCLoadProtections(void){return @[];}
BOOL SCValidProtection(NSString *entry){(void)entry;return NO;}
BOOL SCPathIsProtected(NSString *path,NSArray<NSString *> *protections){(void)path;(void)protections;return YES;}
BOOL SCProtectionMatchesExtension(NSString *path,NSArray<NSString *> *protections){(void)path;(void)protections;return YES;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
#define NEED(x) do{if(!(x)){fprintf(stderr,"SETUP %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(void){@autoreleasepool{
    NEED(getuid()!=0&&getuid()==geteuid());char base[PATH_MAX];size_t n=confstr(_CS_DARWIN_USER_TEMP_DIR,base,sizeof base);NEED(n>1&&n<=sizeof base);char resolved[PATH_MAX];NEED(realpath(base,resolved));NSString *tmpl=[[NSString stringWithUTF8String:resolved]stringByAppendingPathComponent:@"sysclean-developer-XXXXXX"];char *buf=strdup(tmpl.fileSystemRepresentation);NEED(buf&&mkdtemp(buf));fakeHome=[[NSString alloc]initWithUTF8String:buf];free(buf);
    NSString *npm=[fakeHome stringByAppendingPathComponent:@".npm"];NEED(mkdir(npm.fileSystemRepresentation,0700)==0);NSString *file=[npm stringByAppendingPathComponent:@"cache-record"];int fd=open(file.fileSystemRepresentation,O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY,0600);NEED(fd>=0);NEED(write(fd,"test",4)==4);close(fd);
    // A known tool path symlink must not cause traversal to an external target.
    NSString *link=[fakeHome stringByAppendingPathComponent:@".codex"];NEED(symlink(npm.fileSystemRepresentation,link.fileSystemRepresentation)==0);
    NSArray *rows=SCDeveloperInventory([SCCancellationToken new],^(__unused NSString *s){});NSUInteger observed=0;
    for(NSDictionary *r in rows){CHECK(![r[@"preview"] boolValue]);CHECK([r[@"metadataOnly"] boolValue]);CHECK(!r[@"rule"]);if([r[@"observed"] boolValue]){observed++;CHECK([r[@"name"] isEqual:@"npm"]);CHECK([r[@"bytes"] isEqual:@4]);}else{CHECK(!r[@"bytes"]);CHECK([r[@"path"] isEqual:@""]);}}
    CHECK(observed==1);CHECK(rows.count==16);SCCancellationToken *c=[SCCancellationToken new];[c cancel];CHECK(SCDeveloperInventory(c,^(__unused NSString *s){}).count==0);
    struct stat st;CHECK(stat(file.fileSystemRepresentation,&st)==0&&st.st_size==4); // contains no cleanup operation
    // Keep exclusively synthetic fixture in runner's private temp directory.
    printf("SCDeveloperInventoryTests: %d failures\n",failures);
}return failures?1:0;}
