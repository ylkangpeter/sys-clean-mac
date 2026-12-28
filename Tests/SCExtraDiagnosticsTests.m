#import "SCExtraDiagnostics.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <limits.h>

static int failures;
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
#define NEED(x) do{if(!(x)){fprintf(stderr,"SETUP %d: %s\n",__LINE__,#x);return 1;}}while(0)
static NSData *D(NSString *s){return [s dataUsingEncoding:NSUTF8StringEncoding];}
static NSURL *U(NSString *s){return [NSURL fileURLWithPath:s];}
static NSString *P(NSString *base,NSString *name){return [base stringByAppendingPathComponent:name];}
static BOOL F(NSString *p){int fd=open(p.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return NO;BOOL ok=write(fd,"fixture",7)==7;close(fd);return ok;}
int main(void){@autoreleasepool{
    CHECK([SCSystemExtensionCount(D(@"2 extension(s)\n--- private identifier\n")) isEqual:@2]);
    CHECK([SCSystemExtensionCount(D(@"0 extension(s)\n")) isEqual:@0]);
    CHECK(!SCSystemExtensionCount(D(@"unexpected 2 extensions")));
    CHECK(!SCSystemExtensionCount(D(@"-1 extension(s)")));
    CHECK(!SCSystemExtensionCount(D(@"10000000000 extension(s)")));
    CHECK(!SCSystemExtensionCount(nil));
    NSDictionary *launch=SCLaunchOverrideCounts(D(@"disabled services = {\n \"com.example.a\" => enabled\n \"com.example.b\" => disabled\n \"com.example.c\" => false\n \"com.example.d\" => true\n}\n"));
    CHECK([launch[@"enabled"] isEqual:@2]);CHECK([launch[@"disabled"] isEqual:@2]);CHECK(!launch[@"label"]);
    CHECK([SCLaunchOverrideCounts(D(@"disabled services = {\n}\n"))[@"enabled"] isEqual:@0]);
    CHECK(!SCLaunchOverrideCounts(D(@"disabled services = {\na => true\na => false\n}\n")));
    CHECK(!SCLaunchOverrideCounts(D(@"disabled services = {\na => undecided\n}\n")));
    CHECK(!SCLaunchOverrideCounts(D(@"disabled services = {\na => true")));
    CHECK([SCVisibleFileProcessCount(D(@"13\n13\n14\n"),0,13) isEqual:@1]);
    CHECK([SCVisibleFileProcessCount(D(@"13\n"),0,13) isEqual:@0]);
    CHECK([SCVisibleFileProcessCount(D(@""),1,13) isEqual:@0]);
    CHECK(!SCVisibleFileProcessCount(D(@"13\n"),1,13));
    CHECK(!SCVisibleFileProcessCount(D(@""),0,13));
    CHECK(!SCVisibleFileProcessCount(D(@"13\nlsof: warning\n"),0,13));
    CHECK(!SCVisibleFileProcessCount(D(@"13\n"),2,13));
    CHECK(!SCVisibleFileProcessCount(nil,1,13));

    // Fresh private disposable fixture, no external user paths. Test retains
    // its whole tiny tree rather than recursively deleting an unknown object.
    NEED(getuid()!=0&&getuid()==geteuid());
    char templ[]="/private/tmp/sysclean-diag-test-XXXXXX";
    char *root=mkdtemp(templ);NEED(root);
    NSString *base=[[NSString alloc]initWithUTF8String:root],*scope=P(base,@"scope"),*outside=P(base,@"sibling");
    NEED(mkdir(scope.fileSystemRepresentation,0700)==0&&mkdir(outside.fileSystemRepresentation,0700)==0);
    NEED(F(P(scope,@"present.txt"))&&F(P(outside,@"fixture-outside.txt"))&&F(P(scope,@"fixture.alias")));
    NSString *sub=P(scope,@"sub");NEED(mkdir(sub.fileSystemRepresentation,0700)==0);
    NSString *pkg=P(scope,@"Synthetic.app");NEED(mkdir(pkg.fileSystemRepresentation,0700)==0);
    NEED(symlink("does-not-exist",P(pkg,@"excluded-link").fileSystemRepresentation)==0);
    NEED(symlink("present.txt",P(scope,@"valid").fileSystemRepresentation)==0);
    NEED(symlink("absent.txt",P(scope,@"broken").fileSystemRepresentation)==0);
    NEED(symlink(P(scope,@"absent-absolute.txt").fileSystemRepresentation,P(scope,@"absolute-broken").fileSystemRepresentation)==0);
    NEED(symlink("../present.txt",P(sub,@"parent-valid").fileSystemRepresentation)==0);
    NEED(symlink("../sibling/fixture-outside.txt",P(scope,@"relative-escape").fileSystemRepresentation)==0);
    NEED(symlink(P(outside,@"fixture-outside.txt").fileSystemRepresentation,P(scope,@"absolute-escape").fileSystemRepresentation)==0);
    NEED(symlink("valid",P(scope,@"chain").fileSystemRepresentation)==0);
    NEED(symlink("nonexistent/../present.txt",P(scope,@"ambiguous").fileSystemRepresentation)==0);
    NEED(symlink("loop",P(scope,@"loop").fileSystemRepresentation)==0);
    NEED(symlink("present.txt/.",P(scope,@"file-dot").fileSystemRepresentation)==0);
    NSDictionary *result=SCShortcutAudit(U(scope),[SCCancellationToken new]);
    NSMutableDictionary *byPath=[NSMutableDictionary dictionary];
    for(NSDictionary *row in result[@"rows"]){
        byPath[row[@"relativePath"]]=row;
        CHECK(!row[@"target"]);CHECK(![[row description] containsString:@"fixture-outside"]);
    }
    CHECK([byPath[@"valid"][@"status"] isEqual:@"present"]);
    CHECK([byPath[@"sub/parent-valid"][@"status"] isEqual:@"present"]);
    CHECK([byPath[@"broken"][@"status"] isEqual:@"missing"]);
    CHECK([byPath[@"absolute-broken"][@"status"] isEqual:@"missing"]);
    CHECK([byPath[@"relative-escape"][@"status"] isEqual:@"unknown"]);
    CHECK([byPath[@"absolute-escape"][@"status"] isEqual:@"unknown"]);
    CHECK([byPath[@"chain"][@"status"] isEqual:@"unknown"]);
    CHECK([byPath[@"ambiguous"][@"status"] isEqual:@"unknown"]);
    CHECK([byPath[@"loop"][@"status"] isEqual:@"unknown"]);
    CHECK([byPath[@"file-dot"][@"status"] isEqual:@"unknown"]);
    CHECK([byPath[@"fixture.alias"][@"kind"] hasPrefix:@"alias"]);
    CHECK([byPath[@"fixture.alias"][@"status"] isEqual:@"unknown"]);
    CHECK(!byPath[@"Synthetic.app/excluded-link"]);
    CHECK([result[@"partial"] boolValue]);CHECK([result[@"missing"] isEqual:@2]);CHECK([result[@"present"] isEqual:@2]);
    CHECK([SCFileUsage(U(P(scope,@"valid")),[SCCancellationToken new])[@"status"] isEqual:@"unknown"]);
    SCCancellationToken *cancel=[SCCancellationToken new];[cancel cancel];
    CHECK([SCShortcutAudit(U(scope),cancel)[@"cancelled"] boolValue]);
    CHECK([SCShortcutAudit(U(scope),cancel)[@"rows"] count]==0);
    CHECK([SCExtraSystemDiagnostics(cancel) count]==0);
    // No production file or tool is consulted by this suite.
    printf("SCExtraDiagnosticsTests: %d failures\n",failures);
    return failures?1:0;
}}
