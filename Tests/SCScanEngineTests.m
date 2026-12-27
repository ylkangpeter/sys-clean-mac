// The test-only compile seam is intentionally private to this translation unit.
// The actual production engine methods are exercised against a fixture under
// the OS-supplied private temp area. No recursive deletion or real data scans.
#define SC_SCAN_TESTING 1
#import "../Sources/Analysis/SCScanEngine.m"
#import "SCStorage.h"
#include <sys/time.h>
#include <stdio.h>
static int failed;
#define CHECK(c) do{if(!(c)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#c);failed++;}}while(0)
#define NEED(c) do{if(!(c)){fprintf(stderr,"SETUP FAIL %d: %s\n",__LINE__,#c);failed++;return;}}while(0)
static int fds[64],nfd;
static int Track(int fd){if(fd>=0&&nfd<64)fds[nfd++]=fd;return fd;}
static int Mk(int parent,const char *name){
    if(mkdirat(parent,name,0700)!=0)return -1;
    int fd=openat(parent,name,dirFlags);
    if(fd<0||!SafeDir(fd,getuid())||!Bound(parent,name,fd)){if(fd>=0)close(fd);return -1;}
    return Track(fd);
}
static BOOL File(int dir,const char *name,unsigned char byte,BOOL old){
    int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)return NO;
    unsigned char data[65536];memset(data,byte,sizeof data);BOOL ok=YES;
    for(int i=0;i<16;i++)if(write(fd,data,sizeof data)!=sizeof data){ok=NO;break;}
    if(old){struct timeval tv[2];gettimeofday(&tv[0],NULL);tv[0].tv_sec-=30*86400;tv[1]=tv[0];if(futimes(fd,tv)!=0)ok=NO;}
    return close(fd)==0&&ok;
}
static NSDictionary *Find(NSArray *rows,NSString *name){
    for(NSDictionary *row in rows)if([row[@"name"] isEqual:name])return row;return nil;
}
static void Run(void){
    NEED(getuid()==geteuid()&&geteuid()!=0);
    char tmpPath[PATH_MAX];size_t len=confstr(_CS_DARWIN_USER_TEMP_DIR,tmpPath,sizeof tmpPath);
    NEED(len>1&&len<=sizeof tmpPath&&tmpPath[0]=='/');
    while(len>2&&tmpPath[len-2]=='/')tmpPath[--len-1]=0;
    int tmp=Track(open(tmpPath,dirFlags));NEED(tmp>=0&&SafeDir(tmp,getuid()));
    char leaf[80];snprintf(leaf,sizeof leaf,"sysclean-engine-%08x%08x%08x%08x",arc4random(),arc4random(),arc4random(),arc4random());
    int base=Mk(tmp,leaf);NEED(base>=0);
    NSString *baseName=[NSString stringWithUTF8String:leaf];SCTestBase=[[NSString stringWithUTF8String:tmpPath] stringByAppendingPathComponent:baseName];
    int users=Mk(base,"Users");NEED(users>=0);int home=Mk(users,"synthetic");NEED(home>=0);
    SCTestHome=[SCTestBase stringByAppendingPathComponent:@"Users/synthetic"];
    SCTestProtections=@[];
    int lib=Mk(home,"Library");NEED(lib>=0);int caches=Mk(lib,"Caches");NEED(caches>=0);
    int logs=Mk(lib,"Logs");NEED(logs>=0);int known=Mk(caches,"com.apple.helpd");NEED(known>=0);
    int unknown=Mk(caches,"UnknownBranch");NEED(unknown>=0);int diag=Mk(logs,"DiagnosticReports");NEED(diag>=0);
    NEED(File(known,"sameA.bin",11,YES));NEED(File(known,"sameB.bin",11,YES));
    NEED(File(known,"different.bin",12,YES));NEED(File(known,"young.bin",13,NO));
    NEED(File(diag,"old.crash",21,YES));NEED(File(diag,"active.log",21,YES));
    NEED(File(unknown,"not-visited.bin",11,YES));NEED(symlinkat("../UnknownBranch",known,"alias")==0);
    NSMutableArray *issues=[NSMutableArray array];SCIssueSink issue=^(NSString *s){[issues addObject:s];};
    SCCancellationToken *token=[SCCancellationToken new];NSArray *rows=SCAnalyze(SCPageCleanup,token,@[],100,1,issue);
    CHECK(rows.count==6);CHECK(!Find(rows,@"not-visited.bin"));CHECK(!Find(rows,@"alias"));
    CHECK(![Find(rows,@"sameA.bin")[@"preview"] boolValue]);CHECK(![Find(rows,@"young.bin")[@"preview"] boolValue]);
    CHECK([Find(rows,@"old.crash")[@"preview"] boolValue]);CHECK(![Find(rows,@"active.log")[@"preview"] boolValue]);
    CHECK(SCScanRowCanReveal(Find(rows,@"sameA.bin"),@[]));
    NSMutableDictionary *forgery=[Find(rows,@"sameA.bin") mutableCopy];forgery[@"path"]=@"/not-a-fixture";
    CHECK(!SCScanRowCanReveal(forgery,@[]));
    CHECK(SCPathIsProtected([SCTestHome stringByAppendingPathComponent:@"Library/Caches/com.apple.helpd/sameA.bin"],@[[SCTestHome stringByAppendingPathComponent:@"Library/Caches"]]));
    SCTestProtections=@[@"rule:cache.helpd"];
    CHECK(SCAnalyze(SCPageCleanup,token,@[],100,1,issue).count==0);
    CHECK(!SCScanRowCanReveal(Find(rows,@"sameA.bin"),@[]));
    NSArray *protected=SCAnalyze(SCPageCleanup,token,SCTestProtections,100,1,issue);
    CHECK(protected.count==2&&!Find(protected,@"sameA.bin"));
    SCTestProtections=@[@"bundle:com.apple.helpd"];
    protected=SCAnalyze(SCPageCleanup,token,SCTestProtections,100,1,issue);
    CHECK(protected.count==2);
    NSString *one=Find(rows,@"sameA.bin")[@"path"];
    SCTestProtections=@[one];
    protected=SCAnalyze(SCPageCleanup,token,SCTestProtections,100,1,issue);CHECK(protected.count==2);
    SCTestProtections=nil;
    CHECK(SCAnalyze(SCPageCleanup,token,@[],100,1,issue).count==0);
    SCTestProtections=@[@"ext:bin"];
    NSArray *extProtected=SCAnalyze(SCPageCleanup,token,SCTestProtections,100,1,issue);
    CHECK(extProtected.count==2&&!Find(extProtected,@"sameA.bin"));
    CHECK(!SCScanRowCanReveal(Find(rows,@"sameA.bin"),SCTestProtections));
    SCTestProtections=@[];
    CHECK(SCScanRowCanTrash(Find(rows,@"old.crash"),@[]));
    CHECK(!SCScanRowCanTrash(Find(rows,@"sameA.bin"),@[]));
    CHECK(SCValidProtection(@"bundle:com.example.app"));CHECK(SCValidProtection(@"rule:cache.helpd"));
    CHECK(!SCValidProtection(@"rule:../../outside"));CHECK(!SCValidProtection(@"../outside"));
    NSArray *dups=SCAnalyze(SCPageDuplicates,token,@[],100,1,issue);
    CHECK(dups.count==2&&Find(dups,@"sameA.bin")&&Find(dups,@"sameB.bin")&&!Find(dups,@"different.bin"));
    CHECK(SCAnalyze(SCPageLarge,token,@[],2,1,issue).count==0);
    CHECK(SCAnalyze(SCPageLarge,token,@[],1,1,issue).count==6);
    CHECK(SCAnalyze(SCPageLarge,token,@[],NSUIntegerMax,1,issue).count==0);
    CHECK(SCSetLanguagePreference(SCLanguageChinese));
    NSArray *zhRows=SCAnalyze(SCPageCleanup,token,@[],100,1,issue);
    CHECK(zhRows.count==rows.count);
    NSDictionary *zh=Find(zhRows,@"sameA.bin"),*en=Find(rows,@"sameA.bin");
    CHECK([zh[@"category"] isEqual:SCCategoryCache]&&[en[@"category"] isEqual:SCCategoryCache]);
    CHECK(![zh[@"status"] isEqual:en[@"status"]]);
    CHECK([zh[@"preview"] isEqual:en[@"preview"]]);
    CHECK(SCSetLanguagePreference(SCLanguageEnglish));

    NSArray *space=SCAnalyze(SCPageSpace,token,@[],100,1,issue);CHECK(space.count==2);
    CHECK(!EqualFiles(Find(rows,@"sameA.bin"),Find(rows,@"different.bin"),@[],token));
    CHECK(EqualFiles(Find(rows,@"sameA.bin"),Find(rows,@"sameB.bin"),@[],token));
    // Modify only the file created by this test, through its pinned private directory.
    int changed=openat(known,"sameB.bin",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    NEED(changed>=0);struct stat st;NEED(fstat(changed,&st)==0&&EqualSnapshot(st,Find(rows,@"sameB.bin")[@"identity"]));
    CHECK(write(changed,"x",1)==1);CHECK(close(changed)==0);
    CHECK(!SCScanRowCanReveal(Find(rows,@"sameB.bin"),@[]));
    CHECK(!Digest(Find(rows,@"sameB.bin"),@[],token));
    CHECK(!EqualFiles(Find(rows,@"sameA.bin"),Find(rows,@"sameB.bin"),@[],token));
    // Expanded current-home rules: actual recursive file discovery must
    // be restricted to known leaf shapes, never whole folders or sessions.
    int npm=Mk(home,".npm");NEED(npm>=0);
    int ca=Mk(npm,"_cacache");NEED(ca>=0);
    int cv=Mk(ca,"content-v2");NEED(cv>=0);
    int sha=Mk(cv,"sha512");NEED(sha>=0);
    int h1=Mk(sha,"ab");NEED(h1>=0);
    int h2=Mk(h1,"cd");NEED(h2>=0);
    NSString *hash=[@"" stringByPaddingToLength:124 withString:@"a" startingAtIndex:0];
    NSString *hash2=[@"" stringByPaddingToLength:124 withString:@"b" startingAtIndex:0];
    NSString *hash3=[@"" stringByPaddingToLength:124 withString:@"c" startingAtIndex:0];
    NEED(File(h2,hash.fileSystemRepresentation,25,YES));
    NEED(File(h2,hash2.fileSystemRepresentation,26,NO));
    NEED(File(h2,hash3.fileSystemRepresentation,27,YES));
    NEED(linkat(h2,hash3.fileSystemRepresentation,h2,"hardlink",0)==0);
    NEED(File(h2,"credentials.json",26,YES));
    NEED(File(npm,"_authToken",26,YES));
    NEED(symlinkat("../cd",h1,"ef")==0);
    int pip=Mk(caches,"pip");NEED(pip>=0);int wheels=Mk(pip,"wheels");NEED(wheels>=0);
    int w1=Mk(wheels,"12"),w2=Mk(w1,"34"),w3=Mk(w2,"56");NEED(w3>=0);
    NSString *digest=[@"" stringByPaddingToLength:56 withString:@"f" startingAtIndex:0];
    int w4=Mk(w3,digest.fileSystemRepresentation);NEED(w4>=0);
    NEED(File(w4,"example-1.0-py3-none-any.whl",28,YES));
    NEED(File(w4,"origin.json",28,YES));
    int google=Mk(caches,"Google");NEED(google>=0);
    int chrome=Mk(google,"Chrome");NEED(chrome>=0);
    int profile=Mk(chrome,"Default");NEED(profile>=0);
    int disk=Mk(profile,"Cache");NEED(disk>=0);
    int data=Mk(disk,"Cache_Data");NEED(data>=0);
    NEED(File(data,"0123456789abcdef_0",30,YES));NEED(File(data,"index",31,YES));
    NEED(File(profile,"History",30,YES));
    // The known symlink branch must never be traversed. Separately a
    // group-writable registered-prefix directory makes analysis incomplete;
    // no observed candidates from that scan may be moved.
    int unsafe=Mk(h1,"ff");NEED(unsafe>=0);NEED(fchmod(unsafe,0770)==0);
    NSArray *blocked=SCAnalyze(SCPageDeveloper,token,@[],100,1,issue);
    CHECK(Find(blocked,hash)&&!SCScanRowCanTrash(Find(blocked,hash),@[]));
    NEED(fchmod(unsafe,0700)==0);
    NSArray *dev=SCAnalyze(SCPageDeveloper,token,@[],100,1,issue);
    NSDictionary *npmRow=Find(dev,hash),*wheelRow=Find(dev,@"example-1.0-py3-none-any.whl");
    CHECK(dev.count==3&&npmRow&&wheelRow);
    CHECK(!Find(dev,hash3)&&!Find(dev,@"credentials.json")&&!Find(dev,@"_authToken")&&!Find(dev,@"origin.json"));
    CHECK(SCScanRowCanTrash(npmRow,@[])&&SCScanRowCanTrash(wheelRow,@[]));
    CHECK(!SCScanRowCanTrash(Find(dev,hash2),@[]));
    CHECK(!SCScanRowCanTrash([npmRow mutableCopy],@[]));
    CHECK(SCScanRowCanReveal(npmRow,@[]));
    SCTestExpandedProcesses=[NSSet setWithObject:@"node"];
    CHECK(!SCScanRowCanTrash(npmRow,@[]));CHECK(SCScanRowCanTrash(wheelRow,@[]));
    SCTestExpandedProcesses=nil;SCTestExpandedProcessUnknown=YES;
    CHECK(!SCScanRowCanTrash(npmRow,@[])&&!SCScanRowCanTrash(wheelRow,@[]));
    NSArray *unknownActivity=SCAnalyze(SCPageDeveloper,token,@[],100,1,issue);
    CHECK(![Find(unknownActivity,hash)[@"preview"] boolValue]);
    SCTestExpandedProcessUnknown=NO;
    SCTestProtections=@[@"ext:whl"];
    NSArray *ext=SCAnalyze(SCPageDeveloper,token,SCTestProtections,100,1,issue);
    CHECK(!Find(ext,@"example-1.0-py3-none-any.whl")&&!SCScanRowCanTrash(wheelRow,SCTestProtections));
    SCTestProtections=@[@"rule:cache.expanded.npm"];
    CHECK(!Find(SCAnalyze(SCPageDeveloper,token,SCTestProtections,100,1,issue),hash));
    SCTestProtections=@[];
    NSArray *all=SCAnalyze(SCPageCleanup,token,@[],100,1,issue);
    NSDictionary *browser=Find(all,@"0123456789abcdef_0");
    CHECK(browser&&SCScanRowCanTrash(browser,@[])&&!Find(all,@"History")&&!Find(all,@"index"));
    SCTestExpandedProcesses=[NSSet setWithObject:@"google chrome he"];
    CHECK(!SCScanRowCanTrash(browser,@[]));SCTestExpandedProcesses=nil;
    // Snapshot identity must reject a fixture renamed/replaced after scan.
    NEED(renameat(h2,hash.fileSystemRepresentation,h2,"old_blob")==0);
    NEED(File(h2,hash.fileSystemRepresentation,25,YES));
    CHECK(!SCScanRowCanTrash(npmRow,@[]));
    [token cancel];CHECK(SCAnalyze(SCPageCleanup,token,@[],100,1,issue).count==0);
    CHECK(SCAnalyze(SCPageDeveloper,token,@[],100,1,issue).count==0);
    fprintf(stderr,"Private synthetic fixture retained: %s\n",leaf);
}
int main(void){
    @autoreleasepool{Run();for(int i=nfd-1;i>=0;i--)close(fds[i]);}
    printf("Scan engine synthetic failures: %d\n",failed);return failed?1:0;
}
