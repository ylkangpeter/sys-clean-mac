// The test-only compile seam is intentionally private to this translation unit.
// The actual production engine methods are exercised against a fixture under
// the OS-supplied private temp area. No recursive deletion or real data scans.
#define SC_SCAN_TESTING 1
#import "../Sources/Analysis/SCScanEngine.m"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#include <sys/time.h>
#include <stdio.h>
static int failed;
#define CHECK(c) do{if(!(c)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#c);failed++;}}while(0)
#define NEED(c) do{if(!(c)){fprintf(stderr,"SETUP FAIL %d: %s\n",__LINE__,#c);failed++;return;}}while(0)
static int fds[32],nfd;
static int Track(int fd){if(fd>=0&&nfd<32)fds[nfd++]=fd;return fd;}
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
    int nested=Mk(unknown,"Nested");NEED(nested>=0);
    NEED(File(nested,"generic.bin",18,YES));
    int browser=Mk(caches,"com.google.Chrome");NEED(browser>=0);
    NEED(File(browser,"cache.data",19,YES));
    int temporary=Mk(home,"Temp");NEED(temporary>=0);
    NEED(File(temporary,"old.tmp",20,YES));
    NEED(symlinkat("../UnknownBranch",known,"alias")==0);
    NSMutableArray *issues=[NSMutableArray array];SCIssueSink issue=^(NSString *s){[issues addObject:s];};
    SCCancellationToken *token=[SCCancellationToken new];NSArray *rows=SCAnalyze(@"系统清理",token,@[],100,1,issue);
    CHECK([Find(rows,@"generic.bin")[@"preview"] boolValue]);
    CHECK(SCScanRowCanTrash(Find(rows,@"generic.bin"),@[]));
    CHECK(SCScanRowCanTrash(Find(rows,@"cache.data"),@[]));
    CHECK(SCScanRowCanTrash(Find(rows,@"old.tmp"),@[]));
    CHECK(![Find(rows,@"alias")[@"preview"] boolValue]);
    CHECK(!SCScanRowCanTrash(Find(rows,@"alias"),@[]));
    NSDictionary *generic=Find(rows,@"generic.bin");
    NEED(generic!=nil);
    NSDictionary *plan=SCTrashPreview(rows,[NSSet setWithObject:generic[@"id"]],@[],NO);
    CHECK([plan[@"ready"] boolValue]);
    SCTrashInvalidatePreview();
    SCTestProtections=@[@"bundle:com.google.Chrome"];
    CHECK(!SCScanRowCanTrash(Find(rows,@"cache.data"),SCTestProtections));
    SCTestProtections=@[];
    CHECK([Find(rows,@"sameA.bin")[@"preview"] boolValue]);CHECK(![Find(rows,@"young.bin")[@"preview"] boolValue]);
    CHECK([Find(rows,@"old.crash")[@"preview"] boolValue]);CHECK(![Find(rows,@"active.log")[@"preview"] boolValue]);
    CHECK(SCScanRowCanReveal(Find(rows,@"sameA.bin"),@[]));
    NSMutableDictionary *forgery=[Find(rows,@"sameA.bin") mutableCopy];forgery[@"path"]=@"/not-a-fixture";
    CHECK(!SCScanRowCanReveal(forgery,@[]));
    CHECK(SCPathIsProtected([SCTestHome stringByAppendingPathComponent:@"Library/Caches/com.apple.helpd/sameA.bin"],@[[SCTestHome stringByAppendingPathComponent:@"Library/Caches"]]));
    SCTestProtections=@[@"rule:cache.helpd"];
    CHECK(SCAnalyze(@"系统清理",token,@[],100,1,issue).count==0);
    CHECK(!SCScanRowCanReveal(Find(rows,@"sameA.bin"),@[]));
    NSArray *protected=SCAnalyze(@"系统清理",token,SCTestProtections,100,1,issue);
    CHECK(Find(protected,@"sameA.bin")!=nil);
    CHECK(![Find(protected,@"sameA.bin")[@"preview"] boolValue]);
    CHECK(!SCScanRowCanTrash(Find(rows,@"sameA.bin"),SCTestProtections));
    SCTestProtections=@[@"bundle:com.apple.helpd"];
    protected=SCAnalyze(@"系统清理",token,SCTestProtections,100,1,issue);
    CHECK([Find(protected,@"sameA.bin")[@"protected"] boolValue]);
    CHECK(!SCScanRowCanTrash(Find(rows,@"sameA.bin"),SCTestProtections));
    CHECK(SCScanRowCanReveal(Find(rows,@"sameA.bin"),SCTestProtections));
    NSString *one=Find(rows,@"sameA.bin")[@"path"];
    SCTestProtections=@[one];
    protected=SCAnalyze(@"系统清理",token,SCTestProtections,100,1,issue);CHECK([Find(protected,@"sameA.bin")[@"protected"] boolValue]);
    CHECK(!SCScanRowCanTrash(Find(rows,@"sameA.bin"),SCTestProtections));
    CHECK(SCScanRowCanReveal(Find(rows,@"sameA.bin"),SCTestProtections));
    CHECK([Find(protected,@"sameB.bin")[@"preview"] boolValue]);
    CHECK(SCScanRowCanTrash(Find(rows,@"sameB.bin"),SCTestProtections));
    CHECK(SCAnalyze(@"重复文件",token,SCTestProtections,100,1,issue).count==2);
    SCTestProtections=nil;
    CHECK(SCAnalyze(@"系统清理",token,@[],100,1,issue).count==0);
    SCTestProtections=@[];
    CHECK(SCValidProtection(@"bundle:com.example.app"));CHECK(SCValidProtection(@"rule:cache.helpd"));
    CHECK(!SCValidProtection(@"rule:../../outside"));CHECK(!SCValidProtection(@"../outside"));
    NSArray *dups=SCAnalyze(@"重复文件",token,@[],100,1,issue);
    CHECK(dups.count==2&&Find(dups,@"sameA.bin")&&Find(dups,@"sameB.bin")&&!Find(dups,@"different.bin"));
    CHECK(SCAnalyze(@"大文件",token,@[],2,1,issue).count==0);
    CHECK(SCAnalyze(@"大文件",token,@[],1,1,issue).count==9);
    CHECK(SCAnalyze(@"大文件",token,@[],NSUIntegerMax,1,issue).count==0);
    NSArray *space=SCAnalyze(@"空间分析",token,@[],100,1,issue);CHECK(space.count==5);
    CHECK(!EqualFiles(Find(rows,@"sameA.bin"),Find(rows,@"different.bin"),@[],token));
    CHECK(EqualFiles(Find(rows,@"sameA.bin"),Find(rows,@"sameB.bin"),@[],token));
    int personal=Mk(home,"Documents");NEED(personal>=0);
    NEED(File(personal,"first.dat",17,YES)&&File(personal,"second.dat",17,YES));
    NEED(symlinkat("../Library",personal,"alias")==0);
    NSURL *folder=[NSURL fileURLWithPath:[SCTestHome stringByAppendingPathComponent:@"Documents"] isDirectory:YES];
    NSArray *custom=SCAnalyzeDirectory(folder,@"重复文件",token,@[],100,1,issue);
    CHECK(custom.count==2);
    NEED(custom.count==2);
    CHECK([custom.firstObject[@"preview"] boolValue]);
    CHECK(SCScanRowCanTrash(custom.firstObject,@[]));
    plan=SCTrashPreview(custom,[NSSet setWithObject:custom.firstObject[@"id"]],@[],NO);
    CHECK([plan[@"ready"] boolValue]);
    plan=SCTrashPreview(custom,[NSSet setWithArray:[custom valueForKey:@"id"]],@[],NO);
    CHECK(![plan[@"ready"] boolValue]);
    CHECK(SCScanRowCanReveal(custom.firstObject,@[]));
    NSArray *manual=SCAnalyzeDirectory(folder,@"系统清理",token,@[],100,1,issue);
    NSDictionary *ordinary=Find(manual,@"first.dat");
    NEED(ordinary!=nil);
    NSURL *singleURL=[NSURL fileURLWithPath:ordinary[@"path"]];
    NSArray *focused=SCAnalyzeFile(singleURL,token,@[],issue);
    CHECK(focused.count==1&&SCScanRowCanTrash(focused.firstObject,@[]));
    SCTestProtections=@[@"name:first.*"];
    focused=SCAnalyzeFile(singleURL,token,SCTestProtections,issue);
    CHECK(focused.count==1&&[focused.firstObject[@"protected"] boolValue]&&![focused.firstObject[@"preview"] boolValue]);
    SCTestProtections=@[];
    CHECK(SCScanRowCanTrash(ordinary,@[]));
    CHECK(!SCScanRowCanTrash([ordinary mutableCopy],@[]));
    SCTestProtections=@[@"ext:dat"];
    CHECK(!SCScanRowCanTrash(ordinary,SCTestProtections));
    CHECK(SCScanRowCanReveal(ordinary,SCTestProtections));
    SCTestProtections=@[];
    CHECK(SCPathIsProtected(@"/Users/test/notes.BACKUP",@[@"name:*.backup"]));
    CHECK(!SCPathIsProtected(@"/Users/test/notes.txt",@[@"name:*.backup"]));
    CHECK(SCDeveloperRoots(SCTestHome).count>=8);
    SCFileScan *devScan=[SCFileScan new];
    devScan.developer=SCDeveloperRoots(SCTestHome);devScan.manual=YES;
    CHECK([Classification(devScan,[devScan.developer[@"pip"] stringByAppendingPathComponent:@"example"]) [@"id"] isEqual:@"dev.pip"]);
    SCFileScan *expandedScan=[SCFileScan new];expandedScan.home=SCTestHome;
    expandedScan.cache=[SCTestHome stringByAppendingPathComponent:@"Library/Caches"];
    expandedScan.logs=[SCTestHome stringByAppendingPathComponent:@"Library/Logs"];
    expandedScan.developer=SCDeveloperRoots(SCTestHome);
    NSString *pipPath=[SCTestHome stringByAppendingPathComponent:@"Library/Caches/pip/wheels/ab/cd/ef/01234567890123456789012345678901234567890123456789012345/file.whl"];
    NSDictionary *expandedRule=Classification(expandedScan,pipPath);
    CHECK([expandedRule[@"id"] isEqual:@"cache.expanded.pip"]);
    CHECK(ExpandedAliasesProtected(expandedRule,@[@"rule:dev.pip"]));
    CHECK(ProtectedRule(expandedRule,@[@"rule:cache.expanded.pip"]));
    CHECK(CacheTail(expandedRule[@"expanded"],@[@"ab",@"cd",@"ef",@"01234567890123456789012345678901234567890123456789012345",@"file.whl"],YES));
    CHECK(!CacheTail(expandedRule[@"expanded"],@[@"file.whl"],YES));
    CHECK(!ExpandedInactive(expandedRule[@"expanded"],[NSSet set],[NSSet setWithObject:@"python"]));
    CHECK(ExpandedInactive(expandedRule[@"expanded"],[NSSet set],[NSSet set]));
    NSURL *cacheURL=[NSURL fileURLWithPath:[SCTestHome stringByAppendingPathComponent:@"Library/Caches/UnknownBranch"]];
    CHECK(!Find(SCAnalyzeRule(cacheURL,NO,token,@[],issue),@"generic.bin"));
    CHECK(Find(SCAnalyzeRule(cacheURL,YES,token,@[],issue),@"generic.bin")!=nil);
    SCTestProtections=@[ordinary[@"path"]];
    CHECK(!SCScanRowCanTrash(ordinary,SCTestProtections));
    CHECK(SCScanRowCanReveal(ordinary,SCTestProtections));
    SCTestProtections=@[];
    CHECK(SystemProtected(@"/System/Library/test",SCTestHome,nil));
    CHECK(SCPathIsProtected(@"/private/tmp/archive",@[@"/tmp"]));
    CHECK(SCPathIsProtected(@"/Users/test/Downloads/x",@[@"/System/Volumes/Data/Users/test/Downloads"]));
    CHECK(!SCPathIsProtected(@"/Users/test/Downloads/x",@[@"/Users/test/Downloads/y"]));
    CHECK(!DirectoryAllowed([SCTestHome stringByAppendingPathComponent:@"Documents/Unsafe.app"],SCTestHome,nil));
    CHECK(SCAnalyzeDirectory(folder,@"大文件",token,@[],1,1,issue).count==2);
    CHECK(SCAnalyzeDirectory(folder,@"空间分析",token,@[],1,1,issue).count==1);
    NEED(File(personal,"新文件.dmg",22,NO));
    manual=SCAnalyzeDirectory(folder,@"系统清理",token,@[],100,1,issue);
    CHECK(SCScanRowCanTrash(Find(manual,@"新文件.dmg"),@[]));
    // Modify only the file created by this test, through its pinned private directory.
    int changed=openat(known,"sameB.bin",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    NEED(changed>=0);struct stat st;NEED(fstat(changed,&st)==0&&EqualSnapshot(st,Find(rows,@"sameB.bin")[@"identity"]));
    CHECK(write(changed,"x",1)==1);CHECK(close(changed)==0);
    CHECK(!SCScanRowCanReveal(Find(rows,@"sameB.bin"),@[]));
    CHECK(!Digest(Find(rows,@"sameB.bin"),@[],token));
    CHECK(EqualFiles(Find(rows,@"sameA.bin"),Find(rows,@"sameB.bin"),@[],token)==SCCompareError);
    [token cancel];CHECK(SCAnalyze(@"系统清理",token,@[],100,1,issue).count==0);
    fprintf(stderr,"Private synthetic fixture retained: %s\n",leaf);
}
int main(void){
    @autoreleasepool{Run();for(int i=nfd-1;i>=0;i--)close(fds[i]);}
    printf("Scan engine synthetic failures: %d\n",failed);return failed?1:0;
}
