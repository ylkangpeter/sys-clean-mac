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
// All ACL mutations in this test target fixture descriptors created by
// this translation unit; no real filesystem permissions are changed.
static BOOL SetFixtureACL(int fd,const uuid_t principal,acl_permset_mask_t rights,BOOL inherit){
    acl_t acl=acl_init(1);acl_entry_t entry=NULL;
    if(!acl)return NO;
    BOOL ok=acl_create_entry(&acl,&entry)==0&&acl_set_tag_type(entry,ACL_EXTENDED_ALLOW)==0&&
        acl_set_qualifier(entry,principal)==0&&acl_set_permset_mask_np(entry,rights)==0;
    if(ok&&inherit){
        acl_flagset_t flags=NULL;
        ok=acl_get_flagset_np(entry,&flags)==0&&acl_add_flag_np(flags,ACL_ENTRY_FILE_INHERIT)==0&&
            acl_add_flag_np(flags,ACL_ENTRY_DIRECTORY_INHERIT)==0;
    }
    if(ok)ok=acl_set_fd_np(fd,acl,ACL_TYPE_EXTENDED)==0;
    acl_free(acl);return ok;
}
static BOOL FixtureHasInheritedGrant(int fd) {
    acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);if(!acl)return NO;
    BOOL inherited=NO;
    for(int index=0;index<ACL_MAX_ENTRIES;index++){
        acl_entry_t entry=NULL;acl_tag_t tag;acl_flagset_t flags=NULL;acl_permset_mask_t mask=0;
        if(acl_get_entry(acl,index,&entry)!=0)break;
        if(acl_get_tag_type(entry,&tag)==0&&tag==ACL_EXTENDED_ALLOW&&
           acl_get_permset_mask_np(entry,&mask)==0&&(mask&ACL_WRITE_DATA)&&
           acl_get_flagset_np(entry,&flags)==0&&acl_get_flag_np(flags,ACL_ENTRY_INHERITED)==1){inherited=YES;break;}
    }
    acl_free(acl);return inherited;
}
static NSDictionary *Find(NSArray *rows,NSString *name){
    for(NSDictionary *row in rows)if([row[@"name"] isEqual:name])return row;return nil;
}
static void Run(void){
    NEED(getuid()==geteuid()&&geteuid()!=0);
    // Apple's resource lookup may succeed with no property on non-iCloud
    // directories. Only a successful, error-free lookup combined with the
    // second negative native query is accepted. No cloud service is called.
    CHECK(SCOrdinaryCloudEvidence(YES,nil,NO,NO));
    CHECK(SCOrdinaryCloudEvidence(YES,@NO,NO,NO));
    CHECK(!SCOrdinaryCloudEvidence(YES,@YES,NO,NO));
    CHECK(!SCOrdinaryCloudEvidence(YES,@"invalid",NO,NO));
    CHECK(!SCOrdinaryCloudEvidence(NO,nil,NO,NO));
    CHECK(!SCOrdinaryCloudEvidence(YES,nil,YES,NO));
    CHECK(!SCOrdinaryCloudEvidence(YES,nil,NO,YES));
    CHECK(!SCOrdinaryCloudEvidence(YES,@NO,NO,YES));
    CHECK(SCCloudNamespaceDenied(@"/Users/synthetic/Library/CloudStorage/example"));
    CHECK(SCCloudNamespaceDenied(@"/Users/synthetic/Library/Mobile Documents/example"));
    CHECK(SCCloudNamespaceDenied(@"/Users/synthetic/Documents/sample.icloud"));
    CHECK(!SCCloudNamespaceDenied(@"/private/tmp/synthetic/example"));
    CHECK(!SCCloudNamespaceDenied(@"/Users/synthetic/Documents/example"));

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
    CHECK(SCPathIsProtected(@"/tmp/archive",@[@"/private/tmp"]));
    CHECK(SCPathIsProtected(@"/var/folders/test/x",@[@"/private/var/folders/test"]));
    CHECK(SCPathIsProtected(@"/private/etc/passwd",@[@"/etc"]));
    CHECK(SCPathIsProtected(@"/Users/test/Downloads/x",@[@"/System/Volumes/Data/Users/test/Downloads"]));
    CHECK(SCPathIsProtected(@"/System/Volumes/Data/Users/test/Downloads/x",@[@"/Users/test/Downloads"]));
    CHECK(SCPathIsProtected(@"/Users/test/Downloads/x",@[@"/System/Volumes/Data"]));
    CHECK(!SCPathIsProtected(@"/Users/test/Downloads/x",@[@"/Users/test/Downloads/y"]));
    CHECK(!DirectoryAllowed([SCTestHome stringByAppendingPathComponent:@"Documents/Unsafe.app"],SCTestHome,nil));
    CHECK(SCAnalyzeDirectory(folder,@"大文件",token,@[],1,1,issue).count==2);
    CHECK(SCAnalyzeDirectory(folder,@"空间分析",token,@[],1,1,issue).count==1);
    NEED(File(personal,"新文件.dmg",22,NO));
    manual=SCAnalyzeDirectory(folder,@"系统清理",token,@[],100,1,issue);
    CHECK(SCScanRowCanTrash(Find(manual,@"新文件.dmg"),@[]));
    // Whole-directory review is explicit and fail-closed. These test
    // observations never call the native Trash API or modify real data.
    int review=Mk(personal,"WholeFolder");NEED(review>=0);
    int sub=Mk(review,"Nested");NEED(sub>=0);
    NEED(File(review,"plain.dat",1,NO)&&File(sub,"inner.zip",2,NO));
    NSString *whole=[SCTestHome stringByAppendingPathComponent:@"Documents/WholeFolder"];
    NSURL *wholeURL=[NSURL fileURLWithPath:whole isDirectory:YES];
    NSArray *wholeRows=SCAnalyzeItem(wholeURL,token,@[],issue);
    NSDictionary *wholeRow=wholeRows.firstObject;
    NEED(wholeRows.count==1&&wholeRow[@"id"]);
    CHECK([wholeRow[@"preview"] boolValue]);CHECK([wholeRow[@"directory"] boolValue]);
    CHECK([wholeRow[@"descendantFiles"] unsignedIntegerValue]==2);
    CHECK([wholeRow[@"descendantDirectories"] unsignedIntegerValue]==1);
    CHECK([wholeRow[@"bytes"] unsignedLongLongValue]==2*1024*1024);
    CHECK(SCScanRowCanReveal(wholeRow,@[]));
    CHECK(SCScanRowCanTrash(wholeRow,@[]));
    CHECK(SCScanRowCanTrash(wholeRow,@[])); // independent enumeration offset
    CHECK(!SCScanRowCanTrash([wholeRow mutableCopy],@[]));
    plan=SCTrashPreview(wholeRows,[NSSet setWithObject:wholeRow[@"id"]],@[],NO);
    CHECK([plan[@"ready"] boolValue]);
    CHECK([plan[@"bytes"] unsignedLongLongValue]==2*1024*1024);
    NSArray *children=SCAnalyzeDirectory(wholeURL,@"系统清理",token,@[],100,1,issue);
    NSDictionary *plain=Find(children,@"plain.dat");NEED(plain[@"id"]);
    plan=SCTrashPreview([wholeRows arrayByAddingObjectsFromArray:children],
        [NSSet setWithArray:@[wholeRow[@"id"],plain[@"id"]]],@[],NO);
    CHECK(![plan[@"ready"] boolValue]);
    SCTestProtections=@[@"ext:zip"];
    CHECK(!SCScanRowCanTrash(wholeRow,SCTestProtections));
    NSDictionary *blocked=SCAnalyzeItem(wholeURL,token,SCTestProtections,issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]&&[blocked[@"detail"] length]);
    children=SCAnalyzeDirectory(wholeURL,@"系统清理",token,SCTestProtections,100,1,issue);
    CHECK([Find(children,@"plain.dat")[@"preview"] boolValue]);
    CHECK(![Find(children,@"inner.zip")[@"preview"] boolValue]);
    SCTestProtections=@[[whole stringByAppendingPathComponent:@"Nested/inner.zip"]];
    blocked=SCAnalyzeItem(wholeURL,token,SCTestProtections,issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]);
    SCTestProtections=@[@"rule:personal"];
    CHECK(![SCAnalyzeItem(wholeURL,token,SCTestProtections,issue).firstObject[@"preview"] boolValue]);
    SCTestProtections=@[];
    SCCancellationToken *stopped=[SCCancellationToken new];[stopped cancel];
    CHECK(!SCScanRowCanTrashWithToken(wholeRow,@[],stopped));
    CHECK(SCAnalyzeItem(wholeURL,stopped,@[],issue).count==0);
    // A content modification without a pathname change must invalidate the
    // full manifest. New/removed names and root replacement are rejected too.
    int inside=openat(sub,"inner.zip",O_WRONLY|O_APPEND|O_NOFOLLOW|O_CLOEXEC);
    NEED(inside>=0);CHECK(write(inside,"x",1)==1);close(inside);
    CHECK(!SCScanRowCanTrash(wholeRow,@[]));
    wholeRows=SCAnalyzeItem(wholeURL,token,@[],issue);wholeRow=wholeRows.firstObject;
    NEED([wholeRow[@"preview"] boolValue]);
    NEED(File(review,"new.txt",3,NO));
    CHECK(!SCScanRowCanTrash(wholeRow,@[]));
    NEED(symlinkat("plain.dat",review,"alias")==0);
    blocked=SCAnalyzeItem(wholeURL,token,@[],issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]);
    // Retain fixture symlink by a safe rename rather than deleting it.
    NEED(renameat(review,"alias",personal,"fixture-symlink")==0);
    NEED(linkat(review,"plain.dat",sub,"hardlink.dat",0)==0);
    blocked=SCAnalyzeItem(wholeURL,token,@[],issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]);
    NSDictionary *hard=SCAnalyzeFile([NSURL fileURLWithPath:[whole stringByAppendingPathComponent:@"plain.dat"]],token,@[],issue).firstObject;
    CHECK(hard&&![hard[@"preview"] boolValue]&&SCScanRowCanReveal(hard,@[]));
    // Separate folder for denied permissions and root replacement; all paths
    // were created through the private fixture's already-open directory.
    int unreadable=Mk(personal,"Unreadable");NEED(unreadable>=0&&File(unreadable,"hidden.bin",9,NO));
    int hidden=openat(unreadable,"hidden.bin",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);NEED(hidden>=0);
    NEED(fchmod(hidden,0000)==0);
    NSURL *unreadableURL=[NSURL fileURLWithPath:[SCTestHome stringByAppendingPathComponent:@"Documents/Unreadable"]];
    blocked=SCAnalyzeItem(unreadableURL,token,@[],issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]);
    CHECK(fchmod(hidden,0600)==0);close(hidden);
    NSDictionary *beforeRename=SCAnalyzeItem(unreadableURL,token,@[],issue).firstObject;NEED([beforeRename[@"preview"] boolValue]);
    NEED(renameat(personal,"Unreadable",personal,"RenamedFixture")==0);
    NEED(Mk(personal,"Unreadable")>=0);
    CHECK(!SCScanRowCanTrash(beforeRename,@[]));
    // Extended ACLs are independent of the POSIX mode. Grant only within
    // newly created private fixtures, never outside their pinned parent.
    uuid_t groupUUID,ownerUUID;
    NEED(mbr_gid_to_uuid(getgid(),groupUUID)==0&&mbr_uid_to_uuid(getuid(),ownerUUID)==0&&
         memcmp(groupUUID,ownerUUID,sizeof groupUUID)!=0);
    BOOL foreignWrite=YES;
    CHECK(FolderACLSignature(-1,&foreignWrite)==nil&&!foreignWrite);
    int aclReview=Mk(personal,"ACLReview");NEED(aclReview>=0);
    int aclNested=Mk(aclReview,"Nested");NEED(aclNested>=0&&File(aclNested,"item.dat",33,NO));
    NSString *aclPath=[SCTestHome stringByAppendingPathComponent:@"Documents/ACLReview"];
    NSURL *aclURL=[NSURL fileURLWithPath:aclPath isDirectory:YES];
    NSDictionary *cleanACL=SCAnalyzeItem(aclURL,token,@[],issue).firstObject;
    NEED([cleanACL[@"preview"] boolValue]);
    CHECK(FolderACLSignature(aclReview,&foreignWrite)!=nil&&!foreignWrite);
    // A read-only group ACE and an exact owner-only grant do not broaden
    // anyone else's write authority. Their changed ACL signature invalidates
    // the previously observed folder and is captured by a fresh plan.
    NEED(SetFixtureACL(aclReview,groupUUID,ACL_READ_DATA|ACL_READ_ATTRIBUTES,NO));
    CHECK(!SCScanRowCanTrash(cleanACL,@[]));
    NSDictionary *readACL=SCAnalyzeItem(aclURL,token,@[],issue).firstObject;
    NEED([readACL[@"preview"] boolValue]);CHECK(SCScanRowCanTrash(readACL,@[]));
    NEED(SetFixtureACL(aclReview,ownerUUID,ACL_ADD_FILE|ACL_ADD_SUBDIRECTORY,NO));
    NSDictionary *ownerACL=SCAnalyzeItem(aclURL,token,@[],issue).firstObject;
    NEED([ownerACL[@"preview"] boolValue]);CHECK(SCScanRowCanTrash(ownerACL,@[]));
    NEED(SetFixtureACL(aclReview,groupUUID,ACL_ADD_FILE|ACL_DELETE_CHILD,NO));
    struct stat aclStat;NEED(fstat(aclReview,&aclStat)==0&&!(aclStat.st_mode&0022));
    CHECK(FolderACLSignature(aclReview,&foreignWrite)==nil&&foreignWrite);
    CHECK(!SCScanRowCanTrash(ownerACL,@[]));
    blocked=SCAnalyzeItem(aclURL,token,@[],issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]&&[blocked[@"detail"] containsString:@"ACL"]);
    NEED(SetFixtureACL(aclReview,groupUUID,ACL_READ_DATA,NO));
    NSDictionary *beforeDescendantACL=SCAnalyzeItem(aclURL,token,@[],issue).firstObject;
    NEED([beforeDescendantACL[@"preview"] boolValue]);
    int aclFile=openat(aclNested,"item.dat",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);NEED(aclFile>=0);
    NEED(SetFixtureACL(aclFile,groupUUID,ACL_WRITE_DATA|ACL_WRITE_SECURITY,NO));
    NEED(fstat(aclFile,&aclStat)==0&&!(aclStat.st_mode&0022));
    CHECK(FolderACLSignature(aclFile,&foreignWrite)==nil&&foreignWrite);
    CHECK(!SCScanRowCanTrash(beforeDescendantACL,@[]));
    blocked=SCAnalyzeItem(aclURL,token,@[],issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]&&[blocked[@"detail"] containsString:@"Nested/item.dat"]);
    NEED(SetFixtureACL(aclFile,groupUUID,ACL_READ_DATA,NO));close(aclFile);
    // Real inherited ACEs: create an inheritable group grant on a synthetic
    // subdirectory, create a child, then replace only the parent's mutating
    // ACE with a read-only non-inheriting ACE. The retained inherited child
    // grant, not the parent, must block the
    // whole-directory observation even though POSIX mode bits stay private.
    int carrier=Mk(aclReview,"Inheritance");NEED(carrier>=0);
    NEED(SetFixtureACL(carrier,groupUUID,ACL_WRITE_DATA|ACL_ADD_SUBDIRECTORY,YES));
    int inherited=Mk(carrier,"Inherited");NEED(inherited>=0);
    NEED(FixtureHasInheritedGrant(inherited));
    NEED(SetFixtureACL(carrier,groupUUID,ACL_READ_DATA,NO));
    NEED(FixtureHasInheritedGrant(inherited)&&fstat(inherited,&aclStat)==0&&!(aclStat.st_mode&0022));
    blocked=SCAnalyzeItem(aclURL,token,@[],issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]&&[blocked[@"detail"] containsString:@"Inheritance/Inherited"]);
    NEED(SetFixtureACL(inherited,groupUUID,ACL_READ_DATA,NO));
    CHECK([SCAnalyzeItem(aclURL,token,@[],issue).firstObject[@"preview"] boolValue]);
    // Parent-ACL delete-child grants can permit swapping the selected root
    // despite private permissions inside it.
    int unsafeParent=Mk(personal,"ACLParent");NEED(unsafeParent>=0);
    int safeChild=Mk(unsafeParent,"Child");NEED(safeChild>=0);
    NSURL *childURL=[NSURL fileURLWithPath:[SCTestHome stringByAppendingPathComponent:@"Documents/ACLParent/Child"]];
    NEED([SCAnalyzeItem(childURL,token,@[],issue).firstObject[@"preview"] boolValue]);
    NEED(SetFixtureACL(unsafeParent,groupUUID,ACL_DELETE_CHILD,NO));
    blocked=SCAnalyzeItem(childURL,token,@[],issue).firstObject;
    CHECK(blocked&&![blocked[@"preview"] boolValue]&&[blocked[@"detail"] containsString:@"ACL"]);
    NEED(SetFixtureACL(unsafeParent,groupUUID,ACL_READ_DATA,NO));
    // The volume-root check is exercised without requiring a real mount.
    SCFolderManifest *wrongVolume=ReadFolderManifest(review,whole,whole,@[],^BOOL{return NO;});
    wrongVolume.error=nil;wrongVolume.device=0;wrongVolume.records=[NSMutableDictionary dictionary];
    CHECK(!FolderNode(wrongVolume,review,@"",0));
    SCTrashInvalidatePreview();
    // Modify only the file created by this test, through its pinned private directory.
    NSData *bounded=SCScanRowReadBoundedData(Find(rows,@"sameA.bin"),@[],2*1024*1024,token);
    CHECK(bounded.length==1024*1024);
    CHECK(SCScanRowReadBoundedData(Find(rows,@"sameA.bin"),@[],1024,token)==nil);
    CHECK(SCScanRowReadBoundedData(forgery,@[],2*1024*1024,token)==nil);
    int changed=openat(known,"sameB.bin",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    NEED(changed>=0);struct stat st;NEED(fstat(changed,&st)==0&&EqualSnapshot(st,Find(rows,@"sameB.bin")[@"identity"]));
    CHECK(write(changed,"x",1)==1);CHECK(close(changed)==0);
    CHECK(!SCScanRowCanReveal(Find(rows,@"sameB.bin"),@[]));
    CHECK(SCScanRowReadBoundedData(Find(rows,@"sameB.bin"),@[],2*1024*1024,token)==nil);
    CHECK(!Digest(Find(rows,@"sameB.bin"),@[],token));
    CHECK(EqualFiles(Find(rows,@"sameA.bin"),Find(rows,@"sameB.bin"),@[],token)==SCCompareError);
    // Traversal depth and node/file budget limits emit [不完整] diagnostics.
    CHECK(ScanWalkDepthLimit()>=1&&ScanWalkDepthLimit()<=SCScanMaxDepth);
    int depthRoot=Mk(personal,"DepthLimit");NEED(depthRoot>=0);
    int d1=Mk(depthRoot,"d1");NEED(d1>=0);
    int d2=Mk(d1,"d2");NEED(d2>=0);
    int d3=Mk(d2,"d3");NEED(d3>=0);
    NEED(File(depthRoot,"top.bin",1,NO)&&File(d3,"deep.bin",2,NO));
    NSString *depthPath=[SCTestHome stringByAppendingPathComponent:@"Documents/DepthLimit"];
    {
        NSMutableArray *depthIssues=[NSMutableArray array];
        SCFileScan *ds=[SCFileScan new];
        ds.home=SCTestHome;ds.temp=[SCTestHome stringByAppendingPathComponent:@"Temp"];
        ds.cache=[SCTestHome stringByAppendingPathComponent:@"Library/Caches"];
        ds.logs=[SCTestHome stringByAppendingPathComponent:@"Library/Logs"];
        ds.page=@"系统清理";ds.protections=@[];ds.running=[NSSet set];ds.processes=[NSSet set];
        ds.token=[SCCancellationToken new];ds.recursive=YES;ds.manual=YES;ds.developer=@{};
        ds.files=[NSMutableArray array];ds.notes=[NSMutableArray array];
        ds.visited=0;ds.maxDepth=2;
        ds.issue=^(NSString *s){[depthIssues addObject:s];};
        int dfd=openat(personal,"DepthLimit",dirFlags);NEED(dfd>=0);
        Walk(ds,dfd,depthPath,0);
        CHECK(Find(ds.files,@"top.bin")!=nil);
        CHECK(Find(ds.files,@"deep.bin")==nil);
        BOOL sawIncomplete=NO;
        for(NSString *msg in depthIssues)if(SCIsIncompleteIssue(msg))sawIncomplete=YES;
        CHECK(sawIncomplete);
    }
    {
        NSMutableArray *visitIssues=[NSMutableArray array];
        SCFileScan *vs=[SCFileScan new];
        vs.home=SCTestHome;vs.temp=[SCTestHome stringByAppendingPathComponent:@"Temp"];
        vs.cache=[SCTestHome stringByAppendingPathComponent:@"Library/Caches"];
        vs.logs=[SCTestHome stringByAppendingPathComponent:@"Library/Logs"];
        vs.page=@"系统清理";vs.protections=@[];vs.running=[NSSet set];vs.processes=[NSSet set];
        vs.token=[SCCancellationToken new];vs.recursive=YES;vs.manual=YES;vs.developer=@{};
        vs.files=[NSMutableArray array];vs.notes=[NSMutableArray array];
        vs.visited=SCScanMaxVisited;vs.maxDepth=16;
        vs.issue=^(NSString *s){[visitIssues addObject:s];};
        int vfd=openat(personal,"DepthLimit",dirFlags);NEED(vfd>=0);
        Walk(vs,vfd,depthPath,0);
        CHECK(vs.files.count==0);
        BOOL sawIncomplete=NO;
        for(NSString *msg in visitIssues)if(SCIsIncompleteIssue(msg))sawIncomplete=YES;
        CHECK(sawIncomplete);
    }
    [token cancel];CHECK(SCAnalyze(@"系统清理",token,@[],100,1,issue).count==0);
    fprintf(stderr,"Private synthetic fixture retained: %s\n",leaf);
}
int main(void){
    @autoreleasepool{Run();for(int i=nfd-1;i>=0;i--)close(fds[i]);}
    printf("Scan engine synthetic failures: %d\n",failed);return failed?1:0;
}
