// Compile this translation unit with SCCore.m only; it includes inspection
// source to test internal pure policy and bounded metadata readers directly.
// Never call SCInspect on the host's real user directory in these tests.
#import "../Sources/Inspection/SCInspection.m"
#include <stdio.h>

static unsigned failures;
#define CHECK(e) do{if(!(e)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#e);++failures;}}while(0)
static void PutBE32(unsigned char *p,uint32_t n){p[0]=(unsigned char)(n>>24);p[1]=(unsigned char)(n>>16);p[2]=(unsigned char)(n>>8);p[3]=(unsigned char)n;}
static void TestPure(void){
    struct stat ordinary={0};ordinary.st_uid=geteuid();ordinary.st_mode=S_IFREG|0600;ordinary.st_nlink=1;
    CHECK(SCIActionStatOK(&ordinary,NO));
    ordinary.st_nlink=2;CHECK(!SCIActionStatOK(&ordinary,NO));
    ordinary.st_nlink=1;ordinary.st_mode=S_IFREG|0666;CHECK(!SCIActionStatOK(&ordinary,NO));
    ordinary.st_mode=S_IFREG|0600;ordinary.st_flags=UF_IMMUTABLE;CHECK(!SCIActionStatOK(&ordinary,NO));
    CHECK(SCInspectionUserAppFingerprint(@{},@[],[[SCCancellationToken alloc]init])==nil);
    CHECK(!SCInspectionRemoveConfirmedLoginItem(@{},@[],^{return @[];})); // malformed row returns before any OS API
    CHECK([SCInspectionRestoreConfirmedLoginItem(@{},@[],^{return @[];}) isEqual:@"inspection.login.restore_refused"]);
    CHECK(!SCInspectionForgetLoginRecoveryRecord(@{},@[]));
    NSString *home=@"/Users/fixture",*digest=SCILoginFingerprintDigest(@{@"":@[@1,@2]});
    CHECK(digest.length==64);CHECK(([digest isEqual:SCILoginFingerprintDigest(@{@"":@[@1,@2]})]));
    CHECK((![digest isEqual:SCILoginFingerprintDigest(@{@"":@[@1,@3]})]));
    NSDictionary *record=@{@"schema":@1,@"state":@"removed",@"id":@"64A3E8C6-9A03-4EDD-8580-D40740D6EA5A",
        @"path":@"/Users/fixture/Applications/Example.app",@"bundleID":@"test.fixture",@"device":@1,@"inode":@2,@"owner":@501,
        @"fingerprint":digest,@"removedAt":@100};
    CHECK(SCILoginRecordValid(record,home,501));
    CHECK(SCILoginRecoveryValidate(@[record],home,501).count==1);
    CHECK(SCILoginRecoveryValidate(@[record,record],home,501)==nil);
    NSArray *pendingRestore=SCILoginRecoveryChanged(@[record],record,@"pendingRestore",home,501);
    CHECK([[pendingRestore.firstObject objectForKey:@"state"] isEqual:@"pendingRestore"]);
    CHECK(SCILoginRecoveryChanged(pendingRestore,record,nil,home,501)==nil); // stale expected record
    CHECK(SCILoginRecoveryChanged(pendingRestore,pendingRestore.firstObject,@"removed",home,501)==nil); // no retry
    CHECK(SCILoginRecoveryChanged(pendingRestore,pendingRestore.firstObject,nil,home,501).count==0);
    NSUInteger matching=0;UInt32 matchedID=0;
    CHECK(SCILoginCountCandidate(record[@"path"],record[@"path"],1,&matching,&matchedID)&&matching==1);
    CHECK(SCILoginCountCandidate(record[@"path"],record[@"path"],2,&matching,&matchedID)&&matching==2);
    CHECK(!SCILoginCountCandidate(nil,record[@"path"],3,&matching,&matchedID));
    NSMutableDictionary *changed=[record mutableCopy];changed[@"path"]=@"/Applications/Example.app";
    CHECK(!SCILoginRecordValid(changed,home,501));
    changed=[record mutableCopy];changed[@"bundleID"]=@"com.apple.system";
    CHECK(!SCILoginRecordValid(changed,home,501));
    changed=[record mutableCopy];changed[@"owner"]=@502;CHECK(!SCILoginRecordValid(changed,home,501));
    changed=[record mutableCopy];changed[@"state"]=@"forged";CHECK(!SCILoginRecordValid(changed,home,501));
    changed=[record mutableCopy];changed[@"inode"]=@YES;CHECK(!SCILoginRecordValid(changed,home,501));
    CHECK(SCILoginSamePath(@"/Users/fixture/Applications/Example.app",@"/Users/fixture/Applications/example.app"));
    CHECK(!SCILoginSamePath(@"/Users/fixture/Applications/Example.app",@"/Users/fixture/Applications/Example.app/Contents"));
    CHECK(!SCILoginSamePath(@"/Users/fixture/Applications/Example.app",@"/Users/fixture/Applications/../Example.app"));
    CHECK(SCIVersionParts(@"2.1.0")!=nil);CHECK(SCIVersionParts(@"2.1-beta")==nil);
    CHECK(SCIVersionCompare(SCIVersionParts(@"2.10"),SCIVersionParts(@"2.9"))==NSOrderedDescending);
    CHECK(SCIVersionCompare(SCIVersionParts(@"1.2"),SCIVersionParts(@"1.2.0"))==NSOrderedSame);
    NSMutableDictionary *old=[@{@"bundleID":@"test.fixture",@"version":@"1.0",@"detail":@""} mutableCopy];
    NSMutableDictionary *latest=[@{@"bundleID":@"test.fixture",@"version":@"2.0",@"detail":@""} mutableCopy];
    NSMutableDictionary *copy=[latest mutableCopy];
    SCIGroupAppVersions(@[old,latest]);CHECK([old[@"versionGroupStatus"] isEqual:@"inspection.parity.version_older"]);CHECK([latest[@"versionGroupStatus"] isEqual:@"inspection.parity.version_latest"]);
    SCIGroupAppVersions(@[old,latest,copy]);CHECK([latest[@"versionGroupStatus"] isEqual:@"inspection.parity.version_parallel"]);
    copy[@"version"]=@"unknown";SCIGroupAppVersions(@[old,latest,copy]);CHECK([old[@"versionGroupStatus"] isEqual:@"inspection.parity.version_unknown"]);
    CHECK([SCIEmbeddedKind(@"PlugIns",@"appex") isEqual:@"plugin"]&&[SCIEmbeddedKind(@"Library/LoginItems",@"app") isEqual:@"loginhelper"]&&!SCIEmbeddedKind(@"PlugIns",@"app"));
    CHECK(SCIOlderVersionEvidence(@"test.fixture",@"1.0",@{@"CFBundleIdentifier":@"test.fixture",@"CFBundleShortVersionString":@"2.0"}));
    CHECK(!SCIOlderVersionEvidence(@"test.fixture",@"2.0",@{@"CFBundleIdentifier":@"test.fixture",@"CFBundleShortVersionString":@"2.0"}));
    CHECK(!SCIOlderVersionEvidence(@"test.fixture",@"1.0",@{@"CFBundleIdentifier":@"other.app",@"CFBundleShortVersionString":@"2.0"}));
    CHECK(!SCIOlderVersionEvidence(@"test.fixture",@"1.0",@{@"CFBundleIdentifier":@"test.fixture",@"CFBundleShortVersionString":@"2-beta"}));
    CHECK(!SCInspectionVersionRemovalAllowed(@{@"versionGroupStatus":@"inspection.parity.version_latest"},@[],[SCCancellationToken new]));
    CHECK(!SCInspectionVersionRemovalAllowed(@{@"versionGroupStatus":@"inspection.parity.version_parallel"},@[],[SCCancellationToken new]));
    NSDictionary *ids=SCIAssociationIDs(@[@{@"bundleID":@"test.fixture.app"},@{@"bundleID":@"test.fixture.app"},@{@"bundleID":@"invalid"}]);
    CHECK([ids[@"test.fixture.app"] count]==2&&ids.count==1);
    NSDictionary *launch=SCILaunchListEvidence([@"PID\tStatus\tLabel\n123\t0\ttest.app\n-\t-9\ttest.idle\n" dataUsingEncoding:NSUTF8StringEncoding]);
    CHECK([launch[@"test.app"] boolValue]&&launch[@"test.idle"]&&![launch[@"test.idle"] boolValue]);
    CHECK(SCILaunchListEvidence([@"PID\tStatus\tLabel\n-\t0\ttest.app\n-\t0\ttest.app" dataUsingEncoding:NSUTF8StringEncoding])==nil);
    CHECK(SCILaunchListEvidence([@"PID\tStatus\tLabel\nabc\t0\ttest.app" dataUsingEncoding:NSUTF8StringEncoding])==nil);
    CHECK(SCILaunchListEvidence([@"invalid" dataUsingEncoding:NSUTF8StringEncoding])==nil);
    NSMutableArray *jobs=[@[@{@"category":SCCategoryLaunchAgent,@"bundleID":@"test.app",@"detail":@""},
      @{@"category":SCCategoryLaunchAgent,@"bundleID":@"test.app",@"startupDaemon":@YES,@"detail":@""}] mutableCopy];
    SCIAnnotateLaunchStates(jobs,launch);
    CHECK([jobs[0][@"launchLabelObservedRunning"] boolValue]&&!jobs[1][@"launchLabelObservedRunning"]);
    CHECK(!SCInspectionRowCanGuideUninstall(@{@"category":SCCategoryApplication},@[]));
    NSString *schedule=SCIScheduleSummary(@{@"StartCalendarInterval":@{@"Hour":@7},@"WatchPaths":@[@"PRIVATE_MARKER"],@"MachServices":@{@"PRIVATE_MARKER":@YES}});
    CHECK([schedule containsString:SCL(@"inspection.parity.schedule_calendar")]);CHECK(![schedule containsString:@"PRIVATE_MARKER"]);
    NSDictionary *paths=SCIPathCounts(@"/known:/known:/missing::private:/other",^SCIPathState(NSString *path){
        return [path isEqual:@"/known"]?SCIPathPresent:([path isEqual:@"/missing"]?SCIPathMissing:SCIPathUnknown);
    });
    CHECK([paths[@"present"] unsignedIntegerValue]==1);CHECK([paths[@"duplicate"] unsignedIntegerValue]==1);
    CHECK([paths[@"missing"] unsignedIntegerValue]==1);CHECK([paths[@"relative"] unsignedIntegerValue]==2);CHECK([paths[@"unknown"] unsignedIntegerValue]==1);
    NSArray *ext=SCIPolicy(@[@"ext:plist"],@"/Users/fixture",nil);
    CHECK(ext!=nil&&SCIProtected(@"/example/Info.PLIST",ext));CHECK(!SCIProtected(@"/example/info.txt",ext));
    CHECK(SCIPolicy(@[@"ext:PLIST"],@"/Users/fixture",nil)==nil);
    CHECK(SCIProtected(@"/example/.ENV",SCIPolicy(@[@"ext:env"],@"/Users/fixture",nil)));
    NSArray *p=SCIPolicy(@[@"/System",@"/Library"],@"/Users/fixture",nil);
    CHECK(SCIProtected(@"/System/Applications",SCIFixedInventoryPolicy(p,@"/System")));
    CHECK(SCIProtected(@"/Library/LaunchAgents",SCIFixedInventoryPolicy(p,@"/Library")));
    p=SCIPolicy(@[],@"/Users/fixture",nil);
    CHECK(!SCIProtected(@"/System/Applications",SCIFixedInventoryPolicy(p,@"/System")));
    CHECK(SCIProtected(@"/System/Applications",p));
    CHECK(SCIProxyFlag(@1).boolValue);CHECK(!SCIProxyFlag(@0).boolValue);
    CHECK(SCIProxyFlag(@"1")==nil);CHECK(SCIProxyFlag(@2)==nil);
    NSArray *proxyRows=SCIProxyRows(@{@"HTTPEnable":@1,@"HTTPProxy":@"PRIVATE_MARKER",@"ProxyAutoConfigURLString":@"PRIVATE_MARKER"});
    CHECK(proxyRows.count==2);CHECK(![[proxyRows description] containsString:@"PRIVATE_MARKER"]);
    NSArray *admins=SCIAdminRows(@[@"fixture-admin",@"PRIVATE_MARKER@example.invalid"],@[@"PRIVATE_MARKER"]);
    CHECK(admins.count==2);CHECK(![[admins description] containsString:@"PRIVATE_MARKER"]);
    CHECK(SCIAdminRows(nil,nil).count==1);

    NSMutableArray *notices=[NSMutableArray array];SCIIssue tell=^(NSString *s){[notices addObject:s];};
    NSArray *protect=SCIPolicy(@[@"~/Library/Caches/Keep",@"bundle:example.App",@"rule:cache.example"],@"/Users/fixture",tell);
    CHECK(protect!=nil);
    CHECK(SCIProtected(@"/Users/fixture/Library/Caches/keep/file",protect));
    CHECK(!SCIProtected(@"/Users/fixture/Library/Caches/keeper/file",protect));
    CHECK(SCIProtected(@"/Users/fixture/Library/Mail/anything",protect));
    CHECK(SCIProtected(@"/System/Applications/Anything.app",protect));
    CHECK(SCITokenProtected(@"bundle",@"EXAMPLE.app",protect));
    CHECK(SCITokenProtected(@"rule",@"cache.example",protect));
    CHECK(!SCITokenProtected(@"bundle",@"example.app.other",protect));
    CHECK(SCIPolicy(@[@"//a/../b"],@"/Users/fixture",tell)==nil);
    CHECK(SCIPolicy(@[@"relative"],@"/Users/fixture",tell)==nil);
    CHECK(SCIPolicy(@[@"rule:"],@"/Users/fixture",tell)==nil);
    CHECK(SCIPolicy(@[@"ext:pdf"],@"/Users/fixture",tell)!=nil);
    CHECK(SCITokenProtected(@"ext",@"PDF",SCIPolicy(@[@"ext:pdf"],@"/Users/fixture",tell)));
    CHECK(SCIProtectsPackage(@"/Applications/A.app",@[@"/Applications/A.app/Contents/keep"]));
    CHECK(!SCIProtectsPackage(@"/Applications/A.app",@[@"/Applications/A.app2/Contents/keep"]));
    NSArray *homePolicy=SCIPolicy(@[@"~/Applications/A.app/Contents/keep"],@"/Users/fixture",tell);
    CHECK(SCIRowProtected(@{@"category":@"应用",@"path":@"/Users/fixture/Applications/A.app"},homePolicy));
    CHECK(SCIRowProtected(@{@"category":SCCategoryApplication,@"path":@"/Users/fixture/Applications/A.app"},homePolicy));
    CHECK(SCIRowProtected(@{@"category":@"App",@"path":@"/Users/fixture/Applications/A.app"},homePolicy));
    CHECK(SCIRowProtected(@{@"category":@"LaunchAgent",@"path":@"/Users/fixture/Library/LaunchAgents/a.plist",@"targetPath":@"/Applications/A.app/Contents/MacOS/tool.pdf"},@[@"ext:pdf"]));
    CHECK(!SCIRowProtected(@{@"category":@"LaunchAgent",@"path":@"/Users/fixture/Library/LaunchAgents/a.plist",@"targetPath":@"/Applications/A.app/Contents/MacOS/tool"},@[@"ext:pdf"]));
    CHECK(notices.count==3);
    NSOperatingSystemVersion fixtureOS={13,2,0};
    CHECK([SCICompatibility(SCIIntel64,@"14.0",SCIIntel64,fixtureOS) containsString:SCBilingual(@"高于",@"exceeds")]);
    CHECK([SCICompatibility(SCIIntel64,@"13.2",SCIIntel64,fixtureOS) containsString:SCBilingual(@"符合",@"match")]);
    CHECK([SCICompatibility(SCIIntel64,@"12.0",SCIARM64,fixtureOS) containsString:@"Rosetta"]);
    CHECK([SCICompatibility(SCIARM64,@"bad",SCIARM64,fixtureOS) containsString:SCBilingual(@"未知",@"unknown")]);
    CHECK([SCIBatterySummary(@{@"CycleCount":@42,@"AppleRawMaxCapacity":@80,@"DesignCapacity":@100}) containsString:@"80%"]);
    CHECK([SCIBatterySummary(@{}) containsString:SCBilingual(@"未知",@"unknown")]);
    CHECK(SCIValidAbsolutePath(@"/Applications/App.app/Contents/MacOS/Main"));
    CHECK(!SCIValidAbsolutePath(@"/Applications/../private/test"));
    CHECK(!SCIValidAbsolutePath(@"/Applications//x"));
    CHECK(!SCIValidAbsolutePath(@"~/Applications/A.app"));
    CHECK(SCIReverseDomain(@"com.example.app"));
    CHECK(!SCIReverseDomain(@"notes.txt"));
    CHECK(!SCIReverseDomain(@"com..app"));
    CHECK(!SCIReverseDomain(@"com.example/a.app"));
    CHECK(!SCIComponent(@".."));
    CHECK(!SCIComponent(@"test/name"));
    CHECK(!SCIComponent(@"x\ny"));
    CHECK(SCIUnder(@"/Users/fixture/Caf\u00e9/Child",@"/Users/fixture/Cafe\u0301"));
    CHECK(!SCIUnder(@"/Users/fixture/Childish",@"/Users/fixture/Child"));
    struct stat directory={0};directory.st_mode=S_IFDIR|0755;directory.st_uid=0;directory.st_gid=80;
    CHECK(SCIDirectoryPermissions(@"/",&directory,501));
    CHECK(SCIDirectoryPermissions(@"/Users",&directory,501));
    directory.st_mode=S_IFDIR|0775;
    CHECK(!SCIDirectoryPermissions(@"/Users",&directory,501));
    CHECK(SCIDirectoryPermissions(@"/Applications",&directory,501));
    directory.st_gid=20;CHECK(!SCIDirectoryPermissions(@"/Applications",&directory,501));
    directory.st_mode=S_IFDIR|0755;directory.st_uid=501;
    CHECK(SCIDirectoryPermissions(@"/Users/fixture",&directory,501));
    CHECK(!SCIDirectoryPermissions(@"/Users",&directory,501));
    directory.st_mode=S_IFDIR|0777;CHECK(!SCIDirectoryPermissions(@"/Users/fixture",&directory,501));
    directory.st_mode=S_IFDIR|0755;directory.st_uid=502;
    CHECK(!SCIDirectoryPermissions(@"/Users/fixture",&directory,501));

    // Little-endian Mach-O 64-bit magic and cputype.
    unsigned char thin[32]={0xcf,0xfa,0xed,0xfe,0x07,0x00,0x00,0x01};
    CHECK(SCIArchitecture([NSData dataWithBytes:thin length:sizeof(thin)],sizeof(thin))==SCIIntel64);
    thin[4]=0x0c;
    CHECK(SCIArchitecture([NSData dataWithBytes:thin length:sizeof(thin)],sizeof(thin))==SCIARM64);
    CHECK(SCIArchitecture([NSData dataWithBytes:thin length:8],sizeof(thin))==0);
    unsigned char fat[48]={0xca,0xfe,0xba,0xbe};
    PutBE32(fat+4,2);PutBE32(fat+8,0x01000007);PutBE32(fat+16,64);PutBE32(fat+20,32);
    PutBE32(fat+28,0x0100000c);PutBE32(fat+36,96);PutBE32(fat+40,32);
    CHECK(SCIArchitecture([NSData dataWithBytes:fat length:sizeof(fat)],128)==(SCIIntel64|SCIARM64));
    PutBE32(fat+36,127);CHECK(SCIArchitecture([NSData dataWithBytes:fat length:sizeof(fat)],128)==0);
    NSString *httpKey=(__bridge NSString *)kSCPropNetProxiesHTTPEnable;
    NSString *hostKey=(__bridge NSString *)kSCPropNetProxiesHTTPProxy;
    CHECK(SCIProxySummary(nil)==nil);
    CHECK(SCIProxySummary(@{httpKey:@"invalid"})==nil);
    CHECK([SCIProxySummary(@{httpKey:@YES,hostKey:@"private.example"}) containsString:@"HTTP"]);
    CHECK(![SCIProxySummary(@{httpKey:@YES,hostKey:@"private.example"}) containsString:@"private.example"]);
    CHECK(SCIProxySummary(@{}).length>0);
    CHECK(SCIMultiply(2,3,&(uint64_t){0}));CHECK(!SCIMultiply(UINT64_MAX,2,&(uint64_t){0}));
    SCCancellationToken *cancel=[SCCancellationToken new];[cancel cancel];
    CHECK(SCInspect(SCPageApplications,cancel,@[],tell).count==0);
}
static BOOL WriteFixture(int fd,const char *name,NSData *data){
    int f=openat(fd,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(f<0)return NO;
    size_t done=0;BOOL success=YES;
    while(done<data.length){
        ssize_t n=write(f,(const char *)data.bytes+done,data.length-done);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){success=NO;break;}done+=(size_t)n;
    }
    if(close(f)!=0)success=NO;
    return success;
}
static void TestFixture(void){
    // No command-line path or environment-controlled fixture name. Unique
    // 0700 test root made by this process. Deliberately retain it; no removal
    // by name, so even a same-UID concurrent replacement cannot be deleted.
    char root[]="/private/tmp/sys-clean-inspection.XXXXXX";
    char *created=mkdtemp(root);CHECK(created!=NULL);if(!created)return;
    int fd=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    CHECK(fd>=0);if(fd<0)return;
    struct stat st;BOOL trusted=fstat(fd,&st)==0&&st.st_uid==geteuid()&&(st.st_mode&0777)==0700;CHECK(trusted);if(!trusted){close(fd);return;}
    if(!SCIAllowedVolume(fd,NULL)){fprintf(stderr,"FAIL: fixture volume is outside the inspection volume policy.\n");++failures;close(fd);return;}
    NSMutableArray *issues=[NSMutableArray array];SCIIssue log=^(NSString *v){[issues addObject:v];};
    NSString *folder=[NSString stringWithUTF8String:root];
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:@{@"Label":@"com.example.synthetic",@"RunAtLoad":@YES} format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    CHECK(data!=nil&&WriteFixture(fd,"test.plist",data));
    CHECK(SCIProtectsPackage(folder,@[@"ext:PLIST"]));
    CHECK(!SCIProtectsPackage(folder,@[@"ext:pdf"]));
    CHECK(SCIRowProtected(@{@"category":@"应用",@"path":folder},@[@"ext:plist"]));
    CHECK(SCIRowProtected(@{@"category":SCCategoryApplication,@"path":folder},@[@"ext:plist"]));
    CHECK(SCIRowProtected(@{@"category":@"Application",@"path":folder},@[@"ext:plist"]));
    CHECK(!SCIRowProtected(@{@"category":@"应用",@"path":folder},@[@"ext:pdf"]));
    NSUInteger agentCount=0;
    CHECK(SCICountAgentPlists(fd,[SCCancellationToken new],&agentCount)&&agentCount==1);
    SCCancellationToken *t=[SCCancellationToken new];
    NSString *path=[folder stringByAppendingPathComponent:@"test.plist"];
    NSDictionary *value=SCIPlist(fd,@"test.plist",path,@[],t,log,NULL);
    CHECK([value[@"Label"] isEqual:@"com.example.synthetic"]);
    NSUInteger n=issues.count;
    CHECK(SCIPlist(fd,@"test.plist",path,@[path],t,log,NULL)==nil&&issues.count>n);
    CHECK(symlinkat("test.plist",fd,"link.plist")==0);
    n=issues.count;CHECK(SCIPlist(fd,@"link.plist",[folder stringByAppendingPathComponent:@"link.plist"],@[],t,log,NULL)==nil&&issues.count>n);
    CHECK(linkat(fd,"test.plist",fd,"hard.plist",0)==0);
    n=issues.count;CHECK(SCIPlist(fd,@"test.plist",path,@[],t,log,NULL)==nil&&issues.count>n);
    CHECK(WriteFixture(fd,"invalid.plist",[@"not a plist" dataUsingEncoding:NSUTF8StringEncoding]));
    n=issues.count;CHECK(SCIPlist(fd,@"invalid.plist",[folder stringByAppendingPathComponent:@"invalid.plist"],@[],t,log,NULL)==nil&&issues.count>n);
    CHECK(WriteFixture(fd,"large.plist",[NSMutableData dataWithLength:SCIMaxFileBytes+1]));
    n=issues.count;CHECK(SCIPlist(fd,@"large.plist",[folder stringByAppendingPathComponent:@"large.plist"],@[],t,log,NULL)==nil&&issues.count>n);
    [t cancel];n=issues.count;CHECK(SCIPlist(fd,@"invalid.plist",[folder stringByAppendingPathComponent:@"invalid.plist"],@[],t,log,NULL)==nil&&issues.count==n);
    NSMutableArray *observed=[NSMutableArray array];
    SCIObserveFolder(observed,folder,@"fixture",@[@"plist"],@[folder],[SCCancellationToken new],log);
    CHECK(observed.count==0);
    for(NSDictionary *row in observed){
        CHECK([row[@"readOnlyObservation"] boolValue]);
        CHECK(!SCInspectionRowCanManage(row,@[]));
        CHECK(!SCInspectionRowCanReveal(row,@[]));
        CHECK(!row[@"targetPath"]);
    }
    CHECK(close(fd)==0);
    // Fixture intentionally retained; no rm/unlink of any object in test.
}
int main(void){@autoreleasepool{TestPure();TestFixture();printf("SCInspection synthetic tests: %s\n",failures?"FAIL":"PASS");return failures?1:0;}}
