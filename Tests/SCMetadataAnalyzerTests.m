// All real filesystem fixtures are self-created under the OS-provided private
// local temporary directory. Nothing is trashed or recursively removed.
#import <Foundation/Foundation.h>
#import "SCMetadataAnalyzer.h"
#import "SCLocalization.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <errno.h>
#include <string.h>

static int failures;
#define CHECK(...) do {if(!(__VA_ARGS__)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#__VA_ARGS__);failures++;}}while(0)
#define NEED(...) do {if(!(__VA_ARGS__)){fprintf(stderr,"SETUP FAIL %d: %s\n",__LINE__,#__VA_ARGS__);failures++;return;}}while(0)

static int Dir(int parent,const char *name) {
    if(mkdirat(parent,name,0700)!=0)return -1;
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat a,b;
    if(fd<0)return -1;
    if(fstat(fd,&a)!=0||fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)!=0||
        a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_uid!=getuid()||!S_ISDIR(a.st_mode)){
        close(fd);return -1;
    }
    return fd;
}
static int File(int parent,const char *name,off_t size,unsigned char marker) {
    int fd=openat(parent,name,O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_WRONLY,0600);
    if(fd<0)return -1;
    if(write(fd,&marker,1)!=1||ftruncate(fd,size)!=0){close(fd);return -1;}
    return fd;
}
static NSDictionary *Find(NSDictionary *result,NSString *leaf) {
    for(NSDictionary *r in result[@"rows"])if([r[@"name"] isEqual:leaf])return r;
    return nil;
}
static NSDictionary *FindPath(NSDictionary *result,NSString *suffix) {
    for(NSDictionary *r in result[@"rows"])if([r[@"path"] hasSuffix:suffix])return r;
    return nil;
}
static uint64_t SumRows(NSDictionary *result,NSString *key) {
    uint64_t n=0;for(NSDictionary *r in result[@"rows"])n+=[r[key] unsignedLongLongValue];return n;
}
static void CheckReadOnly(NSDictionary *result) {
    for(NSDictionary *r in result[@"rows"]){
        CHECK([r[@"metadataOnly"] isEqual:@YES]);CHECK([r[@"preview"] isEqual:@NO]);CHECK(!r[@"rule"]);
        CHECK(r[@"identity"]!=nil);CHECK([r[@"path"] isKindOfClass:NSString.class]);
    }
}
static void Run(void) {
    NEED(getuid()==geteuid()&&getuid()!=0);
    char temp[PATH_MAX];size_t length=confstr(_CS_DARWIN_USER_TEMP_DIR,temp,sizeof(temp));
    NEED(length>1&&length<=sizeof(temp)&&temp[0]=='/');
    while(length>2&&temp[length-2]=='/')temp[--length-1]=0;
    // Darwin may expose the OS temp path through /var, a symlink to /private/var.
    // Resolve this trusted test fixture parent before creating anything; the
    // production analyzer itself never resolves arbitrary links.
    char canonical[PATH_MAX];NEED(realpath(temp,canonical)!=NULL);
    int parent=open(canonical,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    NEED(parent>=0);
    struct stat ps;struct statfs fs;
    NEED(fstat(parent,&ps)==0&&ps.st_uid==getuid()&&!(ps.st_mode&0022)&&fstatfs(parent,&fs)==0&&(fs.f_flags&MNT_LOCAL));
    char unique[80];snprintf(unique,sizeof unique,"sysclean-metadata-%08x%08x%08x%08x",arc4random(),arc4random(),arc4random(),arc4random());
    int fixture=Dir(parent,unique);NEED(fixture>=0);
    int root=Dir(fixture,"selected");NEED(root>=0);
    int outside=Dir(fixture,"outside");NEED(outside>=0);
    int documents=Dir(root,"Documents");NEED(documents>=0);
    int pictures=Dir(root,"Pictures");NEED(pictures>=0);
    int system=Dir(root,"System");NEED(system>=0);
    int video=Dir(system,"Videos");NEED(video>=0);
    int denied=Dir(root,"Denied");NEED(denied>=0);

    const off_t M=1024*1024;
    int a=File(documents,"same.bin",2*M,1);NEED(a>=0);
    int b=File(pictures,"same.bin",2*M,2);NEED(b>=0); // deliberately different contents
    int biggest=File(video,"largest.bin",4*M,3);NEED(biggest>=0);
    int small=File(documents,"small.bin",128,4);NEED(small>=0);
    int unicode=File(pictures,"照片.bin",300,5);NEED(unicode>=0);
    int out=File(outside,"outside-secret.bin",8*M,6);NEED(out>=0);
    int hidden=File(denied,"inaccessible.bin",3*M,7);NEED(hidden>=0);
    NEED(linkat(documents,"same.bin",pictures,"hard-alias.bin",0)==0);
    NEED(symlinkat("../outside",root,"escape-link")==0);
    NEED(fchmod(denied,0000)==0);

    NSString *base=[[[NSString stringWithUTF8String:canonical] stringByAppendingPathComponent:
        [NSString stringWithUTF8String:unique]] stringByAppendingPathComponent:@"selected"];
    NSURL *url=[NSURL fileURLWithPath:base isDirectory:YES];
    NSMutableArray *issues=[NSMutableArray array];
    SCIssueSink issue=^(NSString *m){[issues addObject:m?:@""];};
    SCCancellationToken *token=[SCCancellationToken new];
    NSDictionary *space=SCMetadataAnalyze(url,SCMetadataModeSpace,token,0,issue);
    const uint64_t known=(uint64_t)8*M+128+300;
    CHECK([space[@"scope"] isEqual:base]);CHECK([space[@"contentReadBytes"] unsignedLongLongValue]==0);
    CHECK([space[@"partial"] boolValue]); // symlink and denied directory skipped
    CHECK(![space[@"cancelled"] boolValue]);
    CHECK([space[@"logicalBytes"] unsignedLongLongValue]==known);
    CHECK([space[@"uniqueFiles"] integerValue]==5);
    CHECK(SumRows(space,@"bytes")==known);
    struct stat ast,bst,largestst,smallst,unicodest;
    NEED(fstat(a,&ast)==0&&fstat(b,&bst)==0&&fstat(biggest,&largestst)==0&&fstat(small,&smallst)==0&&fstat(unicode,&unicodest)==0);
    uint64_t allocated=(uint64_t)(ast.st_blocks+bst.st_blocks+largestst.st_blocks+smallst.st_blocks+unicodest.st_blocks)*512;
    CHECK([space[@"allocatedBytes"] unsignedLongLongValue]==allocated);
    CHECK(SumRows(space,@"allocated")==allocated);
    CHECK(allocated<=known+5*4096);
    CHECK(Find(space,@"Documents")!=nil&&Find(space,@"Pictures")!=nil&&Find(space,@"System")!=nil);
    CHECK(!Find(space,@"escape-link")&&!Find(space,@"Denied"));
    CHECK([space[@"skipped"] unsignedIntegerValue]>=3); // hardlink alias, symlink, denied dir
    CHECK(issues.count>=3);
    CheckReadOnly(space);
    NSDictionary *rootBranch=SCMetadataSpaceBranch(space,@[]),*systemBranch=SCMetadataSpaceBranch(space,@[@"System"]),
        *videoBranch=SCMetadataSpaceBranch(space,@[@"System",@"Videos"]);
    CHECK(rootBranch&&systemBranch&&videoBranch);
    CHECK([rootBranch[@"logicalBytes"] unsignedLongLongValue]==known);
    CHECK([systemBranch[@"logicalBytes"] unsignedLongLongValue]==4*M);
    CHECK([videoBranch[@"logicalBytes"] unsignedLongLongValue]==4*M);
    CHECK(SumRows(systemBranch,@"bytes")==4*M&&SumRows(videoBranch,@"bytes")==4*M);
    NSDictionary *nestedBig=Find(videoBranch,@"largest.bin");CHECK(nestedBig!=nil);
    CheckReadOnly(videoBranch);CHECK(SCMetadataRowCanReveal(nestedBig));
    CHECK(!SCMetadataRowCanReview(nestedBig,@[]));
    CHECK(!SCMetadataSpaceBranch(space,@[@"..",@"outside"]));
    CHECK(!SCMetadataSpaceBranch(space,@[@"escape-link"]));
    CHECK(!SCMetadataSpaceBranch(space,@[@"System",@"Videos",@"largest.bin"]));
    CHECK([space[@"contentReadBytes"] unsignedLongLongValue]==0);
    NSDictionary *rootDetail=rootBranch[@"spaceDetail"];
    NSDictionary *nestedDetail=videoBranch[@"spaceDetail"];
    CHECK([rootDetail[@"categoryLogicalBytes"][@"other"] unsignedLongLongValue]==known);
    CHECK([rootDetail[@"categoryFileCounts"][@"other"] unsignedIntegerValue]==5);
    CHECK([rootDetail[@"largestFiles"] count]==5);
    CHECK([rootDetail[@"largestFiles"][0][@"path"] hasSuffix:@"/System/Videos/largest.bin"]);
    CHECK([nestedDetail[@"categoryLogicalBytes"][@"other"] unsignedLongLongValue]==4*M);
    CHECK([nestedDetail[@"categoryFileCounts"][@"other"] unsignedIntegerValue]==1);
    CHECK([nestedDetail[@"largestFiles"] count]==1);
    NSDictionary *ranked=nestedDetail[@"largestFiles"][0];
    CHECK(!ranked[@"identity"]&&!ranked[@"metadataScope"]&&!ranked[@"preview"]);
    CHECK(!SCMetadataRowCanReveal(ranked)&&!SCMetadataRowCanReview(ranked,@[]));
    CHECK([SCMetadataSpaceDetailsText(rootBranch) containsString:SCL(@"space.details.partial")]);
    CHECK([SCMetadataSpaceDetailsText(videoBranch) containsString:@"largest.bin"]);
    CHECK([SCMetadataSpaceDetailsText(@{}) isEqual:SCL(@"space.details.unavailable")]);

    // A tree display cap must not falsify a complete root's observed totals.
    // This unrelated fixture has one root child but five nested child files.
    int treeRoot=Dir(fixture,"TreeBound");NEED(treeRoot>=0);
    int treeChild=Dir(treeRoot,"Child");NEED(treeChild>=0);
    const char *detailFiles[]={"image.png","video.mov","document.pdf","audio.wav","file5.bin"};
    for(int i=1;i<=5;i++){int fd=File(treeChild,detailFiles[i-1],i*128,(unsigned char)i);NEED(fd>=0);close(fd);}
    NSString *treePath=[[base stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"TreeBound"];
    NSURL *treeURL=[NSURL fileURLWithPath:treePath isDirectory:YES];
    NSDictionary *treeReport=SCMetadataTestAnalyze(treeURL,SCMetadataModeSpace,[SCCancellationToken new],0,issue,1000,64,2,200);
    NSDictionary *childTree=SCMetadataSpaceBranch(treeReport,@[@"Child"]);
    CHECK(![treeReport[@"partial"] boolValue]);CHECK([treeReport[@"logicalBytes"] unsignedLongLongValue]==15*128);
    CHECK([treeReport[@"rows"] count]==1&&[treeReport[@"treeOmittedRows"] unsignedIntegerValue]==3);
    CHECK(childTree&&[childTree[@"omitted"] unsignedIntegerValue]==3&&![childTree[@"partial"] boolValue]);
    CHECK([childTree[@"rows"] count]==2&&[childTree[@"rows"][0][@"name"] isEqual:@"file5.bin"]);
    CHECK([childTree[@"logicalBytes"] unsignedLongLongValue]==15*128&&[treeReport[@"contentReadBytes"] unsignedLongLongValue]==0);
    NSDictionary *childDetail=childTree[@"spaceDetail"],*typeBytes=childDetail[@"categoryLogicalBytes"],*typeCounts=childDetail[@"categoryFileCounts"];
    CHECK([typeBytes[@"images"] unsignedLongLongValue]==128);
    CHECK([typeBytes[@"video"] unsignedLongLongValue]==256);
    CHECK([typeBytes[@"documents"] unsignedLongLongValue]==384);
    CHECK([typeBytes[@"audio"] unsignedLongLongValue]==512);
    CHECK([typeBytes[@"other"] unsignedLongLongValue]==640);
    CHECK([typeCounts[@"images"] unsignedIntegerValue]==1&&[typeCounts[@"documents"] unsignedIntegerValue]==1);
    CHECK([childDetail[@"largestFiles"] count]==5&&[childDetail[@"largestFiles"][4][@"path"] hasSuffix:@"/image.png"]);
    CHECK([SCMetadataSpaceDetailsText(childTree) containsString:SCL(@"volume.category.images")]);
    CHECK([SCMetadataSpaceDetailsText(childTree) containsString:@"image.png"]);
    // Display rows and rank limits are independent; all observed files still
    // contribute to category statistics, even when the top-100 rank is full.
    for(int i=1;i<=120;i++){
        char name[24];snprintf(name,sizeof name,"rank-%03d.txt",i);
        int fd=File(treeChild,name,1024+i,(unsigned char)i);NEED(fd>=0);close(fd);
    }
    NSDictionary *rankReport=SCMetadataTestAnalyze(treeURL,SCMetadataModeSpace,[SCCancellationToken new],0,issue,1000,64,2,200);
    NSDictionary *rankRoot=SCMetadataSpaceBranch(rankReport,@[])[@"spaceDetail"];
    NSDictionary *rankChild=SCMetadataSpaceBranch(rankReport,@[@"Child"])[@"spaceDetail"];
    CHECK(![rankReport[@"partial"] boolValue]&&[rankReport[@"treeOmittedRows"] unsignedIntegerValue]==123);
    CHECK([rankRoot[@"largestFiles"] count]==100&&[rankRoot[@"rankAvailable"] unsignedIntegerValue]==100);
    CHECK([rankChild[@"largestFiles"] count]==100);
    CHECK([rankRoot[@"largestFiles"][0][@"path"] hasSuffix:@"rank-120.txt"]);
    CHECK([rankRoot[@"largestFiles"][99][@"path"] hasSuffix:@"rank-021.txt"]);
    CHECK([rankChild[@"largestFiles"] isEqual:rankRoot[@"largestFiles"]]);
    CHECK([rankRoot[@"categoryFileCounts"][@"documents"] unsignedIntegerValue]==121);
    CHECK([rankRoot[@"categoryLogicalBytes"][@"documents"] unsignedLongLongValue]==384+120*1024+120*121/2);
    CHECK([rankReport[@"contentReadBytes"] unsignedLongLongValue]==0);
    close(treeChild);close(treeRoot);

    NSDictionary *large=SCMetadataAnalyze(url,SCMetadataModeLargeFiles,token,1,issue);
    CHECK([large[@"logicalBytes"] unsignedLongLongValue]==known);
    CHECK([large[@"rows"] count]==3);CHECK(!SCMetadataSpaceBranch(large,@[]));
    CHECK([large[@"rows"][0][@"name"] isEqual:@"largest.bin"]);
    CHECK(Find(large,@"outside-secret.bin")==nil&&Find(large,@"inaccessible.bin")==nil);
    CHECK(Find(large,@"small.bin")==nil);
    CHECK(!Find(large,@"escape-link"));
    CheckReadOnly(large);

    // A hard-link may be seen before the original in enumeration order. It is
    // still the same identity and must never be counted as a separate file.
    NSDictionary *dups=SCMetadataAnalyze(url,SCMetadataModeSuspectedDuplicates,token,1,issue);
    NSUInteger dupRows=[dups[@"rows"] count];
    CHECK(dupRows==0||dupRows==2);
    if(dupRows==2){
        for(NSDictionary *r in dups[@"rows"]){
            CHECK([r[@"name"] isEqual:@"same.bin"]);
            CHECK([r[@"groupNumber"] integerValue]==1);
            CHECK([r[@"status"] isEqual:SCL(@"broad.status.suspected")]);
        }
    }
    CheckReadOnly(dups);
    // Separate fixture-root scan containing just two plain files proves that
    // name/size grouping reports suspected duplicates even with different data.
    int duplicateRoot=Dir(fixture,"duplicates");NEED(duplicateRoot>=0);
    int da=Dir(duplicateRoot,"A"),db=Dir(duplicateRoot,"B");NEED(da>=0&&db>=0);
    int d1=File(da,"shared.dat",M,11),d2=File(db,"shared.dat",M,22);NEED(d1>=0&&d2>=0);
    NSString *duplicatePath=[[base stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"duplicates"];
    NSURL *dupesURL=[NSURL fileURLWithPath:duplicatePath isDirectory:YES];
    NSDictionary *dupesOnly=SCMetadataAnalyze(dupesURL,SCMetadataModeSuspectedDuplicates,token,1,issue);
    CHECK(![dupesOnly[@"partial"] boolValue]);CHECK([dupesOnly[@"rows"] count]==2);
    CHECK([dupesOnly[@"logicalBytes"] unsignedLongLongValue]==2*M);CHECK([dupesOnly[@"contentReadBytes"] unsignedLongLongValue]==0);
    CHECK([dupesOnly[@"rows"][0][@"groupNumber"] integerValue]==1);
    CHECK([dupesOnly[@"rows"][1][@"groupNumber"] integerValue]==1);
    CheckReadOnly(dupesOnly);

    // Original immutable rows only; a forged copy cannot reveal an arbitrary
    // pathname. A same-name file changed after scan invalidates its snapshot.
    NSDictionary *big=FindPath(large,@"/System/Videos/largest.bin");
    CHECK(big!=nil);CHECK(SCMetadataRowCanReveal(big));CHECK(SCBroadRowCanReveal(big));
    NSMutableDictionary *forged=[big mutableCopy];forged[@"path"]=[base stringByAppendingPathComponent:@"../outside/outside-secret.bin"];
    CHECK(!SCMetadataRowCanReveal(forged));CHECK(!SCMetadataRowCanReveal([big mutableCopy]));
    NEED(ftruncate(biggest,5*M)==0);CHECK(!SCMetadataRowCanReveal(big));CHECK(!SCMetadataRowCanReveal(nestedBig));
    NEED(ftruncate(biggest,4*M)==0); // only the fixture file; original data untouched

    // Lowered bounds are available only to this test binary.
    NSDictionary *limited=SCMetadataTestAnalyze(url,SCMetadataModeSpace,[SCCancellationToken new],0,issue,2,64,200,200);
    CHECK([limited[@"visited"] unsignedIntegerValue]==2);CHECK([limited[@"partial"] boolValue]);
    NSDictionary *depth=SCMetadataTestAnalyze(url,SCMetadataModeSpace,[SCCancellationToken new],0,issue,1000,0,200,200);
    CHECK([depth[@"logicalBytes"] unsignedLongLongValue]==0&&[depth[@"partial"] boolValue]);
    NSDictionary *top=SCMetadataTestAnalyze(url,SCMetadataModeLargeFiles,[SCCancellationToken new],1,issue,1000,64,1,200);
    CHECK([top[@"rows"] count]==1&&[top[@"omitted"] unsignedIntegerValue]==2);
    CHECK([top[@"rows"][0][@"name"] isEqual:@"largest.bin"]);CHECK([top[@"partial"] boolValue]);
    NSDictionary *capped=SCMetadataTestAnalyze(dupesURL,SCMetadataModeSuspectedDuplicates,[SCCancellationToken new],1,issue,1000,64,100,1);
    CHECK([capped[@"partial"] boolValue]&&[capped[@"omitted"] unsignedIntegerValue]==1);
    CHECK([capped[@"rows"] count]==0);

    SCCancellationToken *cancel=[SCCancellationToken new];[cancel cancel];
    NSDictionary *stopped=SCMetadataAnalyze(url,SCMetadataModeLargeFiles,cancel,1,issue);
    CHECK([stopped[@"cancelled"] boolValue]);CHECK([stopped[@"partial"] boolValue]);
    CHECK([stopped[@"visited"] unsignedIntegerValue]==0&&[stopped[@"rows"] count]==0);
    // Cancellation during enumeration via issue callback must end quickly.
    SCCancellationToken *middle=[SCCancellationToken new];
    NSDictionary *mid=SCMetadataAnalyze(url,SCMetadataModeSpace,middle,0,^(NSString *m){(void)m;[middle cancel];});
    CHECK([mid[@"cancelled"] boolValue]&&[mid[@"partial"] boolValue]);

    // Explicit symlink root is not silently resolved to the sibling folder.
    NSURL *linkURL=[NSURL fileURLWithPath:[base stringByAppendingPathComponent:@"escape-link"] isDirectory:YES];
    NSDictionary *linkScan=SCMetadataAnalyze(linkURL,SCMetadataModeSpace,[SCCancellationToken new],0,issue);
    CHECK([linkScan[@"partial"] boolValue]&&[linkScan[@"rows"] count]==0);
    CHECK([linkScan[@"visited"] unsignedIntegerValue]==0);

    // Verify no scan deleted/modified files, links or sibling metadata.
    struct stat current;
    CHECK(fstatat(root,"escape-link",&current,AT_SYMLINK_NOFOLLOW)==0&&S_ISLNK(current.st_mode));
    CHECK(fstat(out,&current)==0&&current.st_size==8*M);
    CHECK(fstat(a,&current)==0&&current.st_size==2*M&&current.st_nlink==2);
    CHECK(fstat(b,&current)==0&&current.st_size==2*M);
    CHECK(fstat(hidden,&current)==0&&current.st_size==3*M);

    // Explicit verified mode reads only separately consented eligible fixture
    // personal files. Different filenames with equal bytes group; same size
    // but different bytes do not. A protected/changed survivor cannot be used.
    int vh=Dir(fixture,"VerifiedHome");NEED(vh>=0);
    int vd=Dir(vh,"Documents");NEED(vd>=0);
    int va=File(vd,"first.bin",M,41),vb=File(vd,"second.bin",M,41),vc=File(vd,"different.bin",M,42);
    NEED(va>=0&&vb>=0&&vc>=0);
    NSString *vhPath=[[base stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"VerifiedHome"];
    NSURL *verifiedURL=[NSURL fileURLWithPath:[vhPath stringByAppendingPathComponent:@"Documents"] isDirectory:YES];
    NSDictionary *noConsent=SCMetadataTestVerifiedDuplicates(verifiedURL,vhPath,[SCCancellationToken new],1,NO,issue);
    CHECK([noConsent[@"rows"] count]==0&&[noConsent[@"contentReadBytes"] unsignedLongLongValue]==0);
    NSDictionary *approved=SCMetadataTestVerifiedDuplicates(verifiedURL,vhPath,[SCCancellationToken new],1,YES,issue);
    CHECK(![approved[@"partial"] boolValue]);
    CHECK([approved[@"mode"] integerValue]==SCMetadataModeVerifiedDuplicates);
    CHECK([approved[@"rows"] count]==2);
    CHECK([approved[@"contentReadBytes"] unsignedLongLongValue]>=3*M);
    CHECK(approved[@"rootIdentity"]!=nil&&[approved[@"rootFilesystemID"] length]>0);
    CHECK([approved[@"categoryLogicalBytes"][@"other"] unsignedLongLongValue]==3*M);
    NSDictionary *verifiedA=Find(approved,@"first.bin"),*verifiedB=Find(approved,@"second.bin");
    CHECK(!Find(approved,@"different.bin"));
    CHECK([verifiedA[@"duplicateVerified"] boolValue]&&[verifiedA[@"preview"] boolValue]);
    CHECK(SCMetadataRowsAreVerifiedGroup(verifiedA,verifiedB));
    CHECK(SCMetadataVerifyPair(verifiedA,verifiedB,@[],[SCCancellationToken new]));
    CHECK(!SCMetadataRowCanReview(verifiedA,@[@"ext:bin"]));
    CHECK(!SCMetadataVerifyPair(verifiedA,verifiedB,@[@"ext:bin"],[SCCancellationToken new]));
    CHECK(!SCMetadataRowCanReview([verifiedA mutableCopy],@[]));
    NEED(ftruncate(vb,M+1)==0);
    CHECK(!SCMetadataVerifyPair(verifiedA,verifiedB,@[],[SCCancellationToken new]));
    close(vc);close(vb);close(va);close(vd);close(vh);

    NEED(fchmod(denied,0700)==0);
    int fds[]={d2,d1,db,da,duplicateRoot,hidden,out,unicode,small,biggest,b,a,denied,video,system,pictures,documents,outside,root,fixture,parent};
    for(NSUInteger i=0;i<sizeof(fds)/sizeof(*fds);i++)close(fds[i]);
    fprintf(stderr,"Private synthetic metadata fixture retained: %s\n",unique);
}
int main(void) {
    @autoreleasepool {Run();}
    printf("Metadata analyzer synthetic failures: %d\n",failures);
    return failures?1:0;
}
